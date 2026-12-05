package com.rustkvm.mobile;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Path;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import java.io.DataInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * AccessibilityService enabling touch gesture, navigation key, scroll, and text input
 * when the phone is controlled from the RustKVM desktop host (both WAN App mode and ADB fallback).
 */
public final class RustKvmControlService extends AccessibilityService {

    private static final String A11Y_BRIDGE_SOCKET = "rustkvm_a11y_v1";
    private static final int CMD_TOUCH = 0x10;
    private static final int CMD_NAV_KEY = 0x11;
    private static final int CMD_SCROLL = 0x12;
    private static final int CMD_TEXT = 0x13;

    private static volatile RustKvmControlService instance;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean bridgeRunning = new AtomicBoolean(false);
    private LocalServerSocket bridgeServer;
    private Thread bridgeThread;

    // Active drag gesture accumulator
    private final Object gestureLock = new Object();
    private final List<float[]> activePoints = new ArrayList<>();
    private long gestureStartMs = 0L;

    public static RustKvmControlService getInstance() {
        return instance;
    }

    public static boolean isServiceActive() {
        return instance != null;
    }

    @Override
    protected void onServiceConnected() {
        super.onServiceConnected();
        instance = this;
        startLocalBridge();
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // No passive event inspection needed
    }

    @Override
    public void onInterrupt() {
        // Nothing to interrupt
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        if (instance == this) {
            instance = null;
        }
        stopLocalBridge();
    }

    private int[] screenSize() {
        try {
            WindowManager wm = (WindowManager) getSystemService(Context.WINDOW_SERVICE);
            if (wm != null) {
                if (Build.VERSION.SDK_INT >= 30) {
                    android.graphics.Rect b = wm.getCurrentWindowMetrics().getBounds();
                    if (b.width() > 0 && b.height() > 0) {
                        return new int[] { b.width(), b.height() };
                    }
                }
                DisplayMetrics dm = new DisplayMetrics();
                wm.getDefaultDisplay().getRealMetrics(dm);
                if (dm.widthPixels > 0 && dm.heightPixels > 0) {
                    return new int[] { dm.widthPixels, dm.heightPixels };
                }
            }
        } catch (Throwable ignored) {}
        DisplayMetrics dm = getResources().getDisplayMetrics();
        return new int[] { Math.max(1, dm.widthPixels), Math.max(1, dm.heightPixels) };
    }

    public void handleTouch(int action, int nx, int ny) {
        int[] sz = screenSize();
        float x = Math.max(1f, Math.min(sz[0] - 2f, (nx / 65535.0f) * sz[0]));
        float y = Math.max(1f, Math.min(sz[1] - 2f, (ny / 65535.0f) * sz[1]));
        long now = SystemClock.uptimeMillis();

        List<float[]> completed = null;
        long elapsed = 0L;
        synchronized (gestureLock) {
            if (action == 0) {
                activePoints.clear();
                activePoints.add(new float[] { x, y });
                gestureStartMs = now;
            } else if (action == 1) {
                if (activePoints.isEmpty()) {
                    activePoints.add(new float[] { x, y });
                    gestureStartMs = now;
                } else {
                    float[] last = activePoints.get(activePoints.size() - 1);
                    if (Math.hypot(x - last[0], y - last[1]) >= 8f) {
                        if (activePoints.size() >= 24) {
                            activePoints.set(activePoints.size() - 1, new float[] { x, y });
                        } else {
                            activePoints.add(new float[] { x, y });
                        }
                    }
                }
            } else {
                if (activePoints.isEmpty()) {
                    activePoints.add(new float[] { x, y });
                    gestureStartMs = now;
                } else {
                    activePoints.add(new float[] { x, y });
                }
                completed = new ArrayList<>(activePoints);
                elapsed = Math.max(16L, now - gestureStartMs);
                activePoints.clear();
            }
        }

        if (completed != null && !completed.isEmpty()) {
            final List<float[]> pts = completed;
            final long durMs = elapsed;
            mainHandler.post(() -> dispatchCompletedStroke(pts, durMs));
        }
    }

    private void dispatchCompletedStroke(List<float[]> pts, long elapsedMs) {
        float[] first = pts.get(0);
        float[] last = pts.get(pts.size() - 1);
        float dist = (float) Math.hypot(last[0] - first[0], last[1] - first[1]);
        Path path = new Path();
        path.moveTo(first[0], first[1]);
        long duration;
        if (dist < 14f) {
            duration = elapsedMs >= 380L ? 520L : 20L;
        } else {
            for (int i = 1; i < pts.size(); i++) {
                float[] p = pts.get(i);
                path.lineTo(p[0], p[1]);
            }
            duration = Math.max(45L, Math.min(800L, elapsedMs));
        }
        try {
            GestureDescription.Builder gb = new GestureDescription.Builder();
            gb.addStroke(new GestureDescription.StrokeDescription(path, 0L, duration));
            dispatchGesture(gb.build(), null, null);
        } catch (Throwable ignored) {}
    }

    public void handleScroll(int nx, int ny, int vdelta) {
        int[] sz = screenSize();
        float x = Math.max(16f, Math.min(sz[0] - 16f, (nx / 65535.0f) * sz[0]));
        float y = Math.max(80f, Math.min(sz[1] - 80f, (ny / 65535.0f) * sz[1]));
        float step = Math.max(120f, Math.min(sz[1] * 0.35f, Math.abs(vdelta) * 2.4f));
        float targetY = vdelta > 0
                ? Math.min(sz[1] - 24f, y + step)
                : Math.max(24f, y - step);
        mainHandler.post(() -> {
            Path path = new Path();
            path.moveTo(x, y);
            path.lineTo(x, targetY);
            try {
                GestureDescription.Builder gb = new GestureDescription.Builder();
                gb.addStroke(new GestureDescription.StrokeDescription(path, 0L, 140L));
                dispatchGesture(gb.build(), null, null);
            } catch (Throwable ignored) {}
        });
    }

    public void handleNavKey(int keycode) {
        mainHandler.post(() -> {
            if (keycode == 4) {
                performGlobalAction(GLOBAL_ACTION_BACK);
            } else if (keycode == 3) {
                performGlobalAction(GLOBAL_ACTION_HOME);
            } else if (keycode == 187) {
                performGlobalAction(GLOBAL_ACTION_RECENTS);
            } else if (keycode == 26) {
                performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN);
            } else if (keycode == 67) {
                deleteOneCharOnFocusedNode();
            } else if (keycode == 66) {
                appendTextOnFocusedNode("\n");
            }
        });
    }

    public void handleText(String text) {
        if (text == null || text.isEmpty()) return;
        mainHandler.post(() -> {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("RustKVM", text));
                }
            } catch (Throwable ignored) {}

            AccessibilityNodeInfo focus = findFocusedInput();
            if (focus != null) {
                try {
                    if (!focus.performAction(AccessibilityNodeInfo.ACTION_PASTE)) {
                        appendTextToNode(focus, text);
                    }
                } finally {
                    focus.recycle();
                }
            }
        });
    }

    private AccessibilityNodeInfo findFocusedInput() {
        try {
            AccessibilityNodeInfo root = getRootInActiveWindow();
            if (root == null) return null;
            AccessibilityNodeInfo focus = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            root.recycle();
            return focus;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void appendTextOnFocusedNode(String text) {
        AccessibilityNodeInfo focus = findFocusedInput();
        if (focus != null) {
            try {
                appendTextToNode(focus, text);
            } finally {
                focus.recycle();
            }
        }
    }

    private void appendTextToNode(AccessibilityNodeInfo node, String add) {
        CharSequence existing = node.getText();
        String cur = existing != null ? existing.toString() : "";
        Bundle args = new Bundle();
        args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, cur + add);
        node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args);
    }

    private void deleteOneCharOnFocusedNode() {
        AccessibilityNodeInfo focus = findFocusedInput();
        if (focus != null) {
            try {
                CharSequence existing = focus.getText();
                if (existing != null && existing.length() > 0) {
                    int end = existing.length() - 1;
                    if (end > 0 && Character.isLowSurrogate(existing.charAt(end))
                            && Character.isHighSurrogate(existing.charAt(end - 1))) {
                        end--;
                    }
                    Bundle args = new Bundle();
                    args.putCharSequence(
                            AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                            existing.subSequence(0, end));
                    focus.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args);
                }
            } finally {
                focus.recycle();
            }
        }
    }

    private void startLocalBridge() {
        if (!bridgeRunning.compareAndSet(false, true)) return;
        bridgeThread = new Thread(() -> {
            try {
                bridgeServer = new LocalServerSocket(A11Y_BRIDGE_SOCKET);
                while (bridgeRunning.get()) {
                    LocalSocket client = bridgeServer.accept();
                    try (LocalSocket c = client) {
                        DataInputStream in = new DataInputStream(c.getInputStream());
                        int cmd = in.readUnsignedByte();
                        if (cmd == CMD_TOUCH) {
                            int action = in.readUnsignedByte();
                            int nx = readLe16(in);
                            int ny = readLe16(in);
                            handleTouch(action, nx, ny);
                        } else if (cmd == CMD_NAV_KEY) {
                            int keycode = readLe16(in);
                            handleNavKey(keycode);
                        } else if (cmd == CMD_SCROLL) {
                            int nx = readLe16(in);
                            int ny = readLe16(in);
                            short vdelta = (short) readLe16(in);
                            handleScroll(nx, ny, vdelta);
                        } else if (cmd == CMD_TEXT) {
                            int len = readLe16(in);
                            if (len > 0 && len <= 16384) {
                                byte[] buf = new byte[len];
                                in.readFully(buf);
                                handleText(new String(buf, StandardCharsets.UTF_8));
                            }
                        }
                    } catch (Throwable ignored) {}
                }
            } catch (IOException ignored) {
            } finally {
                bridgeRunning.set(false);
            }
        }, "rkvm-a11y-bridge");
        bridgeThread.setDaemon(true);
        bridgeThread.start();
    }

    private void stopLocalBridge() {
        bridgeRunning.set(false);
        if (bridgeServer != null) {
            try { bridgeServer.close(); } catch (Throwable ignored) {}
            bridgeServer = null;
        }
    }

    private static int readLe16(DataInputStream in) throws IOException {
        int b0 = in.readUnsignedByte();
        int b1 = in.readUnsignedByte();
        return b0 | (b1 << 8);
    }
}
