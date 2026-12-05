package com.rustkvm.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.Surface;
import android.view.WindowManager;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Foreground MediaProjection service that streams this Android phone's screen over
 * RustKVM's encrypted TLS+WSS tunnel (LAN / WireGuard / Public WAN 24812) and relays
 * remote desktop input commands to RustKvmControlService.
 */
public final class PhoneHostService extends Service {

    public static final String ACTION_START = "com.rustkvm.mobile.PHONE_HOST_START";
    public static final String ACTION_STOP = "com.rustkvm.mobile.PHONE_HOST_STOP";
    public static final String EXTRA_RESULT_CODE = "result_code";
    public static final String EXTRA_RESULT_DATA = "result_data";
    public static final String EXTRA_ENDPOINTS = "endpoints";
    public static final String EXTRA_SECRET = "secret";
    public static final String EXTRA_ROUTE_MODE = "route_mode";

    public interface StatusListener {
        void onPhoneHostStateChanged(boolean active, String statusText);
    }

    private static final String TAG = "RustKvmPhoneHost";
    private static final String CHANNEL_ID = "rustkvm_phone_host";
    private static final int NOTIF_ID = 24812;

    private static volatile boolean sRunning = false;
    private static volatile String sStatus = "";
    private static volatile StatusListener sListener;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean streamPaused = new AtomicBoolean(false);
    private final AtomicBoolean needKeyframe = new AtomicBoolean(true);
    private final AtomicBoolean sendCachedKeyOnNext = new AtomicBoolean(false);
    private final AtomicInteger maxDim = new AtomicInteger(1920);
    private final Object vdispLock = new Object();
    private final Object keyCacheLock = new Object();
    private final AtomicBoolean a11yNoticeSent = new AtomicBoolean(false);
    private final SecureRandom rng = new SecureRandom();

    private MediaProjection mediaProjection;
    private VirtualDisplay sharedVirtualDisplay;
    private volatile WssConn activeConn;
    private volatile long lastInputOrWakeAt;
    private byte[] cachedKeyH264;
    private int cachedKeyW;
    private int cachedKeyH;
    private boolean cachedKeyFresh;
    private int videoSeq = 1;
    private Thread sessionThread;
    private Thread captureThread;

    public static boolean isRunning() {
        return sRunning;
    }

    public static String getStatus() {
        return sStatus;
    }

    public static void setStatusListener(StatusListener listener) {
        sListener = listener;
    }

    private static void publishState(boolean active, String status) {
        sRunning = active;
        sStatus = status != null ? status : "";
        StatusListener l = sListener;
        if (l != null) {
            l.onPhoneHostStateChanged(active, sStatus);
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || ACTION_STOP.equals(intent.getAction())) {
            stopHostSession();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_START.equals(intent.getAction())) {
            int resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, 0);
            Intent resultData = intent.getParcelableExtra(EXTRA_RESULT_DATA);
            ArrayList<String> eps = intent.getStringArrayListExtra(EXTRA_ENDPOINTS);
            String secret = intent.getStringExtra(EXTRA_SECRET);
            int routeMode = intent.getIntExtra(EXTRA_ROUTE_MODE, 0);
            if (resultData == null || eps == null || eps.isEmpty() || secret == null || secret.isEmpty()) {
                stopSelf();
                return START_NOT_STICKY;
            }
            stopHostSession();
            startForegroundMediaProjection();
            startHostSession(resultCode, resultData, eps, secret, routeMode);
        }
        return START_NOT_STICKY;
    }

    private void startForegroundMediaProjection() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "RustKVM Phone Control",
                    NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
        }
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, openIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder nb = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notif = nb
                .setContentTitle("RustKVM")
                .setContentText(MainActivity.tr(
                        "Sharing phone screen with PC Host",
                        "正在共享手机画面给电脑控制"))
                .setSmallIcon(R.drawable.ic_launcher)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION);
        } else {
            startForeground(NOTIF_ID, notif);
        }
    }

    private void startHostSession(int resultCode, Intent resultData, List<String> eps, String secret, int routeMode) {
        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (mpm == null) {
            publishState(false, MainActivity.tr("MediaProjection unavailable", "无法启动录屏服务"));
            stopSelf();
            return;
        }
        mediaProjection = mpm.getMediaProjection(resultCode, resultData);
        if (mediaProjection == null) {
            publishState(false, MainActivity.tr("Screen capture permission denied", "未授予屏幕共享权限"));
            stopSelf();
            return;
        }
        // Android 14+ requires registering callback before createVirtualDisplay
        mediaProjection.registerCallback(new MediaProjection.Callback() {
            @Override
            public void onStop() {
                stopHostSession();
                stopSelf();
            }
        }, mainHandler);

        running.set(true);
        streamPaused.set(false);
        needKeyframe.set(true);
        sendCachedKeyOnNext.set(false);
        lastInputOrWakeAt = SystemClock.uptimeMillis();
        synchronized (keyCacheLock) {
            cachedKeyH264 = null;
            cachedKeyW = 0;
            cachedKeyH = 0;
            cachedKeyFresh = false;
        }
        publishState(true, MainActivity.tr("Connecting to PC Host...", "正在连接台式机..."));

        captureThread = new Thread(this::captureLoop, "rkvm-phone-enc");
        captureThread.start();
        sessionThread = new Thread(() -> runReconnectLoop(eps, secret, routeMode), "rkvm-phone-host");
        sessionThread.start();
    }

    private void stopHostSession() {
        running.set(false);
        a11yNoticeSent.set(false);
        WssConn curConn = activeConn;
        if (curConn != null) {
            try { sendWsFrame(curConn, 0x08, new byte[0]); } catch (Throwable ignored) {}
        }
        closeActiveSocket();
        Thread capT = captureThread;
        captureThread = null;
        if (capT != null && capT != Thread.currentThread()) {
            try { capT.join(600L); } catch (InterruptedException ignored) {}
        }
        synchronized (vdispLock) {
            if (sharedVirtualDisplay != null) {
                try { sharedVirtualDisplay.release(); } catch (Throwable ignored) {}
                sharedVirtualDisplay = null;
            }
        }
        if (mediaProjection != null) {
            try { mediaProjection.stop(); } catch (Throwable ignored) {}
            mediaProjection = null;
        }
        synchronized (keyCacheLock) {
            cachedKeyH264 = null;
            cachedKeyW = 0;
            cachedKeyH = 0;
            cachedKeyFresh = false;
        }
        publishState(false, "");
    }

    private void attachVirtualDisplaySurface(int w, int h, int dpi, Surface surface) {
        synchronized (vdispLock) {
            if (mediaProjection == null) {
                throw new IllegalStateException("MediaProjection stopped");
            }
            if (sharedVirtualDisplay == null) {
                sharedVirtualDisplay = mediaProjection.createVirtualDisplay(
                        "rustkvm_phone_host",
                        w, h, dpi,
                        DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                        surface, null, null);
            } else {
                // Android 14/15/16 strictly forbids calling createVirtualDisplay() twice on the same
                // MediaProjection instance; reuse the single VirtualDisplay via resize + setSurface
                // without ever setting surface to null (which makes HyperOS mark it dormant).
                sharedVirtualDisplay.resize(w, h, dpi);
                sharedVirtualDisplay.setSurface(surface);
            }
        }
    }

    private void nudgeVirtualDisplay(int w, int h, int dpi) {
        synchronized (vdispLock) {
            if (sharedVirtualDisplay == null) return;
            try {
                // Slightly perturb DPI and restore so DisplayManagerService triggers a fresh
                // SurfaceFlinger composition frame even when the home screen is completely static.
                sharedVirtualDisplay.resize(w, h, dpi ^ 1);
            } catch (Throwable ignored) {}
        }
        try { Thread.sleep(40L); } catch (InterruptedException ignored) {}
        synchronized (vdispLock) {
            if (sharedVirtualDisplay == null) return;
            try {
                sharedVirtualDisplay.resize(w, h, dpi);
            } catch (Throwable ignored) {}
        }
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        stopHostSession();
    }

    private void closeConn(WssConn c) {
        if (c == null) return;
        if (activeConn == c) {
            activeConn = null;
        }
        try { c.ssl.close(); } catch (Throwable ignored) {}
    }

    private void closeActiveSocket() {
        WssConn c = activeConn;
        activeConn = null;
        if (c != null) {
            try { c.ssl.close(); } catch (Throwable ignored) {}
        }
    }

    private int[] currentScreenDims() {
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
        return new int[] { Math.max(100, dm.widthPixels), Math.max(100, dm.heightPixels) };
    }

    private String deviceId() {
        try {
            String aid = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);
            if (aid != null && !aid.trim().isEmpty()) {
                return "phone-" + aid.trim();
            }
        } catch (Throwable ignored) {}
        return "phone-" + (Build.MODEL != null ? Build.MODEL.replaceAll("\\s+", "_") : "android");
    }

    private String deviceDisplayName() {
        String brand = Build.MANUFACTURER != null ? Build.MANUFACTURER.trim() : "";
        String model = Build.MODEL != null ? Build.MODEL.trim() : "Android";
        if (!brand.isEmpty() && !model.toLowerCase().startsWith(brand.toLowerCase())) {
            return brand + " " + model;
        }
        return model;
    }

    private void runReconnectLoop(List<String> rawEps, String secret, int routeMode) {
        while (running.get() && mediaProjection != null) {
            try {
                WssConn conn = raceConnect(rawEps, secret, routeMode);
                conn.ssl.setSoTimeout(30000);

                // Wait for hello challenge
                WsFrame hello = readWsFrame(conn.in);
                if (hello == null || hello.opcode != 0x01) {
                    closeConn(conn);
                    throw new IOException("Expected hello");
                }
                JSONObject hj = new JSONObject(new String(hello.payload, StandardCharsets.UTF_8));
                if (!"hello".equals(hj.optString("t"))) {
                    closeConn(conn);
                    throw new IOException("Unexpected handshake");
                }
                String nonce = hj.optString("nonce", "");
                String mac = RustCore.nativeHmacSha256Hex(
                        secret.getBytes(StandardCharsets.UTF_8),
                        ("RKVM-MOBILE-v1:" + nonce).getBytes(StandardCharsets.UTF_8));
                int[] dims = currentScreenDims();
                JSONObject auth = new JSONObject();
                auth.put("t", "phone_hello");
                auth.put("mac", mac);
                auth.put("id", deviceId());
                auth.put("name", deviceDisplayName());
                auth.put("w", dims[0]);
                auth.put("h", dims[1]);
                auth.put("lan", conn.isLan);
                sendWsText(conn, auth.toString());

                WsFrame resp = readWsFrame(conn.in);
                if (resp == null || resp.opcode != 0x01) {
                    closeConn(conn);
                    throw new IOException("Auth closed");
                }
                JSONObject rj = new JSONObject(new String(resp.payload, StandardCharsets.UTF_8));
                if (!"phone_ok".equals(rj.optString("t"))) {
                    closeConn(conn);
                    String errMsg = rj.optString("code", "rejected");
                    publishState(false, MainActivity.tr("PC rejected pairing: ", "配对被拒绝：") + errMsg);
                    running.set(false);
                    stopSelf();
                    return;
                }

                streamPaused.set(rj.optBoolean("paused", false));
                a11yNoticeSent.set(false);
                activeConn = conn;
                if (!streamPaused.get()) {
                    lastInputOrWakeAt = SystemClock.uptimeMillis();
                    sendCachedKeyOnNext.set(true);
                    needKeyframe.set(true);
                }
                String routeTag = conn.isLan
                        ? MainActivity.tr("LAN", "局域网")
                        : MainActivity.tr("WAN", "公网");
                Log.i(TAG, "Connected (" + (conn.isLan ? "LAN" : "WAN") + "): " + conn.label + " paused=" + streamPaused.get());
                publishState(true, MainActivity.tr("Connected (", "已连接（") + routeTag + "): " + conn.label);

                try {
                    while (running.get() && activeConn == conn) {
                        WsFrame f = readWsFrame(conn.in);
                        if (f == null || f.opcode == 0x08) break;
                        if (f.opcode == 0x09) {
                            sendWsFrame(conn, 0x0A, f.payload);
                        } else if (f.opcode == 0x01) {
                            JSONObject j = new JSONObject(new String(f.payload, StandardCharsets.UTF_8));
                            String type = j.optString("t", "");
                            if ("phone_pause".equals(type)) {
                                boolean p = j.optBoolean("v", false);
                                boolean wasPaused = streamPaused.getAndSet(p);
                                if (!p && wasPaused) {
                                    lastInputOrWakeAt = SystemClock.uptimeMillis();
                                    sendCachedKeyOnNext.set(true);
                                    needKeyframe.set(true);
                                }
                            } else if ("keyframe".equals(type)) {
                                needKeyframe.set(true);
                            }
                        } else if (f.opcode == 0x02 && f.payload.length >= 1) {
                            handleHostBinaryCommand(f.payload);
                        }
                    }
                } finally {
                    closeConn(conn);
                }
            } catch (Throwable t) {
                Log.w(TAG, "PhoneHost reconnect: " + t);
                closeActiveSocket();
                if (running.get()) {
                    publishState(true, MainActivity.tr("Reconnecting to PC...", "正在重连台式机..."));
                    try { Thread.sleep(2000L); } catch (InterruptedException ignored) { break; }
                }
            }
        }
    }

    private void handleHostBinaryCommand(byte[] p) {
        int cmd = p[0] & 0xFF;
        if (cmd == 0x14) {
            needKeyframe.set(true);
            return;
        }
        if (cmd == 0x15 && p.length >= 3) {
            int dim = (p[1] & 0xFF) | ((p[2] & 0xFF) << 8);
            if (dim == 0 || (dim >= 480 && dim <= 4096)) {
                maxDim.set(dim);
            }
            return;
        }
        if (cmd == 0x16) {
            lastInputOrWakeAt = SystemClock.uptimeMillis();
            needKeyframe.set(true);
            RustKvmControlService ctrl = RustKvmControlService.getInstance();
            if (ctrl != null) {
                ctrl.handleTouch(0, 32768, 55050);
                ctrl.handleTouch(1, 32768, 36000);
                ctrl.handleTouch(2, 32768, 17040);
            }
            return;
        }
        RustKvmControlService ctrl = RustKvmControlService.getInstance();
        if (ctrl == null) {
            if (a11yNoticeSent.compareAndSet(false, true)) {
                WssConn c = activeConn;
                if (c != null) {
                    try {
                        sendWsText(c, "{\"t\":\"phone_notice\",\"msg\":\"A11Y_NEEDED\"}");
                    } catch (Throwable ignored) {}
                }
            }
            return;
        }
        lastInputOrWakeAt = SystemClock.uptimeMillis();
        if (cmd == 0x10 && p.length >= 6) {
            int action = p[1] & 0xFF;
            int nx = (p[2] & 0xFF) | ((p[3] & 0xFF) << 8);
            int ny = (p[4] & 0xFF) | ((p[5] & 0xFF) << 8);
            ctrl.handleTouch(action, nx, ny);
        } else if (cmd == 0x11 && p.length >= 3) {
            int keycode = (p[1] & 0xFF) | ((p[2] & 0xFF) << 8);
            ctrl.handleNavKey(keycode);
        } else if (cmd == 0x12 && p.length >= 7) {
            int nx = (p[1] & 0xFF) | ((p[2] & 0xFF) << 8);
            int ny = (p[3] & 0xFF) | ((p[4] & 0xFF) << 8);
            short vdelta = (short) ((p[5] & 0xFF) | ((p[6] & 0xFF) << 8));
            ctrl.handleScroll(nx, ny, vdelta);
        } else if (cmd == 0x13 && p.length >= 3) {
            int len = (p[1] & 0xFF) | ((p[2] & 0xFF) << 8);
            if (len > 0 && 3 + len <= p.length) {
                ctrl.handleText(new String(p, 3, len, StandardCharsets.UTF_8));
            }
        }
    }

    private static int align2(int v) {
        return Math.max(64, v & ~1);
    }

    private static int align16(int v) {
        return Math.max(64, (v + 8) & ~15);
    }

    private byte[] buildVideoPacket(int encW, int encH, boolean isKey, byte[] h264) {
        byte[] pkt = new byte[10 + h264.length];
        pkt[0] = 0x01;
        pkt[1] = (byte) (isKey ? 1 : 0);
        pkt[2] = (byte) (encW & 0xFF);
        pkt[3] = (byte) ((encW >> 8) & 0xFF);
        pkt[4] = (byte) (encH & 0xFF);
        pkt[5] = (byte) ((encH >> 8) & 0xFF);
        int s = videoSeq++;
        pkt[6] = (byte) (s & 0xFF);
        pkt[7] = (byte) ((s >> 8) & 0xFF);
        pkt[8] = (byte) ((s >> 16) & 0xFF);
        pkt[9] = (byte) ((s >> 24) & 0xFF);
        System.arraycopy(h264, 0, pkt, 10, h264.length);
        return pkt;
    }

    private void captureLoop() {
        MediaCodec activeCodec = null;
        Surface activeSurface = null;
        int recoveryStage = 0;
        long lastFrameOutAt = SystemClock.uptimeMillis();
        long lastRecoveryAt = lastFrameOutAt;
        try {
            while (running.get() && mediaProjection != null) {
                int[] src = currentScreenDims();
                int srcW = src[0];
                int srcH = src[1];
                int cap = maxDim.get();
                WssConn curConn = activeConn;
                boolean lanProfile = curConn == null || curConn.isLan;
                int longSide = Math.max(srcW, srcH);
                int encW, encH;
                if (cap <= 0 || longSide <= cap) {
                    encW = align2(srcW);
                    encH = align2(srcH);
                } else {
                    double sc = (double) cap / (double) longSide;
                    encW = align16((int) Math.round(srcW * sc));
                    encH = align16((int) Math.round(srcH * sc));
                }

                MediaCodec nextCodec = null;
                Surface nextSurface = null;
                byte[] cachedCsd = null;
                long lastDimCheck = SystemClock.uptimeMillis();
                int dpi = Math.max(160, getResources().getDisplayMetrics().densityDpi);

                try {
                    int bitrate;
                    if (lanProfile) {
                        bitrate = (cap <= 0 || cap >= 2200) ? 10_000_000 : (cap >= 1600 ? 6_500_000 : 3_800_000);
                    } else {
                        bitrate = (cap <= 0 || cap >= 2200) ? 7_500_000 : (cap >= 1600 ? 4_500_000 : 2_500_000);
                    }
                    int[][] profiles = new int[][] {
                            { encW, encH, bitrate, 60, 0 },
                            { align16(encW), align16(encH), bitrate, 60, 1 },
                            { align16(encW), align16(encH), Math.min(bitrate, 4_500_000), 30, 2 }
                    };
                    Throwable cfgErr = null;
                    for (int[] p : profiles) {
                        MediaCodec candidate = null;
                        try {
                            candidate = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
                            MediaFormat fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, p[0], p[1]);
                            fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
                            fmt.setInteger(MediaFormat.KEY_BIT_RATE, p[2]);
                            fmt.setInteger(MediaFormat.KEY_FRAME_RATE, p[3]);
                            fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
                            fmt.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L);
                            if (p[4] <= 1) {
                                try { fmt.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0); } catch (Throwable ignored) {}
                                try { fmt.setInteger(MediaFormat.KEY_PREPEND_HEADER_TO_SYNC_FRAMES, 1); } catch (Throwable ignored) {}
                            }
                            if (p[4] == 0) {
                                try { fmt.setInteger("low-latency", 1); } catch (Throwable ignored) {}
                            }
                            candidate.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
                            nextCodec = candidate;
                            encW = p[0];
                            encH = p[1];
                            cfgErr = null;
                            break;
                        } catch (Throwable t) {
                            cfgErr = t;
                            if (candidate != null) {
                                try { candidate.release(); } catch (Throwable ignored) {}
                            }
                        }
                    }
                    if (nextCodec == null) {
                        throw new IllegalStateException("AVC configure failed: " + cfgErr);
                    }
                    nextSurface = nextCodec.createInputSurface();
                    if (recoveryStage >= 2) {
                        nudgeVirtualDisplay(encW, encH, dpi);
                    }
                    // Seamless handoff: attach the new Surface directly to the single VirtualDisplay
                    // BEFORE releasing the previous encoder/surface, so the VirtualDisplay never goes dormant.
                    attachVirtualDisplaySurface(encW, encH, dpi, nextSurface);
                    if (activeCodec != null) {
                        try { activeCodec.stop(); } catch (Throwable ignored) {}
                        try { activeCodec.release(); } catch (Throwable ignored) {}
                        activeCodec = null;
                    }
                    if (activeSurface != null) {
                        try { activeSurface.release(); } catch (Throwable ignored) {}
                        activeSurface = null;
                    }
                    activeCodec = nextCodec;
                    activeSurface = nextSurface;
                    nextCodec = null;
                    nextSurface = null;

                    activeCodec.start();
                    needKeyframe.set(true);
                    long codecStartAt = SystemClock.uptimeMillis();
                    long followUpIdrAt = codecStartAt + 180L;
                    int encodedFrames = 0;

                    MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
                    while (running.get() && mediaProjection != null) {
                        if (maxDim.get() != cap) {
                            break;
                        }
                        long now = SystemClock.uptimeMillis();
                        if (followUpIdrAt > 0L && now >= followUpIdrAt) {
                            followUpIdrAt = 0L;
                            needKeyframe.set(true);
                        }
                        if (now - lastDimCheck >= 350L) {
                            lastDimCheck = now;
                            int[] cur = currentScreenDims();
                            if (cur[0] != srcW || cur[1] != srcH) {
                                break;
                            }
                        }

                        WssConn c = activeConn;
                        boolean canSend = c != null && !streamPaused.get();

                        if (canSend && sendCachedKeyOnNext.compareAndSet(true, false)) {
                            byte[] snap = null;
                            int sw = 0, sh = 0;
                            synchronized (keyCacheLock) {
                                if (cachedKeyFresh && cachedKeyH264 != null && cachedKeyW == encW && cachedKeyH == encH) {
                                    snap = cachedKeyH264;
                                    sw = cachedKeyW;
                                    sh = cachedKeyH;
                                    cachedKeyFresh = false;
                                }
                            }
                            if (snap != null) {
                                try {
                                    sendWsFrame(c, 0x02, buildVideoPacket(sw, sh, true, snap));
                                } catch (IOException ioe) {
                                    Log.w(TAG, "Video cached-keyframe send failed: " + ioe);
                                    closeConn(c);
                                    canSend = false;
                                }
                            }
                        }

                        boolean expectNewFrames = encodedFrames == 0 || lastInputOrWakeAt > lastFrameOutAt;
                        long refTs = Math.max(lastFrameOutAt, lastRecoveryAt);
                        if (canSend && expectNewFrames && now - refTs >= 850L) {
                            if (recoveryStage == 0) {
                                recoveryStage = 1;
                                lastRecoveryAt = now;
                                nudgeVirtualDisplay(encW, encH, dpi);
                                needKeyframe.set(true);
                            } else if (recoveryStage == 1) {
                                recoveryStage = 2;
                                lastRecoveryAt = now;
                                break; // Rebind new input Surface on outer loop
                            } else if (now - refTs >= 1150L) {
                                Log.w(TAG, "MediaProjection output stalled after recovery; closing session");
                                WssConn cur = activeConn;
                                if (cur != null) {
                                    try {
                                        sendWsText(cur, "{\"t\":\"phone_notice\",\"msg\":\"PROJ_PREEMPTED\"}");
                                    } catch (Throwable ignored) {}
                                }
                                mainHandler.post(() -> {
                                    stopHostSession();
                                    publishState(false, MainActivity.tr(
                                            "Capture ended after ADB mirror — tap Share to resume Wi-Fi",
                                            "录屏流已被 ADB 镜像接管，如需纯 Wi-Fi 请重点一次共享"));
                                    stopSelf();
                                });
                                return;
                            }
                        }

                        if (needKeyframe.compareAndSet(true, false)) {
                            try {
                                Bundle b = new Bundle();
                                b.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
                                activeCodec.setParameters(b);
                            } catch (Throwable ignored) {}
                        }

                        int outIdx = activeCodec.dequeueOutputBuffer(info, 25_000L);
                        if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                            byte[] csd = extractCsd(activeCodec.getOutputFormat());
                            if (csd != null && csd.length > 0) cachedCsd = csd;
                        } else if (outIdx >= 0) {
                            byte[] raw = null;
                            int flags = info.flags;
                            try {
                                ByteBuffer buf = activeCodec.getOutputBuffer(outIdx);
                                if (buf != null && info.size > 0) {
                                    buf.position(info.offset);
                                    buf.limit(info.offset + info.size);
                                    raw = new byte[info.size];
                                    buf.get(raw);
                                }
                            } finally {
                                activeCodec.releaseOutputBuffer(outIdx, false);
                            }
                            if (raw != null && raw.length > 0) {
                                if ((flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                                    cachedCsd = raw;
                                } else {
                                    encodedFrames++;
                                    lastFrameOutAt = SystemClock.uptimeMillis();
                                    recoveryStage = 0;
                                    boolean isKey = (flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0;
                                    byte[] h264 = raw;
                                    if (isKey && cachedCsd != null && !startsWithSps(raw)) {
                                        h264 = new byte[cachedCsd.length + raw.length];
                                        System.arraycopy(cachedCsd, 0, h264, 0, cachedCsd.length);
                                        System.arraycopy(raw, 0, h264, cachedCsd.length, raw.length);
                                    }
                                    if (isKey) {
                                        synchronized (keyCacheLock) {
                                            cachedKeyH264 = h264;
                                            cachedKeyW = encW;
                                            cachedKeyH = encH;
                                            cachedKeyFresh = true;
                                        }
                                    }
                                    WssConn sendConn = activeConn;
                                    if (sendConn != null && !streamPaused.get()) {
                                        try {
                                            sendWsFrame(sendConn, 0x02, buildVideoPacket(encW, encH, isKey, h264));
                                        } catch (IOException ioe) {
                                            Log.w(TAG, "Video frame send failed (len=" + h264.length + "): " + ioe);
                                            closeConn(sendConn);
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "Capture loop error: " + t);
                    if (nextCodec != null) {
                        try { nextCodec.release(); } catch (Throwable ignored) {}
                    }
                    if (nextSurface != null) {
                        try { nextSurface.release(); } catch (Throwable ignored) {}
                    }
                    try { Thread.sleep(300L); } catch (InterruptedException ignored) { break; }
                }
            }
        } finally {
            if (activeCodec != null) {
                try { activeCodec.stop(); } catch (Throwable ignored) {}
                try { activeCodec.release(); } catch (Throwable ignored) {}
            }
            if (activeSurface != null) {
                try { activeSurface.release(); } catch (Throwable ignored) {}
            }
        }
    }

    private static byte[] extractCsd(MediaFormat fmt) {
        if (fmt == null) return null;
        ByteBuffer c0 = fmt.getByteBuffer("csd-0");
        ByteBuffer c1 = fmt.getByteBuffer("csd-1");
        if (c0 == null) return null;
        int n0 = c0.remaining();
        int n1 = c1 != null ? c1.remaining() : 0;
        byte[] out = new byte[n0 + n1];
        c0.duplicate().get(out, 0, n0);
        if (c1 != null && n1 > 0) c1.duplicate().get(out, n0, n1);
        return out;
    }

    private static boolean startsWithSps(byte[] data) {
        if (data.length < 5) return false;
        if (data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 1) return (data[4] & 0x1F) == 7;
        if (data[0] == 0 && data[1] == 0 && data[2] == 1) return (data[3] & 0x1F) == 7;
        return false;
    }

    // ---- Lightweight TLS + RFC 6455 WebSocket client (mirrors RustKvmClient) ----

    private static final class WssConn {
        final SSLSocket ssl;
        final InputStream in;
        final OutputStream out;
        final String label;
        final boolean isLan;
        final Object writeLock = new Object();
        WssConn(SSLSocket ssl, InputStream in, OutputStream out, String label, boolean isLan) {
            this.ssl = ssl; this.in = in; this.out = out; this.label = label; this.isLan = isLan;
        }
    }

    private static final class WsFrame {
        final int opcode;
        final byte[] payload;
        WsFrame(int opcode, byte[] payload) { this.opcode = opcode; this.payload = payload; }
    }

    private static String extractHostOnly(String rawEp) {
        if (rawEp == null) return "";
        String s = rawEp.trim();
        if (s.startsWith("https://")) s = s.substring(8);
        else if (s.startsWith("http://")) s = s.substring(7);
        else if (s.startsWith("wss://")) s = s.substring(6);
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        int colon = s.lastIndexOf(':');
        if (colon > 0 && s.indexOf(':') == colon) {
            return s.substring(0, colon).trim();
        }
        return s.trim();
    }

    private static int extractPortOrDefault(String rawEp, int defPort) {
        if (rawEp == null) return defPort;
        String s = rawEp.trim();
        if (s.startsWith("https://")) s = s.substring(8);
        else if (s.startsWith("http://")) s = s.substring(7);
        else if (s.startsWith("wss://")) s = s.substring(6);
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        int colon = s.lastIndexOf(':');
        if (colon > 0 && s.indexOf(':') == colon) {
            try {
                int p = Integer.parseInt(s.substring(colon + 1).trim());
                if (p > 0 && p <= 65535) return p;
            } catch (Exception ignored) {}
        }
        return defPort;
    }

    private static boolean isLanHost(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.startsWith("192.168.") || host.startsWith("127.") || host.endsWith(".local")) {
            return true;
        }
        if (host.startsWith("10.") && !host.startsWith("10.77.")) {
            return true;
        }
        if (host.startsWith("172.")) {
            int dot = host.indexOf('.', 4);
            if (dot > 4) {
                try {
                    int b = Integer.parseInt(host.substring(4, dot));
                    if (b >= 16 && b <= 31) return true;
                } catch (Exception ignored) {}
            }
        }
        return false;
    }

    private Network findWifiPhysicalNetwork() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return null;
            for (Network net : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                if (caps != null
                        && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    return net;
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private String discoverLanDesktopHost(String secret, int mobilePort, Network wifiNet) {
        DatagramSocket sock = null;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] fp = mac.doFinal("rust-kvm-discovery-v1".getBytes(StandardCharsets.UTF_8));
            byte[] req = new byte[14];
            req[0] = 'R'; req[1] = 'K'; req[2] = 'V'; req[3] = 'Q';
            System.arraycopy(fp, 0, req, 6, 8);

            sock = new DatagramSocket();
            sock.setBroadcast(true);
            sock.setSoTimeout(420);
            if (wifiNet != null) {
                try { wifiNet.bindSocket(sock); } catch (Throwable ignored) {}
            }
            InetAddress bcast = InetAddress.getByName("255.255.255.255");
            sock.send(new DatagramPacket(req, req.length, bcast, 24811));
            byte[] buf = new byte[64];
            DatagramPacket rep = new DatagramPacket(buf, buf.length);
            long deadline = SystemClock.uptimeMillis() + 450L;
            while (running.get() && SystemClock.uptimeMillis() < deadline) {
                try {
                    sock.receive(rep);
                } catch (IOException timeout) {
                    break;
                }
                if (rep.getLength() == 14
                        && buf[0] == 'R' && buf[1] == 'K' && buf[2] == 'V' && buf[3] == 'R') {
                    boolean match = true;
                    for (int i = 0; i < 8; i++) {
                        if (buf[6 + i] != fp[i]) { match = false; break; }
                    }
                    if (match && rep.getAddress() != null) {
                        String ip = rep.getAddress().getHostAddress();
                        if (ip != null && !ip.isEmpty()) {
                            return ip + ":" + mobilePort;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (sock != null) { try { sock.close(); } catch (Throwable ignored) {} }
        }
        return null;
    }

    private WssConn dialOne(String rawEp, Network bindNet, int connectTimeoutMs) throws Exception {
        String host = extractHostOnly(rawEp);
        int port = extractPortOrDefault(rawEp, 24812);
        boolean lan = isLanHost(host);
        String label = host + ":" + port;
        Socket raw = new Socket();
        SSLSocket ssl = null;
        try {
            if (bindNet != null && lan) {
                try { bindNet.bindSocket(raw); } catch (Throwable ignored) {}
            }
            raw.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            raw.setTcpNoDelay(true);
            TrustManager[] trustAll = new TrustManager[] {
                new X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
                    @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, rng);
            SSLSocketFactory factory = sc.getSocketFactory();
            ssl = (SSLSocket) factory.createSocket(raw, host, port, true);
            ssl.setTcpNoDelay(true);
            ssl.setSoTimeout(3500);
            ssl.startHandshake();
            InputStream in = new BufferedInputStream(ssl.getInputStream(), 65536);
            OutputStream os = new BufferedOutputStream(ssl.getOutputStream(), 65536);
            byte[] kb = new byte[16];
            rng.nextBytes(kb);
            String req = "GET /ws HTTP/1.1\r\nHost: " + label
                    + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                    + Base64.getEncoder().encodeToString(kb)
                    + "\r\nSec-WebSocket-Version: 13\r\n\r\n";
            os.write(req.getBytes(StandardCharsets.US_ASCII));
            os.flush();
            String status = readHttpUpgrade(in);
            if (status == null || !status.contains("101")) {
                throw new IOException("WS 101 failed: " + status);
            }
            return new WssConn(ssl, in, os, label, lan);
        } catch (Exception e) {
            if (ssl != null) { try { ssl.close(); } catch (Throwable ignored) {} }
            else { try { raw.close(); } catch (Throwable ignored) {} }
            throw e;
        }
    }

    private WssConn raceEndpoints(List<String> eps, Network wifiNet, int connectTimeoutMs, long waitMs) {
        if (eps.isEmpty()) return null;
        if (eps.size() == 1) {
            String ep = eps.get(0);
            try {
                return dialOne(ep, wifiNet, connectTimeoutMs);
            } catch (Exception e) {
                // Retry unbound if Wi-Fi physical bind was rejected on a specific ROM
                if (wifiNet != null && isLanHost(extractHostOnly(ep))) {
                    try { return dialOne(ep, null, connectTimeoutMs); } catch (Exception ignored) {}
                }
                return null;
            }
        }
        AtomicReference<WssConn> winner = new AtomicReference<>(null);
        CountDownLatch done = new CountDownLatch(1);
        CountDownLatch all = new CountDownLatch(eps.size());
        for (int i = 0; i < eps.size(); i++) {
            final String ep = eps.get(i);
            new Thread(() -> {
                WssConn c = null;
                try {
                    try {
                        c = dialOne(ep, wifiNet, connectTimeoutMs);
                    } catch (Exception firstErr) {
                        if (wifiNet != null && isLanHost(extractHostOnly(ep)) && running.get() && winner.get() == null) {
                            c = dialOne(ep, null, connectTimeoutMs);
                        } else {
                            throw firstErr;
                        }
                    }
                    if (running.get() && winner.compareAndSet(null, c)) {
                        done.countDown();
                    } else if (c != null) {
                        try { c.ssl.close(); } catch (Throwable ignored) {}
                    }
                } catch (Throwable ignored) {
                    if (c != null) { try { c.ssl.close(); } catch (Throwable ignored2) {} }
                } finally {
                    all.countDown();
                    if (all.getCount() == 0) done.countDown();
                }
            }, "rkvm-ph-probe-" + i).start();
        }
        try { done.await(waitMs, TimeUnit.MILLISECONDS); } catch (InterruptedException ignored) {}
        return winner.get();
    }

    private WssConn raceConnect(List<String> eps, String secret, int routeMode) throws IOException {
        Network wifiNet = findWifiPhysicalNetwork();
        LinkedHashSet<String> lanSet = new LinkedHashSet<>();
        List<String> nonLan = new ArrayList<>();
        int mobilePort = 24812;
        for (String ep : eps) {
            if (ep == null || ep.trim().isEmpty()) continue;
            String trimmed = ep.trim();
            mobilePort = extractPortOrDefault(trimmed, mobilePort);
            if (isLanHost(extractHostOnly(trimmed))) {
                lanSet.add(trimmed);
            } else {
                nonLan.add(trimmed);
            }
        }

        // Phase 1: Unless explicitly WAN-only (routeMode == 3) or WG-only (routeMode == 2),
        // ALWAYS try LAN first exclusively (bypassing mobile VPN via Wi-Fi physical network + UDP 24811 auto-discovery)
        // so home Wi-Fi never accidentally falls back to WAN!
        if (routeMode == 0 || routeMode == 1) {
            if (!lanSet.isEmpty()) {
                WssConn lanFast = raceEndpoints(new ArrayList<>(lanSet), wifiNet, 950, 1200L);
                if (lanFast != null) return lanFast;
            }
            // Configured LAN IP missed or changed by DHCP: probe LAN via UDP 24811 HMAC discovery
            String discovered = discoverLanDesktopHost(secret, mobilePort, wifiNet);
            if (discovered != null && !lanSet.contains(discovered)) {
                List<String> discList = new ArrayList<>();
                discList.add(discovered);
                WssConn lanDisc = raceEndpoints(discList, wifiNet, 1100, 1300L);
                if (lanDisc != null) return lanDisc;
            }
            if (routeMode == 1) {
                throw new IOException("LAN host unreachable");
            }
        }

        // Phase 2: Outside home LAN -> race WireGuard / Public WAN
        if (!nonLan.isEmpty()) {
            WssConn wanConn = raceEndpoints(nonLan, null, 3000, 4800L);
            if (wanConn != null) return wanConn;
        }
        throw new IOException("All routes failed");
    }

    private static String readHttpUpgrade(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
        int matched = 0;
        while (baos.size() < 8192) {
            int c = in.read();
            if (c < 0) throw new EOFException();
            baos.write(c);
            if ((matched == 0 || matched == 2) && c == '\r') matched++;
            else if ((matched == 1 || matched == 3) && c == '\n') matched++;
            else matched = (c == '\r') ? 1 : 0;
            if (matched == 4) break;
        }
        String txt = new String(baos.toByteArray(), StandardCharsets.US_ASCII);
        int nl = txt.indexOf("\r\n");
        return nl > 0 ? txt.substring(0, nl) : txt;
    }

    private static void readFully(InputStream in, byte[] dst, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(dst, off + got, len - got);
            if (n < 0) throw new EOFException();
            got += n;
        }
    }

    private static WsFrame readWsFrame(InputStream in) throws IOException {
        int b0 = in.read();
        if (b0 < 0) return null;
        int b1 = in.read();
        if (b1 < 0) return null;
        int opcode = b0 & 0x0F;
        boolean masked = (b1 & 0x80) != 0;
        long len = b1 & 0x7F;
        if (len == 126) {
            byte[] ext = new byte[2];
            readFully(in, ext, 0, 2);
            len = ((ext[0] & 0xFF) << 8) | (ext[1] & 0xFF);
        } else if (len == 127) {
            byte[] ext = new byte[8];
            readFully(in, ext, 0, 8);
            len = 0;
            for (int i = 0; i < 8; i++) len = (len << 8) | (ext[i] & 0xFFL);
        }
        if (len < 0 || len > 8 * 1024 * 1024) throw new IOException("WS frame too large");
        byte[] mask = new byte[4];
        if (masked) readFully(in, mask, 0, 4);
        byte[] payload = new byte[(int) len];
        if (len > 0) readFully(in, payload, 0, (int) len);
        if (masked) {
            for (int i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
        }
        return new WsFrame(opcode, payload);
    }

    private void sendWsText(WssConn conn, String text) throws IOException {
        sendWsFrame(conn, 0x01, text.getBytes(StandardCharsets.UTF_8));
    }

    private void sendWsFrame(WssConn conn, int opcode, byte[] payload) throws IOException {
        if (payload == null) payload = new byte[0];
        int len = payload.length;
        byte[] mask = new byte[4];
        rng.nextBytes(mask);
        int hdrLen = len < 126 ? 2 : (len <= 65535 ? 4 : 10);
        byte[] frame = new byte[hdrLen + 4 + len];
        frame[0] = (byte) (0x80 | (opcode & 0x0F));
        if (len < 126) {
            frame[1] = (byte) (0x80 | len);
        } else if (len <= 65535) {
            frame[1] = (byte) (0x80 | 126);
            frame[2] = (byte) ((len >> 8) & 0xFF);
            frame[3] = (byte) (len & 0xFF);
        } else {
            frame[1] = (byte) (0x80 | 127);
            // Must widen to 64-bit long before shifting >= 32 bits; Java `int >>> shift` masks shift by 31!
            long len64 = len & 0xFFFFFFFFL;
            for (int i = 7; i >= 0; i--) {
                frame[2 + (7 - i)] = (byte) ((len64 >>> (i * 8)) & 0xFF);
            }
        }
        System.arraycopy(mask, 0, frame, hdrLen, 4);
        for (int i = 0; i < len; i++) {
            frame[hdrLen + 4 + i] = (byte) (payload[i] ^ mask[i & 3]);
        }
        synchronized (conn.writeLock) {
            conn.out.write(frame);
            conn.out.flush();
        }
    }
}
