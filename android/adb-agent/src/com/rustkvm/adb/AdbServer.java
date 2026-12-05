package com.rustkvm.adb;

import android.content.ClipData;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.Surface;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Lightweight on-device ADB mirror & input bridge for RustKVM PC host control.
 * Listens on LocalServerSocket("rustkvm_adb_v1"), streams low-latency hardware H.264 Annex-B frames,
 * and applies touch, scroll, key, and text input commands from the desktop host.
 */
public final class AdbServer {

    private static final String SOCKET_NAME = "rustkvm_adb_v1";
    private static final int WIFI_HANDSHAKE_OK = 0xAA;

    private static final int MSG_VIDEO = 0x01;
    private static final int MSG_NOTICE = 0x05;

    private static final int CMD_TOUCH = 0x10;
    private static final int CMD_NAV_KEY = 0x11;
    private static final int CMD_SCROLL = 0x12;
    private static final int CMD_TEXT = 0x13;
    private static final int CMD_KEYFRAME = 0x14;
    private static final int CMD_SET_MAX_DIM = 0x15;
    private static final int CMD_UNLOCK_PROMPT = 0x16;

    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicBoolean needKeyframe = new AtomicBoolean(true);
    private final AtomicBoolean lockPromptActive = new AtomicBoolean(false);
    private final AtomicInteger maxDim = new AtomicInteger(1920);
    private final Object txLock = new Object();
    private volatile byte[] sessionKey = null;
    private volatile boolean enableWifiTcp = false;

    private volatile int logicalW = 1080;
    private volatile int logicalH = 2400;
    private volatile int displayRotation = 0;
    private volatile int displayLayerStack = 0;
    private volatile long lockPromptSinceMs = 0L;
    private volatile long lockPromptSuppressUntilMs = 0L;

    private Object inputManagerObj;
    private Method injectInputMethod;
    private Object clipboardObj;
    private Method clipboardSetMethod;
    private Object powerManagerObj;
    private Method pmIsInteractiveMethod;
    private Method pmUserActivityMethod;
    private Object windowManagerObj;
    private Method wmIsKeyguardLockedMethod;
    private boolean permissionNoticeSent = false;
    private long touchDownTime = 0L;
    private int touchDownNy = -1;
    private boolean touchDownWasLocked = false;
    private final KeyCharacterMap keyCharMap = KeyCharacterMap.load(KeyCharacterMap.VIRTUAL_KEYBOARD);

    public static void main(String[] args) {
        if (Looper.getMainLooper() == null) {
            Looper.prepareMainLooper();
        }
        int initDim = 1920;
        if (args != null && args.length >= 1) {
            try {
                int parsed = Integer.parseInt(args[0]);
                initDim = parsed <= 0 ? 0 : Math.max(480, Math.min(4096, parsed));
            } catch (Throwable ignored) {}
        }
        AdbServer server = new AdbServer();
        server.maxDim.set(initDim);
        if (args != null && args.length >= 2 && args[1] != null) {
            server.sessionKey = decodeHexKey32(args[1].trim());
        }
        if (args != null && args.length >= 3 && "wifi".equalsIgnoreCase(args[2].trim())) {
            server.enableWifiTcp = true;
        }
        if (server.sessionKey == null) {
            System.err.println("Missing valid 64-hex session key");
            System.exit(2);
            return;
        }
        try {
            server.run();
        } catch (Throwable t) {
            t.printStackTrace(System.err);
        } finally {
            System.exit(0);
        }
    }

    private static byte[] decodeHexKey32(String hex) {
        if (hex == null || hex.length() != 64) return null;
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static byte[] hmacSha256(byte[] key, byte[]... parts) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) {
            mac.update(p);
        }
        return mac.doFinal();
    }

    private static void putLe32(byte[] dst, int off, int v) {
        dst[off] = (byte) (v & 0xFF);
        dst[off + 1] = (byte) ((v >>> 8) & 0xFF);
        dst[off + 2] = (byte) ((v >>> 16) & 0xFF);
        dst[off + 3] = (byte) ((v >>> 24) & 0xFF);
    }

    private static void putLe64(byte[] dst, int off, long v) {
        for (int i = 0; i < 8; i++) {
            dst[off + i] = (byte) ((v >>> (i * 8)) & 0xFF);
        }
    }

    private static int getLe32(byte[] src, int off) {
        return (src[off] & 0xFF)
                | ((src[off + 1] & 0xFF) << 8)
                | ((src[off + 2] & 0xFF) << 16)
                | ((src[off + 3] & 0xFF) << 24);
    }

    private static final class FramedGcmOutputStream extends OutputStream {
        private static final int MAX_CHUNK = 256 * 1024;
        private final OutputStream raw;
        private final SecretKeySpec keySpec;
        private final byte[] ivPrefix;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream(16384);
        private long counter = 0L;

        FramedGcmOutputStream(OutputStream raw, byte[] key32, byte[] iv4) {
            this.raw = raw;
            this.keySpec = new SecretKeySpec(key32, "AES");
            this.ivPrefix = new byte[] { iv4[0], iv4[1], iv4[2], iv4[3] };
        }

        @Override
        public void write(int b) throws IOException {
            buf.write(b);
            if (buf.size() >= MAX_CHUNK) {
                sealAndSend();
            }
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            int pos = off;
            int rem = len;
            while (rem > 0) {
                int space = MAX_CHUNK - buf.size();
                int take = Math.min(space, rem);
                buf.write(b, pos, take);
                pos += take;
                rem -= take;
                if (buf.size() >= MAX_CHUNK) {
                    sealAndSend();
                }
            }
        }

        @Override
        public void flush() throws IOException {
            sealAndSend();
            raw.flush();
        }

        private void sealAndSend() throws IOException {
            int ptLen = buf.size();
            if (ptLen == 0) return;
            byte[] pt = buf.toByteArray();
            buf.reset();
            try {
                byte[] nonce = new byte[12];
                System.arraycopy(ivPrefix, 0, nonce, 0, 4);
                putLe64(nonce, 4, counter);
                byte[] aad = new byte[12];
                putLe32(aad, 0, ptLen);
                putLe64(aad, 4, counter);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce));
                cipher.updateAAD(aad);
                byte[] ctAndTag = cipher.doFinal(pt);

                byte[] wire = new byte[4 + ctAndTag.length];
                putLe32(wire, 0, ptLen);
                System.arraycopy(ctAndTag, 0, wire, 4, ctAndTag.length);
                raw.write(wire);
                counter++;
            } catch (IOException ioe) {
                throw ioe;
            } catch (Throwable t) {
                throw new IOException("AES-GCM seal failed", t);
            }
        }
    }

    private static final class FramedGcmInputStream extends InputStream {
        private static final int MAX_RECORD = 4 * 1024 * 1024;
        private final DataInputStream raw;
        private final SecretKeySpec keySpec;
        private final byte[] ivPrefix;
        private long counter = 0L;
        private byte[] plain = new byte[0];
        private int pos = 0;

        FramedGcmInputStream(InputStream raw, byte[] key32, byte[] iv4) {
            this.raw = new DataInputStream(raw);
            this.keySpec = new SecretKeySpec(key32, "AES");
            this.ivPrefix = new byte[] { iv4[0], iv4[1], iv4[2], iv4[3] };
        }

        private boolean refill() throws IOException {
            byte[] lenHdr = new byte[4];
            try {
                raw.readFully(lenHdr);
            } catch (EOFException eof) {
                return false;
            }
            int ptLen = getLe32(lenHdr, 0);
            if (ptLen <= 0 || ptLen > MAX_RECORD) {
                throw new IOException("Invalid encrypted record len: " + ptLen);
            }
            byte[] ctAndTag = new byte[ptLen + 16];
            raw.readFully(ctAndTag);
            try {
                byte[] nonce = new byte[12];
                System.arraycopy(ivPrefix, 0, nonce, 0, 4);
                putLe64(nonce, 4, counter);
                byte[] aad = new byte[12];
                putLe32(aad, 0, ptLen);
                putLe64(aad, 4, counter);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce));
                cipher.updateAAD(aad);
                plain = cipher.doFinal(ctAndTag);
                pos = 0;
                counter++;
                return true;
            } catch (Throwable t) {
                throw new IOException("AES-GCM open failed", t);
            }
        }

        @Override
        public int read() throws IOException {
            if (pos >= plain.length && !refill()) return -1;
            return plain[pos++] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len <= 0) return 0;
            if (pos >= plain.length && !refill()) return -1;
            int n = Math.min(len, plain.length - pos);
            System.arraycopy(plain, pos, b, off, n);
            pos += n;
            return n;
        }
    }

    private static final class ClientConn {
        final InputStream in;
        final OutputStream out;
        final OutputStream rawOut;
        final LocalSocket localSocket;
        final Socket tcpSocket;

        ClientConn(LocalSocket ls, InputStream in, OutputStream out, OutputStream rawOut) {
            this.localSocket = ls;
            this.tcpSocket = null;
            this.in = in;
            this.out = out;
            this.rawOut = rawOut;
        }

        ClientConn(Socket s, InputStream in, OutputStream out, OutputStream rawOut) {
            this.localSocket = null;
            this.tcpSocket = s;
            this.in = in;
            this.out = out;
            this.rawOut = rawOut;
        }

        void shutdownInput() {
            try {
                if (localSocket != null) localSocket.shutdownInput();
                if (tcpSocket != null) tcpSocket.shutdownInput();
            } catch (Throwable ignored) {}
        }

        void close() {
            try {
                if (localSocket != null) localSocket.close();
            } catch (Throwable ignored) {}
            try {
                if (tcpSocket != null) tcpSocket.close();
            } catch (Throwable ignored) {}
        }
    }

    private static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) return false;
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff == 0;
    }

    private static void readFullyWithDeadline(InputStream in, byte[] dst, long deadlineMs, Socket tcp, LocalSocket local) throws IOException {
        int off = 0;
        while (off < dst.length) {
            long rem = deadlineMs - SystemClock.uptimeMillis();
            if (rem <= 0L) {
                throw new IOException("Handshake deadline exceeded");
            }
            int timeout = (int) Math.min(rem, 2500L);
            if (tcp != null) tcp.setSoTimeout(timeout);
            if (local != null) local.setSoTimeout(timeout);
            int n = in.read(dst, off, dst.length - off);
            if (n < 0) throw new EOFException("EOF during handshake");
            off += n;
        }
    }

    private static ClientConn authenticateAndWrap(Socket tcp, LocalSocket local, byte[] key) throws Exception {
        long deadline = SystemClock.uptimeMillis() + 2500L;
        InputStream rawIn = (tcp != null) ? tcp.getInputStream() : local.getInputStream();
        OutputStream rawOut = (tcp != null) ? tcp.getOutputStream() : local.getOutputStream();

        byte[] nonceC = new byte[16];
        readFullyWithDeadline(rawIn, nonceC, deadline, tcp, local);

        byte[] nonceS = new byte[16];
        new SecureRandom().nextBytes(nonceS);
        byte[] macS = hmacSha256(key, "RKVM-PHONE-S:".getBytes(StandardCharsets.US_ASCII), nonceC, nonceS);

        byte[] srvHello = new byte[48];
        System.arraycopy(nonceS, 0, srvHello, 0, 16);
        System.arraycopy(macS, 0, srvHello, 16, 32);
        rawOut.write(srvHello);
        rawOut.flush();

        byte[] gotMacC = new byte[32];
        readFullyWithDeadline(rawIn, gotMacC, deadline, tcp, local);
        byte[] expectedMacC = hmacSha256(key, "RKVM-PHONE-C:".getBytes(StandardCharsets.US_ASCII), nonceC, nonceS);
        if (!constantTimeEquals(gotMacC, expectedMacC)) {
            throw new SecurityException("Client HMAC mismatch");
        }

        byte[] s2cKey = hmacSha256(key, "RKVM-S2C-KEY:".getBytes(StandardCharsets.US_ASCII), nonceC, nonceS);
        byte[] c2sKey = hmacSha256(key, "RKVM-C2S-KEY:".getBytes(StandardCharsets.US_ASCII), nonceC, nonceS);
        byte[] s2cIv = hmacSha256(key, "RKVM-S2C-IV:".getBytes(StandardCharsets.US_ASCII), nonceC, nonceS);
        byte[] c2sIv = hmacSha256(key, "RKVM-C2S-IV:".getBytes(StandardCharsets.US_ASCII), nonceC, nonceS);

        if (tcp != null) {
            tcp.setSoTimeout(0);
            tcp.setTcpNoDelay(true);
            tcp.setSendBufferSize(512 * 1024);
            tcp.setReceiveBufferSize(65536);
            return new ClientConn(
                    tcp,
                    new FramedGcmInputStream(rawIn, c2sKey, c2sIv),
                    new FramedGcmOutputStream(rawOut, s2cKey, s2cIv),
                    rawOut);
        } else {
            local.setSoTimeout(0);
            local.setSendBufferSize(512 * 1024);
            return new ClientConn(
                    local,
                    new FramedGcmInputStream(rawIn, c2sKey, c2sIv),
                    new FramedGcmOutputStream(rawOut, s2cKey, s2cIv),
                    rawOut);
        }
    }

    private ClientConn acceptDirectOrForward() throws IOException {
        LocalServerSocket localServer = new LocalServerSocket(SOCKET_NAME);
        ServerSocket tcpServer = null;
        int wifiPort = 0;
        final byte[] key = this.sessionKey;
        if (enableWifiTcp && key != null) {
            try {
                tcpServer = new ServerSocket(0);
                tcpServer.setReuseAddress(true);
                wifiPort = tcpServer.getLocalPort();
            } catch (Throwable ignored) {
                if (tcpServer != null) {
                    try { tcpServer.close(); } catch (Throwable ignored2) {}
                    tcpServer = null;
                }
                wifiPort = 0;
            }
        }

        if (wifiPort > 0) {
            System.out.println("RKVM_ADB_READY " + logicalW + "x" + logicalH + " WIFI_PORT=" + wifiPort);
        } else {
            System.out.println("RKVM_ADB_READY " + logicalW + "x" + logicalH);
        }
        System.out.flush();

        final AtomicReference<ClientConn> winner = new AtomicReference<>(null);
        final AtomicInteger inflightHandshakes = new AtomicInteger(0);
        final CountDownLatch latch = new CountDownLatch(1);
        final LocalServerSocket fLocal = localServer;
        final ServerSocket fTcp = tcpServer;

        Thread localAccept = new Thread(() -> {
            while (winner.get() == null) {
                LocalSocket ls = null;
                try {
                    ls = fLocal.accept();
                } catch (Throwable ignored) {
                    break;
                }
                if (inflightHandshakes.incrementAndGet() > 4) {
                    inflightHandshakes.decrementAndGet();
                    try { ls.close(); } catch (Throwable ignored) {}
                    continue;
                }
                final LocalSocket fls = ls;
                Thread hs = new Thread(() -> {
                    ClientConn conn = null;
                    try {
                        conn = authenticateAndWrap(null, fls, key);
                        if (winner.compareAndSet(null, conn)) {
                            try {
                                conn.rawOut.write(WIFI_HANDSHAKE_OK);
                                conn.rawOut.flush();
                            } catch (Throwable ackErr) {
                                winner.compareAndSet(conn, null);
                                conn.close();
                                return;
                            }
                            latch.countDown();
                            if (fTcp != null) {
                                try { fTcp.close(); } catch (Throwable ignored) {}
                            }
                            try { fLocal.close(); } catch (Throwable ignored) {}
                        } else {
                            conn.close();
                        }
                    } catch (Throwable ignored) {
                        if (conn != null) conn.close();
                        else {
                            try { fls.close(); } catch (Throwable ignored2) {}
                        }
                    } finally {
                        inflightHandshakes.decrementAndGet();
                    }
                }, "rkvm-hs-local");
                hs.setDaemon(true);
                hs.start();
            }
        }, "rkvm-accept-local");
        localAccept.setDaemon(true);
        localAccept.start();

        if (fTcp != null) {
            Thread tcpAccept = new Thread(() -> {
                while (winner.get() == null) {
                    Socket s = null;
                    try {
                        s = fTcp.accept();
                    } catch (Throwable ignored) {
                        break;
                    }
                    if (inflightHandshakes.incrementAndGet() > 4) {
                        inflightHandshakes.decrementAndGet();
                        try { s.close(); } catch (Throwable ignored) {}
                        continue;
                    }
                    final Socket fs = s;
                    Thread hs = new Thread(() -> {
                        ClientConn conn = null;
                        try {
                            fs.setTcpNoDelay(true);
                            conn = authenticateAndWrap(fs, null, key);
                            if (winner.compareAndSet(null, conn)) {
                                try {
                                    conn.rawOut.write(WIFI_HANDSHAKE_OK);
                                    conn.rawOut.flush();
                                } catch (Throwable ackErr) {
                                    winner.compareAndSet(conn, null);
                                    conn.close();
                                    return;
                                }
                                latch.countDown();
                                try { fLocal.close(); } catch (Throwable ignored) {}
                                try { fTcp.close(); } catch (Throwable ignored) {}
                            } else {
                                conn.close();
                            }
                        } catch (Throwable ignored) {
                            if (conn != null) conn.close();
                            else {
                                try { fs.close(); } catch (Throwable ignored2) {}
                            }
                        } finally {
                            inflightHandshakes.decrementAndGet();
                        }
                    }, "rkvm-hs-wifi");
                    hs.setDaemon(true);
                    hs.start();
                }
            }, "rkvm-accept-wifi");
            tcpAccept.setDaemon(true);
            tcpAccept.start();
        }

        try {
            latch.await(15L, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {}

        try { localServer.close(); } catch (Throwable ignored) {}
        if (tcpServer != null) {
            try { tcpServer.close(); } catch (Throwable ignored) {}
        }
        return winner.get();
    }

    private void run() throws IOException {
        initInputBridge();
        initClipboardBridge();
        initPowerAndKeyguardBridge();
        refreshDisplayMetrics();

        ClientConn client = acceptDirectOrForward();
        if (client == null) {
            return;
        }
        try {
            BufferedOutputStream out = new BufferedOutputStream(client.out, 131072);
            DataInputStream in = new DataInputStream(new BufferedInputStream(client.in, 32768));

            // Gently wake dark screen on connect (never toggles an already-awake screen off)
            if (!isScreenInteractive()) {
                sendWakeupKeyOnly();
            }

            Thread rxThread = new Thread(() -> controlReadLoop(in, out), "rkvm-adb-rx");
            rxThread.setDaemon(true);
            rxThread.start();

            streamVideoLoop(out);
            running.set(false);
            client.shutdownInput();
        } finally {
            client.close();
        }
    }

    private void initInputBridge() {
        String[] candidates = new String[] {
                "android.hardware.input.InputManagerGlobal",
                "android.hardware.input.InputManager"
        };
        for (String name : candidates) {
            try {
                Class<?> cls = Class.forName(name);
                Method getInst = cls.getDeclaredMethod("getInstance");
                getInst.setAccessible(true);
                Object inst = getInst.invoke(null);
                Method inj = cls.getDeclaredMethod("injectInputEvent", InputEvent.class, int.class);
                inj.setAccessible(true);
                inputManagerObj = inst;
                injectInputMethod = inj;
                return;
            } catch (Throwable ignored) {}
        }
    }

    private void initClipboardBridge() {
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Method getSvc = smCls.getDeclaredMethod("getService", String.class);
            getSvc.setAccessible(true);
            IBinder binder = (IBinder) getSvc.invoke(null, "clipboard");
            if (binder == null) return;
            Class<?> stubCls = Class.forName("android.content.IClipboard$Stub");
            Method asIf = stubCls.getDeclaredMethod("asInterface", IBinder.class);
            asIf.setAccessible(true);
            Object svc = asIf.invoke(null, binder);
            if (svc == null) return;
            for (Method m : svc.getClass().getDeclaredMethods()) {
                if (!"setPrimaryClip".equals(m.getName())) continue;
                Class<?>[] pts = m.getParameterTypes();
                if (pts.length >= 2 && pts[0] == ClipData.class && pts[1] == String.class) {
                    boolean supported = true;
                    for (int i = 2; i < pts.length; i++) {
                        Class<?> pt = pts[i];
                        if (pt != String.class && pt != int.class && pt != boolean.class) {
                            supported = false;
                            break;
                        }
                    }
                    if (supported) {
                        m.setAccessible(true);
                        clipboardObj = svc;
                        clipboardSetMethod = m;
                        return;
                    }
                }
            }
        } catch (Throwable ignored) {}
    }

    private boolean setSystemClipboardText(String text) {
        if (clipboardObj == null || clipboardSetMethod == null) {
            initClipboardBridge();
        }
        if (clipboardObj == null || clipboardSetMethod == null) return false;
        try {
            Class<?>[] pts = clipboardSetMethod.getParameterTypes();
            Object[] args = new Object[pts.length];
            args[0] = ClipData.newPlainText("rustkvm", text);
            int strIdx = 0;
            int intIdx = 0;
            for (int i = 1; i < pts.length; i++) {
                Class<?> pt = pts[i];
                if (pt == String.class) {
                    args[i] = (strIdx == 0) ? "com.android.shell" : null;
                    strIdx++;
                } else if (pt == int.class) {
                    args[i] = 0; // userId = 0, deviceId = DEVICE_ID_DEFAULT (0)
                    intIdx++;
                } else if (pt == boolean.class) {
                    args[i] = Boolean.FALSE;
                }
            }
            clipboardSetMethod.invoke(clipboardObj, args);
            return true;
        } catch (Throwable t) {
            System.err.println("setSystemClipboardText failed: " + describeThrowable(t));
            return false;
        }
    }

    private void initPowerAndKeyguardBridge() {
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Method getSvc = smCls.getDeclaredMethod("getService", String.class);
            getSvc.setAccessible(true);

            IBinder pb = (IBinder) getSvc.invoke(null, "power");
            if (pb != null) {
                Class<?> stub = Class.forName("android.os.IPowerManager$Stub");
                Method asIf = stub.getDeclaredMethod("asInterface", IBinder.class);
                asIf.setAccessible(true);
                Object pm = asIf.invoke(null, pb);
                if (pm != null) {
                    powerManagerObj = pm;
                    try {
                        Method m = pm.getClass().getMethod("isInteractive");
                        m.setAccessible(true);
                        pmIsInteractiveMethod = m;
                    } catch (Throwable ignored) {}
                    for (Method m : pm.getClass().getDeclaredMethods()) {
                        if (!"userActivity".equals(m.getName())) continue;
                        Class<?>[] pts = m.getParameterTypes();
                        boolean ok = pts.length >= 3;
                        for (Class<?> pt : pts) {
                            if (pt != long.class && pt != int.class && pt != boolean.class) {
                                ok = false;
                                break;
                            }
                        }
                        if (ok) {
                            m.setAccessible(true);
                            pmUserActivityMethod = m;
                            break;
                        }
                    }
                }
            }

            IBinder wb = (IBinder) getSvc.invoke(null, "window");
            if (wb != null) {
                Class<?> stub = Class.forName("android.view.IWindowManager$Stub");
                Method asIf = stub.getDeclaredMethod("asInterface", IBinder.class);
                asIf.setAccessible(true);
                Object wm = asIf.invoke(null, wb);
                if (wm != null) {
                    windowManagerObj = wm;
                    try {
                        Method m = wm.getClass().getMethod("isKeyguardLocked");
                        m.setAccessible(true);
                        wmIsKeyguardLockedMethod = m;
                    } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
    }

    private boolean isScreenInteractive() {
        if (powerManagerObj == null || pmIsInteractiveMethod == null) return true;
        try {
            Object res = pmIsInteractiveMethod.invoke(powerManagerObj);
            return !(res instanceof Boolean) || (Boolean) res;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private boolean isKeyguardLocked() {
        if (windowManagerObj == null || wmIsKeyguardLockedMethod == null) return false;
        try {
            Object res = wmIsKeyguardLockedMethod.invoke(windowManagerObj);
            return (res instanceof Boolean) && (Boolean) res;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void keepScreenAwake() {
        if (powerManagerObj == null || pmUserActivityMethod == null) return;
        try {
            Class<?>[] pts = pmUserActivityMethod.getParameterTypes();
            Object[] args = new Object[pts.length];
            long now = SystemClock.uptimeMillis();
            for (int i = 0; i < pts.length; i++) {
                if (pts[i] == long.class) args[i] = now;
                else if (pts[i] == int.class) args[i] = 0; // displayId=0 / USER_ACTIVITY_EVENT_OTHER / flags=0
                else if (pts[i] == boolean.class) args[i] = Boolean.FALSE;
            }
            pmUserActivityMethod.invoke(powerManagerObj, args);
        } catch (Throwable ignored) {}
    }

    private void sendWakeupKeyOnly() {
        long now = SystemClock.uptimeMillis();
        KeyEvent down = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_WAKEUP, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent up = new KeyEvent(now, now + 15L, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_WAKEUP, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        try {
            injectEvent(down);
            injectEvent(up);
        } catch (SecurityException ignored) {}
    }

    private void handleUnlockPrompt(OutputStream out) {
        boolean wasAsleep = !isScreenInteractive();
        if (wasAsleep) {
            sendWakeupKeyOnly();
            try {
                Thread.sleep(320L);
            } catch (InterruptedException ignored) {}
            refreshDisplayMetrics();
        }
        keepScreenAwake();

        boolean locked = isKeyguardLocked();
        if (!locked && windowManagerObj != null && wmIsKeyguardLockedMethod != null) {
            needKeyframe.set(true);
            sendNoticeSafe(out, "UNLOCK_ALREADY_OPEN:");
            return;
        }

        // Smooth finger swipe up from bottom-center (84% -> 26%) to dismiss swipe screen / open PIN pad
        int cx = 32768;
        int steps = 10;
        int startY = 55050; // ~84%
        int endY = 17040;   // ~26%
        handleTouch(0, cx, startY, out);
        for (int i = 1; i <= steps; i++) {
            try {
                Thread.sleep(14L);
            } catch (InterruptedException ignored) {}
            int ny = startY + ((endY - startY) * i) / steps;
            handleTouch(1, cx, ny, out);
        }
        try {
            Thread.sleep(14L);
        } catch (InterruptedException ignored) {}
        handleTouch(2, cx, endY, out);
        keepScreenAwake();
        needKeyframe.set(true);
        try {
            Thread.sleep(120L);
        } catch (InterruptedException ignored) {}
        if (!isKeyguardLocked() && windowManagerObj != null && wmIsKeyguardLockedMethod != null) {
            if (lockPromptActive.compareAndSet(true, false)) {
                sendNoticeSafe(out, "LOCK_PROMPT:0");
            }
            sendNoticeSafe(out, "UNLOCK_ALREADY_OPEN:");
        } else {
            lockPromptSinceMs = SystemClock.uptimeMillis();
            lockPromptActive.set(true);
            sendNoticeSafe(out, "LOCK_PROMPT:1");
        }
    }

    private static String describeThrowable(Throwable t) {
        if (t == null) return "unknown error";
        Throwable cur = t;
        int depth = 0;
        while (cur.getCause() != null && depth < 4 &&
                (cur instanceof java.lang.reflect.InvocationTargetException || cur.getMessage() == null)) {
            cur = cur.getCause();
            depth++;
        }
        String cls = cur.getClass().getSimpleName();
        String msg = cur.getMessage();
        return (msg == null || msg.isEmpty()) ? cls : (cls + ": " + msg);
    }

    private void refreshDisplayMetrics() {
        try {
            Class<?> dmgCls = Class.forName("android.hardware.display.DisplayManagerGlobal");
            Method getInst = dmgCls.getDeclaredMethod("getInstance");
            Object dmg = getInst.invoke(null);
            Method getInfo = dmgCls.getDeclaredMethod("getDisplayInfo", int.class);
            Object info = getInfo.invoke(dmg, 0);
            if (info != null) {
                Field fw = info.getClass().getDeclaredField("logicalWidth");
                Field fh = info.getClass().getDeclaredField("logicalHeight");
                Field fr = info.getClass().getDeclaredField("rotation");
                int w = fw.getInt(info);
                int h = fh.getInt(info);
                int r = fr.getInt(info);
                if (w > 100 && h > 100) {
                    logicalW = w;
                    logicalH = h;
                    displayRotation = r;
                }
                try {
                    Field fls = info.getClass().getDeclaredField("layerStack");
                    displayLayerStack = fls.getInt(info);
                } catch (Throwable ignored) {
                    displayLayerStack = 0;
                }
            }
        } catch (Throwable ignored) {}
    }

    private static int align2(int v) {
        return Math.max(64, v & ~1);
    }

    private static int align16(int v) {
        return Math.max(64, (v + 8) & ~15);
    }

    private int[] computeEncodeSize(int srcW, int srcH, int cap) {
        int longSide = Math.max(srcW, srcH);
        if (cap <= 0 || longSide <= cap) {
            return new int[] { align2(srcW), align2(srcH) };
        }
        double scale = (double) cap / (double) longSide;
        return new int[] {
                align16((int) Math.round(srcW * scale)),
                align16((int) Math.round(srcH * scale))
        };
    }

    private static final class MirrorDisplayHandle {
        final VirtualDisplay vdisp;
        final IBinder scToken;

        MirrorDisplayHandle(VirtualDisplay vdisp, IBinder scToken) {
            this.vdisp = vdisp;
            this.scToken = scToken;
        }

        void release() {
            if (vdisp != null) {
                try { vdisp.release(); } catch (Throwable ignored) {}
            }
            if (scToken != null) {
                try {
                    Class<?> sc = Class.forName("android.view.SurfaceControl");
                    Method destroy = sc.getMethod("destroyDisplay", IBinder.class);
                    destroy.invoke(null, scToken);
                } catch (Throwable ignored) {}
            }
        }
    }

    private MirrorDisplayHandle createMirrorDisplay(int srcW, int srcH, int encW, int encH, int layerStack, Surface surface) throws Exception {
        Throwable dmErr = null;
        // Path A: Android 14/15/16+ static DisplayManager.createVirtualDisplay
        try {
            Method m = DisplayManager.class.getDeclaredMethod(
                    "createVirtualDisplay",
                    String.class, int.class, int.class, int.class, Surface.class);
            m.setAccessible(true);
            VirtualDisplay vd = (VirtualDisplay) m.invoke(null, "rustkvm_mirror", encW, encH, 0, surface);
            if (vd != null) {
                return new MirrorDisplayHandle(vd, null);
            }
        } catch (Throwable t) {
            dmErr = t;
        }

        // Path B: Android 10/11/12/13 SurfaceControl virtual display mirroring
        IBinder token = null;
        try {
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            Method createDisplay = sc.getMethod("createDisplay", String.class, boolean.class);
            try {
                token = (IBinder) createDisplay.invoke(null, "rustkvm_mirror", Boolean.TRUE);
            } catch (Throwable ignored) {
                token = (IBinder) createDisplay.invoke(null, "rustkvm_mirror", Boolean.FALSE);
            }
            if (token == null) {
                throw new IllegalStateException("SurfaceControl.createDisplay returned null");
            }
            Method openTx = sc.getMethod("openTransaction");
            Method closeTx = sc.getMethod("closeTransaction");
            Method setSurface = sc.getMethod("setDisplaySurface", IBinder.class, Surface.class);
            Method setProj = sc.getMethod("setDisplayProjection", IBinder.class, int.class, Rect.class, Rect.class);
            Method setStack = sc.getMethod("setDisplayLayerStack", IBinder.class, int.class);

            openTx.invoke(null);
            try {
                setSurface.invoke(null, token, surface);
                setProj.invoke(null, token, 0, new Rect(0, 0, srcW, srcH), new Rect(0, 0, encW, encH));
                setStack.invoke(null, token, layerStack);
            } finally {
                closeTx.invoke(null);
            }
            return new MirrorDisplayHandle(null, token);
        } catch (Throwable scErr) {
            if (token != null) {
                try {
                    Class<?> sc = Class.forName("android.view.SurfaceControl");
                    sc.getMethod("destroyDisplay", IBinder.class).invoke(null, token);
                } catch (Throwable ignored) {}
            }
            String dmMsg = dmErr != null ? describeThrowable(dmErr) : "none";
            throw new IllegalStateException("Mirror display failed (DM: " + dmMsg + "; SC: " + describeThrowable(scErr) + ")");
        }
    }

    private static final class ConfiguredEncoder {
        final MediaCodec codec;
        final int width;
        final int height;

        ConfiguredEncoder(MediaCodec codec, int width, int height) {
            this.codec = codec;
            this.width = width;
            this.height = height;
        }
    }

    private static MediaFormat buildAvcFormat(int w, int h, int bitrate, int fps, int level) {
        MediaFormat fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, w, h);
        fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        fmt.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
        fmt.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
        fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
        fmt.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L);
        if (level <= 1) {
            try { fmt.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0); } catch (Throwable ignored) {}
            try { fmt.setInteger(MediaFormat.KEY_PREPEND_HEADER_TO_SYNC_FRAMES, 1); } catch (Throwable ignored) {}
        }
        if (level == 0) {
            try { fmt.setInteger("low-latency", 1); } catch (Throwable ignored) {}
            try { fmt.setInteger(MediaFormat.KEY_PRIORITY, 0); } catch (Throwable ignored) {}
        }
        return fmt;
    }

    private static ConfiguredEncoder configureEncoderWithFallback(int srcW, int srcH, int reqW, int reqH, int bitrate) throws Exception {
        int a16W = align16(reqW);
        int a16H = align16(reqH);
        int[] cap1080 = null;
        if (Math.max(a16W, a16H) > 1920) {
            double sc = 1920.0 / (double) Math.max(srcW, srcH);
            cap1080 = new int[] { align16((int) Math.round(srcW * sc)), align16((int) Math.round(srcH * sc)) };
        }
        int[][] attempts = (cap1080 != null)
                ? new int[][] {
                        { reqW, reqH, bitrate, 60, 0 },
                        { a16W, a16H, bitrate, 60, 1 },
                        { a16W, a16H, Math.min(bitrate, 6_000_000), 30, 2 },
                        { cap1080[0], cap1080[1], 5_000_000, 30, 2 }
                }
                : new int[][] {
                        { reqW, reqH, bitrate, 60, 0 },
                        { a16W, a16H, bitrate, 60, 1 },
                        { a16W, a16H, Math.min(bitrate, 6_000_000), 30, 2 }
                };

        Throwable lastErr = null;
        for (int[] a : attempts) {
            MediaCodec c = null;
            try {
                c = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
                MediaFormat fmt = buildAvcFormat(a[0], a[1], a[2], a[3], a[4]);
                c.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
                return new ConfiguredEncoder(c, a[0], a[1]);
            } catch (Throwable t) {
                lastErr = t;
                if (c != null) {
                    try { c.release(); } catch (Throwable ignored) {}
                }
            }
        }

        // Last resort: try any other registered AVC encoder on the device with minimal compatible format
        int fbW = (cap1080 != null) ? cap1080[0] : a16W;
        int fbH = (cap1080 != null) ? cap1080[1] : a16H;
        MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
        for (MediaCodecInfo ci : list.getCodecInfos()) {
            if (!ci.isEncoder()) continue;
            boolean isAvc = false;
            for (String type : ci.getSupportedTypes()) {
                if (MediaFormat.MIMETYPE_VIDEO_AVC.equalsIgnoreCase(type)) {
                    isAvc = true;
                    break;
                }
            }
            if (!isAvc) continue;
            MediaCodec c = null;
            try {
                c = MediaCodec.createByCodecName(ci.getName());
                MediaFormat fmt = buildAvcFormat(fbW, fbH, Math.min(bitrate, 4_500_000), 30, 2);
                c.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
                return new ConfiguredEncoder(c, fbW, fbH);
            } catch (Throwable t) {
                lastErr = t;
                if (c != null) {
                    try { c.release(); } catch (Throwable ignored) {}
                }
            }
        }
        throw new IllegalStateException("AVC encoder configure failed: " + describeThrowable(lastErr));
    }

    private void streamVideoLoop(OutputStream out) {
        int seq = 1;
        while (running.get()) {
            refreshDisplayMetrics();
            int curW = logicalW;
            int curH = logicalH;
            int curRot = displayRotation;
            int curStack = displayLayerStack;
            int curCap = maxDim.get();
            int[] encDims = computeEncodeSize(curW, curH, curCap);
            int reqW = encDims[0];
            int reqH = encDims[1];

            MediaCodec codec = null;
            Surface inputSurface = null;
            MirrorDisplayHandle mirrorDisp = null;
            byte[] cachedCsd = null;
            long lastDimCheckMs = SystemClock.uptimeMillis();
            long lastKeepAwakeMs = lastDimCheckMs;

            try {
                int bitrate = (curCap <= 0 || curCap >= 2200) ? 10_000_000 : (curCap >= 1600 ? 6_500_000 : 3_800_000);
                ConfiguredEncoder cfg = configureEncoderWithFallback(curW, curH, reqW, reqH, bitrate);
                codec = cfg.codec;
                int encW = cfg.width;
                int encH = cfg.height;
                inputSurface = codec.createInputSurface();
                mirrorDisp = createMirrorDisplay(curW, curH, encW, encH, curStack, inputSurface);
                codec.start();
                needKeyframe.set(true);
                long followUpIdrAt = SystemClock.uptimeMillis() + 160L;

                MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
                while (running.get()) {
                    if (maxDim.get() != curCap) {
                        break; // Immediate quality switch without waiting for 300ms display poll
                    }
                    long now = SystemClock.uptimeMillis();
                    if (followUpIdrAt > 0L && now >= followUpIdrAt) {
                        followUpIdrAt = 0L;
                        needKeyframe.set(true);
                    }
                    if (now - lastDimCheckMs >= 300L) {
                        lastDimCheckMs = now;
                        refreshDisplayMetrics();
                        if (logicalW != curW || logicalH != curH || displayRotation != curRot) {
                            break; // Rebuild encoder cleanly for new rotation
                        }
                        if (lockPromptActive.get() && (!isKeyguardLocked() || !isScreenInteractive())) {
                            if (lockPromptActive.compareAndSet(true, false)) {
                                sendNoticeSafe(out, "LOCK_PROMPT:0");
                            }
                        }
                    }
                    if (now - lastKeepAwakeMs >= 12_000L) {
                        lastKeepAwakeMs = now;
                        // Keep unlocked phone awake while controlled from PC (auto-restores when viewer closes)
                        if (isScreenInteractive() && !isKeyguardLocked()) {
                            keepScreenAwake();
                        }
                    }

                    if (needKeyframe.compareAndSet(true, false)) {
                        try {
                            Bundle b = new Bundle();
                            b.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
                            codec.setParameters(b);
                        } catch (Throwable ignored) {}
                    }

                    int outIdx = codec.dequeueOutputBuffer(info, 25_000L);
                    if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        MediaFormat of = codec.getOutputFormat();
                        byte[] csd = extractCsdFromFormat(of);
                        if (csd != null && csd.length > 0) {
                            cachedCsd = csd;
                        }
                    } else if (outIdx >= 0) {
                        ByteBuffer buf = codec.getOutputBuffer(outIdx);
                        if (buf != null && info.size > 0) {
                            buf.position(info.offset);
                            buf.limit(info.offset + info.size);
                            byte[] raw = new byte[info.size];
                            buf.get(raw);

                            if ((info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                                cachedCsd = raw;
                            } else {
                                boolean isKey = (info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0;
                                byte[] payload = raw;
                                if (isKey && cachedCsd != null && !startsWithSps(raw)) {
                                    payload = new byte[cachedCsd.length + raw.length];
                                    System.arraycopy(cachedCsd, 0, payload, 0, cachedCsd.length);
                                    System.arraycopy(raw, 0, payload, cachedCsd.length, raw.length);
                                }
                                writeVideoFrame(out, isKey, encW, encH, seq++, payload);
                                // Auto-detect FLAG_SECURE black lockscreen PIN bouncer (tiny IDR while screen awake & locked)
                                if (isKey) {
                                    long nowMs = SystemClock.uptimeMillis();
                                    if (payload.length < 1800 && isScreenInteractive() && isKeyguardLocked()
                                            && nowMs >= lockPromptSuppressUntilMs) {
                                        if (lockPromptActive.compareAndSet(false, true)) {
                                            lockPromptSinceMs = nowMs;
                                            sendNoticeSafe(out, "LOCK_PROMPT:1");
                                        }
                                    } else if (payload.length >= 6000 && lockPromptActive.get()
                                            && (nowMs - lockPromptSinceMs) >= 1200L) {
                                        // Back to visible wallpaper or unlocked screen
                                        if (lockPromptActive.compareAndSet(true, false)) {
                                            sendNoticeSafe(out, "LOCK_PROMPT:0");
                                        }
                                    }
                                }
                            }
                        }
                        codec.releaseOutputBuffer(outIdx, false);
                    }
                }
            } catch (IOException ioe) {
                running.set(false);
                break;
            } catch (Throwable t) {
                sendNoticeSafe(out, "Video encoder restart: " + describeThrowable(t));
                try {
                    Thread.sleep(300L);
                } catch (InterruptedException ie) {
                    break;
                }
            } finally {
                if (mirrorDisp != null) {
                    mirrorDisp.release();
                }
                if (codec != null) {
                    try { codec.stop(); } catch (Throwable ignored) {}
                    try { codec.release(); } catch (Throwable ignored) {}
                }
                if (inputSurface != null) {
                    try { inputSurface.release(); } catch (Throwable ignored) {}
                }
            }
        }
    }

    private static byte[] extractCsdFromFormat(MediaFormat fmt) {
        if (fmt == null) return null;
        ByteBuffer c0 = fmt.getByteBuffer("csd-0");
        ByteBuffer c1 = fmt.getByteBuffer("csd-1");
        if (c0 == null) return null;
        int n0 = c0.remaining();
        int n1 = c1 != null ? c1.remaining() : 0;
        byte[] out = new byte[n0 + n1];
        c0.duplicate().get(out, 0, n0);
        if (c1 != null && n1 > 0) {
            c1.duplicate().get(out, n0, n1);
        }
        return out;
    }

    private static boolean startsWithSps(byte[] data) {
        if (data.length < 5) return false;
        if (data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 1) {
            return (data[4] & 0x1F) == 7;
        }
        if (data[0] == 0 && data[1] == 0 && data[2] == 1) {
            return (data[3] & 0x1F) == 7;
        }
        return false;
    }

    private void writeVideoFrame(OutputStream out, boolean isKey, int w, int h, int seq, byte[] payload) throws IOException {
        byte[] hdr = new byte[14];
        hdr[0] = (byte) MSG_VIDEO;
        hdr[1] = (byte) (isKey ? 1 : 0);
        hdr[2] = (byte) (w & 0xFF);
        hdr[3] = (byte) ((w >> 8) & 0xFF);
        hdr[4] = (byte) (h & 0xFF);
        hdr[5] = (byte) ((h >> 8) & 0xFF);
        hdr[6] = (byte) (seq & 0xFF);
        hdr[7] = (byte) ((seq >> 8) & 0xFF);
        hdr[8] = (byte) ((seq >> 16) & 0xFF);
        hdr[9] = (byte) ((seq >> 24) & 0xFF);
        int len = payload.length;
        hdr[10] = (byte) (len & 0xFF);
        hdr[11] = (byte) ((len >> 8) & 0xFF);
        hdr[12] = (byte) ((len >> 16) & 0xFF);
        hdr[13] = (byte) ((len >> 24) & 0xFF);
        synchronized (txLock) {
            out.write(hdr);
            out.write(payload);
            out.flush();
        }
    }

    private void sendNoticeSafe(OutputStream out, String text) {
        if (text == null || text.isEmpty()) return;
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        int len = Math.min(b.length, 4096);
        byte[] hdr = new byte[3];
        hdr[0] = (byte) MSG_NOTICE;
        hdr[1] = (byte) (len & 0xFF);
        hdr[2] = (byte) ((len >> 8) & 0xFF);
        synchronized (txLock) {
            try {
                out.write(hdr);
                out.write(b, 0, len);
                out.flush();
            } catch (IOException ignored) {}
        }
    }

    private static int readLe16(DataInputStream in) throws IOException {
        int b0 = in.readUnsignedByte();
        int b1 = in.readUnsignedByte();
        return b0 | (b1 << 8);
    }

    private void controlReadLoop(DataInputStream in, OutputStream out) {
        try {
            while (running.get()) {
                int cmd;
                try {
                    cmd = in.readUnsignedByte();
                } catch (EOFException eof) {
                    break;
                }
                if (cmd == CMD_TOUCH) {
                    int action = in.readUnsignedByte();
                    int nx = readLe16(in);
                    int ny = readLe16(in);
                    handleTouch(action, nx, ny, out);
                } else if (cmd == CMD_NAV_KEY) {
                    int keycode = readLe16(in);
                    handleKey(keycode, out);
                } else if (cmd == CMD_SCROLL) {
                    int nx = readLe16(in);
                    int ny = readLe16(in);
                    short vdelta = (short) readLe16(in);
                    handleScroll(nx, ny, vdelta, out);
                } else if (cmd == CMD_TEXT) {
                    int len = readLe16(in);
                    if (len > 0 && len <= 16384) {
                        byte[] buf = new byte[len];
                        in.readFully(buf);
                        handleText(new String(buf, StandardCharsets.UTF_8), out);
                    }
                } else if (cmd == CMD_KEYFRAME) {
                    needKeyframe.set(true);
                } else if (cmd == CMD_SET_MAX_DIM) {
                    int dim = readLe16(in);
                    if (dim == 0 || (dim >= 480 && dim <= 4096)) {
                        maxDim.set(dim);
                    }
                } else if (cmd == CMD_UNLOCK_PROMPT) {
                    handleUnlockPrompt(out);
                }
            }
        } catch (IOException ignored) {
        } finally {
            running.set(false);
        }
    }

    private boolean injectEvent(InputEvent ev) throws SecurityException {
        if (inputManagerObj == null || injectInputMethod == null) return false;
        try {
            Object res = injectInputMethod.invoke(inputManagerObj, ev, 0);
            return !(res instanceof Boolean) || (Boolean) res;
        } catch (java.lang.reflect.InvocationTargetException ite) {
            if (ite.getCause() instanceof SecurityException) {
                throw (SecurityException) ite.getCause();
            }
            return false;
        } catch (Throwable t) {
            return false;
        }
    }

    private void notifyInputPermissionNeeded(OutputStream out) {
        if (permissionNoticeSent) return;
        permissionNoticeSent = true;
        sendNoticeSafe(out,
                "PERMISSION_NEEDED:请在手机「开发者选项」中开启「USB 调试（安全设置）」（仅小米/红米机型需要，无需开启无障碍辅助）");
    }

    private void handleTouch(int action, int nx, int ny, OutputStream out) {
        float x = (nx / 65535.0f) * Math.max(1, logicalW);
        float y = (ny / 65535.0f) * Math.max(1, logicalH);
        long now = SystemClock.uptimeMillis();
        int mAction;
        if (action == 0) {
            touchDownTime = now;
            touchDownNy = ny;
            touchDownWasLocked = isKeyguardLocked();
            mAction = MotionEvent.ACTION_DOWN;
        } else if (action == 1) {
            if (touchDownTime == 0L) touchDownTime = now;
            mAction = MotionEvent.ACTION_MOVE;
        } else {
            if (touchDownTime == 0L) touchDownTime = now;
            mAction = MotionEvent.ACTION_UP;
        }

        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[] { new MotionEvent.PointerProperties() };
        props[0].id = 0;
        props[0].toolType = MotionEvent.TOOL_TYPE_FINGER;
        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[] { new MotionEvent.PointerCoords() };
        coords[0].x = x;
        coords[0].y = y;
        coords[0].pressure = (mAction == MotionEvent.ACTION_UP) ? 0f : 1f;
        coords[0].size = 1f;

        MotionEvent ev = MotionEvent.obtain(
                touchDownTime, now, mAction, 1, props, coords,
                0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
        try {
            boolean ok = injectEvent(ev);
            if (!ok) {
                notifyInputPermissionNeeded(out);
            }
        } catch (SecurityException se) {
            notifyInputPermissionNeeded(out);
        } finally {
            ev.recycle();
        }
        // Detect manual upward swipe on lockscreen -> immediately show "Enter Lock Password" overlay on PC
        if (action == 2) {
            int startNy = touchDownNy;
            boolean wasLocked = touchDownWasLocked;
            touchDownNy = -1;
            touchDownWasLocked = false;
            if (wasLocked && startNy >= 0 && (startNy - ny) >= 6500 && isScreenInteractive()) {
                keepScreenAwake();
                try {
                    Thread.sleep(90L);
                } catch (InterruptedException ignored) {}
                if (isKeyguardLocked()) {
                    lockPromptSinceMs = SystemClock.uptimeMillis();
                    lockPromptActive.set(true);
                    sendNoticeSafe(out, "LOCK_PROMPT:1");
                    needKeyframe.set(true);
                }
            }
        }
    }

    private void handleKey(int keycode, OutputStream out) {
        long now = SystemClock.uptimeMillis();
        KeyEvent down = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, keycode, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent up = new KeyEvent(now, now + 15L, KeyEvent.ACTION_UP, keycode, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        try {
            boolean ok = injectEvent(down) && injectEvent(up);
            if (!ok) {
                notifyInputPermissionNeeded(out);
            }
        } catch (SecurityException se) {
            notifyInputPermissionNeeded(out);
        }
        if (keycode == KeyEvent.KEYCODE_BACK || keycode == KeyEvent.KEYCODE_POWER) {
            lockPromptSuppressUntilMs = SystemClock.uptimeMillis() + 1500L;
            if (lockPromptActive.compareAndSet(true, false)) {
                sendNoticeSafe(out, "LOCK_PROMPT:0");
            }
        }
    }

    private void handleScroll(int nx, int ny, int vdelta, OutputStream out) {
        float x = (nx / 65535.0f) * Math.max(1, logicalW);
        float y = (ny / 65535.0f) * Math.max(1, logicalH);
        float vScroll = Math.max(-6f, Math.min(6f, vdelta / 120.0f));
        long now = SystemClock.uptimeMillis();
        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[] { new MotionEvent.PointerProperties() };
        props[0].id = 0;
        props[0].toolType = MotionEvent.TOOL_TYPE_MOUSE;
        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[] { new MotionEvent.PointerCoords() };
        coords[0].x = x;
        coords[0].y = y;
        coords[0].setAxisValue(MotionEvent.AXIS_VSCROLL, vScroll);

        MotionEvent ev = MotionEvent.obtain(
                now, now, MotionEvent.ACTION_SCROLL, 1, props, coords,
                0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_MOUSE, 0);
        try {
            boolean ok = injectEvent(ev);
            if (!ok) {
                notifyInputPermissionNeeded(out);
            }
        } catch (SecurityException se) {
            notifyInputPermissionNeeded(out);
        } finally {
            ev.recycle();
        }
    }

    private boolean injectPasteShortcut() {
        long now = SystemClock.uptimeMillis();
        KeyEvent down = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_PASTE, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent up = new KeyEvent(now, now + 15L, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_PASTE, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        try {
            if (injectEvent(down) && injectEvent(up)) {
                return true;
            }
        } catch (SecurityException ignored) {
            return false;
        }
        // Fallback: Ctrl+V shortcut
        int meta = KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON;
        KeyEvent cDown = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_CTRL_LEFT, 0, meta,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent vDown = new KeyEvent(now, now + 5L, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_V, 0, meta,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent vUp = new KeyEvent(now, now + 15L, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_V, 0, meta,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent cUp = new KeyEvent(now, now + 20L, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_CTRL_LEFT, 0, 0,
                KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        try {
            return injectEvent(cDown) && injectEvent(vDown) && injectEvent(vUp) && injectEvent(cUp);
        } catch (SecurityException ignored) {
            return false;
        }
    }

    private void handleText(String text, OutputStream out) {
        if (text == null || text.isEmpty()) return;
        boolean asciiOnly = true;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                asciiOnly = false;
                break;
            }
        }
        if (asciiOnly && keyCharMap != null) {
            KeyEvent[] events = keyCharMap.getEvents(text.toCharArray());
            if (events != null && events.length > 0) {
                try {
                    boolean allOk = true;
                    for (KeyEvent e : events) {
                        allOk &= injectEvent(e);
                    }
                    if (allOk) return;
                } catch (SecurityException ignored) {}
            }
        }
        // Unicode / Chinese / Emoji text: native zero-a11y shell clipboard + KEYCODE_PASTE
        if (setSystemClipboardText(text) && injectPasteShortcut()) {
            try {
                Thread.sleep(45L); // Give focused app time to consume clipboard before any subsequent text
            } catch (InterruptedException ignored) {}
            return;
        }
        notifyInputPermissionNeeded(out);
    }
}
