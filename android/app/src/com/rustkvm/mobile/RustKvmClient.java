package com.rustkvm.mobile;

import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Pure-native TLS 1.2/1.3 + RFC 6455 WebSocket client with multi-endpoint auto-race
 * (LAN -> WireGuard VPN -> Public IP/DDNS) and ARM64 RustCore HMAC-SHA256 authentication.
 */
public final class RustKvmClient {

    public static final class MonitorInfo {
        public final int index;
        public final String name;
        public final int width;
        public final int height;
        public final boolean primary;

        public MonitorInfo(int index, String name, int width, int height, boolean primary) {
            this.index = index;
            this.name = name;
            this.width = width;
            this.height = height;
            this.primary = primary;
        }
    }

    public static final class DeviceInfo {
        public final String id;
        public final String name;
        public final String alias;
        public final boolean wan;
        public final boolean blanked;
        public final String powerState;
        public final int rttMs;
        public final int hotkeySlot;
        public final boolean reverseControlling;

        public DeviceInfo(String id, String name, boolean wan, boolean blanked) {
            this(id, name, "", wan, blanked, "awake", -1, 0, false);
        }

        public DeviceInfo(String id, String name, String alias, boolean wan, boolean blanked,
                          String powerState, int rttMs, int hotkeySlot, boolean reverseControlling) {
            this.id = id;
            this.name = name;
            this.alias = (alias != null) ? alias : "";
            this.wan = wan;
            this.blanked = blanked;
            this.powerState = (powerState != null && !powerState.isEmpty()) ? powerState : "awake";
            this.rttMs = rttMs;
            this.hotkeySlot = hotkeySlot;
            this.reverseControlling = reverseControlling;
        }

        public String displayName() {
            return !alias.isEmpty() ? alias : name;
        }
    }

    public static final class ReverseControlInfo {
        public static final ReverseControlInfo INACTIVE =
                new ReverseControlInfo(false, "", "", "", "none", 0);

        public final boolean active;
        public final String leaseId;
        public final String controllerId;
        public final String controllerName;
        public final String mode;
        public final int pendingCount;

        public ReverseControlInfo(boolean active, String leaseId, String controllerId,
                                  String controllerName, String mode, int pendingCount) {
            this.active = active;
            this.leaseId = (leaseId != null) ? leaseId : "";
            this.controllerId = (controllerId != null) ? controllerId : "";
            this.controllerName = (controllerName != null) ? controllerName : "";
            this.mode = (mode != null && !mode.isEmpty()) ? mode : "none";
            this.pendingCount = Math.max(0, pendingCount);
        }

        public String sessionKey() {
            if (!active) return "";
            if (!leaseId.isEmpty()) return leaseId;
            return controllerId + ":" + mode;
        }
    }

    public interface Callback {
        void onConnecting(String msg);
        void onAuthenticated(String activeEndpoint, String target, boolean laptopOnline, boolean laptopBlanked,
                             String activeDeviceId, boolean canWakeLan, List<DeviceInfo> devices,
                             int monitorIdx, List<MonitorInfo> monitors, boolean weakSecret);
        void onStateUpdate(String target, boolean laptopOnline, boolean laptopBlanked,
                           String activeDeviceId, boolean canWakeLan, List<DeviceInfo> devices,
                           int monitorIdx, List<MonitorInfo> monitors);
        void onReverseControlUpdate(ReverseControlInfo info);
        void onToast(String msg);
        void onVoiceText(String text);
        void onVoiceError(String msg);
        void onVoiceConfig(String voiceMode, boolean serverAsrReady);
        void onCursorPos(int nx, int ny, boolean visible, int shape);
        void onAuthError(String msg);
        void onDisconnected(String reason);
        void onStats(long rttMs, long rxBytesDelta);
    }

    private final VideoAudioEngine media;
    private final Callback cb;
    private final SecureRandom rng = new SecureRandom();
    private final Object writeLock = new Object();
    private final ArrayBlockingQueue<Runnable> txQueue = new ArrayBlockingQueue<>(512);
    private final ExecutorService txExec = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            txQueue,
            r -> {
                Thread t = new Thread(r, "rkvm-tx");
                t.setPriority(Thread.MAX_PRIORITY - 1);
                return t;
            },
            new ThreadPoolExecutor.DiscardPolicy());
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicLong rxBytes = new AtomicLong(0);

    private static final int HS_WAIT_HELLO = 0;
    private static final int HS_WAIT_OK = 1;
    private static final int HS_AUTHED = 2;
    private static final int MAX_PREAUTH_TEXT_BYTES = 16 * 1024;
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private volatile SSLSocket socket;
    private volatile OutputStream out;
    private volatile boolean authed = false;
    private volatile boolean expectedLaptop = false;
    private volatile String activeEndpoint = "";
    private volatile long lastRttMs = 0;

    public RustKvmClient(VideoAudioEngine media, Callback cb) {
        this.media = media;
        this.cb = cb;
    }

    public void setExpectedTarget(String target) {
        this.expectedLaptop = "laptop".equals(target);
    }

    public boolean isAuthed() {
        return authed && !closed.get();
    }

    public void connect(List<String> rawEndpoints, String secret, String initialQuality) {
        Thread t = new Thread(() -> runLoop(rawEndpoints, secret, initialQuality), "rkvm-wss");
        t.start();
    }

    private static final class Endpoint {
        final String host;
        final int port;
        final String label;

        Endpoint(String host, int port, String label) {
            this.host = host;
            this.port = port;
            this.label = label;
        }
    }

    private static List<Endpoint> parseEndpoints(List<String> rawList) {
        List<Endpoint> eps = new ArrayList<>();
        for (String item : rawList) {
            if (item == null) continue;
            String s = item.trim();
            if (s.isEmpty()) continue;
            if (s.startsWith("https://")) s = s.substring(8);
            else if (s.startsWith("http://")) s = s.substring(7);
            else if (s.startsWith("wss://")) s = s.substring(6);
            int slash = s.indexOf('/');
            if (slash >= 0) s = s.substring(0, slash);
            String host = s;
            int port = 24812;
            boolean validPort = true;
            if (s.startsWith("[")) {
                int rb = s.indexOf(']');
                if (rb > 0) {
                    host = s.substring(1, rb).trim();
                    if (rb + 1 < s.length() && s.charAt(rb + 1) == ':') {
                        try {
                            int p = Integer.parseInt(s.substring(rb + 2).trim());
                            if (p > 0 && p <= 65535) port = p;
                            else validPort = false;
                        } catch (Exception ignored) {
                            validPort = false;
                        }
                    }
                } else {
                    validPort = false;
                }
            } else {
                int colon = s.lastIndexOf(':');
                if (colon > 0 && s.indexOf(':') == colon) {
                    host = s.substring(0, colon).trim();
                    try {
                        int p = Integer.parseInt(s.substring(colon + 1).trim());
                        if (p > 0 && p <= 65535) port = p;
                        else validPort = false;
                    } catch (Exception ignored) {
                        validPort = false;
                    }
                }
            }
            if (validPort && !host.isEmpty()) {
                String label = host.contains(":") ? ("[" + host + "]:" + port) : (host + ":" + port);
                eps.add(new Endpoint(host, port, label));
            }
        }
        return eps;
    }

    private static final String TAG = "RustKvm";

    private static final class WssSession {
        final SSLSocket ssl;
        final InputStream in;
        final OutputStream out;
        final String label;

        WssSession(SSLSocket ssl, InputStream in, OutputStream out, String label) {
            this.ssl = ssl;
            this.in = in;
            this.out = out;
            this.label = label;
        }
    }

    private static boolean isLanHost(String host) {
        if (host == null) return false;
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

    private static boolean isWireGuardHost(String host) {
        if (host == null) return false;
        return host.startsWith("10.77.")
                || host.startsWith("100.64.")
                || (host.toLowerCase(Locale.US).startsWith("fd") && host.contains(":"));
    }

    private static String friendlyProbeError(Endpoint ep, Throwable t) {
        String raw = t.getMessage();
        String cls = t.getClass().getSimpleName();
        String detail = (raw != null && !raw.isEmpty()) ? raw : cls;
        if (isWireGuardHost(ep.host)) {
            return MainActivity.isZh()
                    ? (ep.label + "：未连通（请先在手机 WireGuard 开启 VPN 隧道；若开着代理应用可能占用 VPN 槽位）")
                    : (ep.label + ": Unreachable (enable your WireGuard VPN tunnel first; proxy/VPN apps may occupy the VPN slot)");
        }
        if (isLanHost(ep.host)) {
            return MainActivity.isZh()
                    ? (ep.label + "：局域网不可达（当前未连家里 Wi-Fi）")
                    : (ep.label + ": LAN unreachable (not connected to home Wi-Fi)");
        }
        return MainActivity.isZh()
                ? (ep.label + "：公网直连失败（请确认路由器已转发 TCP " + ep.port + " 至内网主机，" + detail + "）")
                : (ep.label + ": WAN connect failed (check router TCP " + ep.port + " port forwarding, " + detail + ")");
    }

    /**
     * Perform full TCP + TLS + RFC 6455 WebSocket 101 Upgrade on one endpoint.
     * Racing the FULL handshake makes us 100% immune to Clash/FlClash/v2ray TUN fake-TCP accepts!
     */
    private WssSession dialOneWss(Endpoint ep) throws Exception {
        Socket raw = new Socket();
        SSLSocket ssl = null;
        try {
            raw.connect(new InetSocketAddress(ep.host, ep.port), 2800);
            raw.setTcpNoDelay(true);
            ssl = upgradeTls(raw, ep.host, ep.port);
            ssl.setSoTimeout(3500);
            InputStream in = new BufferedInputStream(ssl.getInputStream(), 65536);
            OutputStream os = new BufferedOutputStream(ssl.getOutputStream(), 16384);

            byte[] keyBytes = new byte[16];
            rng.nextBytes(keyBytes);
            String wsKey = Base64.getEncoder().encodeToString(keyBytes);
            String req = "GET /ws HTTP/1.1\r\n"
                    + "Host: " + ep.label + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            os.write(req.getBytes(StandardCharsets.US_ASCII));
            os.flush();

            validateHttpUpgradeResponse(in, wsKey);
            return new WssSession(ssl, in, os, ep.label);
        } catch (Exception e) {
            if (ssl != null) {
                try { ssl.close(); } catch (Throwable ignored) {}
            } else {
                try { raw.close(); } catch (Throwable ignored) {}
            }
            throw e;
        }
    }

    /**
     * Race full TLS+WSS across all configured routes so LAN / WireGuard VPN / Public IP
     * automatically picks the fastest REAL RustKVM server (never tricked by Clash TUN fake SYN-ACK).
     */
    private WssSession raceWssConnect(List<Endpoint> eps) throws IOException {
        if (eps.isEmpty()) {
            throw new IOException(MainActivity.tr("Please enter at least one server address", "请至少填写一个服务器地址"));
        }
        if (eps.size() == 1) {
            Endpoint ep = eps.get(0);
            cb.onConnecting(MainActivity.isZh()
                    ? ("正在连接 " + ep.label + " (TLS/WSS)...")
                    : ("Connecting to " + ep.label + " (TLS/WSS)..."));
            try {
                WssSession s = dialOneWss(ep);
                activeEndpoint = s.label;
                Log.i(TAG, "Single WSS connected: " + s.label);
                return s;
            } catch (Throwable t) {
                Log.w(TAG, "Single WSS failed " + ep.label + ": " + t);
                throw new IOException(friendlyProbeError(ep, t));
            }
        }

        cb.onConnecting(MainActivity.isZh()
                ? ("正在加密竞速探测最快链路 (" + eps.size() + " 条)...")
                : ("Racing encrypted routes (" + eps.size() + ")..."));
        boolean hasLan = false;
        for (Endpoint ep : eps) {
            if (isLanHost(ep.host)) { hasLan = true; break; }
        }
        final boolean delayNonLan = hasLan;

        AtomicReference<WssSession> winner = new AtomicReference<>(null);
        AtomicBoolean raceFinished = new AtomicBoolean(false);
        CountDownLatch done = new CountDownLatch(1);
        CountDownLatch lanDone = new CountDownLatch(1);
        CountDownLatch all = new CountDownLatch(eps.size());
        final String[] errors = new String[eps.size()];

        for (int idx = 0; idx < eps.size(); idx++) {
            final int i = idx;
            final Endpoint ep = eps.get(i);
            final boolean isLan = isLanHost(ep.host);
            Thread probe = new Thread(() -> {
                WssSession s = null;
                try {
                    if (delayNonLan && !isLan) {
                        // Give LAN an 850ms head-start so home Wi-Fi connects cleanly without touching WAN/TUN
                        try { lanDone.await(850, TimeUnit.MILLISECONDS); } catch (InterruptedException ignored) {}
                        if (closed.get() || raceFinished.get() || winner.get() != null) return;
                    }
                    Log.i(TAG, "Probing WSS: " + ep.label);
                    s = dialOneWss(ep);
                    if (!closed.get() && !raceFinished.get() && winner.compareAndSet(null, s)) {
                        if (raceFinished.get() || closed.get()) {
                            // Main thread timed out concurrently: atomically reclaim and close socket.
                            if (winner.compareAndSet(s, null)) {
                                try { s.ssl.close(); } catch (Throwable ignored) {}
                            }
                        } else {
                            Log.i(TAG, "WSS Winner: " + ep.label);
                            done.countDown();
                        }
                    } else {
                        try { s.ssl.close(); } catch (Throwable ignored) {}
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "WSS Probe failed " + ep.label + ": " + t);
                    errors[i] = friendlyProbeError(ep, t);
                    if (s != null) {
                        try { s.ssl.close(); } catch (Throwable ignored2) {}
                    }
                } finally {
                    if (isLan) lanDone.countDown();
                    all.countDown();
                    if (all.getCount() == 0) done.countDown();
                }
            }, "rkvm-wss-probe-" + i);
            probe.start();
        }

        try {
            done.await(5500, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {}

        raceFinished.set(true);
        WssSession w = winner.getAndSet(null);
        if (w == null || closed.get()) {
            if (w != null) {
                try { w.ssl.close(); } catch (Throwable ignored) {}
            }
            StringBuilder sb = new StringBuilder(MainActivity.tr("Connection failed:\n", "连接失败：\n"));
            for (int i = 0; i < eps.size(); i++) {
                if (i > 0) sb.append('\n');
                sb.append("• ").append(errors[i] != null
                        ? errors[i]
                        : (eps.get(i).label + MainActivity.tr(": Connection timed out", "：连接超时")));
            }
            throw new IOException(sb.toString());
        }
        activeEndpoint = w.label;
        return w;
    }

    private SSLSocket upgradeTls(Socket raw, String host, int port) throws Exception {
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
        SSLSocket ssl = (SSLSocket) factory.createSocket(raw, host, port, true);
        ssl.setTcpNoDelay(true);
        ssl.setSoTimeout(3500);
        ssl.startHandshake();
        return ssl;
    }

    private void runLoop(List<String> rawEndpoints, String secret, String initialQuality) {
        Thread pingThread = null;
        try {
            List<Endpoint> eps = parseEndpoints(rawEndpoints);
            WssSession session = raceWssConnect(eps);
            SSLSocket ssl = session.ssl;
            this.socket = ssl;
            InputStream in = session.in;
            this.out = session.out;

            ssl.setSoTimeout(15000);
            boolean weakSecret = false;
            int hsState = HS_WAIT_HELLO;
            String expectedServerMac = null;

            // Start 1-second RTT ping & telemetry loop
            pingThread = new Thread(() -> {
                while (!closed.get()) {
                    try { Thread.sleep(1000); } catch (InterruptedException e) { break; }
                    if (authed && !closed.get()) {
                        long nowMs = System.nanoTime() / 1_000_000L;
                        sendBinary(RustCore.nativePackPing(nowMs));
                        cb.onStats(lastRttMs, rxBytes.getAndSet(0));
                    }
                }
            }, "rkvm-ping");
            pingThread.start();

            // Main RFC 6455 Frame Loop with strict 3-state mutual HMAC handshake
            while (!closed.get()) {
                WsFrame f = readWsFrame(in);
                if (f == null) break;
                if (f.opcode == 0x08) {
                    break;
                } else if (f.opcode == 0x09) {
                    sendControl(0x0A, f.payload);
                } else if (f.opcode == 0x01) {
                    if (hsState != HS_AUTHED && f.payload.length > MAX_PREAUTH_TEXT_BYTES) {
                        throw new IOException("Pre-auth text frame too large");
                    }
                    String txt = new String(f.payload, StandardCharsets.UTF_8);
                    JSONObject j = new JSONObject(txt);
                    String type = j.optString("t", "");
                    if ("err".equals(type)) {
                        Log.w(TAG, "Server rejected auth: " + txt);
                        String code = j.optString("code", "");
                        closed.set(true);
                        if ("locked".equals(code)) {
                            int secs = j.optInt("secs", 60);
                            cb.onAuthError(MainActivity.isZh()
                                    ? ("错误次数过多，已暂时锁定（剩余 " + secs + " 秒）")
                                    : ("Too many failed attempts — locked (" + secs + "s remaining)"));
                        } else if ("bad_secret".equals(code)) {
                            cb.onAuthError(j.optBoolean("locked", false)
                                    ? MainActivity.tr("Wrong secret — locked for 5 minutes", "密钥错误，已触发 5 分钟防爆破锁定")
                                    : MainActivity.tr("Wrong pairing secret — check Desktop RustKVM", "配对密钥错误，请核对台式机 RustKVM 的密钥"));
                        } else if ("weak_secret".equals(code)) {
                            cb.onAuthError(MainActivity.tr(
                                    "Desktop RustKVM is still using a placeholder secret — set a strong secret on Desktop first",
                                    "台式机 RustKVM 仍为占位密钥，请先在台式机设置自定义强密钥"));
                        } else {
                            cb.onAuthError(j.optString("msg", MainActivity.tr("Connection rejected", "连接被拒绝")));
                        }
                        break;
                    } else if ("hello".equals(type)) {
                        if (hsState != HS_WAIT_HELLO) {
                            throw new IOException("Unexpected duplicate hello frame");
                        }
                        weakSecret = j.optBoolean("weak_secret", false);
                        String nonce = j.optString("nonce", "").trim();
                        if (nonce.length() < 16 || nonce.length() > 128 || !isAsciiHex(nonce)) {
                            throw new IOException("Invalid server challenge nonce");
                        }
                        byte[] cnBytes = new byte[16];
                        rng.nextBytes(cnBytes);
                        String cnonce = toHex(cnBytes);
                        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
                        String mac = RustCore.nativeHmacSha256Hex(
                                secretBytes,
                                ("RKVM-MOBILE-v1:" + nonce).getBytes(StandardCharsets.UTF_8));
                        expectedServerMac = RustCore.nativeHmacSha256Hex(
                                secretBytes,
                                ("RKVM-MOBILE-SERVER-v1:" + nonce + ":" + cnonce).getBytes(StandardCharsets.UTF_8));
                        JSONObject authObj = new JSONObject();
                        authObj.put("t", "auth");
                        authObj.put("mac", mac);
                        authObj.put("cnonce", cnonce);
                        authObj.put("quality", initialQuality);
                        authObj.put("lang", MainActivity.isZh() ? "zh" : "en");
                        hsState = HS_WAIT_OK;
                        sendText(authObj.toString());
                    } else if ("ok".equals(type)) {
                        if (hsState != HS_WAIT_OK || expectedServerMac == null) {
                            throw new IOException("Out-of-order ok frame before handshake challenge");
                        }
                        String srvMac = j.optString("server_mac", "").trim().toLowerCase(Locale.US);
                        if (srvMac.length() != expectedServerMac.length()
                                || !MessageDigest.isEqual(
                                        srvMac.getBytes(StandardCharsets.US_ASCII),
                                        expectedServerMac.toLowerCase(Locale.US).getBytes(StandardCharsets.US_ASCII))) {
                            closed.set(true);
                            cb.onAuthError(MainActivity.tr(
                                    "Server identity verification failed (invalid mutual HMAC)",
                                    "服务端身份校验失败（双向 HMAC 认证不匹配，请确认主机版本与网络路径）"));
                            break;
                        }
                        hsState = HS_AUTHED;
                        authed = true;
                        String initTarget = j.optString("target", "desktop");
                        expectedLaptop = "laptop".equals(initTarget);
                        cb.onAuthenticated(
                                activeEndpoint,
                                initTarget,
                                j.optBoolean("laptop", false),
                                j.optBoolean("laptop_blanked", false),
                                j.optString("active_device", ""),
                                j.optBoolean("can_wake_lan", false),
                                parseDevices(j.optJSONArray("devices")),
                                j.optInt("monitor", 0),
                                parseMonitors(j.optJSONArray("monitors")),
                                weakSecret);
                        if (j.has("voice_mode") || j.has("asr_ready")) {
                            cb.onVoiceConfig(
                                    j.optString("voice_mode", "phone"),
                                    j.optBoolean("asr_ready", false));
                        }
                        cb.onReverseControlUpdate(parseReverseControl(j.optJSONObject("reverse_control")));
                    } else if (hsState != HS_AUTHED) {
                        // Drop/reject any business frame received prior to completed mutual authentication
                        throw new IOException("Unexpected pre-auth message type: " + type);
                    } else if ("state".equals(type)) {
                        String stTarget = j.optString("target", "desktop");
                        expectedLaptop = "laptop".equals(stTarget);
                        cb.onStateUpdate(
                                stTarget,
                                j.optBoolean("laptop", false),
                                j.optBoolean("laptop_blanked", false),
                                j.optString("active_device", ""),
                                j.optBoolean("can_wake_lan", false),
                                parseDevices(j.optJSONArray("devices")),
                                j.optInt("monitor", 0),
                                parseMonitors(j.optJSONArray("monitors")));
                        if (j.has("voice_mode") || j.has("asr_ready")) {
                            cb.onVoiceConfig(
                                    j.optString("voice_mode", "phone"),
                                    j.optBoolean("asr_ready", false));
                        }
                        if (j.has("reverse_control")) {
                            cb.onReverseControlUpdate(parseReverseControl(j.optJSONObject("reverse_control")));
                        }
                    } else if ("toast".equals(type)) {
                        String msg = j.optString("msg", "");
                        if (!msg.isEmpty()) cb.onToast(msg);
                    } else if ("voice_text".equals(type)) {
                        cb.onVoiceText(j.optString("v", ""));
                    } else if ("voice_err".equals(type)) {
                        cb.onVoiceError(j.optString("msg", MainActivity.tr("Voice recognition failed", "语音识别失败")));
                    }
                } else if (f.opcode == 0x02 && f.payload.length >= 1) {
                    if (hsState != HS_AUTHED) {
                        continue;
                    }
                    byte[] p = f.payload;
                    int kind = p[0] & 0xFF;
                    if (kind == 0x01 && p.length > 10) {
                        int flags = p[1] & 0xFF;
                        boolean isKey = (flags & 1) != 0;
                        boolean isLaptop = (flags & 2) != 0;
                        if (isLaptop != expectedLaptop) {
                            // Discard stale in-flight frames from previous target after Desktop<->Laptop switch!
                            continue;
                        }
                        int w = (p[2] & 0xFF) | ((p[3] & 0xFF) << 8);
                        int h = (p[4] & 0xFF) | ((p[5] & 0xFF) << 8);
                        long seq = (p[6] & 0xFFL)
                                | ((p[7] & 0xFFL) << 8)
                                | ((p[8] & 0xFFL) << 16)
                                | ((p[9] & 0xFFL) << 24);
                        int vlen = p.length - 10;
                        rxBytes.addAndGet(vlen);
                        byte[] h264 = new byte[vlen];
                        System.arraycopy(p, 10, h264, 0, vlen);
                        media.feedH264(isLaptop, seq, w, h, isKey, h264);
                    } else if (kind == 0x02 && p.length > 3) {
                        int rateHz = (p[1] & 0xFF) * 1000;
                        rxBytes.addAndGet(p.length - 3);
                        media.feedAudio(rateHz > 0 ? rateHz : 24000, p, 3, p.length - 3);
                    } else if (kind == 0x03 && p.length >= 9) {
                        long sent = readLe64(p, 1);
                        long nowMs = System.nanoTime() / 1_000_000L;
                        lastRttMs = Math.max(1, nowMs - sent);
                    } else if (kind == 0x04 && p.length >= 6) {
                        int nx = (p[1] & 0xFF) | ((p[2] & 0xFF) << 8);
                        int ny = (p[3] & 0xFF) | ((p[4] & 0xFF) << 8);
                        int fl = p[5] & 0xFF;
                        cb.onCursorPos(nx, ny, (fl & 1) != 0, (fl >> 1) & 0x0F);
                    }
                }
            }
            if (!closed.get()) {
                cb.onDisconnected(MainActivity.tr("Connection closed", "连接已断开"));
            }
        } catch (Throwable t) {
            if (!closed.get()) {
                String msg = t.getMessage();
                cb.onDisconnected(msg != null && !msg.isEmpty() ? msg : t.getClass().getSimpleName());
            }
        } finally {
            if (pingThread != null) pingThread.interrupt();
            cleanupResources();
        }
    }

    private static List<DeviceInfo> parseDevices(JSONArray arr) {
        List<DeviceInfo> list = new ArrayList<>();
        if (arr == null) return list;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o != null) {
                String id = o.optString("id", "");
                if (!id.isEmpty()) {
                    int rtt = o.isNull("rtt_ms") ? -1 : o.optInt("rtt_ms", -1);
                    list.add(new DeviceInfo(
                            id,
                            o.optString("name", id),
                            o.optString("alias", ""),
                            o.optBoolean("wan", false),
                            o.optBoolean("blanked", false),
                            o.optString("power_state", "awake"),
                            rtt,
                            o.optInt("hotkey_slot", 0),
                            o.optBoolean("reverse_controlling", false)));
                }
            }
        }
        return list;
    }

    private static ReverseControlInfo parseReverseControl(JSONObject o) {
        if (o == null) return ReverseControlInfo.INACTIVE;
        boolean active = o.optBoolean("active", false);
        return new ReverseControlInfo(
                active,
                o.optString("lease_id", ""),
                o.optString("controller_id", ""),
                o.optString("controller_name", ""),
                o.optString("mode", "none"),
                o.optInt("pending_count", 0));
    }

    private static List<MonitorInfo> parseMonitors(JSONArray arr) {
        List<MonitorInfo> list = new ArrayList<>();
        if (arr == null) return list;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o != null) {
                list.add(new MonitorInfo(
                        o.optInt("i", i),
                        o.optString("name", (MainActivity.isZh() ? "屏" : "Mon ") + (i + 1)),
                        o.optInt("w", 1920),
                        o.optInt("h", 1080),
                        o.optBoolean("primary", i == 0)));
            }
        }
        return list;
    }

    private static long readLe64(byte[] b, int off) {
        long v = 0;
        for (int i = 7; i >= 0; i--) {
            v = (v << 8) | (b[off + i] & 0xFFL);
        }
        return v;
    }

    private static boolean isAsciiHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    private static String toHex(byte[] data) {
        final char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    private static void validateHttpUpgradeResponse(InputStream in, String wsKey) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
        int matched = 0;
        while (baos.size() < 8192) {
            int c = in.read();
            if (c < 0) throw new EOFException("EOF in HTTP upgrade");
            baos.write(c);
            if ((matched == 0 || matched == 2) && c == '\r') matched++;
            else if ((matched == 1 || matched == 3) && c == '\n') matched++;
            else matched = (c == '\r') ? 1 : 0;
            if (matched == 4) break;
        }
        if (matched != 4) {
            throw new IOException("Incomplete HTTP upgrade headers");
        }
        String text = new String(baos.toByteArray(), StandardCharsets.US_ASCII);
        String[] lines = text.split("\r\n");
        if (lines.length == 0) {
            throw new IOException("Empty HTTP upgrade response");
        }
        String statusLine = lines[0];
        String[] statusParts = statusLine.split(" ");
        if (statusParts.length < 2 || !statusParts[0].startsWith("HTTP/1.") || !"101".equals(statusParts[1])) {
            throw new IOException(MainActivity.tr("WS 101 upgrade failed: ", "WS 101 失败: ") + statusLine);
        }
        boolean hasUpgrade = false;
        boolean hasConnection = false;
        String acceptHdr = null;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String k = line.substring(0, colon).trim().toLowerCase(Locale.US);
            String v = line.substring(colon + 1).trim();
            if ("upgrade".equals(k) && v.equalsIgnoreCase("websocket")) {
                hasUpgrade = true;
            } else if ("connection".equals(k) && v.toLowerCase(Locale.US).contains("upgrade")) {
                hasConnection = true;
            } else if ("sec-websocket-accept".equals(k)) {
                acceptHdr = v;
            }
        }
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        String expectedAccept = Base64.getEncoder().encodeToString(
                sha1.digest((wsKey + WS_GUID).getBytes(StandardCharsets.US_ASCII)));
        if (!hasUpgrade || !hasConnection || !expectedAccept.equals(acceptHdr)) {
            throw new IOException("Invalid RFC 6455 WebSocket upgrade headers");
        }
    }

    private static final class WsFrame {
        final int opcode;
        final byte[] payload;
        WsFrame(int opcode, byte[] payload) {
            this.opcode = opcode;
            this.payload = payload;
        }
    }

    private static void readFully(InputStream in, byte[] dst, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(dst, off + got, len - got);
            if (n < 0) throw new EOFException("WS EOF");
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
        if (len < 0 || len > 16 * 1024 * 1024) {
            throw new IOException("WS frame too large: " + len);
        }
        byte[] mask = null;
        if (masked) {
            mask = new byte[4];
            readFully(in, mask, 0, 4);
        }
        byte[] payload = new byte[(int) len];
        if (len > 0) {
            readFully(in, payload, 0, (int) len);
            if (mask != null) {
                for (int i = 0; i < payload.length; i++) {
                    payload[i] ^= mask[i & 3];
                }
            }
        }
        return new WsFrame(opcode, payload);
    }

    private void sendFrame(int opcode, byte[] payload) {
        if (closed.get() || out == null || payload == null) return;
        byte[] mask = new byte[4];
        rng.nextBytes(mask);
        int len = payload.length;
        int hdrLen = len <= 125 ? 2 : (len <= 65535 ? 4 : 10);
        byte[] pkt = new byte[hdrLen + 4 + len];
        pkt[0] = (byte) (0x80 | (opcode & 0x0F));
        if (len <= 125) {
            pkt[1] = (byte) (0x80 | len);
        } else if (len <= 65535) {
            pkt[1] = (byte) (0x80 | 126);
            pkt[2] = (byte) ((len >> 8) & 0xFF);
            pkt[3] = (byte) (len & 0xFF);
        } else {
            pkt[1] = (byte) (0x80 | 127);
            long l = len;
            for (int i = 7; i >= 0; i--) {
                pkt[2 + i] = (byte) (l & 0xFF);
                l >>>= 8;
            }
        }
        System.arraycopy(mask, 0, pkt, hdrLen, 4);
        for (int i = 0; i < len; i++) {
            pkt[hdrLen + 4 + i] = (byte) (payload[i] ^ mask[i & 3]);
        }
        synchronized (writeLock) {
            try {
                if (out != null && !closed.get()) {
                    out.write(pkt);
                    out.flush();
                }
            } catch (Throwable ignored) {}
        }
    }

    private void sendControl(int opcode, byte[] payload) {
        sendFrame(opcode, payload != null ? payload : new byte[0]);
    }

    public void sendText(String json) {
        if (closed.get() || json == null) return;
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        try {
            txExec.execute(() -> sendFrame(0x01, b));
        } catch (Throwable ignored) {}
    }

    public void sendBinary(byte[] data) {
        if (closed.get() || data == null || data.length == 0) return;
        // Under severe backpressure, drop coalescable pointer-move frames while preserving key/button releases.
        int kind = data[0] & 0xFF;
        if ((kind == 0x10 || kind == 0x11) && txQueue.size() > 384) {
            return;
        }
        try {
            txExec.execute(() -> sendFrame(0x02, data));
        } catch (Throwable ignored) {}
    }

    public void sendVoicePcm(byte[] pcm, int len) {
        if (closed.get() || pcm == null || len <= 0) return;
        byte[] pkt = new byte[1 + len];
        pkt[0] = 0x16; // IN_VOICE_PCM
        System.arraycopy(pcm, 0, pkt, 1, len);
        sendBinary(pkt);
    }

    public void sendJsonObj(JSONObject obj) {
        sendText(obj.toString());
    }

    public void close() {
        cleanupResources();
    }

    private void cleanupResources() {
        authed = false;
        closed.set(true);
        txExec.shutdownNow();
        closeSocketQuietly();
    }

    private void closeSocketQuietly() {
        SSLSocket s = this.socket;
        this.socket = null;
        this.out = null;
        if (s != null) {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }
}
