package com.rustkvm.mobile;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.MediaRecorder;
import android.media.audiofx.NoiseSuppressor;
import android.media.projection.MediaProjectionConfig;
import android.media.projection.MediaProjectionManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.provider.Settings;
import android.speech.RecognitionListener;
import android.speech.RecognizerIntent;
import android.speech.SpeechRecognizer;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.PopupWindow;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * RustKVM Native Android Client (ARM64 Rust Core + Hardware MediaCodec + Dual-PC Desktop/Laptop Control).
 */
public final class MainActivity extends Activity implements
        SurfaceHolder.Callback,
        VideoAudioEngine.SizeListener,
        RustKvmClient.Callback {

    private static final String PREFS = "rustkvm_mobile_v1";
    private static final String DEFAULT_LAN = "";
    private static final String DEFAULT_WG = "";
    private static final String DEFAULT_WAN = "";
    private static volatile boolean sIsZh = false;

    public static boolean isZh() {
        return sIsZh;
    }

    public static String tr(String en, String zh) {
        return sIsZh ? zh : en;
    }

    private final Handler ui = new Handler(Looper.getMainLooper());
    private VideoAudioEngine media;
    private RustKvmClient client;

    private static final int MODE_CLICK = 0; // Tap + hold-drag pan
    private static final int MODE_MOUSE = 1; // Precision trackpad pointer
    private static final int MODE_PAN = 2;   // Pure 1-finger pan

    // Root views
    private FrameLayout root;
    private FrameLayout stageWrap;
    private SurfaceView surfaceView;
    private CursorOverlayView cursorOverlay;

    // Login screen
    private ScrollView loginOverlay;
    private TextView tvLoginTitle, tvLoginSub, lblLan, lblWg, lblWan, lblSecret, lblRoute;
    private Button btnLoginLang;
    private EditText etLan, etWg, etWan, etSecret;
    private CheckBox cbSave, cbAuto;
    private Button btnConnect;
    private Button btnSharePhone;
    private Button btnOpenA11y;
    private TextView tvLoginStatus;
    private static final int REQ_MEDIA_PROJECTION = 1002;
    private boolean loginStatusIsDefault = true;
    private String nativeVerStr = "RustKVM Native";
    private int routeMode = 0; // 0=Auto Race, 1=LAN Only, 2=Tunnel Only, 3=WAN Only
    private final Button[] routeBtns = new Button[4];

    // Top floating toolbar
    private HorizontalScrollView toolbarScroll;
    private Button btnDesktop, btnLaptop, btnReverseWarn, btnMonitor, btnModeDropdown, btnKb, btnZoom, btnAudio, btnQuality, btnBlank, btnRotate, btnLangToolbar, btnCollapse, btnDisconnect;
    private TextView tvStats;
    private Button btnExpandFab;
    private long lastRttStatMs = 0L;
    private PopupWindow modePopup;
    private PopupWindow devicePopup;

    // Translucent floating right-click button in bottom-right corner (ONLY visible in Mouse mode!)
    private Button btnMbRight;
    private FrameLayout offlineOverlay;
    private TextView tvOffTitle, tvOffDesc;
    private Button btnWake, btnBackDesk;
    private static final int REQ_RECORD_AUDIO = 1001;
    private static final int REQ_SYSTEM_SPEECH = 1003;
    private static final int VOICE_MODE_PHONE = 0; // Phone native system SpeechRecognizer (0 MB on PC)
    private static final int VOICE_MODE_PC = 1;    // Optional PC offline SenseVoice ONNX (~244 MB)
    private static final int VOICE_MODE_OFF = 2;   // Hide/disable voice button

    private LinearLayout kbBar;
    private EditText etKbInput;
    private Button btnInstantKb;
    private Button btnVoiceEngine;
    private PopupWindow voicePopup;
    private Button btnUnlockWake, btnRowBack, btnEnterKey;
    private Button btnComboCopy, btnComboPaste, btnComboUndo, btnComboAltTab, btnComboDesktop, btnComboTaskMgr;
    private MicIconView btnVoice;
    private boolean instantKeyMode = true;
    private boolean suppressTextWatch = false;
    private boolean voiceDraftActive = false;
    private int voiceMode = VOICE_MODE_PHONE;
    private boolean serverAsrReady = false;
    private SpeechRecognizer phoneSpeechRecognizer;
    private boolean phoneSpeechListening = false;
    private boolean phoneSpeechIntentFallbackTried = false;
    private volatile boolean voiceRecording = false;
    private volatile long voiceReleaseDeadlineMs = 0L;
    private volatile boolean voiceTranscribing = false;
    private volatile boolean voiceCancelRequested = false;
    private int voiceReqSeq = 0;
    private Thread voiceThread;
    private String voiceBaseText = "";

    // Runtime state
    private String currentTarget = "desktop";
    private boolean laptopOnline = false;
    private boolean laptopBlanked = false;
    private String activeDeviceId = "";
    private boolean canWakeLan = false;
    private boolean pendingDeviceVideoReset = false;
    private List<RustKvmClient.DeviceInfo> remoteDevices = new ArrayList<>();
    private RustKvmClient.ReverseControlInfo reverseControl = RustKvmClient.ReverseControlInfo.INACTIVE;
    private String dualControlWarnedLease = "";
    private int activeMonitor = 0;
    private List<RustKvmClient.MonitorInfo> monitors = new ArrayList<>();
    private int controlMode = MODE_CLICK;
    private boolean audioOn = false;
    private boolean toolbarCollapsed = false;
    private boolean landscapeLocked = false;
    private final String[] qualities = new String[] { "720p", "1080p", "1440p" };
    private int qualityIdx = 1; // 1080p default
    private int videoW = 1920;
    private int videoH = 1080;
    private float zoom = 1.0f;
    private float panX = 0f;
    private float panY = 0f;
    private int safeTopPx = 0;
    private int safeBottomPx = 0;
    private int safeRightPx = 0;
    private int safeImeBottomPx = 0;
    private float cursorNx = 0.5f;
    private float cursorNy = 0.5f;
    private int cursorShape = 0;
    private boolean serverCursorVisible = false;
    private long lastLocalCursorMoveMs = 0L;
    private final Set<Integer> heldMods = new HashSet<>();

    // Touch gesture state
    private int gestureMode = 0; // 0=none, 1=one-finger, 2=two-finger, 3=three-finger-scroll
    private float gStartX, gStartY, gLastX, gLastY;
    private float gAccumX, gAccumY, gScrollAccum;
    private float gStartDist, gStartZoom, gLastMidX, gLastMidY;
    private boolean gPanning = false;
    private float lastTapX = 0f, lastTapY = 0f;
    private long gStartTime = 0, lastTapTime = 0;
    private boolean gMoved = false, gHoldingDrag = false, gLongPressed = false, gPinching = false;
    private Runnable pendingLongPress;
    private Runnable pendingBackspaceRepeat;
    private boolean backspaceStartedOnInput = false;
    private boolean softKbExplicitlyRequested = false;
    private boolean imeWasOpen = false;
    private boolean imeVisibleFlag = false;
    private boolean gImeOpenAtDown = false;
    private float loginImeTapX = 0f, loginImeTapY = 0f;
    private boolean loginImeTapOutside = false;
    private Runnable pendingSoftKbGuard;
    private Runnable pendingCloseKbHold;
    private boolean closeKbHoldTriggered = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().setStatusBarColor(Color.parseColor("#090D16"));
        getWindow().setNavigationBarColor(Color.parseColor("#090D16"));
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams lp = getWindow().getAttributes();
            lp.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            getWindow().setAttributes(lp);
        }

        SharedPreferences initSp = getSharedPreferences(PREFS, MODE_PRIVATE);
        sIsZh = "zh".equalsIgnoreCase(initSp.getString("lang", "en"));
        media = new VideoAudioEngine(this);
        buildUi();
        applyLanguageToUi();
        loadPrefsAndMaybeAutoConnect();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable roundBg(int fillColor, int radiusDp, int strokeColor) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) {
            gd.setStroke(dp(1), strokeColor);
        }
        return gd;
    }

    private Button makePillButton(String text, int bg, int textColor, int padHDp, int padVDp) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setSingleLine(true);
        b.setTextSize(12f);
        b.setTextColor(textColor);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setPadding(dp(padHDp), dp(padVDp), dp(padHDp), dp(padVDp));
        b.setBackground(roundBg(bg, 10, Color.parseColor("#26FFFFFF")));
        return b;
    }

    private EditText makeDarkInput(String hint, boolean password) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(Color.parseColor("#64748B"));
        et.setTextColor(Color.WHITE);
        et.setTextSize(14f);
        et.setSingleLine(true);
        et.setPadding(dp(14), dp(11), dp(14), dp(11));
        et.setBackground(roundBg(Color.parseColor("#0B1120"), 12, Color.parseColor("#334155")));
        if (password) {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        } else {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        }
        return et;
    }

    private TextView makeFieldLabel(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(12f);
        tv.setTextColor(Color.parseColor("#94A3B8"));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        lp.bottomMargin = dp(4);
        tv.setLayoutParams(lp);
        return tv;
    }

    private void buildUi() {
        root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        setContentView(root);

        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(
                        WindowInsets.Type.statusBars() | WindowInsets.Type.displayCutout());
                android.graphics.Insets nav = insets.getInsets(WindowInsets.Type.navigationBars());
                android.graphics.Insets ime = insets.getInsets(WindowInsets.Type.ime());
                safeTopPx = sys.top;
                safeBottomPx = nav.bottom;
                safeRightPx = Math.max(sys.right, nav.right);
                safeImeBottomPx = Math.max(nav.bottom, ime.bottom);
                imeVisibleFlag = insets.isVisible(WindowInsets.Type.ime());
            } else {
                safeTopPx = dp(28);
                safeBottomPx = dp(16);
                safeRightPx = dp(12);
                safeImeBottomPx = dp(16);
                imeVisibleFlag = false;
            }
            applySafeMargins();
            return insets;
        });

        // 1. Video Stage + SurfaceView
        stageWrap = new FrameLayout(this);
        stageWrap.setBackgroundColor(Color.BLACK);
        root.addView(stageWrap, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        surfaceView = new SurfaceView(this);
        surfaceView.getHolder().addCallback(this);
        FrameLayout.LayoutParams svLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER);
        stageWrap.addView(surfaceView, svLp);

        cursorOverlay = new CursorOverlayView(this);
        stageWrap.addView(cursorOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        stageWrap.setOnTouchListener((v, ev) -> handleStageTouch(ev));
        stageWrap.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or2, ob) -> layoutVideoSurface());

        // 2. Laptop Offline / Wake Overlay
        offlineOverlay = new FrameLayout(this);
        offlineOverlay.setBackgroundColor(Color.parseColor("#CC020617"));
        offlineOverlay.setVisibility(View.GONE);
        LinearLayout offCard = new LinearLayout(this);
        offCard.setOrientation(LinearLayout.VERTICAL);
        offCard.setGravity(Gravity.CENTER_HORIZONTAL);
        offCard.setPadding(dp(22), dp(22), dp(22), dp(22));
        offCard.setBackground(roundBg(Color.parseColor("#EE111827"), 18, Color.parseColor("#2AFFFFFF")));

        tvOffTitle = new TextView(this);
        tvOffTitle.setText(tr("💻 Laptop Offline / Sleeping", "💻 笔记本当前未连接 / 休眠"));
        tvOffTitle.setTextColor(Color.WHITE);
        tvOffTitle.setTextSize(17f);
        tvOffTitle.setTypeface(Typeface.DEFAULT_BOLD);
        offCard.addView(tvOffTitle);

        tvOffDesc = new TextView(this);
        tvOffDesc.setText(tr(
                "Desktop Host is online. Send a LAN Wake-on-LAN / S0ix signal now — live screen will appear automatically once awake.",
                "台式机已在线，可立即发送局域网 Wake-on-LAN / S0ix 唤醒信号，笔记本亮屏后将自动显示画面。"));
        tvOffDesc.setTextColor(Color.parseColor("#9CA3AF"));
        tvOffDesc.setTextSize(13f);
        tvOffDesc.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams odLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        odLp.topMargin = dp(8);
        odLp.bottomMargin = dp(16);
        offCard.addView(tvOffDesc, odLp);

        btnWake = makePillButton(tr("⚡ Wake Laptop", "⚡ 一键唤醒笔记本"), Color.parseColor("#2563EB"), Color.WHITE, 18, 12);
        btnWake.setTextSize(14f);
        btnWake.setOnClickListener(v -> {
            sendSimpleJson("wake_laptop", null, null);
            showToast(tr("Wake signal (WoL + S0ix) sent — waiting for laptop...", "已发送唤醒指令（WoL + S0ix），等待笔记本上线..."));
        });
        offCard.addView(btnWake, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        btnBackDesk = makePillButton(tr("Switch Back to Desktop", "切回控制台式机"), Color.parseColor("#1F2937"), Color.WHITE, 16, 10);
        LinearLayout.LayoutParams bdLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bdLp.topMargin = dp(10);
        btnBackDesk.setOnClickListener(v -> switchTarget("desktop"));
        offCard.addView(btnBackDesk, bdLp);

        FrameLayout.LayoutParams ocLp = new FrameLayout.LayoutParams(dp(320), ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER);
        offlineOverlay.addView(offCard, ocLp);
        root.addView(offlineOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 3. Top Floating Toolbar (HorizontalScrollView so it stays sleek in both Portrait & Landscape)
        toolbarScroll = new HorizontalScrollView(this);
        toolbarScroll.setHorizontalScrollBarEnabled(false);
        toolbarScroll.setVisibility(View.GONE);
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(8), dp(5), dp(8), dp(5));
        bar.setBackground(roundBg(Color.parseColor("#DD0F172A"), 16, Color.parseColor("#26FFFFFF")));

        btnDesktop = makePillButton(tr("🖥️ Desktop", "🖥️ 台式机"), Color.parseColor("#2563EB"), Color.WHITE, 10, 6);
        btnDesktop.setOnClickListener(v -> switchTarget("desktop"));
        addToolbarItem(bar, btnDesktop);

        btnLaptop = makePillButton(tr("💻 Laptop", "💻 笔记本"), Color.parseColor("#1E293B"), Color.parseColor("#CBD5E1"), 10, 6);
        btnLaptop.setOnClickListener(this::onLaptopButtonClicked);
        addToolbarItem(bar, btnLaptop);

        btnReverseWarn = makePillButton(tr("⚠ Reverse", "⚠ 反控中"), Color.parseColor("#DC2626"), Color.WHITE, 9, 6);
        btnReverseWarn.setBackground(roundBg(Color.parseColor("#DC2626"), 10, Color.parseColor("#FCA5A5")));
        btnReverseWarn.setVisibility(View.GONE);
        btnReverseWarn.setOnClickListener(v -> confirmRevokeReverseControl());
        addToolbarItem(bar, btnReverseWarn);

        btnMonitor = makePillButton(tr("Mon 1/1", "屏 1/1"), Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnMonitor.setVisibility(View.GONE);
        btnMonitor.setOnClickListener(v -> cycleMonitor());
        addToolbarItem(bar, btnMonitor);

        btnModeDropdown = makePillButton(tr("👆 Touch ▾", "👆 点击 ▾"), Color.parseColor("#1D4ED8"), Color.WHITE, 9, 6);
        btnModeDropdown.setOnClickListener(v -> showModeDropdown(v));
        addToolbarItem(bar, btnModeDropdown);

        btnKb = makePillButton(tr("⌨️ Keys", "⌨️ 键盘"), Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnKb.setOnClickListener(v -> toggleKeyboardBar());
        addToolbarItem(bar, btnKb);

        btnZoom = makePillButton("🔍 1.0x", Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnZoom.setOnClickListener(v -> cycleQuickZoom());
        addToolbarItem(bar, btnZoom);

        btnAudio = makePillButton(tr("🔇 Audio", "🔇 声音"), Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnAudio.setOnClickListener(v -> toggleAudio());
        addToolbarItem(bar, btnAudio);

        btnQuality = makePillButton(tr("HD 1080p", "清晰 1080p"), Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnQuality.setOnClickListener(v -> cycleQuality());
        addToolbarItem(bar, btnQuality);

        btnBlank = makePillButton(tr("🌙 Blank", "🌙 息屏"), Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnBlank.setVisibility(View.GONE);
        btnBlank.setOnClickListener(v -> toggleLaptopBlank());
        addToolbarItem(bar, btnBlank);

        btnRotate = makePillButton(tr("🔄 Landscape", "🔄 横屏"), Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnRotate.setOnClickListener(v -> toggleOrientation());
        addToolbarItem(bar, btnRotate);

        btnLangToolbar = makePillButton(tr("🌐 中文", "🌐 EN"), Color.parseColor("#1E293B"), Color.parseColor("#93C5FD"), 9, 6);
        btnLangToolbar.setOnClickListener(v -> toggleLanguage());
        addToolbarItem(bar, btnLangToolbar);

        tvStats = new TextView(this);
        tvStats.setText("-- ms");
        tvStats.setTextColor(Color.parseColor("#CBD5E1"));
        tvStats.setTextSize(11f);
        tvStats.setPadding(dp(6), 0, dp(6), 0);
        bar.addView(tvStats);

        btnCollapse = makePillButton("▲", Color.parseColor("#1E293B"), Color.WHITE, 9, 6);
        btnCollapse.setOnClickListener(v -> {
            toolbarCollapsed = true;
            syncUiState();
        });
        addToolbarItem(bar, btnCollapse);

        btnDisconnect = makePillButton(tr("Disconnect", "断开"), Color.parseColor("#991B1B"), Color.parseColor("#FECACA"), 9, 6);
        btnDisconnect.setOnClickListener(v -> disconnectAndShowLogin(false));
        addToolbarItem(bar, btnDisconnect);

        toolbarScroll.addView(bar);
        FrameLayout.LayoutParams tbLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        root.addView(toolbarScroll, tbLp);

        // Collapsed Floating Handle
        btnExpandFab = makePillButton(tr("⚙️ Toolbar", "⚙️ 工具栏"), Color.parseColor("#CC0F172A"), Color.WHITE, 12, 7);
        btnExpandFab.setVisibility(View.GONE);
        btnExpandFab.setOnClickListener(v -> {
            toolbarCollapsed = false;
            syncUiState();
        });
        FrameLayout.LayoutParams fabLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP | Gravity.END);
        fabLp.rightMargin = dp(10);
        root.addView(btnExpandFab, fabLp);

        // 4. Translucent Circular Right-Click Button at Bottom-Right (ONLY in Mouse mode!)
        btnMbRight = makePillButton(tr("Right", "右键"), Color.parseColor("#400F172A"), Color.parseColor("#CCFFFFFF"), 0, 0);
        btnMbRight.setTextSize(sIsZh ? 12.5f : 11f);
        btnMbRight.setGravity(Gravity.CENTER);
        btnMbRight.setPadding(0, 0, 0, 0);
        btnMbRight.setMinWidth(0);
        btnMbRight.setMinimumWidth(0);
        btnMbRight.setMinHeight(0);
        btnMbRight.setMinimumHeight(0);
        btnMbRight.setBackground(roundBg(Color.parseColor("#400F172A"), 25, Color.parseColor("#55FFFFFF")));
        btnMbRight.setVisibility(View.GONE);
        btnMbRight.setOnTouchListener((v, ev) -> handleQuickMouseBtn(1, ev, btnMbRight));
        FrameLayout.LayoutParams mbLp = new FrameLayout.LayoutParams(
                dp(50), dp(50), Gravity.BOTTOM | Gravity.END);
        mbLp.rightMargin = dp(4);
        mbLp.bottomMargin = dp(42);
        root.addView(btnMbRight, mbLp);

        // 5. Native Chinese IME + Real-Time Password Keyboard & Windows Shortcut Strip (ultra-compact)
        kbBar = new LinearLayout(this);
        kbBar.setOrientation(LinearLayout.VERTICAL);
        kbBar.setBackgroundColor(Color.parseColor("#F50F172A"));
        kbBar.setPadding(dp(6), dp(4), dp(6), dp(4));
        kbBar.setVisibility(View.GONE);

        LinearLayout kbTop = new LinearLayout(this);
        kbTop.setOrientation(LinearLayout.HORIZONTAL);
        kbTop.setGravity(Gravity.CENTER_VERTICAL);

        btnInstantKb = makePillButton(tr("⌨️ Keys", "⌨️ 键盘"), Color.parseColor("#1E293B"), Color.WHITE, 6, 5);
        btnInstantKb.setTextSize(11f);
        btnInstantKb.setBackground(roundBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#26FFFFFF")));
        btnInstantKb.setOnClickListener(v -> toggleSoftKeyboard());
        addCompactItem(kbTop, btnInstantKb);

        // Compact rounded text-input capsule: [ EditText | minimalist Mic icon | round blue -> Send ]
        LinearLayout inputCapsule = new LinearLayout(this);
        inputCapsule.setOrientation(LinearLayout.HORIZONTAL);
        inputCapsule.setGravity(Gravity.CENTER_VERTICAL);
        inputCapsule.setBackground(roundBg(Color.parseColor("#0B1120"), 16, Color.parseColor("#334155")));

        etKbInput = makeDarkInput(defaultKbHint(), false);
        etKbInput.setBackground(null);
        etKbInput.setTextSize(12.5f);
        etKbInput.setPadding(dp(10), dp(4), dp(2), dp(4));
        etKbInput.setInputType(InputType.TYPE_CLASS_TEXT);
        etKbInput.setImeOptions(EditorInfo.IME_ACTION_SEND);
        // Never pop up the Android soft keyboard when tapping the text box; only left "⌨️ 键盘" opens IME!
        etKbInput.setShowSoftInputOnFocus(false);
        etKbInput.setOnTouchListener((v, ev) -> {
            if (!isImeOpen() && !softKbExplicitlyRequested) {
                etKbInput.setShowSoftInputOnFocus(false);
            }
            return false;
        });
        etKbInput.setOnEditorActionListener((v, actionId, event) -> {
            flushKeyboardText(true);
            return true;
        });
        etKbInput.setOnKeyListener((v, keyCode, event) -> {
            if (event.getAction() == KeyEvent.ACTION_DOWN) {
                if (keyCode == KeyEvent.KEYCODE_DEL && etKbInput.getText().length() == 0) {
                    tapVk(8, false);
                    return true;
                }
                if (keyCode == KeyEvent.KEYCODE_ENTER) {
                    flushKeyboardText(true);
                    return true;
                }
            }
            return false;
        });
        etKbInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                if (s == null || s.length() == 0) {
                    voiceDraftActive = false;
                    return;
                }
                if (!instantKeyMode || suppressTextWatch || voiceDraftActive) return;
                // Wait while Chinese IME is still composing pinyin; send immediately once committed or ASCII!
                int compStart = BaseInputConnection.getComposingSpanStart(s);
                if (compStart >= 0) return;
                String txt = s.toString();
                if (!txt.isEmpty()) {
                    maybeWarnDualControlOnDesktop();
                    sendSimpleJson("text", "v", txt);
                    suppressTextWatch = true;
                    s.clear();
                    suppressTextWatch = false;
                }
            }
        });
        inputCapsule.addView(etKbInput, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        btnVoice = new MicIconView(this);
        btnVoice.setContentDescription(tr("Hold to talk, release to transcribe", "按住说话，松手识别"));
        btnVoice.setOnTouchListener((v, ev) -> handleVoiceHoldTouch(v, ev));
        LinearLayout.LayoutParams micLp = new LinearLayout.LayoutParams(dp(28), dp(28));
        micLp.leftMargin = dp(2);
        micLp.rightMargin = dp(5);
        inputCapsule.addView(btnVoice, micLp);

        // True circular blue ↑ Send button seated inside the right edge of the text input capsule
        Button btnSend = new Button(this);
        btnSend.setAllCaps(false);
        btnSend.setText("↑");
        btnSend.setTextColor(Color.WHITE);
        btnSend.setTextSize(14f);
        btnSend.setTypeface(Typeface.DEFAULT_BOLD);
        btnSend.setGravity(Gravity.CENTER);
        btnSend.setMinWidth(0);
        btnSend.setMinHeight(0);
        btnSend.setMinimumWidth(0);
        btnSend.setMinimumHeight(0);
        btnSend.setPadding(0, 0, 0, dp(1));
        btnSend.setBackground(roundBg(Color.parseColor("#2563EB"), 13, Color.parseColor("#60A5FA")));
        btnSend.setOnClickListener(v -> flushKeyboardText(false));
        btnSend.setOnLongClickListener(v -> {
            hapticTick();
            flushKeyboardText(true);
            return true;
        });
        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(dp(26), dp(26));
        sendLp.rightMargin = dp(3);
        sendLp.topMargin = dp(2);
        sendLp.bottomMargin = dp(2);
        inputCapsule.addView(btnSend, sendLp);

        LinearLayout.LayoutParams capLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        capLp.leftMargin = dp(4);
        capLp.rightMargin = dp(4);
        kbTop.addView(inputCapsule, capLp);

        Button btnDelKb = makePillButton("⌫", Color.parseColor("#1E293B"), Color.WHITE, 8, 5);
        btnDelKb.setTextSize(12.5f);
        btnDelKb.setBackground(roundBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#26FFFFFF")));
        attachSmartBackspace(btnDelKb, "#1E293B");
        LinearLayout.LayoutParams delLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        delLp.leftMargin = dp(2);
        delLp.rightMargin = dp(3);
        kbTop.addView(btnDelKb, delLp);

        Button btnCloseKb = makePillButton("✕", Color.parseColor("#334155"), Color.WHITE, 7, 5);
        btnCloseKb.setTextSize(11f);
        btnCloseKb.setBackground(roundBg(Color.parseColor("#334155"), 8, Color.parseColor("#26FFFFFF")));
        attachHoldToCloseKb(btnCloseKb);
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        closeLp.leftMargin = dp(3);
        closeLp.rightMargin = dp(2);
        kbTop.addView(btnCloseKb, closeLp);
        kbBar.addView(kbTop);

        HorizontalScrollView keysScroll = new HorizontalScrollView(this);
        keysScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout keyRow = new LinearLayout(this);
        keyRow.setOrientation(LinearLayout.HORIZONTAL);
        keyRow.setPadding(0, dp(3), 0, 0);

        btnVoiceEngine = makeCompactKeyButton(voiceEngineChipText(), Color.parseColor("#1E3A8A"), Color.parseColor("#DBEAFE"));
        btnVoiceEngine.setOnClickListener(this::showVoiceModeDropdown);
        addCompactItem(keyRow, btnVoiceEngine);

        btnUnlockWake = makeCompactKeyButton(tr("🔓 Wake Lock", "🔓唤锁屏"), Color.parseColor("#0F766E"), Color.WHITE);
        btnUnlockWake.setOnClickListener(v -> tapVk(32, false)); // Space dismisses Windows lockscreen curtain
        addCompactItem(keyRow, btnUnlockWake);

        Button btnCad = makeCompactKeyButton("Ctrl+Alt+Del", Color.parseColor("#7C2D12"), Color.WHITE);
        btnCad.setOnClickListener(v -> sendSimpleJson("sas", null, null));
        addCompactItem(keyRow, btnCad);

        btnRowBack = makeCompactKeyButton(tr("Bksp", "退格"), Color.parseColor("#1E293B"), Color.WHITE);
        attachSmartBackspace(btnRowBack, "#1E293B");
        addCompactItem(keyRow, btnRowBack);
        btnEnterKey = makeCompactKeyButton(tr("Enter", "回车"), Color.parseColor("#1D4ED8"), Color.WHITE);
        btnEnterKey.setOnClickListener(v -> flushKeyboardText(true));
        addCompactItem(keyRow, btnEnterKey);
        addKeyBtn(keyRow, "Esc", 27, false);
        addKeyBtn(keyRow, "Tab", 9, false);
        addModBtn(keyRow, "Ctrl", 17);
        addModBtn(keyRow, "Alt", 18);
        addModBtn(keyRow, "Shift", 16);
        addModBtn(keyRow, "Win", 91);
        addKeyBtn(keyRow, "↑", 38, true);
        addKeyBtn(keyRow, "↓", 40, true);
        addKeyBtn(keyRow, "←", 37, true);
        addKeyBtn(keyRow, "→", 39, true);
        btnComboCopy = addComboBtn(keyRow, tr("Copy", "复制"), new int[] { 17, 67 });
        btnComboPaste = addComboBtn(keyRow, tr("Paste", "粘贴"), new int[] { 17, 86 });
        btnComboUndo = addComboBtn(keyRow, tr("Undo", "撤销"), new int[] { 17, 90 });
        btnComboAltTab = addComboBtn(keyRow, tr("Alt+Tab", "切窗口"), new int[] { 18, 9 });
        btnComboDesktop = addComboBtn(keyRow, tr("Desktop", "桌面"), new int[] { 91, 68 });
        btnComboTaskMgr = addComboBtn(keyRow, tr("Task Mgr", "任务管理器"), new int[] { 17, 16, 27 });

        keysScroll.addView(keyRow);
        kbBar.addView(keysScroll);
        root.addView(kbBar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM));

        // 6. Login Overlay Screen
        buildLoginOverlay();
    }

    private String defaultLoginStatusText() {
        return tr(
                "End-to-end TLS+WSS race (immune to proxy fake handshakes)",
                "全链路 TLS+WSS 竞速（防 FlClash/代理假握手干扰）");
    }

    private void buildLoginOverlay() {
        loginOverlay = new ScrollView(this);
        loginOverlay.setFillViewport(true);
        loginOverlay.setBackgroundColor(Color.parseColor("#090D16"));

        LinearLayout center = new LinearLayout(this);
        center.setOrientation(LinearLayout.VERTICAL);
        center.setGravity(Gravity.CENTER);
        center.setPadding(dp(20), dp(40), dp(20), dp(32));

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(22), dp(24), dp(22), dp(24));
        card.setBackground(roundBg(Color.parseColor("#111827"), 20, Color.parseColor("#24FFFFFF")));

        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        tvLoginTitle = new TextView(this);
        tvLoginTitle.setText(tr("RustKVM Mobile", "RustKVM 手机远控"));
        tvLoginTitle.setTextColor(Color.WHITE);
        tvLoginTitle.setTextSize(21f);
        tvLoginTitle.setTypeface(Typeface.DEFAULT_BOLD);
        headerRow.addView(tvLoginTitle, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        btnLoginLang = makePillButton(tr("🌐 中文", "🌐 EN"), Color.parseColor("#1E293B"), Color.parseColor("#93C5FD"), 10, 6);
        btnLoginLang.setOnClickListener(v -> toggleLanguage());
        LinearLayout.LayoutParams langLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        langLp.leftMargin = dp(8);
        headerRow.addView(btnLoginLang, langLp);
        card.addView(headerRow);

        tvLoginSub = new TextView(this);
        nativeVerStr = "RustKVM Native";
        try { nativeVerStr = RustCore.nativeVersion(); } catch (Throwable ignored) {}
        tvLoginSub.setText(nativeVerStr + tr(" · HW H.264 · Multi-PC Switch", " · 硬件直解 · 双机切换"));
        tvLoginSub.setTextColor(Color.parseColor("#60A5FA"));
        tvLoginSub.setTextSize(12f);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = dp(4);
        subLp.bottomMargin = dp(10);
        card.addView(tvLoginSub, subLp);

        lblLan = makeFieldLabel(tr("Home LAN Address (Instant on Home Wi-Fi)", "家里局域网地址（在家 Wi-Fi 秒连）"));
        card.addView(lblLan);
        etLan = makeDarkInput("e.g. 192.168.1.100:24812", false);
        card.addView(etLan);

        lblWg = makeFieldLabel(tr("WireGuard / VPN Tunnel Address", "WireGuard / VPN 隧道地址（可选）"));
        card.addView(lblWg);
        etWg = makeDarkInput("Optional: e.g. 10.0.0.1:24812", false);
        card.addView(etWg);

        lblWan = makeFieldLabel(tr("Public IP / DDNS (Router TCP 24812 Forwarded)", "公网直连 IP / DDNS（需路由器转发 TCP 24812）"));
        card.addView(lblWan);
        etWan = makeDarkInput(tr("Optional: e.g. your-host.duckdns.org:24812", "可选：如 your-host.duckdns.org:24812 或公网 IP"), false);
        card.addView(etWan);

        lblSecret = makeFieldLabel(tr("Pairing Secret (Must match Desktop RustKVM)", "配对密钥（与台式机 RustKVM 一致）"));
        card.addView(lblSecret);
        etSecret = makeDarkInput(tr("Enter pairing secret", "输入配对密钥"), true);
        card.addView(etSecret);

        lblRoute = makeFieldLabel(tr("Connection Route", "连接线路模式"));
        card.addView(lblRoute);
        LinearLayout routeRow = new LinearLayout(this);
        routeRow.setOrientation(LinearLayout.HORIZONTAL);
        String[] routeLabels = new String[] {
                tr("Auto", "自动竞速"),
                tr("LAN", "仅局域网"),
                tr("Tunnel", "仅隧道"),
                tr("WAN", "仅公网")
        };
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            Button b = makePillButton(routeLabels[i], Color.parseColor("#1E293B"), Color.parseColor("#CBD5E1"), 6, 7);
            b.setTextSize(11.5f);
            b.setOnClickListener(v -> {
                routeMode = idx;
                updateRouteModeButtons();
            });
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) rlp.leftMargin = dp(6);
            routeRow.addView(b, rlp);
            routeBtns[i] = b;
        }
        card.addView(routeRow);
        updateRouteModeButtons();

        LinearLayout chkRow = new LinearLayout(this);
        chkRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams crLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        crLp.topMargin = dp(12);
        crLp.bottomMargin = dp(14);
        cbSave = new CheckBox(this);
        cbSave.setText(tr("Save Secret", "记住密钥"));
        cbSave.setTextColor(Color.parseColor("#CBD5E1"));
        cbSave.setChecked(false);
        cbAuto = new CheckBox(this);
        cbAuto.setText(tr("Auto Connect", "打开自动连接"));
        cbAuto.setTextColor(Color.parseColor("#CBD5E1"));
        cbAuto.setChecked(false);
        LinearLayout.LayoutParams c2Lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        c2Lp.leftMargin = dp(16);
        chkRow.addView(cbSave);
        chkRow.addView(cbAuto, c2Lp);
        card.addView(chkRow, crLp);

        btnConnect = makePillButton(tr("Connect to Desktop / Laptop", "连接我的台式机 / 笔记本"), Color.parseColor("#2563EB"), Color.WHITE, 16, 13);
        btnConnect.setTextSize(15f);
        btnConnect.setOnClickListener(v -> startConnect());
        card.addView(btnConnect, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout shareRow = new LinearLayout(this);
        shareRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams srLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        srLp.topMargin = dp(8);

        btnSharePhone = makePillButton(tr("📲 Share Phone to PC", "📲 允许电脑控制本手机"), Color.parseColor("#0F766E"), Color.WHITE, 12, 10);
        btnSharePhone.setTextSize(13f);
        btnSharePhone.setOnClickListener(v -> togglePhoneHostSharing());
        shareRow.addView(btnSharePhone, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        btnOpenA11y = makePillButton(tr("♿ Input", "♿ 无障碍"), Color.parseColor("#1E293B"), Color.parseColor("#CBD5E1"), 10, 10);
        btnOpenA11y.setTextSize(12f);
        btnOpenA11y.setOnClickListener(v -> openAccessibilitySettings());
        LinearLayout.LayoutParams a11yLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        a11yLp.leftMargin = dp(6);
        shareRow.addView(btnOpenA11y, a11yLp);
        card.addView(shareRow, srLp);

        PhoneHostService.setStatusListener((active, statusText) -> ui.post(() -> {
            updatePhoneHostButtonUi();
            if (statusText != null && !statusText.isEmpty() && tvLoginStatus != null) {
                loginStatusIsDefault = false;
                tvLoginStatus.setTextColor(active ? Color.parseColor("#86EFAC") : Color.parseColor("#FCA5A5"));
                tvLoginStatus.setText(statusText);
            }
        }));
        updatePhoneHostButtonUi();

        tvLoginStatus = new TextView(this);
        loginStatusIsDefault = true;
        tvLoginStatus.setText(defaultLoginStatusText());
        tvLoginStatus.setTextColor(Color.parseColor("#94A3B8"));
        tvLoginStatus.setTextSize(12f);
        tvLoginStatus.setLineSpacing(dp(2), 1.15f);
        tvLoginStatus.setGravity(Gravity.START);
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stLp.topMargin = dp(12);
        card.addView(tvLoginStatus, stLp);

        center.addView(card, new LinearLayout.LayoutParams(
                Math.min(dp(400), ViewGroup.LayoutParams.MATCH_PARENT), ViewGroup.LayoutParams.WRAP_CONTENT));
        loginOverlay.addView(center);
        root.addView(loginOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void toggleLanguage() {
        sIsZh = !sIsZh;
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString("lang", sIsZh ? "zh" : "en")
                .apply();
        if (modePopup != null && modePopup.isShowing()) {
            modePopup.dismiss();
        }
        if (devicePopup != null && devicePopup.isShowing()) {
            devicePopup.dismiss();
        }
        applyLanguageToUi();
        if (client != null && client.isAuthed()) {
            sendSimpleJson("lang", "v", sIsZh ? "zh" : "en");
        }
    }

    private void applyLanguageToUi() {
        String langBtnTxt = tr("🌐 中文", "🌐 EN");
        if (tvLoginTitle != null) tvLoginTitle.setText(tr("RustKVM Mobile", "RustKVM 手机远控"));
        if (btnLoginLang != null) btnLoginLang.setText(langBtnTxt);
        if (tvLoginSub != null) tvLoginSub.setText(nativeVerStr + tr(" · HW H.264 · Multi-PC Switch", " · 硬件直解 · 双机切换"));
        if (lblLan != null) lblLan.setText(tr("Home LAN Address (Instant on Home Wi-Fi)", "家里局域网地址（在家 Wi-Fi 秒连）"));
        if (lblWg != null) lblWg.setText(tr("WireGuard / VPN Tunnel Address", "WireGuard / VPN 隧道地址（可选）"));
        if (lblWan != null) lblWan.setText(tr("Public IP / DDNS (Router TCP 24812 Forwarded)", "公网直连 IP / DDNS（需路由器转发 TCP 24812）"));
        if (etWan != null) etWan.setHint(tr("Optional: e.g. your-host.duckdns.org:24812", "可选：如 your-host.duckdns.org:24812 或公网 IP"));
        if (lblSecret != null) lblSecret.setText(tr("Pairing Secret (Must match Desktop RustKVM)", "配对密钥（与台式机 RustKVM 一致）"));
        if (etSecret != null) etSecret.setHint(tr("Enter pairing secret", "输入配对密钥"));
        if (lblRoute != null) lblRoute.setText(tr("Connection Route", "连接线路模式"));
        if (routeBtns[0] != null) routeBtns[0].setText(tr("Auto", "自动竞速"));
        if (routeBtns[1] != null) routeBtns[1].setText(tr("LAN", "仅局域网"));
        if (routeBtns[2] != null) routeBtns[2].setText(tr("Tunnel", "仅隧道"));
        if (routeBtns[3] != null) routeBtns[3].setText(tr("WAN", "仅公网"));
        if (cbSave != null) cbSave.setText(tr("Save Secret", "记住密钥"));
        if (cbAuto != null) cbAuto.setText(tr("Auto Connect", "打开自动连接"));
        if (btnConnect != null) btnConnect.setText(tr("Connect to Desktop / Laptop", "连接我的台式机 / 笔记本"));
        updatePhoneHostButtonUi();
        if (tvLoginStatus != null && loginStatusIsDefault) {
            tvLoginStatus.setText(defaultLoginStatusText());
        }

        if (tvOffTitle != null) tvOffTitle.setText(tr("💻 Laptop Offline / Sleeping", "💻 笔记本当前未连接 / 休眠"));
        if (tvOffDesc != null) {
            tvOffDesc.setText(tr(
                    "Desktop Host is online. Send a LAN Wake-on-LAN / S0ix signal now — live screen will appear automatically once awake.",
                    "台式机已在线，可立即发送局域网 Wake-on-LAN / S0ix 唤醒信号，笔记本亮屏后将自动显示画面。"));
        }
        if (btnWake != null) btnWake.setText(tr("⚡ Wake Laptop", "⚡ 一键唤醒笔记本"));
        if (btnBackDesk != null) btnBackDesk.setText(tr("Switch Back to Desktop", "切回控制台式机"));

        if (btnDesktop != null) btnDesktop.setText(tr("🖥️ Desktop", "🖥️ 台式机"));
        if (btnKb != null) btnKb.setText(tr("⌨️ Keys", "⌨️ 键盘"));
        if (btnRotate != null) btnRotate.setText(landscapeLocked ? tr("🔄 Auto", "🔄 自动") : tr("🔄 Landscape", "🔄 横屏"));
        if (btnLangToolbar != null) btnLangToolbar.setText(langBtnTxt);
        if (btnDisconnect != null) btnDisconnect.setText(tr("Disconnect", "断开"));
        if (btnExpandFab != null) {
            btnExpandFab.setText(lastRttStatMs > 0 ? ("⚙️ " + lastRttStatMs + "ms") : tr("⚙️ Toolbar", "⚙️ 工具栏"));
        }
        if (btnMbRight != null) {
            btnMbRight.setText(tr("Right", "右键"));
            btnMbRight.setTextSize(sIsZh ? 12.5f : 11f);
        }

        if (btnInstantKb != null) btnInstantKb.setText(tr("⌨️ Keys", "⌨️ 键盘"));
        if (btnVoice != null) btnVoice.setContentDescription(tr("Hold to talk, release to transcribe", "按住说话，松手识别"));
        updateVoiceButtonUi();
        if (btnUnlockWake != null) btnUnlockWake.setText(tr("🔓 Wake Lock", "🔓唤锁屏"));
        if (btnRowBack != null) btnRowBack.setText(tr("Bksp", "退格"));
        if (btnEnterKey != null) btnEnterKey.setText(tr("Enter", "回车"));
        if (btnComboCopy != null) btnComboCopy.setText(tr("Copy", "复制"));
        if (btnComboPaste != null) btnComboPaste.setText(tr("Paste", "粘贴"));
        if (btnComboUndo != null) btnComboUndo.setText(tr("Undo", "撤销"));
        if (btnComboAltTab != null) btnComboAltTab.setText(tr("Alt+Tab", "切窗口"));
        if (btnComboDesktop != null) btnComboDesktop.setText(tr("Desktop", "桌面"));
        if (btnComboTaskMgr != null) btnComboTaskMgr.setText(tr("Task Mgr", "任务管理器"));

        if (client != null && client.isAuthed()) {
            syncUiState();
        } else {
            if (btnLaptop != null) btnLaptop.setText(tr("💻 Laptop", "💻 笔记本"));
            if (btnMonitor != null) btnMonitor.setText(tr("Mon ", "屏 ") + (activeMonitor + 1) + "/" + Math.max(1, monitors.size()));
            if (btnAudio != null) btnAudio.setText(audioOn ? tr("🔊 Audio On", "🔊 声音开") : tr("🔇 Audio", "🔇 声音"));
            if (btnQuality != null) {
                btnQuality.setText(qualityIdx == 0
                        ? tr("Smooth 720p", "流畅 720p")
                        : (qualityIdx == 2 ? tr("QHD 1440p", "超清 1440p") : tr("HD 1080p", "清晰 1080p")));
            }
            if (btnBlank != null) btnBlank.setText(laptopBlanked ? tr("☀️ Unblank", "☀️ 亮屏") : tr("🌙 Blank", "🌙 息屏"));
            if (btnModeDropdown != null) {
                btnModeDropdown.setText(controlMode == MODE_MOUSE
                        ? tr("🖱️ Mouse ▾", "🖱️ 鼠标 ▾")
                        : (controlMode == MODE_PAN ? tr("✋ Pan ▾", "✋ 拖画面 ▾") : tr("👆 Touch ▾", "👆 点击 ▾")));
            }
        }
    }

    private void addToolbarItem(LinearLayout parent, View child) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = dp(3);
        lp.rightMargin = dp(3);
        parent.addView(child, lp);
    }

    private void addCompactItem(LinearLayout parent, View child) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = dp(2);
        lp.rightMargin = dp(2);
        parent.addView(child, lp);
    }

    private Button makeCompactKeyButton(String text, int bg, int textColor) {
        Button b = makePillButton(text, bg, textColor, 8, 4);
        b.setTextSize(10.5f);
        b.setBackground(roundBg(bg, 7, Color.parseColor("#26FFFFFF")));
        return b;
    }

    private void addKeyBtn(LinearLayout row, String label, int vk, boolean ext) {
        Button b = makeCompactKeyButton(label, Color.parseColor("#1E293B"), Color.WHITE);
        b.setOnClickListener(v -> tapVk(vk, ext));
        addCompactItem(row, b);
    }

    private void addModBtn(LinearLayout row, String label, int vk) {
        Button b = makeCompactKeyButton(label, Color.parseColor("#1E293B"), Color.WHITE);
        b.setOnClickListener(v -> {
            if (heldMods.contains(vk)) {
                heldMods.remove(vk);
                b.setBackground(roundBg(Color.parseColor("#1E293B"), 7, Color.parseColor("#26FFFFFF")));
                if (client != null) client.sendBinary(RustCore.nativePackKey(vk, false, false));
            } else {
                heldMods.add(vk);
                b.setBackground(roundBg(Color.parseColor("#2563EB"), 7, Color.parseColor("#93C5FD")));
                if (client != null) client.sendBinary(RustCore.nativePackKey(vk, true, false));
            }
        });
        addCompactItem(row, b);
    }

    private Button addComboBtn(LinearLayout row, String label, int[] keys) {
        Button b = makeCompactKeyButton(label, Color.parseColor("#1E293B"), Color.WHITE);
        b.setOnClickListener(v -> {
            if (client == null || !client.isAuthed()) return;
            maybeWarnDualControlOnDesktop();
            try {
                JSONObject o = new JSONObject();
                o.put("t", "combo");
                JSONArray arr = new JSONArray();
                for (int k : keys) arr.put(k);
                o.put("keys", arr);
                client.sendJsonObj(o);
            } catch (Throwable ignored) {}
        });
        addCompactItem(row, b);
        return b;
    }

    private void tapVk(int vk, boolean ext) {
        if (client == null || !client.isAuthed()) return;
        maybeWarnDualControlOnDesktop();
        client.sendBinary(RustCore.nativePackKey(vk, true, ext));
        ui.postDelayed(() -> {
            if (client != null && client.isAuthed()) {
                client.sendBinary(RustCore.nativePackKey(vk, false, ext));
            }
        }, 30);
    }

    private float[] normToScreen(float nx, float ny) {
        float w = surfaceView.getWidth() * zoom;
        float h = surfaceView.getHeight() * zoom;
        float cx = stageWrap.getWidth() / 2f + panX;
        float cy = stageWrap.getHeight() / 2f + panY;
        return new float[] { (cx - w / 2f) + nx * w, (cy - h / 2f) + ny * h };
    }

    private void syncCursorAbsToServer() {
        if (client == null || !client.isAuthed()) return;
        int ix = Math.max(0, Math.min(65535, Math.round(cursorNx * 65535f)));
        int iy = Math.max(0, Math.min(65535, Math.round(cursorNy * 65535f)));
        client.sendBinary(RustCore.nativePackMouseAbs(ix, iy));
    }

    private void updateCursorOverlay() {
        if (cursorOverlay == null || surfaceView == null) return;
        boolean show = (client != null && client.isAuthed())
                && (controlMode == MODE_MOUSE || (controlMode == MODE_CLICK && serverCursorVisible));
        if (!show) {
            cursorOverlay.setCursorState(false, 0f, 0f, 0, false);
            return;
        }
        float[] pt = normToScreen(cursorNx, cursorNy);
        cursorOverlay.setCursorState(true, pt[0], pt[1], cursorShape, gHoldingDrag);
    }

    private boolean handleQuickMouseBtn(int btn, MotionEvent ev, Button view) {
        if (client == null || !client.isAuthed()) return false;
        int act = ev.getActionMasked();
        if (act == MotionEvent.ACTION_DOWN) {
            hapticTick();
            syncCursorAbsToServer();
            view.setBackground(roundBg(Color.parseColor("#80D97706"), 25, Color.parseColor("#99FFFFFF")));
            view.setTextColor(Color.WHITE);
            client.sendBinary(RustCore.nativePackMouseBtn(btn, true));
            return true;
        } else if (act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
            view.setBackground(roundBg(Color.parseColor("#400F172A"), 25, Color.parseColor("#55FFFFFF")));
            view.setTextColor(Color.parseColor("#CCFFFFFF"));
            client.sendBinary(RustCore.nativePackMouseBtn(btn, false));
            return true;
        }
        return false;
    }

    private void showModeDropdown(View anchor) {
        if (modePopup != null && modePopup.isShowing()) {
            modePopup.dismiss();
            return;
        }
        LinearLayout menu = new LinearLayout(this);
        menu.setOrientation(LinearLayout.VERTICAL);
        menu.setPadding(dp(6), dp(6), dp(6), dp(6));
        menu.setBackground(roundBg(Color.parseColor("#F50F172A"), 14, Color.parseColor("#3B82F6")));

        menu.addView(makeModeMenuItem(
                tr("👆 Touch Mode", "👆 点击模式"),
                tr("Tap anywhere · Hold for right-click · Drag to pan", "点哪按哪 · 长按右键 · 滑动/双指自由拖画面"),
                controlMode == MODE_CLICK, () -> setControlMode(MODE_CLICK)));
        menu.addView(makeModeMenuItem(
                tr("🖱️ Mouse Mode", "🖱️ 鼠标模式"),
                tr("Precision pointer · Slide to move · Hold to drag", "小巧指针 · 滑动移动 · 按住拖拽 · 双指自由拖画面"),
                controlMode == MODE_MOUSE, () -> setControlMode(MODE_MOUSE)));
        menu.addView(makeModeMenuItem(
                tr("✋ Pan Mode", "✋ 拖画面模式"),
                tr("1-finger free pan · Double-tap to zoom", "原比例也可单指自由拖画面 · 双击缩放"),
                controlMode == MODE_PAN, () -> setControlMode(MODE_PAN)));

        boolean movedOrZoomed = zoom > 1.05f || Math.abs(panX) > dp(12) || Math.abs(panY) > dp(12);
        if (movedOrZoomed) {
            View div = new View(this);
            div.setBackgroundColor(Color.parseColor("#334155"));
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
            dlp.topMargin = dp(4);
            dlp.bottomMargin = dp(4);
            menu.addView(div, dlp);
            menu.addView(makeModeMenuItem(
                    tr("🎯 Reset 1:1 View", "🎯 1:1 居中还原"),
                    tr("Restore 100% scale and center screen", "恢复原始缩放比例并居中画面"),
                    false, this::resetViewTransform));
        }

        modePopup = new PopupWindow(menu, dp(232), ViewGroup.LayoutParams.WRAP_CONTENT, true);
        modePopup.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        modePopup.setOutsideTouchable(true);
        modePopup.setElevation(dp(10));
        modePopup.showAsDropDown(anchor, 0, dp(6));
    }

    private View makeModeMenuItem(String title, String subtitle, boolean selected, Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(dp(11), dp(8), dp(11), dp(8));
        row.setBackground(roundBg(
                selected ? Color.parseColor("#2563EB") : Color.TRANSPARENT,
                9,
                selected ? Color.parseColor("#60A5FA") : 0));

        TextView t = new TextView(this);
        t.setText((selected ? "✓ " : "") + title);
        t.setTextColor(Color.WHITE);
        t.setTextSize(13f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        row.addView(t);

        TextView s = new TextView(this);
        s.setText(subtitle);
        s.setTextColor(selected ? Color.parseColor("#DBEAFE") : Color.parseColor("#94A3B8"));
        s.setTextSize(10.5f);
        row.addView(s);

        row.setOnClickListener(v -> {
            if (modePopup != null) modePopup.dismiss();
            action.run();
        });
        return row;
    }

    private void onLaptopButtonClicked(View anchor) {
        if (remoteDevices.isEmpty()) {
            switchTarget("laptop");
            return;
        }
        if (remoteDevices.size() == 1 && !canWakeLan) {
            switchToDevice(remoteDevices.get(0).id);
            return;
        }
        showDeviceDropdown(anchor);
    }

    private void showDeviceDropdown(View anchor) {
        if (devicePopup != null && devicePopup.isShowing()) {
            devicePopup.dismiss();
            return;
        }
        LinearLayout menu = new LinearLayout(this);
        menu.setOrientation(LinearLayout.VERTICAL);
        menu.setPadding(dp(6), dp(6), dp(6), dp(6));

        for (RustKvmClient.DeviceInfo dev : remoteDevices) {
            boolean selected = !"desktop".equals(currentTarget) && dev.id.equals(activeDeviceId);
            StringBuilder title = new StringBuilder();
            title.append(dev.wan ? "🌐 " : "💻 ").append(dev.displayName());
            if (dev.hotkeySlot >= 1 && dev.hotkeySlot <= 9) {
                title.append(" [^").append(dev.hotkeySlot).append("]");
            }
            if (dev.reverseControlling) {
                title.append(tr(" · ⚠ Reverse", " · ⚠ 反控中"));
            }
            StringBuilder sub = new StringBuilder();
            sub.append(dev.wan
                    ? tr("WAN Tunnel", "公网隧道")
                    : tr("LAN Direct", "局域网直连"));
            if (dev.rttMs >= 0) {
                sub.append(" · ").append(dev.rttMs).append("ms");
            }
            if ("sleeping".equals(dev.powerState)) {
                sub.append(tr(" · Sleeping", " · 休眠中"));
            } else if ("display_off".equals(dev.powerState)) {
                sub.append(tr(" · Screen Off", " · 息屏"));
            }
            if (dev.blanked) {
                sub.append(tr(" · Blanked", " · 隐私息屏"));
            }
            final String devId = dev.id;
            final boolean isRev = dev.reverseControlling;
            menu.addView(makeDeviceMenuItem(title.toString(), sub.toString(), selected, () -> {
                if (isRev) {
                    showToast(tr(
                            "This laptop is reverse-controlling Desktop — consider revoking control first",
                            "该笔记本正在反向控制台式机，建议先收回控制权"));
                }
                switchToDevice(devId);
            }));
        }

        if (canWakeLan) {
            View div = new View(this);
            div.setBackgroundColor(Color.parseColor("#334155"));
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
            dlp.topMargin = dp(4);
            dlp.bottomMargin = dp(4);
            menu.addView(div, dlp);
            menu.addView(makeDeviceMenuItem(
                    tr("⚡ Wake Home Laptop (WoL)", "⚡ 唤醒家里笔记本 (WoL)"),
                    tr("Send LAN magic packet + S0ix without dropping WAN device", "发送局域网魔术包 + S0ix 唤醒，不影响当前公网设备"),
                    false,
                    () -> sendSimpleJson("wake_lan", null, null)));
        }

        ScrollView scroll = new ScrollView(this);
        scroll.setBackground(roundBg(Color.parseColor("#F50F172A"), 14, Color.parseColor("#3B82F6")));
        scroll.addView(menu);

        devicePopup = new PopupWindow(scroll, dp(252), ViewGroup.LayoutParams.WRAP_CONTENT, true);
        devicePopup.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        devicePopup.setOutsideTouchable(true);
        devicePopup.setElevation(dp(10));
        devicePopup.showAsDropDown(anchor, 0, dp(6));
    }

    private View makeDeviceMenuItem(String title, String subtitle, boolean selected, Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(dp(11), dp(8), dp(11), dp(8));
        row.setBackground(roundBg(
                selected ? Color.parseColor("#2563EB") : Color.TRANSPARENT,
                9,
                selected ? Color.parseColor("#60A5FA") : 0));

        TextView t = new TextView(this);
        t.setText((selected ? "✓ " : "") + title);
        t.setTextColor(Color.WHITE);
        t.setTextSize(13f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        row.addView(t);

        TextView s = new TextView(this);
        s.setText(subtitle);
        s.setTextColor(selected ? Color.parseColor("#DBEAFE") : Color.parseColor("#94A3B8"));
        s.setTextSize(10.5f);
        row.addView(s);

        row.setOnClickListener(v -> {
            if (devicePopup != null) devicePopup.dismiss();
            action.run();
        });
        return row;
    }

    private static String shortDeviceName(String name) {
        if (name == null || name.isEmpty()) return tr("Laptop", "笔记本");
        return name.length() <= 8 ? name : (name.substring(0, 8) + "…");
    }

    private void applySafeMargins() {
        FrameLayout.LayoutParams tbLp = (FrameLayout.LayoutParams) toolbarScroll.getLayoutParams();
        tbLp.topMargin = Math.max(dp(8), safeTopPx + dp(4));
        toolbarScroll.setLayoutParams(tbLp);

        FrameLayout.LayoutParams fabLp = (FrameLayout.LayoutParams) btnExpandFab.getLayoutParams();
        fabLp.topMargin = Math.max(dp(8), safeTopPx + dp(4));
        btnExpandFab.setLayoutParams(fabLp);

        FrameLayout.LayoutParams mbLp = (FrameLayout.LayoutParams) btnMbRight.getLayoutParams();
        mbLp.bottomMargin = Math.max(dp(42), safeBottomPx + dp(34));
        mbLp.rightMargin = Math.max(dp(4), safeRightPx + dp(2));
        btnMbRight.setLayoutParams(mbLp);

        FrameLayout.LayoutParams kbLp = (FrameLayout.LayoutParams) kbBar.getLayoutParams();
        kbLp.bottomMargin = safeImeBottomPx;
        kbBar.setLayoutParams(kbLp);
        kbBar.setPadding(dp(6), dp(4), dp(6), dp(4));
        boolean imeOpen = isImeOpen();
        if (imeWasOpen && !imeOpen) {
            softKbExplicitlyRequested = false;
            if (etKbInput != null) {
                etKbInput.setShowSoftInputOnFocus(false);
            }
        }
        imeWasOpen = imeOpen;
        if (btnInstantKb != null) {
            btnInstantKb.setBackground(roundBg(
                    imeOpen ? Color.parseColor("#2563EB") : Color.parseColor("#1E293B"),
                    8,
                    imeOpen ? Color.parseColor("#60A5FA") : Color.parseColor("#26FFFFFF")));
        }

        if (loginOverlay != null) {
            loginOverlay.setPadding(0, safeTopPx, 0, safeImeBottomPx);
        }
    }

    private void updateRouteModeButtons() {
        for (int i = 0; i < routeBtns.length; i++) {
            if (routeBtns[i] == null) continue;
            if (i == routeMode) {
                routeBtns[i].setBackground(roundBg(Color.parseColor("#2563EB"), 10, Color.parseColor("#93C5FD")));
                routeBtns[i].setTextColor(Color.WHITE);
            } else {
                routeBtns[i].setBackground(roundBg(Color.parseColor("#1E293B"), 10, Color.parseColor("#334155")));
                routeBtns[i].setTextColor(Color.parseColor("#CBD5E1"));
            }
        }
    }

    private List<String> collectSelectedEndpoints(String lan, String wg, String wan) {
        List<String> eps = new ArrayList<>();
        if (routeMode == 1) {
            if (!lan.isEmpty()) eps.add(lan);
        } else if (routeMode == 2) {
            if (!wg.isEmpty()) eps.add(wg);
        } else if (routeMode == 3) {
            if (!wan.isEmpty()) eps.add(wan);
        } else {
            if (!lan.isEmpty()) eps.add(lan);
            if (!wg.isEmpty()) eps.add(wg);
            if (!wan.isEmpty()) eps.add(wan);
        }
        return eps;
    }

    private void loadPrefsAndMaybeAutoConnect() {
        SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
        int prefsVer = sp.getInt("prefs_ver", 1);
        String savedLan = sp.getString("lan", DEFAULT_LAN);
        String savedWg = sp.getString("wg", DEFAULT_WG);
        String savedWan = sp.getString("wan", DEFAULT_WAN);
        if (savedLan == null) savedLan = DEFAULT_LAN;
        if (savedWg == null) savedWg = DEFAULT_WG;
        if (savedWan == null) savedWan = DEFAULT_WAN;
        etLan.setText(savedLan);
        etWg.setText(savedWg);
        etWan.setText(savedWan);
        routeMode = sp.getInt("route_mode", 0);
        if (routeMode < 0 || routeMode > 3) routeMode = 0;
        controlMode = sp.getInt("control_mode", MODE_CLICK);
        if (controlMode < 0 || controlMode > 2) controlMode = MODE_CLICK;
        voiceMode = sp.getInt("voice_mode", VOICE_MODE_PHONE);
        if (voiceMode < 0 || voiceMode > 2) voiceMode = VOICE_MODE_PHONE;
        updateVoiceButtonUi();
        updateRouteModeButtons();
        String savedSecret = sp.getString("secret", "");
        boolean saveSecretPref = sp.getBoolean("save_secret", !savedSecret.isEmpty());
        cbSave.setChecked(saveSecretPref);
        boolean auto = sp.getBoolean("auto", false);
        cbAuto.setChecked(auto);
        boolean legacyUpgrade = prefsVer < 2 && (!savedLan.isEmpty() || !savedWg.isEmpty() || !savedWan.isEmpty());
        if (legacyUpgrade) {
            // Pause auto-connect once when upgrading from legacy pre-v2 prefs so the user can review endpoints.
            sp.edit().putInt("prefs_ver", 2).apply();
        }
        if (!savedSecret.isEmpty()) {
            etSecret.setText(savedSecret);
            List<String> validEps = collectSelectedEndpoints(savedLan.trim(), savedWg.trim(), savedWan.trim());
            if (auto && !legacyUpgrade && !validEps.isEmpty()) {
                ui.postDelayed(this::startConnect, 250);
            }
        }
    }

    private void startConnect() {
        String lan = etLan.getText().toString().trim();
        String wg = etWg.getText().toString().trim();
        String wan = etWan.getText().toString().trim();
        String secret = etSecret.getText().toString().trim();
        if (secret.isEmpty()) {
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#FCA5A5"));
            tvLoginStatus.setText(tr(
                    "Please enter the pairing secret (must match Desktop RustKVM)",
                    "请输入配对密钥（与台式机 RustKVM 一致）"));
            return;
        }
        List<String> eps = collectSelectedEndpoints(lan, wg, wan);
        if (eps.isEmpty()) {
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#FCA5A5"));
            tvLoginStatus.setText(routeMode == 3
                    ? tr("Please enter a Public IP / DDNS address (and forward TCP 24812 on router)",
                         "请先在「公网直连 IP / DDNS」填写地址（并确认路由器已转发 TCP 24812）")
                    : tr("Please enter at least one server address", "请至少填写一个服务器地址"));
            return;
        }

        SharedPreferences.Editor ed = getSharedPreferences(PREFS, MODE_PRIVATE).edit();
        ed.putInt("prefs_ver", 2);
        ed.putString("lan", lan);
        ed.putString("wg", wg);
        ed.putString("wan", wan);
        ed.putInt("route_mode", routeMode);
        ed.putBoolean("save_secret", cbSave.isChecked());
        ed.putBoolean("auto", cbAuto.isChecked());
        if (cbSave.isChecked()) ed.putString("secret", secret);
        else ed.remove("secret");
        ed.apply();

        hideSoftKeyboard();
        btnConnect.setEnabled(false);
        loginStatusIsDefault = false;
        tvLoginStatus.setTextColor(Color.parseColor("#93C5FD"));
        tvLoginStatus.setText(tr("Connecting...", "正在连接..."));

        if (client != null) client.close();
        media.resetVideo();
        client = new RustKvmClient(media, this);
        client.connect(eps, secret, qualities[qualityIdx]);
    }

    private void disconnectAndShowLogin(boolean showReason) {
        if (!showReason) {
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean("auto", false).apply();
            cbAuto.setChecked(false);
            loginStatusIsDefault = true;
            tvLoginStatus.setTextColor(Color.parseColor("#94A3B8"));
            tvLoginStatus.setText(defaultLoginStatusText());
        }
        if (client != null) {
            client.close();
            client = null;
        }
        if (modePopup != null && modePopup.isShowing()) {
            modePopup.dismiss();
        }
        if (devicePopup != null && devicePopup.isShowing()) {
            devicePopup.dismiss();
        }
        activeDeviceId = "";
        canWakeLan = false;
        pendingDeviceVideoReset = false;
        remoteDevices = new ArrayList<>();
        reverseControl = RustKvmClient.ReverseControlInfo.INACTIVE;
        dualControlWarnedLease = "";
        serverCursorVisible = false;
        audioOn = false;
        media.setAudioEnabled(false);
        media.resetVideo();
        resetViewTransform();
        closeKeyboardBar();
        applyImmersive(false);
        loginOverlay.setVisibility(View.VISIBLE);
        toolbarScroll.setVisibility(View.GONE);
        btnExpandFab.setVisibility(View.GONE);
        btnMbRight.setVisibility(View.GONE);
        offlineOverlay.setVisibility(View.GONE);
        updateCursorOverlay();
        btnConnect.setEnabled(true);
    }

    private void resetViewTransform() {
        zoom = 1.0f;
        panX = 0f;
        panY = 0f;
        applyTransform();
    }

    private void cycleQuickZoom() {
        if (zoom < 1.35f) {
            zoom = 1.8f;
        } else if (zoom < 2.35f) {
            zoom = 2.8f;
        } else {
            zoom = 1.0f;
            panX = 0f;
            panY = 0f;
        }
        applyTransform();
    }

    private void hapticTick() {
        // Vibration disabled per user preference
    }

    private void applyImmersive(boolean on) {
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController ctrl = getWindow().getInsetsController();
            if (ctrl != null) {
                if (on) {
                    ctrl.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                    ctrl.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
                } else {
                    ctrl.show(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                }
            }
        }
    }

    // ---- Control Commands ----

    private void sendSimpleJson(String type, String key, Object val) {
        if (client == null || !client.isAuthed()) return;
        try {
            JSONObject o = new JSONObject();
            o.put("t", type);
            if (key != null) o.put(key, val);
            client.sendJsonObj(o);
        } catch (Throwable ignored) {}
    }

    private void switchTarget(String next) {
        if (next.equals(currentTarget)) return;
        currentTarget = next;
        resetViewTransform();
        media.resetVideo();
        if (client != null) client.setExpectedTarget(next);
        sendSimpleJson("target", "v", next);
        syncUiState();
    }

    private void switchToDevice(String deviceId) {
        boolean targetChanged = !"laptop".equals(currentTarget);
        boolean devChanged = deviceId != null && !deviceId.isEmpty() && !deviceId.equals(activeDeviceId);
        if (!targetChanged && !devChanged) return;
        currentTarget = "laptop";
        if (deviceId != null && !deviceId.isEmpty()) {
            activeDeviceId = deviceId;
        }
        if (devChanged) {
            pendingDeviceVideoReset = true;
        }
        resetViewTransform();
        media.resetVideo();
        if (client != null) client.setExpectedTarget("laptop");
        if (client != null && client.isAuthed()) {
            try {
                JSONObject o = new JSONObject();
                o.put("t", "target");
                o.put("v", "laptop");
                if (deviceId != null && !deviceId.isEmpty()) {
                    o.put("device", deviceId);
                }
                client.sendJsonObj(o);
            } catch (Throwable ignored) {}
        }
        syncUiState();
    }

    private void cycleMonitor() {
        if (monitors.size() <= 1) return;
        activeMonitor = (activeMonitor + 1) % monitors.size();
        resetViewTransform();
        media.resetVideo();
        sendSimpleJson("monitor", "i", activeMonitor);
        syncUiState();
    }

    private void setControlMode(int nextMode) {
        controlMode = nextMode;
        if (gHoldingDrag) {
            gHoldingDrag = false;
            if (client != null) client.sendBinary(RustCore.nativePackMouseBtn(0, false));
        }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putInt("control_mode", controlMode).apply();
        if (controlMode == MODE_MOUSE) {
            syncCursorAbsToServer();
        }
        syncUiState();
        updateCursorOverlay();
        if (controlMode == MODE_CLICK) {
            showToast(tr("Touch mode: Tap anywhere · Hold for right-click · Drag to pan", "点击模式：点哪按哪 · 长按右键 · 单/双指自由拖画面"));
        } else if (controlMode == MODE_MOUSE) {
            showToast(tr("Mouse mode: Slide to move · Hold to drag · 2-finger pan/zoom", "鼠标模式：滑动移动 · 按住拖拽 · 双指自由拖画面/缩放"));
        } else {
            showToast(tr("Pan mode: Drag screen freely · Double-tap to zoom", "拖画面模式：原比例也可自由拖动画面 · 双击缩放"));
        }
    }

    private void toggleAudio() {
        audioOn = !audioOn;
        media.setAudioEnabled(audioOn);
        sendSimpleJson("audio", "v", audioOn);
        syncUiState();
    }

    private void cycleQuality() {
        qualityIdx = (qualityIdx + 1) % qualities.length;
        media.resetVideo();
        sendSimpleJson("quality", "v", qualities[qualityIdx]);
        syncUiState();
    }

    private void toggleLaptopBlank() {
        sendSimpleJson("blank_laptop", "v", !laptopBlanked);
    }

    private void toggleOrientation() {
        landscapeLocked = !landscapeLocked;
        setRequestedOrientation(landscapeLocked
                ? ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
                : ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
        btnRotate.setText(landscapeLocked ? tr("🔄 Auto", "🔄 自动") : tr("🔄 Landscape", "🔄 横屏"));
    }

    private void toggleKeyboardBar() {
        if (kbBar.getVisibility() == View.VISIBLE) {
            closeKeyboardBar();
        } else {
            // Show ONLY the compact bottom keyboard/voice/shortcut toolbar — do NOT pop up phone soft keyboard!
            softKbExplicitlyRequested = false;
            cancelSoftKbGuard();
            etKbInput.setShowSoftInputOnFocus(false);
            kbBar.setVisibility(View.VISIBLE);
            btnMbRight.setVisibility(View.GONE);
            etKbInput.clearFocus();
            hideSoftKeyboard();
            syncUiState();
        }
    }

    private void cancelSoftKbGuard() {
        if (pendingSoftKbGuard != null) {
            ui.removeCallbacks(pendingSoftKbGuard);
            pendingSoftKbGuard = null;
        }
    }

    private boolean isImeOpen() {
        return imeVisibleFlag || (safeImeBottomPx > safeBottomPx + dp(60));
    }

    private void dismissSoftKeyboardKeepBar() {
        softKbExplicitlyRequested = false;
        cancelSoftKbGuard();
        if (etKbInput != null) {
            etKbInput.setShowSoftInputOnFocus(false);
            etKbInput.clearFocus();
        }
        hideSoftKeyboard();
    }

    private boolean isTouchInsideView(View v, MotionEvent ev) {
        if (v == null || v.getVisibility() != View.VISIBLE) return false;
        int[] loc = new int[2];
        v.getLocationOnScreen(loc);
        float rx = ev.getRawX();
        float ry = ev.getRawY();
        return rx >= loc[0] && rx <= loc[0] + v.getWidth()
                && ry >= loc[1] && ry <= loc[1] + v.getHeight();
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent ev) {
        if (isImeOpen()) {
            boolean onLogin = loginOverlay != null && loginOverlay.getVisibility() == View.VISIBLE;
            boolean onOffline = !onLogin && offlineOverlay != null && offlineOverlay.getVisibility() == View.VISIBLE;
            if (onLogin || onOffline) {
                int act = ev.getActionMasked();
                if (act == MotionEvent.ACTION_DOWN) {
                    loginImeTapX = ev.getRawX();
                    loginImeTapY = ev.getRawY();
                    if (onLogin) {
                        loginImeTapOutside = !isTouchInsideView(etLan, ev)
                                && !isTouchInsideView(etWg, ev)
                                && !isTouchInsideView(etWan, ev)
                                && !isTouchInsideView(etSecret, ev);
                    } else {
                        loginImeTapOutside = !isTouchInsideView(kbBar, ev);
                    }
                } else if (act == MotionEvent.ACTION_UP && loginImeTapOutside) {
                    loginImeTapOutside = false;
                    if (Math.hypot(ev.getRawX() - loginImeTapX, ev.getRawY() - loginImeTapY) < dp(12)) {
                        if (onLogin) {
                            View focus = getCurrentFocus();
                            if (focus != null) focus.clearFocus();
                            hideSoftKeyboard();
                        } else {
                            dismissSoftKeyboardKeepBar();
                        }
                    }
                } else if (act == MotionEvent.ACTION_CANCEL) {
                    loginImeTapOutside = false;
                }
            }
        }
        return super.dispatchTouchEvent(ev);
    }

    private void toggleSoftKeyboard() {
        boolean imeOpen = isImeOpen();
        if (imeOpen) {
            dismissSoftKeyboardKeepBar();
        } else {
            // Gently lift portrait viewport only when user explicitly opens the soft keyboard
            if (stageWrap.getHeight() > stageWrap.getWidth() && zoom <= 1.05f && panY >= -dp(40)) {
                panY = -(stageWrap.getHeight() * 0.16f);
                applyTransform();
            }
            int len = etKbInput.getText().length();
            int sel = etKbInput.getSelectionStart();
            int targetSel = (sel >= 0 && sel <= len) ? sel : len;
            softKbExplicitlyRequested = true;
            etKbInput.setShowSoftInputOnFocus(true);
            etKbInput.clearFocus();
            etKbInput.requestFocus();
            etKbInput.setSelection(targetSel);
            etKbInput.post(() -> {
                InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
                if (imm != null) imm.showSoftInput(etKbInput, InputMethodManager.SHOW_IMPLICIT);
            });
            cancelSoftKbGuard();
            pendingSoftKbGuard = () -> {
                pendingSoftKbGuard = null;
                if (!isImeOpen()) {
                    softKbExplicitlyRequested = false;
                    if (etKbInput != null) etKbInput.setShowSoftInputOnFocus(false);
                }
            };
            ui.postDelayed(pendingSoftKbGuard, 750);
        }
    }

    private void closeKeyboardBar() {
        stopBackspaceRepeat();
        cancelCloseKbHold();
        cancelSoftKbGuard();
        softKbExplicitlyRequested = false;
        destroyVoiceRecognizer();
        voiceDraftActive = false;
        if (etKbInput != null) {
            etKbInput.setShowSoftInputOnFocus(false);
            etKbInput.clearFocus();
        }
        kbBar.setVisibility(View.GONE);
        hideSoftKeyboard();
        syncUiState();
    }

    private void cancelCloseKbHold() {
        if (pendingCloseKbHold != null) {
            ui.removeCallbacks(pendingCloseKbHold);
            pendingCloseKbHold = null;
        }
    }

    private void attachHoldToCloseKb(Button btn) {
        btn.setOnTouchListener((v, ev) -> {
            int act = ev.getActionMasked();
            if (act == MotionEvent.ACTION_DOWN) {
                if (v.getParent() != null) {
                    v.getParent().requestDisallowInterceptTouchEvent(true);
                }
                cancelCloseKbHold();
                closeKbHoldTriggered = false;
                btn.setBackground(roundBg(Color.parseColor("#B91C1C"), 8, Color.parseColor("#FCA5A5")));
                pendingCloseKbHold = () -> {
                    pendingCloseKbHold = null;
                    closeKbHoldTriggered = true;
                    btn.setBackground(roundBg(Color.parseColor("#334155"), 8, Color.parseColor("#26FFFFFF")));
                    closeKeyboardBar();
                };
                ui.postDelayed(pendingCloseKbHold, 450);
                return true;
            } else if (act == MotionEvent.ACTION_MOVE) {
                float slop = dp(12);
                if (ev.getX() < -slop || ev.getX() > btn.getWidth() + slop
                        || ev.getY() < -slop || ev.getY() > btn.getHeight() + slop) {
                    if (pendingCloseKbHold != null) {
                        cancelCloseKbHold();
                        btn.setBackground(roundBg(Color.parseColor("#334155"), 8, Color.parseColor("#26FFFFFF")));
                    }
                }
                return true;
            } else if (act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
                if (v.getParent() != null) {
                    v.getParent().requestDisallowInterceptTouchEvent(false);
                }
                cancelCloseKbHold();
                btn.setBackground(roundBg(Color.parseColor("#334155"), 8, Color.parseColor("#26FFFFFF")));
                return true;
            }
            return true;
        });
    }

    private void stopBackspaceRepeat() {
        if (pendingBackspaceRepeat != null) {
            ui.removeCallbacks(pendingBackspaceRepeat);
            pendingBackspaceRepeat = null;
        }
    }

    /**
     * Delete one character from `etKbInput` when it has text (handling surrogate pairs/emoji safely),
     * or send Windows `VK_BACK` to the active PC if the input box was already empty.
     */
    private boolean performSmartBackspaceStep(boolean fromRepeat) {
        Editable ed = etKbInput != null ? etKbInput.getText() : null;
        if (ed != null && ed.length() > 0) {
            int selStart = etKbInput.getSelectionStart();
            int selEnd = etKbInput.getSelectionEnd();
            if (selStart < 0 || selEnd < 0) {
                selStart = ed.length();
                selEnd = ed.length();
            }
            int lo = Math.min(selStart, selEnd);
            int hi = Math.max(selStart, selEnd);
            suppressTextWatch = true;
            if (hi > lo) {
                ed.delete(lo, hi);
                etKbInput.setSelection(lo);
            } else if (lo > 0) {
                int delStart = lo - 1;
                if (delStart > 0 && Character.isLowSurrogate(ed.charAt(delStart))
                        && Character.isHighSurrogate(ed.charAt(delStart - 1))) {
                    delStart--;
                }
                ed.delete(delStart, lo);
                etKbInput.setSelection(delStart);
            }
            if (ed.length() == 0) {
                voiceDraftActive = false;
            }
            suppressTextWatch = false;
            return ed.length() > 0;
        }
        // If hold-delete started on input text and just cleared the box, stop here instead of chewing into PC text!
        if (fromRepeat && backspaceStartedOnInput) {
            return false;
        }
        tapVk(8, false);
        return true;
    }

    private void attachSmartBackspace(Button btn, String normalBgHex) {
        btn.setOnTouchListener((v, ev) -> {
            int act = ev.getActionMasked();
            if (act == MotionEvent.ACTION_DOWN) {
                stopBackspaceRepeat();
                btn.setBackground(roundBg(Color.parseColor("#DC2626"), 8, Color.parseColor("#FCA5A5")));
                Editable ed = etKbInput != null ? etKbInput.getText() : null;
                backspaceStartedOnInput = (ed != null && ed.length() > 0);
                boolean canContinue = performSmartBackspaceStep(false);
                if (canContinue) {
                    pendingBackspaceRepeat = new Runnable() {
                        @Override
                        public void run() {
                            if (performSmartBackspaceStep(true)) {
                                ui.postDelayed(this, 65);
                            } else {
                                pendingBackspaceRepeat = null;
                            }
                        }
                    };
                    ui.postDelayed(pendingBackspaceRepeat, 320);
                }
                return true;
            } else if (act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
                stopBackspaceRepeat();
                btn.setBackground(roundBg(Color.parseColor(normalBgHex), 8, Color.parseColor("#26FFFFFF")));
                return true;
            }
            return true;
        });
    }

    // ---- Dual-Engine Voice-to-Text (Phone Native SpeechRecognizer OR Optional PC Offline SenseVoice ONNX) ----

    private String voiceModeWire(int m) {
        if (m == VOICE_MODE_PC) return "pc";
        if (m == VOICE_MODE_OFF) return "off";
        return "phone";
    }

    private int parseVoiceModeWire(String s) {
        if ("pc".equalsIgnoreCase(s)) return VOICE_MODE_PC;
        if ("off".equalsIgnoreCase(s)) return VOICE_MODE_OFF;
        return VOICE_MODE_PHONE;
    }

    private String voiceEngineChipText() {
        if (voiceMode == VOICE_MODE_PC) {
            return serverAsrReady ? tr("🎙️ PC AI ▾", "🎙️ 电脑离线 ▾") : tr("🎙️ PC (No Pack) ▾", "🎙️ 电脑(未装包) ▾");
        }
        if (voiceMode == VOICE_MODE_OFF) {
            return tr("🔇 Voice Off ▾", "🔇 语音关 ▾");
        }
        return tr("🎙️ Phone ▾", "🎙️ 手机语音 ▾");
    }

    private void setVoiceMode(int nextMode, boolean syncToServer) {
        if (nextMode < 0 || nextMode > 2) nextMode = VOICE_MODE_PHONE;
        destroyVoiceRecognizer();
        voiceMode = nextMode;
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putInt("voice_mode", voiceMode).apply();
        updateVoiceButtonUi();
        if (syncToServer) {
            sendSimpleJson("voice_mode", "v", voiceModeWire(voiceMode));
        }
        if (voiceMode == VOICE_MODE_PHONE) {
            showToast(tr("Voice engine: Phone System Speech (0 MB on PC)", "语音引擎：手机系统语音（电脑零体积）"));
        } else if (voiceMode == VOICE_MODE_PC) {
            if (serverAsrReady) {
                showToast(tr("Voice engine: PC Offline SenseVoice AI (ready)", "语音引擎：电脑离线 AI (SenseVoice 已就绪)"));
            } else {
                showToast(tr(
                        "PC offline pack not installed — download it in Desktop Settings > Security & Remote",
                        "电脑未下载离线语音包 — 请在电脑「安全与手机远程」按需下载"));
            }
        } else {
            showToast(tr("Voice input hidden (tap chip anytime to re-enable)", "已关闭语音按钮（随时点下方标签重新开启）"));
        }
    }

    private void showVoiceModeDropdown(View anchor) {
        if (voicePopup != null && voicePopup.isShowing()) {
            voicePopup.dismiss();
            return;
        }
        LinearLayout menu = new LinearLayout(this);
        menu.setOrientation(LinearLayout.VERTICAL);
        menu.setPadding(dp(6), dp(6), dp(6), dp(6));
        menu.setBackground(roundBg(Color.parseColor("#F50F172A"), 14, Color.parseColor("#3B82F6")));

        menu.addView(makeVoiceMenuItem(
                tr("📱 Phone System Speech (Default)", "📱 手机系统语音（推荐）"),
                tr("0 MB on PC · Uses Android native speech recognizer", "电脑零体积占用 · 调用手机系统语音识别"),
                voiceMode == VOICE_MODE_PHONE, () -> setVoiceMode(VOICE_MODE_PHONE, true)));
        menu.addView(makeVoiceMenuItem(
                tr("💻 PC Offline AI (SenseVoice)", "💻 电脑本地离线语音 (SenseVoice)"),
                serverAsrReady
                        ? tr("Ready · 100ms local offline zh/en ASR with punctuation", "已就绪 · 电脑本地 100ms 纯离线中英标点识别")
                        : tr("Not installed · Download on demand in PC Settings (~244 MB)", "未安装 · 请在电脑「安全与手机远程」按需下载（约 244 MB）"),
                voiceMode == VOICE_MODE_PC, () -> setVoiceMode(VOICE_MODE_PC, true)));
        menu.addView(makeVoiceMenuItem(
                tr("🔇 Disable Voice Button", "🔇 关闭语音识别"),
                tr("Hide mic icon for a wider text box", "隐藏输入框麦克风，释放更大输入空间"),
                voiceMode == VOICE_MODE_OFF, () -> setVoiceMode(VOICE_MODE_OFF, true)));

        voicePopup = new PopupWindow(menu, dp(268), ViewGroup.LayoutParams.WRAP_CONTENT, true);
        voicePopup.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        voicePopup.setOutsideTouchable(true);
        voicePopup.setElevation(dp(10));
        menu.measure(
                View.MeasureSpec.makeMeasureSpec(dp(268), View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        int popupH = menu.getMeasuredHeight();
        voicePopup.showAsDropDown(anchor, 0, -(anchor.getHeight() + popupH + dp(8)));
    }

    private View makeVoiceMenuItem(String title, String subtitle, boolean selected, Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(dp(11), dp(8), dp(11), dp(8));
        row.setBackground(roundBg(
                selected ? Color.parseColor("#2563EB") : Color.TRANSPARENT,
                9,
                selected ? Color.parseColor("#60A5FA") : 0));

        TextView t = new TextView(this);
        t.setText((selected ? "✓ " : "") + title);
        t.setTextColor(Color.WHITE);
        t.setTextSize(13f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        row.addView(t);

        TextView s = new TextView(this);
        s.setText(subtitle);
        s.setTextColor(selected ? Color.parseColor("#DBEAFE") : Color.parseColor("#94A3B8"));
        s.setTextSize(10.5f);
        row.addView(s);

        row.setOnClickListener(v -> {
            if (voicePopup != null) voicePopup.dismiss();
            action.run();
        });
        return row;
    }

    private String defaultKbHint() {
        if (voiceMode == VOICE_MODE_OFF) {
            return tr("Tap left Keys to type...", "点左侧键盘打字...");
        }
        if (voiceMode == VOICE_MODE_PHONE) {
            return tr("Tap Keys to type / Tap mic for Phone Speech...", "点键盘打字 / 点麦克风手机语音输入...");
        }
        return tr("Tap left Keys to type / Hold mic to speak...", "点左侧键盘打字 / 按住麦克风电脑离线识别...");
    }

    private void updateVoiceButtonUi() {
        if (btnVoiceEngine != null) {
            btnVoiceEngine.setText(voiceEngineChipText());
            int chipBg = (voiceMode == VOICE_MODE_OFF)
                    ? Color.parseColor("#334155")
                    : (voiceMode == VOICE_MODE_PC && !serverAsrReady
                            ? Color.parseColor("#78350F")
                            : Color.parseColor("#1E3A8A"));
            btnVoiceEngine.setBackground(roundBg(chipBg, 7, Color.parseColor("#33FFFFFF")));
        }
        if (btnVoice != null) {
            btnVoice.setVisibility(voiceMode == VOICE_MODE_OFF ? View.GONE : View.VISIBLE);
            int state = (voiceRecording || phoneSpeechListening) ? 1 : (voiceTranscribing ? 2 : 0);
            btnVoice.setState(state);
            btnVoice.setContentDescription(voiceMode == VOICE_MODE_PHONE
                    ? tr("Tap for Phone System Speech", "点击启动手机系统语音识别")
                    : tr("Hold to talk, release to transcribe on PC", "按住说话，松手电脑离线识别"));
        }
        if (etKbInput != null) {
            if (voiceRecording) {
                etKbInput.setHint(tr("Listening — release to transcribe on PC...", "正在聆听，松手电脑离线识别..."));
            } else if (phoneSpeechListening) {
                etKbInput.setHint(tr("Phone listening — speak now (tap mic to stop)...", "手机正在聆听，请说话（再点麦克风结束）..."));
            } else if (voiceTranscribing) {
                etKbInput.setHint(tr("Transcribing speech...", "正在识别语音..."));
            } else {
                etKbInput.setHint(defaultKbHint());
            }
        }
    }

    private boolean handleVoiceHoldTouch(View v, MotionEvent ev) {
        if (voiceMode == VOICE_MODE_OFF) return true;
        int act = ev.getActionMasked();
        if (voiceMode == VOICE_MODE_PHONE) {
            if (act == MotionEvent.ACTION_DOWN) {
                if (v.getParent() != null) v.getParent().requestDisallowInterceptTouchEvent(true);
                return true;
            } else if (act == MotionEvent.ACTION_UP) {
                if (v.getParent() != null) v.getParent().requestDisallowInterceptTouchEvent(false);
                if (client == null || !client.isAuthed()) {
                    showToast(tr("Please connect to PC first", "请先连接电脑"));
                    return true;
                }
                if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                    requestPermissions(new String[] { Manifest.permission.RECORD_AUDIO }, REQ_RECORD_AUDIO);
                    return true;
                }
                if (phoneSpeechListening) {
                    stopPhoneSystemSpeech();
                } else {
                    startPhoneSystemSpeech();
                }
                return true;
            } else if (act == MotionEvent.ACTION_CANCEL) {
                if (v.getParent() != null) v.getParent().requestDisallowInterceptTouchEvent(false);
                return true;
            }
            return true;
        }

        // VOICE_MODE_PC: hold-to-talk PCM stream -> PC SenseVoice ONNX
        if (act == MotionEvent.ACTION_DOWN) {
            if (v.getParent() != null) {
                v.getParent().requestDisallowInterceptTouchEvent(true);
            }
            if (client == null || !client.isAuthed()) {
                showToast(tr("Please connect to PC first", "请先连接电脑"));
                return true;
            }
            if (!serverAsrReady) {
                showToast(tr(
                        "PC offline voice pack not installed — download it in PC Settings or switch to Phone Speech",
                        "电脑未安装离线语音包，请在电脑「安全与手机远程」按需下载，或点下方切换为手机语音"));
                return true;
            }
            if (voiceTranscribing) {
                showToast(tr("Transcribing speech, please wait...", "正在识别语音，请稍候..."));
                return true;
            }
            if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[] { Manifest.permission.RECORD_AUDIO }, REQ_RECORD_AUDIO);
                return true;
            }
            startVoiceRecording();
            return true;
        } else if (act == MotionEvent.ACTION_UP) {
            if (v.getParent() != null) {
                v.getParent().requestDisallowInterceptTouchEvent(false);
            }
            if (voiceRecording && voiceReleaseDeadlineMs == 0L) {
                // Keep capturing 140ms tail so the final syllable isn't clipped on finger-up!
                voiceReleaseDeadlineMs = System.currentTimeMillis() + 140L;
            }
            return true;
        } else if (act == MotionEvent.ACTION_CANCEL) {
            if (v.getParent() != null) {
                v.getParent().requestDisallowInterceptTouchEvent(false);
            }
            if (voiceRecording) {
                voiceCancelRequested = true;
                voiceRecording = false;
                voiceReleaseDeadlineMs = 0L;
            }
            return true;
        }
        return true;
    }

    private Intent buildSpeechIntent() {
        Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
        intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
        intent.putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true);
        intent.putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 1);
        intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, sIsZh ? "zh-CN" : Locale.getDefault().toLanguageTag());
        intent.putExtra(RecognizerIntent.EXTRA_PROMPT, tr("Speak to type on PC...", "请说话，识别后填入输入框..."));
        return intent;
    }

    private void launchSystemSpeechDialogFallback() {
        phoneSpeechListening = false;
        voiceTranscribing = false;
        if (btnVoice != null) btnVoice.setLevel(0f);
        updateVoiceButtonUi();
        try {
            startActivityForResult(buildSpeechIntent(), REQ_SYSTEM_SPEECH);
        } catch (ActivityNotFoundException e) {
            showToast(serverAsrReady
                    ? tr("No Android speech service found — tap chip below to use PC Offline AI",
                         "手机未安装系统语音服务，可点下方「🎙️ 手机语音 ▾」切换为电脑离线 AI")
                    : tr("No Android speech service found — use keyboard voice or download PC offline pack",
                         "手机未安装系统语音服务，可使用键盘输入法语音或在电脑按需下载离线语音包"));
        } catch (Throwable t) {
            showToast(tr("Phone speech service unavailable", "手机系统语音服务不可用"));
        }
    }

    private void startPhoneSystemSpeech() {
        voiceBaseText = etKbInput.getText().toString();
        phoneSpeechIntentFallbackTried = false;
        if (!SpeechRecognizer.isRecognitionAvailable(this)) {
            launchSystemSpeechDialogFallback();
            return;
        }
        try {
            if (phoneSpeechRecognizer != null) {
                try { phoneSpeechRecognizer.destroy(); } catch (Throwable ignored) {}
                phoneSpeechRecognizer = null;
            }
            phoneSpeechRecognizer = SpeechRecognizer.createSpeechRecognizer(this);
            phoneSpeechRecognizer.setRecognitionListener(new RecognitionListener() {
                @Override public void onReadyForSpeech(Bundle params) {
                    phoneSpeechListening = true;
                    voiceTranscribing = false;
                    updateVoiceButtonUi();
                }
                @Override public void onBeginningOfSpeech() {}
                @Override public void onRmsChanged(float rmsdB) {
                    if (btnVoice != null && phoneSpeechListening) {
                        float norm = Math.max(0f, Math.min(1f, (rmsdB + 2f) / 12f));
                        btnVoice.setLevel(norm);
                    }
                }
                @Override public void onBufferReceived(byte[] buffer) {}
                @Override public void onEndOfSpeech() {
                    phoneSpeechListening = false;
                    voiceTranscribing = true;
                    if (btnVoice != null) btnVoice.setLevel(0f);
                    updateVoiceButtonUi();
                }
                @Override public void onError(int error) {
                    phoneSpeechListening = false;
                    voiceTranscribing = false;
                    if (btnVoice != null) btnVoice.setLevel(0f);
                    updateVoiceButtonUi();
                    // On Xiaomi/HyperOS/proxy environments, system cloud recognizer may throw ERROR_NETWORK(2);
                    // try system speech dialog once, or guide user cleanly to PC offline AI / keyboard voice.
                    boolean netOrSvcErr = (error == SpeechRecognizer.ERROR_NETWORK
                            || error == SpeechRecognizer.ERROR_NETWORK_TIMEOUT
                            || error == SpeechRecognizer.ERROR_CLIENT
                            || error == SpeechRecognizer.ERROR_SERVER);
                    if (netOrSvcErr && !phoneSpeechIntentFallbackTried) {
                        phoneSpeechIntentFallbackTried = true;
                        showToast(serverAsrReady
                                ? tr("Phone speech network error (" + error + ") — try PC Offline AI below",
                                     "手机系统语音网络异常(" + error + ")，可点下方切换「电脑离线 AI」")
                                : tr("Phone speech unavailable (" + error + ") — try keyboard voice or PC Offline AI",
                                     "手机系统语音受限(" + error + ")，可用输入法语音或在电脑按需下载离线语音包"));
                        return;
                    }
                    if (error == SpeechRecognizer.ERROR_NO_MATCH || error == SpeechRecognizer.ERROR_SPEECH_TIMEOUT) {
                        showToast(tr("No clear speech detected — tap mic and try again", "未检测到清晰人声，请点击麦克风再试"));
                    }
                }
                @Override public void onResults(Bundle results) {
                    phoneSpeechListening = false;
                    if (btnVoice != null) btnVoice.setLevel(0f);
                    ArrayList<String> list = results != null
                            ? results.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION) : null;
                    String text = (list != null && !list.isEmpty()) ? list.get(0) : "";
                    applyVoiceTranscript(text);
                }
                @Override public void onPartialResults(Bundle partialResults) {
                    ArrayList<String> list = partialResults != null
                            ? partialResults.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION) : null;
                    if (list != null && !list.isEmpty()) {
                        String partial = list.get(0);
                        if (partial != null && !partial.trim().isEmpty()) {
                            voiceDraftActive = true;
                            suppressTextWatch = true;
                            String combined = voiceBaseText + partial.trim();
                            etKbInput.setText(combined);
                            etKbInput.setSelection(combined.length());
                            suppressTextWatch = false;
                        }
                    }
                }
                @Override public void onEvent(int eventType, Bundle params) {}
            });
            phoneSpeechListening = true;
            voiceTranscribing = false;
            updateVoiceButtonUi();
            phoneSpeechRecognizer.startListening(buildSpeechIntent());
        } catch (Throwable t) {
            launchSystemSpeechDialogFallback();
        }
    }

    private void stopPhoneSystemSpeech() {
        phoneSpeechListening = false;
        if (btnVoice != null) btnVoice.setLevel(0f);
        if (phoneSpeechRecognizer != null) {
            try {
                voiceTranscribing = true;
                updateVoiceButtonUi();
                phoneSpeechRecognizer.stopListening();
                return;
            } catch (Throwable ignored) {}
        }
        voiceTranscribing = false;
        updateVoiceButtonUi();
    }

    private void startVoiceRecording() {
        if (voiceRecording || client == null || !client.isAuthed()) return;
        voiceBaseText = etKbInput.getText().toString();
        voiceCancelRequested = false;
        voiceReleaseDeadlineMs = 0L;
        voiceRecording = true;
        voiceTranscribing = false;
        updateVoiceButtonUi();

        final RustKvmClient activeClient = this.client;
        voiceThread = new Thread(() -> {
            AudioRecord rec = null;
            NoiseSuppressor ns = null;
            boolean sentAnySpeech = false;
            long holdDurationMs = 0;
            try {
                final int rate = 16000;
                int minBuf = AudioRecord.getMinBufferSize(
                        rate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
                int bufSize = Math.max(minBuf * 2, 16000);
                // Prefer primary handheld MIC (natural speech gain on Xiaomi/HyperOS) with VOICE_RECOGNITION fallback
                rec = new AudioRecord(
                        MediaRecorder.AudioSource.MIC,
                        rate,
                        AudioFormat.CHANNEL_IN_MONO,
                        AudioFormat.ENCODING_PCM_16BIT,
                        bufSize);
                if (rec.getState() != AudioRecord.STATE_INITIALIZED) {
                    rec.release();
                    rec = new AudioRecord(
                            MediaRecorder.AudioSource.VOICE_RECOGNITION,
                            rate,
                            AudioFormat.CHANNEL_IN_MONO,
                            AudioFormat.ENCODING_PCM_16BIT,
                            bufSize);
                }
                if (rec.getState() != AudioRecord.STATE_INITIALIZED) {
                    throw new IllegalStateException(tr("Microphone initialization failed", "麦克风初始化失败"));
                }
                try {
                    if (NoiseSuppressor.isAvailable()) {
                        ns = NoiseSuppressor.create(rec.getAudioSessionId());
                        if (ns != null) ns.setEnabled(true);
                    }
                } catch (Throwable ignored) {}

                sendSimpleJson("voice_start", null, null);
                rec.startRecording();

                byte[] chunk = new byte[1280]; // 40 ms @ 16kHz 16-bit mono -> ultra-snappy stop on release!
                long startMs = System.currentTimeMillis();
                int totalBytes = 0;

                while (voiceRecording && !voiceCancelRequested && activeClient.isAuthed()) {
                    long relAt = voiceReleaseDeadlineMs;
                    if (relAt > 0L && System.currentTimeMillis() >= relAt) {
                        break;
                    }
                    int n = rec.read(chunk, 0, chunk.length);
                    if (n > 0) {
                        long sumSq = 0;
                        int samples = n / 2;
                        for (int i = 0; i + 1 < n; i += 2) {
                            short s = (short) ((chunk[i] & 0xFF) | ((chunk[i + 1] & 0xFF) << 8));
                            sumSq += (long) s * (long) s;
                        }
                        double rms = samples > 0 ? Math.sqrt((double) sumSq / samples) : 0.0;
                        final float level = (float) Math.min(1.0, rms / 4200.0);
                        ui.post(() -> {
                            if (btnVoice != null) btnVoice.setLevel(level);
                        });

                        activeClient.sendVoicePcm(chunk, n);
                        totalBytes += n;

                        // Safety cap matching desktop 60s max voice buffer
                        if ((System.currentTimeMillis() - startMs) >= 58000) {
                            break;
                        }
                    } else {
                        try { Thread.sleep(10); } catch (InterruptedException ignored) { break; }
                    }
                }
                holdDurationMs = System.currentTimeMillis() - startMs;
                sentAnySpeech = totalBytes >= 3200;
            } catch (Throwable t) {
                final String err = t.getMessage() != null ? t.getMessage() : tr("Failed to start recording", "录音启动失败");
                ui.post(() -> {
                    voiceRecording = false;
                    voiceReleaseDeadlineMs = 0L;
                    voiceTranscribing = false;
                    updateVoiceButtonUi();
                    showToast(tr("Mic error: ", "麦克风错误：") + err);
                });
                return;
            } finally {
                if (ns != null) {
                    try { ns.release(); } catch (Throwable ignored) {}
                }
                if (rec != null) {
                    try { rec.stop(); } catch (Throwable ignored) {}
                    try { rec.release(); } catch (Throwable ignored) {}
                }
            }

            final boolean doTranscribe = sentAnySpeech && !voiceCancelRequested && activeClient.isAuthed();
            final boolean tooShort = !sentAnySpeech && !voiceCancelRequested && holdDurationMs < 250;
            ui.post(() -> {
                voiceRecording = false;
                voiceReleaseDeadlineMs = 0L;
                if (btnVoice != null) btnVoice.setLevel(0f);
                if (doTranscribe) {
                    voiceTranscribing = true;
                    final int reqSeq = ++voiceReqSeq;
                    updateVoiceButtonUi();
                    sendSimpleJson("voice_stop", null, null);
                    // Safety timeout so mic never stays stuck in transcribing state if a packet drops
                    ui.postDelayed(() -> {
                        if (voiceTranscribing && voiceReqSeq == reqSeq) {
                            voiceTranscribing = false;
                            updateVoiceButtonUi();
                            showToast(tr("Voice transcription timed out, please retry", "语音识别超时，请重试"));
                        }
                    }, 15000);
                } else {
                    voiceTranscribing = false;
                    updateVoiceButtonUi();
                    sendSimpleJson("voice_cancel", null, null);
                    if (tooShort) {
                        showToast(tr("Hold mic to speak, release to transcribe", "按住麦克风说话，松手自动识别"));
                    }
                }
            });
        }, "rkvm-mic");
        voiceThread.start();
    }

    private void applyVoiceTranscript(String text) {
        voiceTranscribing = false;
        updateVoiceButtonUi();
        if (text == null || text.trim().isEmpty()) {
            showToast(tr("No clear speech detected — hold mic and try again", "未检测到清晰人声，请按住麦克风再试"));
            return;
        }
        String clean = text.trim();
        // Always fill recognized speech into the text box (even in instant mode) so user can review/edit and send via →!
        voiceDraftActive = true;
        suppressTextWatch = true;
        String combined = voiceBaseText + clean;
        etKbInput.setText(combined);
        etKbInput.setSelection(combined.length());
        suppressTextWatch = false;
    }

    private void destroyVoiceRecognizer() {
        voiceCancelRequested = true;
        voiceRecording = false;
        phoneSpeechListening = false;
        voiceTranscribing = false;
        if (phoneSpeechRecognizer != null) {
            try { phoneSpeechRecognizer.cancel(); } catch (Throwable ignored) {}
            try { phoneSpeechRecognizer.destroy(); } catch (Throwable ignored) {}
            phoneSpeechRecognizer = null;
        }
        if (voicePopup != null && voicePopup.isShowing()) {
            try { voicePopup.dismiss(); } catch (Throwable ignored) {}
        }
        if (btnVoice != null) {
            btnVoice.setLevel(0f);
            btnVoice.setState(0);
        }
        updateVoiceButtonUi();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_RECORD_AUDIO) {
            if (grantResults != null && grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                showToast(tr("Mic permission granted — hold mic to speak", "麦克风已授权，按住麦克风说话、松手识别"));
            } else {
                showToast(tr("Microphone permission is required for voice input", "需要麦克风权限才能语音转文字"));
            }
        }
    }

    private void hideSoftKeyboard() {
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            View focus = getCurrentFocus();
            android.os.IBinder token = (focus != null) ? focus.getWindowToken()
                    : (root != null ? root.getWindowToken() : null);
            if (token != null) {
                imm.hideSoftInputFromWindow(token, 0);
            }
        }
    }

    private void flushKeyboardText(boolean alsoSendEnter) {
        String txt = etKbInput.getText().toString();
        voiceDraftActive = false;
        if (!txt.isEmpty()) {
            maybeWarnDualControlOnDesktop();
            sendSimpleJson("text", "v", txt);
            suppressTextWatch = true;
            etKbInput.setText("");
            suppressTextWatch = false;
            if (alsoSendEnter) {
                ui.postDelayed(() -> tapVk(13, false), 60);
            }
        } else if (alsoSendEnter) {
            tapVk(13, false);
        }
    }

    private void syncUiState() {
        boolean authed = client != null && client.isAuthed();
        if (!authed) return;

        boolean desk = "desktop".equals(currentTarget);
        btnDesktop.setText(tr("🖥️ Desktop", "🖥️ 台式机"));
        btnDesktop.setBackground(roundBg(desk ? Color.parseColor("#2563EB") : Color.parseColor("#1E293B"), 10, Color.parseColor("#26FFFFFF")));
        btnDesktop.setTextColor(desk ? Color.WHITE : Color.parseColor("#CBD5E1"));

        String lapLabel;
        if (remoteDevices.isEmpty()) {
            lapLabel = (laptopOnline ? "🟢 " : "⚪ ") + tr("Laptop", "笔记本");
        } else {
            RustKvmClient.DeviceInfo activeDev = remoteDevices.get(0);
            for (RustKvmClient.DeviceInfo d : remoteDevices) {
                if (d.id.equals(activeDeviceId)) {
                    activeDev = d;
                    break;
                }
            }
            String icon = activeDev.wan ? "🌐 " : "🟢 ";
            String name = shortDeviceName(activeDev.displayName());
            if (remoteDevices.size() >= 2) {
                lapLabel = icon + name + " (" + remoteDevices.size() + ") ▾";
            } else if (canWakeLan) {
                lapLabel = icon + name + " ▾";
            } else {
                lapLabel = icon + name;
            }
        }
        btnLaptop.setText(lapLabel);
        btnLaptop.setBackground(roundBg(!desk ? Color.parseColor("#2563EB") : Color.parseColor("#1E293B"), 10, Color.parseColor("#26FFFFFF")));
        btnLaptop.setTextColor(!desk ? Color.WHITE : Color.parseColor("#CBD5E1"));

        if (btnReverseWarn != null) {
            boolean showRevWarn = desk && reverseControl != null && reverseControl.active;
            btnReverseWarn.setVisibility(showRevWarn ? View.VISIBLE : View.GONE);
            if (showRevWarn) {
                String ctrlName = shortDeviceName(reverseControl.controllerName);
                btnReverseWarn.setText(sIsZh
                        ? ("⚠ " + ctrlName + " 反控中")
                        : ("⚠ " + ctrlName + " controlling"));
            }
        }

        btnMonitor.setVisibility(desk && monitors.size() > 1 ? View.VISIBLE : View.GONE);
        btnMonitor.setText(tr("Mon ", "屏 ") + (activeMonitor + 1) + "/" + Math.max(1, monitors.size()));

        btnAudio.setText(audioOn ? tr("🔊 Audio On", "🔊 声音开") : tr("🔇 Audio", "🔇 声音"));
        btnAudio.setBackground(roundBg(audioOn ? Color.parseColor("#15803D") : Color.parseColor("#1E293B"), 10, Color.parseColor("#26FFFFFF")));

        String qLabel = qualityIdx == 0
                ? tr("Smooth 720p", "流畅 720p")
                : (qualityIdx == 2 ? tr("QHD 1440p", "超清 1440p") : tr("HD 1080p", "清晰 1080p"));
        btnQuality.setText(qLabel);

        btnBlank.setVisibility(!desk && laptopOnline ? View.VISIBLE : View.GONE);
        btnBlank.setText(laptopBlanked ? tr("☀️ Unblank", "☀️ 亮屏") : tr("🌙 Blank", "🌙 息屏"));

        // Sync top mode dropdown label + color
        if (controlMode == MODE_MOUSE) {
            btnModeDropdown.setText(tr("🖱️ Mouse ▾", "🖱️ 鼠标 ▾"));
            btnModeDropdown.setBackground(roundBg(Color.parseColor("#2563EB"), 10, Color.parseColor("#60A5FA")));
        } else if (controlMode == MODE_PAN) {
            btnModeDropdown.setText(tr("✋ Pan ▾", "✋ 拖画面 ▾"));
            btnModeDropdown.setBackground(roundBg(Color.parseColor("#0F766E"), 10, Color.parseColor("#26FFFFFF")));
        } else {
            btnModeDropdown.setText(tr("👆 Touch ▾", "👆 点击 ▾"));
            btnModeDropdown.setBackground(roundBg(Color.parseColor("#1E293B"), 10, Color.parseColor("#26FFFFFF")));
        }

        toolbarScroll.setVisibility(toolbarCollapsed ? View.GONE : View.VISIBLE);
        btnExpandFab.setVisibility(toolbarCollapsed ? View.VISIBLE : View.GONE);
        // Translucent bottom-right Right-Click button ONLY appears in Mouse mode while authenticated
        btnMbRight.setVisibility(client != null && client.isAuthed()
                && controlMode == MODE_MOUSE && kbBar.getVisibility() != View.VISIBLE
                ? View.VISIBLE : View.GONE);
        offlineOverlay.setVisibility(!desk && !laptopOnline ? View.VISIBLE : View.GONE);
        updateCursorOverlay();
    }

    // ---- Aspect-Ratio Surface Layout & Zoom/Pan ----

    private void layoutVideoSurface() {
        int sw = stageWrap.getWidth();
        int sh = stageWrap.getHeight();
        if (sw <= 0 || sh <= 0 || videoW <= 0 || videoH <= 0) return;

        float scale = Math.min((float) sw / videoW, (float) sh / videoH);
        int vw = Math.max(1, Math.round(videoW * scale));
        int vh = Math.max(1, Math.round(videoH * scale));
        ViewGroup.LayoutParams lp = surfaceView.getLayoutParams();
        if (lp.width != vw || lp.height != vh) {
            lp.width = vw;
            lp.height = vh;
            surfaceView.setLayoutParams(lp);
        }
        applyTransform();
    }

    private void applyTransform() {
        int sw = stageWrap.getWidth();
        int sh = stageWrap.getHeight();
        int vw = surfaceView.getWidth();
        int vh = surfaceView.getHeight();
        if (vw <= 0 || vh <= 0) {
            ViewGroup.LayoutParams lp = surfaceView.getLayoutParams();
            if (lp != null) {
                vw = Math.max(1, lp.width);
                vh = Math.max(1, lp.height);
            }
        }
        float scaledW = vw * zoom;
        float scaledH = vh * zoom;
        // Allow smooth free dragging in BOTH X & Y even at 1.0x (original aspect ratio) in Portrait & Landscape!
        float marginX = Math.min(Math.min(sw, scaledW) * 0.30f, dp(120));
        float marginY = Math.min(Math.min(sh, scaledH) * 0.35f, dp(150));
        float maxX = Math.abs(scaledW - sw) / 2f + marginX;
        float maxY = Math.abs(scaledH - sh) / 2f + marginY;
        panX = Math.max(-maxX, Math.min(maxX, panX));
        panY = Math.max(-maxY, Math.min(maxY, panY));
        surfaceView.setScaleX(zoom);
        surfaceView.setScaleY(zoom);
        surfaceView.setTranslationX(panX);
        surfaceView.setTranslationY(panY);
        if (btnZoom != null) {
            btnZoom.setText(String.format(Locale.US, "🔍 %.1fx", zoom));
            btnZoom.setBackground(roundBg(
                    zoom > 1.05f ? Color.parseColor("#1D4ED8") : Color.parseColor("#1E293B"),
                    10, Color.parseColor("#26FFFFFF")));
        }
        updateCursorOverlay();
    }

    private int[] touchToNorm(float tx, float ty) {
        float w = surfaceView.getWidth() * zoom;
        float h = surfaceView.getHeight() * zoom;
        if (w <= 1f || h <= 1f) return new int[] { 32768, 32768 };
        float cx = stageWrap.getWidth() / 2f + panX;
        float cy = stageWrap.getHeight() / 2f + panY;
        float left = cx - w / 2f;
        float top = cy - h / 2f;
        float nx = Math.max(0f, Math.min(1f, (tx - left) / w));
        float ny = Math.max(0f, Math.min(1f, (ty - top) / h));
        return new int[] { Math.round(nx * 65535f), Math.round(ny * 65535f) };
    }

    // ---- Native 3-Mode Multi-Touch Engine (Click+Pan / Mouse Trackpad / Pure Pan + Pinch-Zoom) ----

    private boolean handleStageTouch(MotionEvent ev) {
        if (client == null || !client.isAuthed()) return false;
        int act = ev.getActionMasked();
        int count = ev.getPointerCount();
        long now = System.currentTimeMillis();

        switch (act) {
            case MotionEvent.ACTION_DOWN: {
                if (controlMode != MODE_PAN) {
                    maybeWarnDualControlOnDesktop();
                }
                cancelPendingLongPress();
                gestureMode = 1;
                gMoved = false;
                gPanning = false;
                gHoldingDrag = false;
                gLongPressed = false;
                gStartX = gLastX = ev.getX();
                gStartY = gLastY = ev.getY();
                gAccumX = 0f;
                gAccumY = 0f;
                gStartTime = now;
                gImeOpenAtDown = isImeOpen();

                if (gImeOpenAtDown) {
                    // While soft keyboard is open, tapping blank/stage area retracts the phone keyboard cleanly
                    // without arming accidental PC left-drag or right-click; dragging still pans normally!
                    if (controlMode == MODE_PAN) {
                        gPanning = true;
                    }
                } else if (controlMode == MODE_MOUSE) {
                    if ((now - lastTapTime) < 280 && Math.hypot(gStartX - lastTapX, gStartY - lastTapY) < dp(42)) {
                        // Double-tap & hold -> immediate PC-style left-button drag!
                        gHoldingDrag = true;
                        hapticTick();
                        syncCursorAbsToServer();
                        client.sendBinary(RustCore.nativePackMouseBtn(0, true));
                        updateCursorOverlay();
                    } else {
                        // Hold still (~220ms) & drag -> PC-style left-button press-and-drag!
                        pendingLongPress = () -> {
                            if (gestureMode == 1 && !gMoved && !gHoldingDrag && client != null && client.isAuthed()) {
                                gHoldingDrag = true;
                                hapticTick();
                                syncCursorAbsToServer();
                                client.sendBinary(RustCore.nativePackMouseBtn(0, true));
                                updateCursorOverlay();
                            }
                        };
                        ui.postDelayed(pendingLongPress, 220);
                    }
                } else if (controlMode == MODE_CLICK) {
                    // Long-press without moving -> Right Click at exact spot!
                    final float lx = gStartX;
                    final float ly = gStartY;
                    pendingLongPress = () -> {
                        if (gestureMode == 1 && !gMoved && !gPanning && client != null && client.isAuthed()) {
                            gLongPressed = true;
                            hapticTick();
                            int[] norm = touchToNorm(lx, ly);
                            cursorNx = norm[0] / 65535f;
                            cursorNy = norm[1] / 65535f;
                            client.sendBinary(RustCore.nativePackMouseAbs(norm[0], norm[1]));
                            client.sendBinary(RustCore.nativePackMouseBtn(1, true));
                            ui.postDelayed(() -> {
                                if (client != null) client.sendBinary(RustCore.nativePackMouseBtn(1, false));
                            }, 35);
                        }
                    };
                    ui.postDelayed(pendingLongPress, 420);
                } else if (controlMode == MODE_PAN) {
                    gPanning = true;
                }
                return true;
            }
            case MotionEvent.ACTION_POINTER_DOWN: {
                if (count == 2) {
                    cancelPendingLongPress();
                    if (gHoldingDrag) {
                        gHoldingDrag = false;
                        client.sendBinary(RustCore.nativePackMouseBtn(0, false));
                        updateCursorOverlay();
                    }
                    gestureMode = 2;
                    gMoved = false;
                    gPinching = false;
                    gPanning = false;
                    gStartTime = now;
                    gScrollAccum = 0f;
                    float dx = ev.getX(0) - ev.getX(1);
                    float dy = ev.getY(0) - ev.getY(1);
                    gStartDist = Math.max(1f, (float) Math.hypot(dx, dy));
                    gStartZoom = zoom;
                    gLastMidX = (ev.getX(0) + ev.getX(1)) / 2f;
                    gLastMidY = (ev.getY(0) + ev.getY(1)) / 2f;
                } else if (count == 3) {
                    cancelPendingLongPress();
                    gestureMode = 3;
                    gMoved = true;
                    gScrollAccum = 0f;
                    gLastMidY = (ev.getY(0) + ev.getY(1) + ev.getY(2)) / 3f;
                }
                return true;
            }
            case MotionEvent.ACTION_MOVE: {
                if (gestureMode == 1 && count == 1) {
                    float x = ev.getX(), y = ev.getY();
                    float dx = x - gLastX, dy = y - gLastY;
                    gLastX = x;
                    gLastY = y;
                    if (!gMoved && Math.hypot(x - gStartX, y - gStartY) > dp(8)) {
                        cancelPendingLongPress();
                        gMoved = true;
                        if (controlMode == MODE_CLICK) {
                            // Press & Drag in Click mode smoothly pans the screen!
                            gPanning = true;
                        }
                    }
                    if (controlMode == MODE_PAN || gPanning) {
                        panX += dx;
                        panY += dy;
                        applyTransform();
                    } else if (controlMode == MODE_MOUSE) {
                        // Drive crisp visible vector cursor + exact MouseAbs sync on BOTH Desktop & Laptop (zero drift!)
                        float surfW = Math.max(1f, surfaceView.getWidth() * zoom);
                        float surfH = Math.max(1f, surfaceView.getHeight() * zoom);
                        float dens = Math.max(1f, getResources().getDisplayMetrics().density);
                        float speedDp = (float) Math.hypot(dx / dens, dy / dens);
                        float gain = speedDp < 2.5f ? 0.95f : (speedDp < 10f ? 1.45f : (speedDp < 24f ? 2.15f : 2.85f));
                        cursorNx = Math.max(0f, Math.min(1f, cursorNx + (dx * gain) / surfW));
                        cursorNy = Math.max(0f, Math.min(1f, cursorNy + (dy * gain) / surfH));
                        lastLocalCursorMoveMs = now;
                        updateCursorOverlay();
                        syncCursorAbsToServer();
                    }
                } else if (gestureMode == 2 && count >= 2) {
                    float dist = Math.max(1f, (float) Math.hypot(ev.getX(0) - ev.getX(1), ev.getY(0) - ev.getY(1)));
                    float midX = (ev.getX(0) + ev.getX(1)) / 2f;
                    float midY = (ev.getY(0) + ev.getY(1)) / 2f;
                    float dMidX = midX - gLastMidX;
                    float dMidY = midY - gLastMidY;
                    gLastMidX = midX;
                    gLastMidY = midY;

                    float ratio = dist / gStartDist;
                    if (Math.abs(ratio - 1f) > 0.08f) gPinching = true;
                    if (Math.abs(dMidX) > dp(2) || Math.abs(dMidY) > dp(2) || gPinching) gMoved = true;

                    // Always allow 2-finger pan + pinch-zoom at BOTH 1.0x (original aspect ratio) and zoomed!
                    float prevZoom = zoom;
                    if (gPinching) {
                        zoom = Math.max(1.0f, Math.min(5.0f, gStartZoom * ratio));
                    }
                    // Anchor zoom around the exact midpoint between both fingers!
                    if (prevZoom > 0.01f && zoom != prevZoom) {
                        float cx = stageWrap.getWidth() / 2f + panX;
                        float cy = stageWrap.getHeight() / 2f + panY;
                        float scaleFactor = zoom / prevZoom;
                        panX += (midX - cx) * (1f - scaleFactor);
                        panY += (midY - cy) * (1f - scaleFactor);
                    }
                    panX += dMidX;
                    panY += dMidY;
                    applyTransform();
                } else if (gestureMode == 3 && count >= 3) {
                    // 3-finger vertical drag sends PC mouse wheel scroll
                    float midY = (ev.getY(0) + ev.getY(1) + ev.getY(2)) / 3f;
                    float dMidY = midY - gLastMidY;
                    gLastMidY = midY;
                    gScrollAccum += (dMidY / Math.max(1f, getResources().getDisplayMetrics().density)) * 9f;
                    if (Math.abs(gScrollAccum) >= 35f) {
                        int step = (int) gScrollAccum;
                        gScrollAccum -= step;
                        client.sendBinary(RustCore.nativePackMouseWheel(step, false));
                    }
                }
                return true;
            }
            case MotionEvent.ACTION_POINTER_UP: {
                if (gestureMode == 2 && count == 2 && !gMoved && (now - gStartTime) < 260 && controlMode != MODE_PAN) {
                    // 2-finger quick tap -> Right click at visible pointer tip
                    hapticTick();
                    syncCursorAbsToServer();
                    client.sendBinary(RustCore.nativePackMouseBtn(1, true));
                    ui.postDelayed(() -> {
                        if (client != null) client.sendBinary(RustCore.nativePackMouseBtn(1, false));
                    }, 35);
                    gMoved = true;
                }
                return true;
            }
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL: {
                cancelPendingLongPress();
                if (gestureMode == 1) {
                    if (act == MotionEvent.ACTION_UP && gImeOpenAtDown && !gMoved && !gHoldingDrag) {
                        // Tap on blank / stage area while phone keyboard is open -> retract phone keyboard only!
                        dismissSoftKeyboardKeepBar();
                        gPanning = false;
                        gImeOpenAtDown = false;
                        gestureMode = 0;
                        return true;
                    }
                    if (gHoldingDrag) {
                        gHoldingDrag = false;
                        client.sendBinary(RustCore.nativePackMouseBtn(0, false));
                        updateCursorOverlay();
                    } else if (controlMode == MODE_PAN) {
                        if (!gMoved && (now - gStartTime) < 280) {
                            if ((now - lastTapTime) < 300) {
                                // Double-tap in Pan mode toggles 1.0x <-> 2.2x centered on tap
                                if (zoom > 1.2f) {
                                    resetViewTransform();
                                } else {
                                    float cx = stageWrap.getWidth() / 2f + panX;
                                    float cy = stageWrap.getHeight() / 2f + panY;
                                    float nextZ = 2.2f;
                                    panX += (gStartX - cx) * (1f - nextZ / zoom);
                                    panY += (gStartY - cy) * (1f - nextZ / zoom);
                                    zoom = nextZ;
                                    applyTransform();
                                }
                                lastTapTime = 0;
                            } else {
                                lastTapTime = now;
                                lastTapX = gStartX;
                                lastTapY = gStartY;
                            }
                        }
                    } else if (!gMoved && !gLongPressed && !gPanning && (now - gStartTime) < 350) {
                        if (controlMode == MODE_CLICK) {
                            int[] norm = touchToNorm(gStartX, gStartY);
                            cursorNx = norm[0] / 65535f;
                            cursorNy = norm[1] / 65535f;
                            client.sendBinary(RustCore.nativePackMouseAbs(norm[0], norm[1]));
                        } else if (controlMode == MODE_MOUSE) {
                            syncCursorAbsToServer();
                        }
                        client.sendBinary(RustCore.nativePackMouseBtn(0, true));
                        ui.postDelayed(() -> {
                            if (client != null) client.sendBinary(RustCore.nativePackMouseBtn(0, false));
                        }, 35);
                        lastTapTime = now;
                        lastTapX = gStartX;
                        lastTapY = gStartY;
                    }
                }
                gPanning = false;
                gImeOpenAtDown = false;
                gestureMode = 0;
                return true;
            }
        }
        return false;
    }

    private void cancelPendingLongPress() {
        if (pendingLongPress != null) {
            ui.removeCallbacks(pendingLongPress);
            pendingLongPress = null;
        }
    }

    private void showToast(String msg) {
        ui.post(() -> Toast.makeText(MainActivity.this, msg, Toast.LENGTH_SHORT).show());
    }

    // ---- SurfaceHolder.Callback ----

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        media.setSurface(holder.getSurface());
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        media.setSurface(holder.getSurface());
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        media.setSurface(null);
    }

    // ---- VideoAudioEngine.SizeListener ----

    @Override
    public void onVideoSize(int width, int height) {
        ui.post(() -> {
            videoW = width;
            videoH = height;
            layoutVideoSurface();
        });
    }

    @Override
    public void onNeedKeyframe() {
        sendSimpleJson("keyframe", null, null);
    }

    // ---- RustKvmClient.Callback ----

    @Override
    public void onConnecting(String msg) {
        ui.post(() -> {
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#93C5FD"));
            tvLoginStatus.setText(msg);
        });
    }

    @Override
    public void onAuthenticated(String activeEndpoint, String target, boolean laptopOnline, boolean laptopBlanked,
                                String activeDeviceId, boolean canWakeLan, List<RustKvmClient.DeviceInfo> devices,
                                int monitorIdx, List<RustKvmClient.MonitorInfo> monitors, boolean weakSecret) {
        ui.post(() -> {
            this.currentTarget = target;
            this.remoteDevices = (devices != null) ? devices : new ArrayList<>();
            this.activeDeviceId = (activeDeviceId != null) ? activeDeviceId : "";
            this.canWakeLan = canWakeLan;
            this.laptopOnline = laptopOnline || !this.remoteDevices.isEmpty();
            this.laptopBlanked = laptopBlanked;
            this.activeMonitor = monitorIdx;
            this.monitors = monitors;
            loginOverlay.setVisibility(View.GONE);
            toolbarCollapsed = false;
            resetViewTransform();
            applyImmersive(true);
            syncUiState();
            layoutVideoSurface();
            showToast(tr("Connected: ", "已连接：") + activeEndpoint
                    + (weakSecret ? tr(" (recommend generating a strong key)", "（建议更换强密钥）") : ""));
        });
    }

    @Override
    public void onStateUpdate(String target, boolean laptopOnline, boolean laptopBlanked,
                              String activeDeviceId, boolean canWakeLan, List<RustKvmClient.DeviceInfo> devices,
                              int monitorIdx, List<RustKvmClient.MonitorInfo> monitors) {
        ui.post(() -> {
            String prevActive = this.activeDeviceId;
            String nextActive = (activeDeviceId != null) ? activeDeviceId : "";
            boolean switchedLaptop = "laptop".equals(target)
                    && !prevActive.isEmpty()
                    && !nextActive.isEmpty()
                    && !prevActive.equals(nextActive);
            this.currentTarget = target;
            this.remoteDevices = (devices != null) ? devices : new ArrayList<>();
            this.activeDeviceId = nextActive;
            this.canWakeLan = canWakeLan;
            this.laptopOnline = laptopOnline || !this.remoteDevices.isEmpty();
            this.laptopBlanked = laptopBlanked;
            this.activeMonitor = monitorIdx;
            if (monitors != null && !monitors.isEmpty()) this.monitors = monitors;
            if (switchedLaptop || ("laptop".equals(target) && pendingDeviceVideoReset)) {
                pendingDeviceVideoReset = false;
                media.resetVideo();
            }
            syncUiState();
        });
    }

    private void confirmRevokeReverseControl() {
        if (reverseControl == null || !reverseControl.active) return;
        String name = reverseControl.controllerName.isEmpty()
                ? tr("Laptop", "笔记本")
                : reverseControl.controllerName;
        String modeLabel = "input_and_screen".equals(reverseControl.mode)
                ? tr("Input + Desktop", "键鼠 + 台式机桌面")
                : tr("Input Only", "仅键鼠跨屏");
        new AlertDialog.Builder(this)
                .setTitle(tr("Revoke Reverse Control?", "强制收回台式机控制权？"))
                .setMessage(sIsZh
                        ? (name + " 正在反向控制台式机（" + modeLabel + "）。确定立即终止本次反向控制并收回台式机控制权吗？")
                        : (name + " is currently reverse-controlling Desktop (" + modeLabel + "). Revoke control now?"))
                .setNegativeButton(tr("Cancel", "取消"), null)
                .setPositiveButton(tr("Revoke Now", "强制收回"), (d, w) -> {
                    sendSimpleJson("reverse_revoke", null, null);
                    showToast(tr("Revoke signal sent to Desktop", "已发送强制收回指令至台式机"));
                })
                .show();
    }

    private void maybeWarnDualControlOnDesktop() {
        if (!"desktop".equals(currentTarget) || reverseControl == null || !reverseControl.active) {
            return;
        }
        String key = reverseControl.sessionKey();
        if (key.isEmpty() || key.equals(dualControlWarnedLease)) {
            return;
        }
        dualControlWarnedLease = key;
        String name = reverseControl.controllerName.isEmpty()
                ? tr("Laptop", "笔记本")
                : reverseControl.controllerName;
        showToast(sIsZh
                ? ("提示：" + name + " 正在反向控制台式机，双端同时操作可能互抢光标（点顶栏可收回）")
                : ("Note: " + name + " is controlling Desktop — simultaneous input may compete (tap top badge to revoke)"));
    }

    @Override
    public void onReverseControlUpdate(RustKvmClient.ReverseControlInfo info) {
        ui.post(() -> {
            RustKvmClient.ReverseControlInfo next = (info != null)
                    ? info
                    : RustKvmClient.ReverseControlInfo.INACTIVE;
            this.reverseControl = next;
            if (!next.active) {
                this.dualControlWarnedLease = "";
            }
            syncUiState();
        });
    }

    @Override
    public void onToast(String msg) {
        showToast(msg);
    }

    @Override
    public void onVoiceText(String text) {
        ui.post(() -> applyVoiceTranscript(text));
    }

    @Override
    public void onVoiceError(String msg) {
        ui.post(() -> {
            voiceRecording = false;
            voiceTranscribing = false;
            updateVoiceButtonUi();
            showToast(tr("Voice recognition failed: ", "语音识别失败：") + msg);
        });
    }

    @Override
    public void onVoiceConfig(String modeStr, boolean asrReady) {
        ui.post(() -> {
            this.serverAsrReady = asrReady;
            int nextMode = parseVoiceModeWire(modeStr);
            if (!voiceRecording && !phoneSpeechListening && !voiceTranscribing && this.voiceMode != nextMode) {
                this.voiceMode = nextMode;
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putInt("voice_mode", this.voiceMode).apply();
            }
            updateVoiceButtonUi();
        });
    }

    @Override
    public void onCursorPos(int nx, int ny, boolean visible, int shape) {
        ui.post(() -> {
            serverCursorVisible = visible;
            cursorShape = shape;
            // Ignore stale in-flight echoes while finger is actively dragging cursor in Mouse mode
            if (controlMode != MODE_MOUSE || (System.currentTimeMillis() - lastLocalCursorMoveMs) > 180L) {
                cursorNx = Math.max(0f, Math.min(1f, nx / 65535f));
                cursorNy = Math.max(0f, Math.min(1f, ny / 65535f));
            }
            updateCursorOverlay();
        });
    }

    @Override
    public void onAuthError(String msg) {
        ui.post(() -> {
            disconnectAndShowLogin(true);
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#FCA5A5"));
            tvLoginStatus.setText(msg);
        });
    }

    @Override
    public void onDisconnected(String reason) {
        ui.post(() -> {
            disconnectAndShowLogin(true);
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#FCA5A5"));
            String r = (reason != null) ? reason : tr("Disconnected", "连接已断开");
            boolean formatted = r.startsWith("连接失败") || r.contains("未连通") || r.contains("不可达")
                    || r.startsWith("Connection failed") || r.contains("Unreachable") || r.contains("unreachable")
                    || r.contains("connect failed");
            tvLoginStatus.setText(formatted ? r : (tr("Disconnected: ", "已断开：") + r));
        });
    }

    @Override
    public void onStats(long rttMs, long rxBytesDelta) {
        int fps = media.takeDecodedFrameCount();
        double mbps = (rxBytesDelta * 8.0) / 1_000_000.0;
        String text = String.format(Locale.US, "%dms · %dfps · %.1fM", rttMs, fps, mbps);
        ui.post(() -> {
            lastRttStatMs = rttMs;
            tvStats.setText(text);
            btnExpandFab.setText("⚙️ " + rttMs + "ms");
        });
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        ui.postDelayed(this::layoutVideoSurface, 60);
    }

    @Override
    public void onBackPressed() {
        if (kbBar.getVisibility() == View.VISIBLE) {
            closeKeyboardBar();
        } else if (client != null && client.isAuthed()) {
            if (toolbarCollapsed) {
                toolbarCollapsed = false;
                syncUiState();
            } else {
                showToast(tr("Tap 'Disconnect' at top-right to exit remote control", "如需退出远控，请点右上角「断开」按钮"));
            }
        } else {
            super.onBackPressed();
        }
    }

    private void updatePhoneHostButtonUi() {
        boolean sharing = PhoneHostService.isRunning();
        boolean a11yOn = RustKvmControlService.isServiceActive();
        if (btnSharePhone != null) {
            btnSharePhone.setText(sharing
                    ? tr("🟢 Sharing to PC (Stop)", "🟢 共享中（点此停止）")
                    : tr("📲 Share Phone to PC", "📲 允许电脑控制本手机"));
            btnSharePhone.setBackground(roundBg(
                    sharing ? Color.parseColor("#15803D") : Color.parseColor("#0F766E"),
                    10,
                    Color.parseColor("#33FFFFFF")));
        }
        // Android 15/16 SENSITIVE_CONTENT_PROTECTION blacks out any Activity containing a visible
        // TYPE_TEXT_VARIATION_PASSWORD EditText during MediaProjection. Hide etSecret while sharing
        // (also protects the secret from appearing on screen).
        int secretVis = sharing ? View.GONE : View.VISIBLE;
        if (lblSecret != null) lblSecret.setVisibility(secretVis);
        if (etSecret != null) etSecret.setVisibility(secretVis);
        if (btnOpenA11y != null) {
            btnOpenA11y.setText(a11yOn
                    ? tr("✓ Input", "✓ 已授权")
                    : tr("♿ Input", "♿ 无障碍"));
            btnOpenA11y.setTextColor(a11yOn ? Color.parseColor("#86EFAC") : Color.parseColor("#FDE68A"));
            btnOpenA11y.setBackground(roundBg(
                    a11yOn ? Color.parseColor("#14532D") : Color.parseColor("#1E293B"),
                    10,
                    Color.parseColor("#33FFFFFF")));
        }
    }

    private void openAccessibilitySettings() {
        try {
            startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
            showToast(tr(
                    "Enable 'RustKVM Remote Input' to let PC click & type on this phone",
                    "请开启「RustKVM Remote Input」无障碍服务以允许电脑点击与输入"));
        } catch (Throwable t) {
            showToast(tr("Cannot open Accessibility settings", "无法打开无障碍设置"));
        }
    }

    private ArrayList<String> collectSelectedEndpoints() {
        String lan = etLan.getText().toString().trim();
        String wg = etWg.getText().toString().trim();
        String wan = etWan.getText().toString().trim();
        ArrayList<String> eps = new ArrayList<>();
        if (routeMode == 1) {
            if (!lan.isEmpty()) eps.add(lan);
        } else if (routeMode == 2) {
            if (!wg.isEmpty()) eps.add(wg);
        } else if (routeMode == 3) {
            if (!wan.isEmpty()) eps.add(wan);
        } else {
            if (!lan.isEmpty()) eps.add(lan);
            if (!wg.isEmpty()) eps.add(wg);
            if (!wan.isEmpty()) eps.add(wan);
        }
        return eps;
    }

    private void togglePhoneHostSharing() {
        if (PhoneHostService.isRunning()) {
            Intent stop = new Intent(this, PhoneHostService.class);
            stop.setAction(PhoneHostService.ACTION_STOP);
            startService(stop);
            updatePhoneHostButtonUi();
            return;
        }
        String secret = etSecret.getText().toString().trim();
        if (secret.isEmpty()) {
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#FCA5A5"));
            tvLoginStatus.setText(tr(
                    "Please enter the pairing secret (must match Desktop RustKVM)",
                    "请输入配对密钥（与台式机 RustKVM 一致）"));
            return;
        }
        ArrayList<String> eps = collectSelectedEndpoints();
        if (eps.isEmpty()) {
            loginStatusIsDefault = false;
            tvLoginStatus.setTextColor(Color.parseColor("#FCA5A5"));
            tvLoginStatus.setText(tr("Please enter at least one server address", "请至少填写一个服务器地址"));
            return;
        }
        SharedPreferences.Editor ed = getSharedPreferences(PREFS, MODE_PRIVATE).edit();
        ed.putString("lan", etLan.getText().toString().trim());
        ed.putString("wg", etWg.getText().toString().trim());
        ed.putString("wan", etWan.getText().toString().trim());
        ed.putInt("route_mode", routeMode);
        if (cbSave.isChecked()) ed.putString("secret", secret);
        ed.apply();

        if (!RustKvmControlService.isServiceActive()) {
            showToast(tr(
                    "Tip: tap '♿ Input' to enable touch control from PC",
                    "提示：可点右侧「♿ 无障碍」开启完整远程触控"));
        }
        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (mpm == null) {
            showToast(tr("Screen capture unavailable on this device", "当前设备不支持屏幕共享"));
            return;
        }
        Intent capIntent;
        if (Build.VERSION.SDK_INT >= 34) {
            capIntent = mpm.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay());
        } else {
            capIntent = mpm.createScreenCaptureIntent();
        }
        startActivityForResult(capIntent, REQ_MEDIA_PROJECTION);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_MEDIA_PROJECTION) {
            if (resultCode == RESULT_OK && data != null) {
                ArrayList<String> eps = collectSelectedEndpoints();
                String secret = etSecret.getText().toString().trim();
                Intent svc = new Intent(this, PhoneHostService.class);
                svc.setAction(PhoneHostService.ACTION_START);
                svc.putExtra(PhoneHostService.EXTRA_RESULT_CODE, resultCode);
                svc.putExtra(PhoneHostService.EXTRA_RESULT_DATA, data);
                svc.putStringArrayListExtra(PhoneHostService.EXTRA_ENDPOINTS, eps);
                svc.putExtra(PhoneHostService.EXTRA_SECRET, secret);
                svc.putExtra(PhoneHostService.EXTRA_ROUTE_MODE, routeMode);
                if (Build.VERSION.SDK_INT >= 26) {
                    startForegroundService(svc);
                } else {
                    startService(svc);
                }
                updatePhoneHostButtonUi();
                // Automatically return to Home screen so PC immediately sees the live phone desktop
                // instead of the login screen (and avoids Android 15/16 password-field black redaction).
                ui.postDelayed(() -> {
                    if (PhoneHostService.isRunning()) {
                        try {
                            moveTaskToBack(true);
                        } catch (Throwable ignored) {}
                    }
                }, 260);
            } else {
                showToast(tr("Screen sharing cancelled", "已取消共享手机屏幕"));
            }
        } else if (requestCode == REQ_SYSTEM_SPEECH) {
            if (resultCode == RESULT_OK && data != null) {
                ArrayList<String> list = data.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS);
                String text = (list != null && !list.isEmpty()) ? list.get(0) : "";
                applyVoiceTranscript(text);
            } else {
                voiceTranscribing = false;
                updateVoiceButtonUi();
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        updatePhoneHostButtonUi();
        if (client != null && client.isAuthed()) {
            applyImmersive(true);
            sendSimpleJson("keyframe", null, null);
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (modePopup != null && modePopup.isShowing()) {
            modePopup.dismiss();
        }
        if (devicePopup != null && devicePopup.isShowing()) {
            devicePopup.dismiss();
        }
        stopBackspaceRepeat();
        cancelCloseKbHold();
        cancelSoftKbGuard();
        destroyVoiceRecognizer();
        if (client != null) client.close();
        media.releaseAll();
    }

    /** Razor-sharp compact native vector Windows pointer overlay (zero H.264 blur, zero view obstruction). */
    private static final class CursorOverlayView extends View {
        private final Paint shadowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path arrowPath = new Path();
        private boolean visible = false;
        private float cx, cy;
        private int shape = 0; // 0=arrow, 1=ibeam
        private boolean dragging = false;

        CursorOverlayView(Context ctx) {
            super(ctx);
            float d = ctx.getResources().getDisplayMetrics().density;
            shadowPaint.setStyle(Paint.Style.FILL);
            shadowPaint.setColor(Color.parseColor("#55000000"));
            fillPaint.setStyle(Paint.Style.FILL);
            fillPaint.setColor(Color.WHITE);
            strokePaint.setStyle(Paint.Style.STROKE);
            strokePaint.setColor(Color.parseColor("#0F172A"));
            strokePaint.setStrokeWidth(d * 1.15f);
            strokePaint.setStrokeJoin(Paint.Join.ROUND);
            strokePaint.setStrokeCap(Paint.Cap.ROUND);
        }

        void setCursorState(boolean vis, float x, float y, int sh, boolean drag) {
            boolean changed = (vis != visible) || (sh != shape) || (drag != dragging)
                    || (vis && (Math.abs(x - cx) > 0.25f || Math.abs(y - cy) > 0.25f));
            this.visible = vis;
            this.cx = x;
            this.cy = y;
            this.shape = sh;
            this.dragging = drag;
            if (changed) invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            if (!visible) return;
            float d = getResources().getDisplayMetrics().density;
            canvas.save();
            canvas.translate(cx, cy);

            if (shape == 1) {
                // Compact crisp Windows I-Beam text cursor centered at hotspot
                float hh = d * 5.6f;
                float hw = d * 2.2f;
                strokePaint.setStrokeWidth(d * 2.3f);
                strokePaint.setColor(dragging ? Color.parseColor("#DD1D4ED8") : Color.parseColor("#DD0F172A"));
                canvas.drawLine(0f, -hh, 0f, hh, strokePaint);
                canvas.drawLine(-hw, -hh, hw, -hh, strokePaint);
                canvas.drawLine(-hw, hh, hw, hh, strokePaint);

                strokePaint.setStrokeWidth(d * 1.1f);
                strokePaint.setColor(dragging ? Color.parseColor("#BFDBFE") : Color.WHITE);
                canvas.drawLine(0f, -hh, 0f, hh, strokePaint);
                canvas.drawLine(-hw, -hh, hw, -hh, strokePaint);
                canvas.drawLine(-hw, hh, hw, hh, strokePaint);
                strokePaint.setColor(Color.parseColor("#0F172A"));
            } else {
                // Compact ~62% sharp Windows arrow pointer (hotspot exactly at 0,0)
                final float s = d * 0.62f;
                arrowPath.reset();
                arrowPath.moveTo(0f, 0f);
                arrowPath.lineTo(0f, s * 19.5f);
                arrowPath.lineTo(s * 4.6f, s * 15.0f);
                arrowPath.lineTo(s * 7.8f, s * 21.8f);
                arrowPath.lineTo(s * 10.6f, s * 20.4f);
                arrowPath.lineTo(s * 7.4f, s * 13.7f);
                arrowPath.lineTo(s * 13.8f, s * 13.7f);
                arrowPath.close();

                // Subtle drop shadow
                canvas.save();
                canvas.translate(d * 0.7f, d * 0.9f);
                canvas.drawPath(arrowPath, shadowPaint);
                canvas.restore();

                // Crisp fill (subtle sky-blue tint while LMB is held down for drag, white normally)
                fillPaint.setColor(dragging ? Color.parseColor("#93C5FD") : Color.WHITE);
                canvas.drawPath(arrowPath, fillPaint);
                strokePaint.setStrokeWidth(d * 1.15f);
                strokePaint.setColor(dragging ? Color.parseColor("#1D4ED8") : Color.parseColor("#0F172A"));
                canvas.drawPath(arrowPath, strokePaint);
            }
            canvas.restore();
        }
    }

    /** Minimalist vector Microphone icon placed inside the right edge of the text input box (with live audio pulse). */
    private static final class MicIconView extends View {
        private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF oval = new RectF();
        private int state = 0; // 0=idle, 1=recording, 2=transcribing
        private float level = 0f;

        MicIconView(Context ctx) {
            super(ctx);
            setClickable(true);
            setFocusable(true);
            strokePaint.setStyle(Paint.Style.STROKE);
            strokePaint.setStrokeCap(Paint.Cap.ROUND);
            strokePaint.setStrokeJoin(Paint.Join.ROUND);
            fillPaint.setStyle(Paint.Style.FILL);
        }

        void setState(int next) {
            this.state = next;
            if (next != 1) this.level = 0f;
            invalidate();
        }

        void setLevel(float lv) {
            this.level = lv;
            if (state == 1) invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth();
            float h = getHeight();
            float cx = w * 0.5f;
            float cy = h * 0.5f;
            float d = getResources().getDisplayMetrics().density;

            if (state == 1) {
                // Live pulsing red aura driven by microphone RMS amplitude
                fillPaint.setColor(Color.parseColor("#44EF4444"));
                c.drawCircle(cx, cy, Math.min(w, h) * (0.36f + 0.14f * level), fillPaint);
                fillPaint.setColor(Color.parseColor("#DC2626"));
                c.drawCircle(cx, cy, Math.min(w, h) * 0.36f, fillPaint);
            } else if (state == 2) {
                fillPaint.setColor(Color.parseColor("#333B82F6"));
                c.drawCircle(cx, cy, Math.min(w, h) * 0.38f, fillPaint);
            }

            // Crisp minimalist outline microphone scaled proportionally for compact capsule
            strokePaint.setStrokeWidth(d * 1.55f);
            strokePaint.setColor(state == 1 ? Color.WHITE
                    : (state == 2 ? Color.parseColor("#60A5FA") : Color.parseColor("#CBD5E1")));

            // Capsule body
            float capW = d * 2.45f;
            float capTop = cy - d * 5.6f;
            float capBot = cy + d * 1.1f;
            oval.set(cx - capW, capTop, cx + capW, capBot);
            c.drawRoundRect(oval, capW, capW, strokePaint);

            // Outer U-shaped cradle arc
            float arcR = d * 4.55f;
            oval.set(cx - arcR, cy - d * 3.1f, cx + arcR, cy + d * 3.8f);
            c.drawArc(oval, 0f, 180f, false, strokePaint);

            // Vertical stem
            c.drawLine(cx, cy + d * 3.8f, cx, cy + d * 6.3f, strokePaint);
        }
    }
}
