package com.rustkvm.mobile;

/** JNI bridge to our zero-dependency ARM64 native Rust core (librust_kvm_android.so). */
public final class RustCore {
    static {
        System.loadLibrary("rust_kvm_android");
    }

    public static native String nativeVersion();
    public static native String nativeHmacSha256Hex(byte[] secret, byte[] msg);
    public static native byte[] nativeParseAnnexB(byte[] annexB);
    public static native byte[] nativePackMouseRel(int dx, int dy);
    public static native byte[] nativePackMouseAbs(int nx, int ny);
    public static native byte[] nativePackMouseBtn(int btn, boolean down);
    public static native byte[] nativePackMouseWheel(int delta, boolean horiz);
    public static native byte[] nativePackKey(int vk, boolean down, boolean ext);
    public static native byte[] nativePackPing(long tsMs);
    public static native long nativeTrackpadAccel(float dx, float dy, float sensitivity);
}
