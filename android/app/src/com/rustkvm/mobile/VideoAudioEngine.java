package com.rustkvm.mobile;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.media.MediaCodec;
import android.media.MediaFormat;
import android.os.Build;
import android.view.Surface;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Zero-copy hardware H.264 decoder (MediaCodec -> SurfaceView) + low-latency 24kHz PCM AudioTrack.
 * Uses native ARM64 RustCore.nativeParseAnnexB() for SPS/PPS/IDR extraction.
 */
public final class VideoAudioEngine {

    public interface SizeListener {
        void onVideoSize(int width, int height);
        void onNeedKeyframe();
    }

    private final Object videoLock = new Object();
    private final Object audioLock = new Object();
    private final SizeListener listener;

    private Surface surface;
    private MediaCodec codec;
    private int configuredW = 0;
    private int configuredH = 0;
    private byte[] lastSps = null;
    private byte[] lastPps = null;
    private boolean waitingForIdr = true;
    private boolean lastIsLaptop = false;
    private long lastSeq = -1;
    private long lastKfReqMs = 0;
    private long ptsUs = 0;
    private final AtomicInteger decodedFrames = new AtomicInteger(0);

    private AudioTrack audioTrack;
    private volatile boolean audioEnabled = false;

    public VideoAudioEngine(SizeListener listener) {
        this.listener = listener;
    }

    public int takeDecodedFrameCount() {
        return decodedFrames.getAndSet(0);
    }

    public void setSurface(Surface s) {
        synchronized (videoLock) {
            if (this.surface != s) {
                releaseCodecLocked();
                this.surface = s;
                this.waitingForIdr = true;
            }
        }
        if (s != null && listener != null) {
            listener.onNeedKeyframe();
        }
    }

    public void resetVideo() {
        synchronized (videoLock) {
            releaseCodecLocked();
            waitingForIdr = true;
            lastSeq = -1;
        }
    }

    private void requestKeyframeThrottled() {
        long now = System.currentTimeMillis();
        if (listener != null && (now - lastKfReqMs) >= 350) {
            lastKfReqMs = now;
            listener.onNeedKeyframe();
        }
    }

    public void feedH264(boolean isLaptop, long seq, int width, int height, boolean isKeyFlag, byte[] annexB) {
        if (annexB == null || annexB.length < 4) return;

        byte[] parsed = RustCore.nativeParseAnnexB(annexB);
        if (parsed == null || parsed.length < 6) return;
        boolean hasCsd = parsed[0] != 0;
        boolean hasIdr = parsed[1] != 0 || isKeyFlag;
        byte[] sps = null;
        byte[] pps = null;
        if (hasCsd) {
            int spsLen = (parsed[2] & 0xFF) | ((parsed[3] & 0xFF) << 8);
            int ppsLen = (parsed[4] & 0xFF) | ((parsed[5] & 0xFF) << 8);
            if (6 + spsLen + ppsLen <= parsed.length && spsLen > 4 && ppsLen > 4) {
                sps = Arrays.copyOfRange(parsed, 6, 6 + spsLen);
                pps = Arrays.copyOfRange(parsed, 6 + spsLen, 6 + spsLen + ppsLen);
            }
        }

        boolean sizeChanged = false;
        boolean needKfAfter = false;
        synchronized (videoLock) {
            if (surface == null || !surface.isValid()) {
                return;
            }
            if (codec != null && lastIsLaptop != isLaptop) {
                // Hard decoder reset whenever source switches between Desktop and Laptop!
                releaseCodecLocked();
                waitingForIdr = true;
                lastSeq = -1;
            }
            if (sps != null && pps != null) {
                boolean needReconfig = codec == null
                        || configuredW != width
                        || configuredH != height
                        || lastSps == null || !Arrays.equals(lastSps, sps)
                        || lastPps == null || !Arrays.equals(lastPps, pps);
                if (needReconfig) {
                    if (!configureCodecLocked(width, height, sps, pps)) {
                        return;
                    }
                    lastIsLaptop = isLaptop;
                    lastSeq = -1;
                    sizeChanged = true;
                }
            }
            if (codec == null) {
                needKfAfter = true;
            } else {
                // Guard against ANY dropped P-frame: infinite-GOP streams corrupt if seq jumps!
                if (!waitingForIdr && !hasIdr && lastSeq >= 0 && seq != lastSeq + 1) {
                    waitingForIdr = true;
                    needKfAfter = true;
                }
                if (waitingForIdr) {
                    if (!hasIdr) {
                        needKfAfter = true;
                    } else {
                        waitingForIdr = false;
                    }
                }
                if (!waitingForIdr) {
                    try {
                        int inIdx = codec.dequeueInputBuffer(15_000);
                        if (inIdx >= 0) {
                            ByteBuffer inBuf = codec.getInputBuffer(inIdx);
                            if (inBuf != null) {
                                inBuf.clear();
                                if (inBuf.capacity() < annexB.length) {
                                    releaseCodecLocked();
                                    waitingForIdr = true;
                                    lastSeq = -1;
                                    needKfAfter = true;
                                } else {
                                    inBuf.put(annexB);
                                    ptsUs += 16_667;
                                    int flags = hasIdr ? MediaCodec.BUFFER_FLAG_KEY_FRAME : 0;
                                    codec.queueInputBuffer(inIdx, 0, annexB.length, ptsUs, flags);
                                    lastSeq = seq;
                                    lastIsLaptop = isLaptop;
                                }
                            }
                        } else {
                            // Input queue momentarily stalled -> require fresh IDR so decoder never desyncs
                            waitingForIdr = true;
                            needKfAfter = true;
                        }
                        if (codec != null) {
                            drainOutputLocked();
                        }
                    } catch (Throwable t) {
                        releaseCodecLocked();
                        waitingForIdr = true;
                        lastSeq = -1;
                        needKfAfter = true;
                    }
                }
            }
        }

        if (needKfAfter) {
            requestKeyframeThrottled();
        }
        if (sizeChanged && listener != null) {
            listener.onVideoSize(width, height);
        }
    }

    private boolean configureCodecLocked(int w, int h, byte[] sps, byte[] pps) {
        releaseCodecLocked();
        if (surface == null || !surface.isValid()) return false;
        try {
            MediaCodec mc = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
            MediaFormat fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, Math.max(64, w), Math.max(64, h));
            fmt.setByteBuffer("csd-0", ByteBuffer.wrap(sps));
            fmt.setByteBuffer("csd-1", ByteBuffer.wrap(pps));
            fmt.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, Math.max(2 * 1024 * 1024, w * h));
            if (Build.VERSION.SDK_INT >= 30) {
                fmt.setInteger(MediaFormat.KEY_LOW_LATENCY, 1);
            }
            try {
                fmt.setInteger(MediaFormat.KEY_OPERATING_RATE, 120);
            } catch (Throwable ignored) {}
            mc.configure(fmt, surface, null, 0);
            try {
                mc.setVideoScalingMode(MediaCodec.VIDEO_SCALING_MODE_SCALE_TO_FIT);
            } catch (Throwable ignored) {}
            mc.start();
            codec = mc;
            configuredW = w;
            configuredH = h;
            lastSps = sps;
            lastPps = pps;
            waitingForIdr = true;
            return true;
        } catch (Throwable t) {
            releaseCodecLocked();
            return false;
        }
    }

    private void drainOutputLocked() {
        if (codec == null) return;
        MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
        for (int i = 0; i < 6; i++) {
            int outIdx = codec.dequeueOutputBuffer(info, i == 0 ? 4_000 : 0);
            if (outIdx >= 0) {
                codec.releaseOutputBuffer(outIdx, true);
                decodedFrames.incrementAndGet();
            } else if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                MediaFormat of = codec.getOutputFormat();
                if (of != null) {
                    int ow = 0, oh = 0;
                    if (of.containsKey("crop-right") && of.containsKey("crop-left")
                            && of.containsKey("crop-bottom") && of.containsKey("crop-top")) {
                        ow = of.getInteger("crop-right") - of.getInteger("crop-left") + 1;
                        oh = of.getInteger("crop-bottom") - of.getInteger("crop-top") + 1;
                    } else if (of.containsKey(MediaFormat.KEY_WIDTH) && of.containsKey(MediaFormat.KEY_HEIGHT)) {
                        ow = of.getInteger(MediaFormat.KEY_WIDTH);
                        oh = of.getInteger(MediaFormat.KEY_HEIGHT);
                    }
                    if (ow > 0 && oh > 0 && listener != null) {
                        listener.onVideoSize(ow, oh);
                    }
                }
            } else {
                break;
            }
        }
    }

    private void releaseCodecLocked() {
        if (codec != null) {
            try { codec.stop(); } catch (Throwable ignored) {}
            try { codec.release(); } catch (Throwable ignored) {}
            codec = null;
        }
        configuredW = 0;
        configuredH = 0;
        lastSps = null;
        lastPps = null;
    }

    public void setAudioEnabled(boolean enable) {
        audioEnabled = enable;
        synchronized (audioLock) {
            if (!enable) {
                releaseAudioLocked();
            }
        }
    }

    public void feedAudio(int sampleRateHz, byte[] pcm, int offset, int len) {
        if (!audioEnabled || len <= 0) return;
        synchronized (audioLock) {
            if (audioTrack == null) {
                try {
                    int minBuf = AudioTrack.getMinBufferSize(
                            sampleRateHz,
                            AudioFormat.CHANNEL_OUT_MONO,
                            AudioFormat.ENCODING_PCM_16BIT);
                    int bufBytes = Math.max(minBuf, 4096);
                    audioTrack = new AudioTrack.Builder()
                            .setAudioAttributes(new AudioAttributes.Builder()
                                    .setUsage(AudioAttributes.USAGE_MEDIA)
                                    .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                                    .build())
                            .setAudioFormat(new AudioFormat.Builder()
                                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                                    .setSampleRate(sampleRateHz)
                                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                                    .build())
                            .setBufferSizeInBytes(bufBytes)
                            .setTransferMode(AudioTrack.MODE_STREAM)
                            .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                            .build();
                    audioTrack.play();
                } catch (Throwable t) {
                    releaseAudioLocked();
                    return;
                }
            }
            try {
                audioTrack.write(pcm, offset, len, AudioTrack.WRITE_NON_BLOCKING);
            } catch (Throwable ignored) {}
        }
    }

    private void releaseAudioLocked() {
        if (audioTrack != null) {
            try { audioTrack.pause(); } catch (Throwable ignored) {}
            try { audioTrack.flush(); } catch (Throwable ignored) {}
            try { audioTrack.release(); } catch (Throwable ignored) {}
            audioTrack = null;
        }
    }

    public void releaseAll() {
        synchronized (videoLock) {
            releaseCodecLocked();
            surface = null;
        }
        synchronized (audioLock) {
            releaseAudioLocked();
        }
    }
}
