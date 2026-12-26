package app.teamy.mover;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Single-pass streaming hasher computing both raw file SHA-256 and tag-resilient
 * {@code media_payload_hash} (ITU-T T.81 JPEG compressed bitstream with APP0-APP15 and COM
 * segments skipped). Byte-for-byte compatible with Rust {@code FileStreamHasher}.
 */
final class MediaPayloadHash {
    private static final int CHUNK_SIZE = 64 * 1024;

    private static final int STATE_EXPECT_SOI_0 = 0;
    private static final int STATE_EXPECT_SOI_1 = 1;
    private static final int STATE_EXPECT_MARKER_PREFIX = 2;
    private static final int STATE_EXPECT_MARKER_CODE = 3;
    private static final int STATE_READ_LEN_HI = 4;
    private static final int STATE_READ_LEN_LO = 5;
    private static final int STATE_SEGMENT_BODY = 6;
    private static final int STATE_IN_ENTROPY_SCAN = 7;
    private static final int STATE_IN_ENTROPY_SCAN_SAW_FF = 8;
    private static final int STATE_DONE = 9;
    private static final int STATE_INVALID = 10;

    static final class HashBundle {
        final String fileSha256;
        final String mediaPayloadHash;
        final long sizeBytes;
        final boolean jpegPayload;

        HashBundle(String fileSha256, String mediaPayloadHash, long sizeBytes, boolean jpegPayload) {
            this.fileSha256 = fileSha256;
            this.mediaPayloadHash = mediaPayloadHash;
            this.sizeBytes = sizeBytes;
            this.jpegPayload = jpegPayload;
        }
    }

    private final MessageDigest rawDigest;
    private final MessageDigest jpegDigest;
    private int state = STATE_EXPECT_SOI_0;
    private int currentMarker;
    private boolean currentKeep;
    private boolean currentIsSos;
    private int lengthHi;
    private int segmentRemaining;
    private boolean enterScanAfter;
    private boolean sawSos;
    private boolean sawEoi;
    private long sizeBytes;

    MediaPayloadHash() throws Exception {
        this.rawDigest = MessageDigest.getInstance("SHA-256");
        this.jpegDigest = MessageDigest.getInstance("SHA-256");
    }

    static HashBundle computeBytes(byte[] bytes) throws Exception {
        MediaPayloadHash hasher = new MediaPayloadHash();
        hasher.update(bytes, 0, bytes.length);
        return hasher.finish();
    }

    static HashBundle computeStream(
            InputStream source,
            long totalBytes,
            MoverApi.ProgressListener listener,
            AtomicBoolean cancelled) throws Exception {
        MediaPayloadHash hasher = new MediaPayloadHash();
        byte[] buffer = new byte[CHUNK_SIZE];
        long done = 0L;
        long lastNotify = 0L;
        int n;
        while ((n = source.read(buffer)) != -1) {
            if (cancelled != null && cancelled.get()) {
                throw new IOException("Transfer cancelled.");
            }
            hasher.update(buffer, 0, n);
            done += n;
            if (listener != null && (done - lastNotify >= 256 * 1024 || done == totalBytes)) {
                lastNotify = done;
                listener.onProgress(done, totalBytes);
            }
        }
        return hasher.finish();
    }

    void update(byte[] bytes, int offset, int length) {
        if (length <= 0) return;
        rawDigest.update(bytes, offset, length);
        sizeBytes += length;
        updateJpeg(bytes, offset, length);
    }

    HashBundle finish() {
        String fileSha256 = MoverApi.toHex(rawDigest.digest());
        if (sawSos && sawEoi && state == STATE_DONE) {
            return new HashBundle(fileSha256, MoverApi.toHex(jpegDigest.digest()), sizeBytes, true);
        }
        return new HashBundle(fileSha256, fileSha256, sizeBytes, false);
    }

    private void updateJpeg(byte[] bytes, int offset, int length) {
        int idx = offset;
        int end = offset + length;
        while (idx < end) {
            if (state == STATE_INVALID || state == STATE_DONE) {
                return;
            }
            if (state == STATE_SEGMENT_BODY) {
                int take = Math.min(segmentRemaining, end - idx);
                if (currentKeep && take > 0) {
                    jpegDigest.update(bytes, idx, take);
                }
                idx += take;
                segmentRemaining -= take;
                if (segmentRemaining == 0) {
                    state = enterScanAfter ? STATE_IN_ENTROPY_SCAN : STATE_EXPECT_MARKER_PREFIX;
                }
            } else if (state == STATE_IN_ENTROPY_SCAN) {
                int ffPos = -1;
                for (int i = idx; i < end; i++) {
                    if ((bytes[i] & 0xff) == 0xff) {
                        ffPos = i;
                        break;
                    }
                }
                if (ffPos >= 0) {
                    if (ffPos > idx) {
                        jpegDigest.update(bytes, idx, ffPos - idx);
                    }
                    idx = ffPos + 1;
                    state = STATE_IN_ENTROPY_SCAN_SAW_FF;
                } else {
                    jpegDigest.update(bytes, idx, end - idx);
                    return;
                }
            } else {
                int b = bytes[idx++] & 0xff;
                stepByte(b);
            }
        }
    }

    private void stepByte(int b) {
        switch (state) {
            case STATE_EXPECT_SOI_0:
                state = (b == 0xff) ? STATE_EXPECT_SOI_1 : STATE_INVALID;
                break;
            case STATE_EXPECT_SOI_1:
                if (b == 0xd8) {
                    jpegDigest.update((byte) 0xff);
                    jpegDigest.update((byte) 0xd8);
                    state = STATE_EXPECT_MARKER_PREFIX;
                } else {
                    state = STATE_INVALID;
                }
                break;
            case STATE_EXPECT_MARKER_PREFIX:
                state = (b == 0xff) ? STATE_EXPECT_MARKER_CODE : STATE_INVALID;
                break;
            case STATE_EXPECT_MARKER_CODE:
                if (b == 0xff) {
                    return;
                }
                handleMarker(b);
                break;
            case STATE_READ_LEN_HI:
                lengthHi = b;
                state = STATE_READ_LEN_LO;
                break;
            case STATE_READ_LEN_LO:
                int segmentLen = (lengthHi << 8) | b;
                if (segmentLen < 2) {
                    state = STATE_INVALID;
                    return;
                }
                if (currentKeep) {
                    jpegDigest.update((byte) 0xff);
                    jpegDigest.update((byte) currentMarker);
                    jpegDigest.update((byte) lengthHi);
                    jpegDigest.update((byte) b);
                }
                int payloadLen = segmentLen - 2;
                if (payloadLen == 0) {
                    state = currentIsSos ? STATE_IN_ENTROPY_SCAN : STATE_EXPECT_MARKER_PREFIX;
                } else {
                    segmentRemaining = payloadLen;
                    enterScanAfter = currentIsSos;
                    state = STATE_SEGMENT_BODY;
                }
                break;
            case STATE_IN_ENTROPY_SCAN_SAW_FF:
                if (b == 0x00) {
                    jpegDigest.update((byte) 0xff);
                    jpegDigest.update((byte) 0x00);
                    state = STATE_IN_ENTROPY_SCAN;
                } else if (b == 0xff) {
                    // Skip consecutive fill bytes.
                } else if (b >= 0xd0 && b <= 0xd7) {
                    jpegDigest.update((byte) 0xff);
                    jpegDigest.update((byte) b);
                    state = STATE_IN_ENTROPY_SCAN;
                } else {
                    handleMarker(b);
                }
                break;
            default:
                break;
        }
    }

    private void handleMarker(int marker) {
        if (marker == 0x00 || marker == 0xd8) {
            state = STATE_INVALID;
        } else if (marker == 0xd9) {
            jpegDigest.update((byte) 0xff);
            jpegDigest.update((byte) 0xd9);
            sawEoi = true;
            state = STATE_DONE;
        } else if (marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
            jpegDigest.update((byte) 0xff);
            jpegDigest.update((byte) marker);
            state = STATE_EXPECT_MARKER_PREFIX;
        } else if (marker == 0xda) {
            sawSos = true;
            currentMarker = marker;
            currentKeep = true;
            currentIsSos = true;
            state = STATE_READ_LEN_HI;
        } else if ((marker >= 0xe0 && marker <= 0xef) || marker == 0xfe) {
            currentMarker = marker;
            currentKeep = false;
            currentIsSos = false;
            state = STATE_READ_LEN_HI;
        } else {
            currentMarker = marker;
            currentKeep = true;
            currentIsSos = false;
            state = STATE_READ_LEN_HI;
        }
    }
}
