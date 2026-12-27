package app.teamy.mover;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

public final class MoverApiTest {
    public static void main(String[] args) throws Exception {
        String token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String[] parsed = MoverApi.parseConnectionString(
                "teamy-mover:v1 https://desktop.tailnet.ts.net:8444 " + token);
        assertEquals("https://desktop.tailnet.ts.net:8444", parsed[0], "origin");
        assertEquals(token, parsed[1], "token");

        assertThrows(() -> MoverApi.parseConnectionString("teamy-git:v1 https://desktop.tailnet.ts.net:8444 " + token));
        assertThrows(() -> MoverApi.validateOrigin("http://desktop.tailnet.ts.net:8444"));
        assertThrows(() -> MoverApi.validateOrigin("https://example.com:8444"));
        assertThrows(() -> MoverApi.validateOrigin("https://desktop.tailnet.ts.net/path"));

        assertEquals("meta%20export%2B1.zip", MoverApi.percentEncode("meta export+1.zip"), "percentEncode");
        assertEquals("1.50 MiB", MoverApi.formatBytes(1572864L), "formatBytes MiB");
        assertEquals("512 B", MoverApi.formatBytes(512L), "formatBytes B");

        testJpegPayloadHashMatchesRust();
        testMimeTypeGuessing();
        testClipboardHelpers();
        System.out.println("MoverApiTest passed.");
    }

    private static void testClipboardHelpers() {
        assertEquals("https://example.org/docs?q=1",
                MoverApi.extractOpenableUrl("  https://example.org/docs?q=1  "), "https link");
        assertEquals("http://127.0.0.1:7356",
                MoverApi.extractOpenableUrl("http://127.0.0.1:7356"), "http link");
        assertEquals("teamy-broker-connect://pair/abc123",
                MoverApi.extractOpenableUrl("teamy-broker-connect://pair/abc123"), "broker deep link");
        if (MoverApi.extractOpenableUrl("javascript:alert(1)") != null) {
            throw new AssertionError("javascript: URL must not be openable");
        }
        if (MoverApi.extractOpenableUrl("https://example.org two words") != null) {
            throw new AssertionError("text with spaces must not be openable");
        }
        if (MoverApi.extractOpenableUrl("plain connection string") != null) {
            throw new AssertionError("plain text must not be openable");
        }
        if (MoverApi.extractOpenableUrl("https://") != null) {
            throw new AssertionError("hostless https:// must not be openable");
        }

        long now = 1_750_000_000_000L;
        assertEquals("just now", MoverApi.formatRelativeAge(now - 2_000L, now), "age just now");
        assertEquals("35s ago", MoverApi.formatRelativeAge(now - 35_000L, now), "age secs");
        assertEquals("7m ago", MoverApi.formatRelativeAge(now - 420_000L, now), "age mins");
        assertEquals("3h ago", MoverApi.formatRelativeAge(now - 10_800_000L, now), "age hours");
        assertEquals("2d ago", MoverApi.formatRelativeAge(now - 172_800_000L, now), "age days");
        assertEquals("unknown", MoverApi.formatRelativeAge(0L, now), "age unknown");

        assertEquals("hello world", MoverApi.clipboardPreview("  hello\r\n\tworld ", 40), "preview collapse");
        assertEquals("abcd…", MoverApi.clipboardPreview("abcdefghij", 5), "preview truncate");
        assertEquals("clip-0123456789abcdef", MoverApi.percentEncode("clip-0123456789abcdef"), "clip id encode");
    }

    private static void testMimeTypeGuessing() {
        assertEquals("application/vnd.android.package-archive",
                LocalDocuments.guessMimeType("teamy-mover-android-0.3.0.apk"), "apk mime");
        assertEquals("image/jpeg", LocalDocuments.guessMimeType("20230212_072350.JPG"), "jpg mime");
        assertEquals("image/png", LocalDocuments.guessMimeType("screenshot.png"), "png mime");
        assertEquals("video/mp4", LocalDocuments.guessMimeType("clip.mp4"), "mp4 mime");
        assertEquals("application/pdf", LocalDocuments.guessMimeType("manual.pdf"), "pdf mime");
        assertEquals("text/plain", LocalDocuments.guessMimeType("notes.md"), "md mime");
        assertEquals("application/octet-stream", LocalDocuments.guessMimeType("noext"), "fallback mime");
        if (!LocalDocuments.isApkFilename("Teamy.APK") || LocalDocuments.isApkFilename("photo.jpg")) {
            throw new AssertionError("isApkFilename failed");
        }
    }

    private static void testJpegPayloadHashMatchesRust() throws Exception {
        byte[] bare = syntheticJpeg();
        byte[] tagged = syntheticJpeg(
                makeSegment(0xe0, "JFIF\0\u0001\u0001\0\0\u0001\0\u0001\0\0".getBytes(StandardCharsets.ISO_8859_1)),
                makeSegment(0xe1, "http://ns.adobe.com/xap/1.0/\0<dc:subject>vacation;sunset</dc:subject>".getBytes(StandardCharsets.UTF_8)),
                makeSegment(0xea, new byte[] { 0x1c, (byte) 0xea, 0x00, 0x00, 0x00, 0x08 }),
                makeSegment(0xed, "Photoshop 3.0\0tag-data".getBytes(StandardCharsets.UTF_8)),
                makeSegment(0xfe, "tagged on desktop".getBytes(StandardCharsets.UTF_8))
        );

        MediaPayloadHash.HashBundle bareBundle = MediaPayloadHash.computeBytes(bare);
        MediaPayloadHash.HashBundle taggedBundle = MediaPayloadHash.computeBytes(tagged);

        if (!bareBundle.jpegPayload || !taggedBundle.jpegPayload) {
            throw new AssertionError("Expected jpegPayload=true for valid JPEGs");
        }
        if (bareBundle.fileSha256.equals(taggedBundle.fileSha256)) {
            throw new AssertionError("Expected raw file SHA-256 to change when metadata segments are added");
        }
        assertEquals(bareBundle.mediaPayloadHash, taggedBundle.mediaPayloadHash, "jpeg media_payload_hash stability");
        assertEquals(bareBundle.fileSha256, bareBundle.mediaPayloadHash, "bare jpeg media hash equals raw sha");
        // Cross-language vector shared with src/backup/file_hash_bundle.rs
        assertEquals(
                "4dbb2d6b3721cf449ca6ddfc3c064e5ce197ebc5bc2dd0e7ae10d9f71b8b86e8",
                taggedBundle.mediaPayloadHash,
                "cross-language Rust/Java JPEG payload hash");

        // 1-byte streaming stress test
        MediaPayloadHash streamHasher = new MediaPayloadHash();
        for (byte b : tagged) {
            streamHasher.update(new byte[] { b }, 0, 1);
        }
        MediaPayloadHash.HashBundle streamed = streamHasher.finish();
        assertEquals(taggedBundle.fileSha256, streamed.fileSha256, "1-byte stream fileSha256");
        assertEquals(taggedBundle.mediaPayloadHash, streamed.mediaPayloadHash, "1-byte stream mediaPayloadHash");

        // Non-JPEG falls back to raw file SHA-256
        byte[] png = new byte[] { (byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 1, 2, 3 };
        MediaPayloadHash.HashBundle pngBundle = MediaPayloadHash.computeBytes(png);
        if (pngBundle.jpegPayload) {
            throw new AssertionError("Non-JPEG must not report jpegPayload=true");
        }
        assertEquals(pngBundle.fileSha256, pngBundle.mediaPayloadHash, "non-jpeg fallback");
    }

    private static byte[] syntheticJpeg(byte[]... extraSegments) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xff);
        out.write(0xd8);
        for (byte[] seg : extraSegments) {
            out.write(seg, 0, seg.length);
        }
        byte[] dqt = new byte[] { (byte) 0xff, (byte) 0xdb, 0x00, 0x06, 0x00, 0x10, 0x11, 0x12 };
        byte[] sof0 = new byte[] { (byte) 0xff, (byte) 0xc0, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01 };
        byte[] sos = new byte[] { (byte) 0xff, (byte) 0xda, 0x00, 0x04, 0x01, 0x00 };
        byte[] scan = new byte[] { 0x12, 0x34, (byte) 0xff, 0x00, 0x56, (byte) 0xff, (byte) 0xd0, 0x78, (byte) 0x9a };
        byte[] eoi = new byte[] { (byte) 0xff, (byte) 0xd9 };
        out.write(dqt, 0, dqt.length);
        out.write(sof0, 0, sof0.length);
        out.write(sos, 0, sos.length);
        out.write(scan, 0, scan.length);
        out.write(eoi, 0, eoi.length);
        return out.toByteArray();
    }

    private static byte[] makeSegment(int marker, byte[] payload) {
        int len = payload.length + 2;
        byte[] out = new byte[payload.length + 4];
        out[0] = (byte) 0xff;
        out[1] = (byte) marker;
        out[2] = (byte) ((len >>> 8) & 0xff);
        out[3] = (byte) (len & 0xff);
        System.arraycopy(payload, 0, out, 4, payload.length);
        return out;
    }

    private static void assertEquals(String expected, String actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
    }

    private static void assertThrows(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalArgumentException");
    }
}
