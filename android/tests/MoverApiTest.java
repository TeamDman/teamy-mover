package app.teamy.mover;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Calendar;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import javax.net.ssl.SSLException;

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
        testFileTimestampFormatting();
        testRemoteEntrySorting();
        testApkVersionParsingAndFormatting();
        testAutoConnectStateMachine();
        testWavingDotGridWaveMath();
        System.out.println("MoverApiTest passed.");
    }

    private static long utcMillis(int year, int month1Based, int day, int hour, int minute, int second) {
        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"), Locale.US);
        cal.clear();
        cal.set(year, month1Based - 1, day, hour, minute, second);
        return cal.getTimeInMillis();
    }

    private static void testFileTimestampFormatting() {
        TimeZone utc = TimeZone.getTimeZone("UTC");
        long now = utcMillis(2026, 12, 29, 17, 16, 0);

        // Fallback resolution from optional modified_unix_ms + legacy modified_unix seconds.
        assertEquals("1760000600750",
                String.valueOf(FileTimestampFormatter.resolveModifiedUnixMs(Long.valueOf(1_760_000_600_750L), 1_760_000_600L)),
                "resolve prefers ms");
        assertEquals("1760000600000",
                String.valueOf(FileTimestampFormatter.resolveModifiedUnixMs(null, 1_760_000_600L)),
                "resolve falls back to legacy seconds");
        assertEquals("0",
                String.valueOf(FileTimestampFormatter.resolveModifiedUnixMs(Long.valueOf(0L), 0L)),
                "resolve unknown timestamp");

        // Unavailable timestamp renders empty.
        assertEquals("", FileTimestampFormatter.formatActivityTimestamp(0L, now, utc), "zero ts");
        assertEquals("", FileTimestampFormatter.formatActivityTimestamp(-5L, now, utc), "negative ts");

        // Today: just now, seconds, minutes, hours + 24h clock time.
        assertEquals("just now · 17:15",
                FileTimestampFormatter.formatActivityTimestamp(now - 5_000L, now, utc), "5s ago");
        assertEquals("35s ago · 17:15",
                FileTimestampFormatter.formatActivityTimestamp(now - 35_000L, now, utc), "35s ago");
        assertEquals("2m ago · 17:14",
                FileTimestampFormatter.formatActivityTimestamp(now - 120_000L, now, utc), "2m ago");
        assertEquals("3h ago · 14:16",
                FileTimestampFormatter.formatActivityTimestamp(now - 3L * 3_600_000L, now, utc), "3h ago");

        // Minor desktop-vs-phone future clock skew stays calm ("just now · HH:mm").
        assertEquals("just now · 17:16",
                FileTimestampFormatter.formatActivityTimestamp(now + 30_000L, now, utc), "minor clock skew");
        // Larger future timestamps show explicit date.
        assertEquals("Dec 29 19:16",
                FileTimestampFormatter.formatActivityTimestamp(now + 2L * 3_600_000L, now, utc), "future same year");

        // Yesterday, earlier same year, and previous year.
        long yesterdayEvening = utcMillis(2026, 12, 28, 19, 22, 0);
        assertEquals("Yesterday 19:22",
                FileTimestampFormatter.formatActivityTimestamp(yesterdayEvening, now, utc), "yesterday");
        long twoDaysAgo = utcMillis(2026, 12, 27, 14, 40, 0);
        assertEquals("Dec 27 14:40",
                FileTimestampFormatter.formatActivityTimestamp(twoDaysAgo, now, utc), "earlier same year");
        long lastYear = utcMillis(2025, 12, 27, 14, 40, 0);
        assertEquals("Dec 27, 2025 14:40",
                FileTimestampFormatter.formatActivityTimestamp(lastYear, now, utc), "previous year");

        // Midnight crossing: 7m ago at 00:05 stays relative; 8h ago shows Yesterday (including across year boundary!).
        long earlyNewYear = utcMillis(2027, 1, 1, 0, 5, 0);
        long lateNewYearEve = utcMillis(2026, 12, 31, 23, 58, 0);
        assertEquals("7m ago · 23:58",
                FileTimestampFormatter.formatActivityTimestamp(lateNewYearEve, earlyNewYear, utc), "midnight crossing <1h");
        long morningNewYear = utcMillis(2027, 1, 1, 9, 30, 0);
        assertEquals("Yesterday 23:58",
                FileTimestampFormatter.formatActivityTimestamp(lateNewYearEve, morningNewYear, utc), "yesterday across year boundary");

        // Freshness accent window (<= 15m).
        if (!FileTimestampFormatter.isFresh(now - 2L * 60_000L, now)) {
            throw new AssertionError("2m ago should be fresh");
        }
        if (FileTimestampFormatter.isFresh(now - 20L * 60_000L, now)) {
            throw new AssertionError("20m ago should not be fresh");
        }
        if (FileTimestampFormatter.isFresh(0L, now)) {
            throw new AssertionError("0L should not be fresh");
        }

        // Combined file/folder metadata rows.
        assertEquals("1.50 MiB · 2m ago · 17:14",
                FileTimestampFormatter.formatFileMeta(false, 1_572_864L, now - 120_000L, now, utc), "file meta");
        assertEquals("512 B",
                FileTimestampFormatter.formatFileMeta(false, 512L, 0L, now, utc), "file meta no ts");
        assertEquals("Folder · Yesterday 19:22",
                FileTimestampFormatter.formatFileMeta(true, 0L, yesterdayEvening, now, utc), "dir meta");
        assertEquals("Folder",
                FileTimestampFormatter.formatFileMeta(true, 0L, 0L, now, utc), "dir meta no ts");
    }

    private static void testRemoteEntrySorting() {
        List<RemoteEntry> input = Arrays.asList(
                new RemoteEntry("teamy-mover-android-0.3.1.apk", false, 1000L, 1_760_000_100_000L, 0L),
                new RemoteEntry("beta.apk", false, 1000L, 1_760_000_500_000L, 0L),
                new RemoteEntry("Alpha.apk", false, 1000L, 1_760_000_500_000L, 0L),
                new RemoteEntry("teamy-mover-android-0.3.2-signed.apk", false, 2000L, 1_760_000_900_000L, 0L),
                new RemoteEntry("archive", true, 0L, 1_760_000_010_000L, 0L));

        List<RemoteEntry> byNewest = RemoteEntry.sorted(input, RemoteEntry.SortMode.NEWEST);
        assertEquals("archive", byNewest.get(0).name, "newest[0] dir first");
        assertEquals("teamy-mover-android-0.3.2-signed.apk", byNewest.get(1).name, "newest[1] freshest apk");
        assertEquals("Alpha.apk", byNewest.get(2).name, "newest[2] tie alpha");
        assertEquals("beta.apk", byNewest.get(3).name, "newest[3] tie beta");
        assertEquals("teamy-mover-android-0.3.1.apk", byNewest.get(4).name, "newest[4] oldest");

        List<RemoteEntry> byName = RemoteEntry.sorted(input, RemoteEntry.SortMode.NAME);
        assertEquals("archive", byName.get(0).name, "name[0] dir first");
        assertEquals("Alpha.apk", byName.get(1).name, "name[1]");
        assertEquals("beta.apk", byName.get(2).name, "name[2]");
        assertEquals("teamy-mover-android-0.3.1.apk", byName.get(3).name, "name[3]");
        assertEquals("teamy-mover-android-0.3.2-signed.apk", byName.get(4).name, "name[4]");
    }

    private static void testApkVersionParsingAndFormatting() {
        TimeZone utc = TimeZone.getTimeZone("UTC");
        long now = utcMillis(2026, 12, 29, 19, 38, 0);

        ApkVersionInfo mover = ApkVersionInfo.of("app.teamy.mover", "0.3.3", Long.valueOf(7L));
        if (mover == null || !mover.hasVersion()) {
            throw new AssertionError("Expected non-null ApkVersionInfo with version");
        }
        assertEquals("v0.3.3 (7)", mover.displayBadge(), "mover badge");
        assertEquals("Version: v0.3.3 (7)\nPackage: app.teamy.mover", mover.formatDialogSummary(), "mover dialog summary");

        ApkVersionInfo alreadyPrefixed = ApkVersionInfo.of("com.example.game", "v0.30", Long.valueOf(30L));
        assertEquals("v0.30 (30)", alreadyPrefixed.displayBadge(), "v-prefixed badge");

        ApkVersionInfo upperV = ApkVersionInfo.of(null, "V1.2.0", Long.valueOf(12L));
        assertEquals("v1.2.0 (12)", upperV.displayBadge(), "uppercase V badge");
        assertEquals("Version: v1.2.0 (12)", upperV.formatDialogSummary(), "version-only dialog summary");

        ApkVersionInfo nameOnly = ApkVersionInfo.of("com.example.beta", "1.0-rc1", null);
        assertEquals("v1.0-rc1", nameOnly.displayBadge(), "name-only badge");

        ApkVersionInfo codeOnly = ApkVersionInfo.of("com.example.codeonly", "   ", Long.valueOf(42L));
        assertEquals("code 42", codeOnly.displayBadge(), "code-only badge");

        ApkVersionInfo pkgOnly = ApkVersionInfo.of("com.example.pkgonly", null, null);
        if (pkgOnly == null || pkgOnly.hasVersion()) {
            throw new AssertionError("Package-only info must not claim hasVersion()");
        }
        assertEquals("", pkgOnly.displayBadge(), "package-only badge");
        assertEquals("Package: com.example.pkgonly", pkgOnly.formatDialogSummary(), "package-only dialog summary");

        if (ApkVersionInfo.of("  ", "", Long.valueOf(-1L)) != null) {
            throw new AssertionError("All-empty / negative versionCode must return null");
        }

        // Field parsing helpers used by ApkVersionInfo.fromJson(...)
        assertEquals("0.3.3", ApkVersionInfo.parseOptionalString("  0.3.3  "), "parseOptionalString trims");
        if (ApkVersionInfo.parseOptionalString(null) != null
                || ApkVersionInfo.parseOptionalString("   ") != null
                || ApkVersionInfo.parseOptionalString(Integer.valueOf(123)) != null) {
            throw new AssertionError("parseOptionalString must reject null, blank, and non-string values");
        }
        assertEquals("7", String.valueOf(ApkVersionInfo.parseOptionalVersionCode(Integer.valueOf(7))), "parse int code");
        assertEquals("8589934622",
                String.valueOf(ApkVersionInfo.parseOptionalVersionCode(Long.valueOf((2L << 32) | 30L))),
                "parse 64-bit long versionCodeMajor");
        assertEquals("30", String.valueOf(ApkVersionInfo.parseOptionalVersionCode(" 30 ")), "parse string code");
        if (ApkVersionInfo.parseOptionalVersionCode(Integer.valueOf(-5)) != null
                || ApkVersionInfo.parseOptionalVersionCode("abc") != null
                || ApkVersionInfo.parseOptionalVersionCode(Boolean.TRUE) != null) {
            throw new AssertionError("parseOptionalVersionCode must reject negative/invalid values");
        }

        // Row formatting with APK badge prefix
        assertEquals("v0.30 (30) · 214.0 KiB · 2m ago · 19:36",
                FileTimestampFormatter.formatFileMeta(
                        false, 214L * 1024L, now - 120_000L, now, utc, alreadyPrefixed.displayBadge()),
                "apk file meta with badge");
        assertEquals("v0.3.3 (7) · 512 B",
                FileTimestampFormatter.formatFileMeta(false, 512L, 0L, now, utc, mover.displayBadge()),
                "apk file meta without timestamp");
        assertEquals("Folder",
                FileTimestampFormatter.formatFileMeta(true, 0L, 0L, now, utc, mover.displayBadge()),
                "folder ignores apk badge");

        // RemoteEntry retains ApkVersionInfo through sorting and ignores it on directories.
        RemoteEntry apkEntry = new RemoteEntry("app-release.apk", false, 214L * 1024L, now - 120_000L, 0L, mover);
        RemoteEntry dirEntry = new RemoteEntry("builds", true, 0L, now - 300_000L, 0L, mover);
        assertEquals("v0.3.3 (7)", apkEntry.apkVersionBadge(), "remote apk badge");
        assertEquals("", dirEntry.apkVersionBadge(), "dir entry clears apk version");
        List<RemoteEntry> sorted = RemoteEntry.sorted(Arrays.asList(apkEntry, dirEntry), RemoteEntry.SortMode.NEWEST);
        assertEquals("builds", sorted.get(0).name, "sorted dir first");
        assertEquals("v0.3.3 (7)", sorted.get(1).apkVersionBadge(), "sorted retains apkVersion");
    }

    private static void testAutoConnectStateMachine() {
        // Bounded exponential backoff delays.
        long[] expectedDelays = { 1_000L, 1_500L, 2_500L, 4_000L, 6_000L, 8_000L, 8_000L, 8_000L };
        for (int i = 0; i < expectedDelays.length; i++) {
            assertEquals(String.valueOf(expectedDelays[i]),
                    String.valueOf(AutoConnectState.retryDelayMs(i + 1)),
                    "retryDelayMs(" + (i + 1) + ")");
        }

        AutoConnectState state = new AutoConnectState();
        assertEquals("IDLE", state.phase().name(), "initial phase");
        int gen1 = state.begin();
        assertEquals("CONNECTING", state.phase().name(), "after begin");
        assertEquals("Connecting…", state.headline(), "initial headline");
        assertEquals("", state.quietDetail(0), "initial quiet detail");
        assertEquals("2 files ready to send", state.quietDetail(2), "initial share detail");

        // Transient 502 while desktop starts -> bounded retry.
        AutoConnectState.RetryDecision d1 = state.onAttemptFailed(
                gen1, new MoverApi.HttpStatusException(502, "Desktop returned HTTP 502."));
        if (d1.ignored || !d1.shouldRetry || d1.authRejected) {
            throw new AssertionError("HTTP 502 should retry");
        }
        assertEquals("1000", String.valueOf(d1.delayMs), "1st retry delay");
        assertEquals("WAITING_RETRY", state.phase().name(), "phase waiting retry");
        assertEquals("Waiting for desktop…", state.headline(), "retry headline");
        assertEquals("Desktop server offline · retrying automatically", state.quietDetail(0), "502 detail");

        // Stale generation failure is ignored.
        AutoConnectState.RetryDecision stale = state.onAttemptFailed(gen1 - 1, new ConnectException("refused"));
        if (!stale.ignored) {
            throw new AssertionError("Stale generation must be ignored");
        }

        // Advance to attempt 2, simulate DNS unresolved while Tailscale wakes up.
        if (!state.beginNextAttempt(gen1)) {
            throw new AssertionError("Expected beginNextAttempt to succeed");
        }
        assertEquals("2", String.valueOf(state.attempt()), "attempt 2");
        AutoConnectState.RetryDecision d2 = state.onAttemptFailed(gen1, new UnknownHostException("ts.net"));
        if (!d2.shouldRetry || d2.delayMs != 1_500L) {
            throw new AssertionError("2nd retry should wait 1500ms");
        }
        assertEquals("Waiting for Tailscale · retrying automatically", state.quietDetail(0), "dns detail");

        // Advance to attempt 3 -> server responds -> connected!
        if (!state.beginNextAttempt(gen1)) {
            throw new AssertionError("Expected attempt 3");
        }
        if (!state.onConnected(gen1)) {
            throw new AssertionError("Expected onConnected to succeed");
        }
        assertEquals("CONNECTED", state.phase().name(), "connected phase");
        if (state.isActive()) {
            throw new AssertionError("Connected state must not be active");
        }

        // Auth rejection must stop retrying immediately rather than looping forever.
        int gen2 = state.begin();
        AutoConnectState.RetryDecision auth = state.onAttemptFailed(
                gen2, new MoverApi.AuthRejectedException("Desktop rejected the transfer token."));
        if (auth.ignored || auth.shouldRetry || !auth.authRejected) {
            throw new AssertionError("Auth rejection must stop retries");
        }
        assertEquals("AUTH_REJECTED", state.phase().name(), "auth rejected phase");
        assertEquals("Desktop rejected the transfer token.", auth.message, "auth message");

        // Cancel invalidates active generation so late callbacks are ignored.
        int gen3 = state.begin();
        state.cancel();
        assertEquals("IDLE", state.phase().name(), "cancelled phase");
        if (state.onConnected(gen3)) {
            throw new AssertionError("Cancelled generation must not connect");
        }
        if (!state.onAttemptFailed(gen3, new SocketTimeoutException("late")).ignored) {
            throw new AssertionError("Cancelled generation failure must be ignored");
        }
        if (!state.onAttemptFailed(gen3, new SSLException("late")).ignored) {
            throw new AssertionError("Cancelled SSL failure must be ignored");
        }
        if (!state.onAttemptFailed(gen3, new IOException("late")).ignored) {
            throw new AssertionError("Cancelled IO failure must be ignored");
        }
    }

    private static void testWavingDotGridWaveMath() {
        double min = Double.POSITIVE_INFINITY;
        double max = Double.NEGATIVE_INFINITY;
        for (int p = 0; p < 16; p++) {
            double phase = p * 0.4;
            for (int r = 0; r < 12; r++) {
                for (int c = 0; c < 12; c++) {
                    double v = WavingDotGridView.waveSample(c, r, phase);
                    if (Double.isNaN(v) || Double.isInfinite(v) || v < -1.0001 || v > 1.0001) {
                        throw new AssertionError("waveSample out of bounds: " + v);
                    }
                    if (v < min) min = v;
                    if (v > max) max = v;
                }
            }
        }
        if (!(min < -0.5 && max > 0.5)) {
            throw new AssertionError("waveSample range too narrow: [" + min + ", " + max + "]");
        }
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
