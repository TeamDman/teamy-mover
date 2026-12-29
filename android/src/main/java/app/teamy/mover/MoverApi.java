package app.teamy.mover;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONArray;
import org.json.JSONObject;

/** Authenticated HTTPS client for `teamy-mover serve` exposed over Tailscale Serve. */
final class MoverApi {
    private static final int MAX_JSON_BYTES = 4 * 1024 * 1024;
    private static final int CHUNK_SIZE = 64 * 1024;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    interface ProgressListener {
        void onProgress(long doneBytes, long totalBytes);
    }

    static final class DownloadResult {
        final long bytes;
        final String sha256;

        DownloadResult(long bytes, String sha256) {
            this.bytes = bytes;
            this.sha256 = sha256;
        }
    }

    /** Thrown when desktop explicitly rejects the bearer token (HTTP 401/403). */
    static final class AuthRejectedException extends IOException {
        AuthRejectedException(String message) {
            super(message);
        }
    }

    /** Thrown when the HTTPS endpoint returns a non-2xx status (e.g. Tailscale Serve HTTP 502 while desktop starts). */
    static final class HttpStatusException extends IOException {
        final int statusCode;

        HttpStatusException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }
    }

    /** Thrown when desktop refuses an upload with HTTP 409 because of an active tombstone. */
    static final class TombstonedException extends IOException {
        final String tombstoneId;
        final String reason;
        final String initiatedBy;
        final long createdAtMs;

        TombstonedException(String message, String tombstoneId, String reason, String initiatedBy, long createdAtMs) {
            super(message);
            this.tombstoneId = tombstoneId;
            this.reason = reason;
            this.initiatedBy = initiatedBy;
            this.createdAtMs = createdAtMs;
        }
    }

    private final URI origin;
    private final String token;

    MoverApi(String origin, String token) {
        this.origin = validateOrigin(origin);
        if (token == null || !token.matches("[0-9A-Fa-f]{64}")) {
            throw new IllegalArgumentException("Enter the 64-character transfer token from Teamy Desktop.");
        }
        this.token = token;
    }

    String originString() {
        return origin.toString();
    }

    static String[] parseConnectionString(CharSequence value) {
        if (value == null || value.length() > 512) {
            throw new IllegalArgumentException("Copy a Teamy Mover connection string first.");
        }
        String[] fields = value.toString().trim().split("\\s+", 4);
        if (fields.length != 3 || !fields[0].equals("teamy-mover:v1")
                || !fields[2].matches("[0-9A-Fa-f]{64}")) {
            throw new IllegalArgumentException("That is not a valid Teamy Mover connection string.");
        }
        return new String[] { validateOrigin(fields[1]).toString(), fields[2] };
    }

    static URI validateOrigin(String value) {
        URI uri;
        try {
            uri = URI.create(value == null ? "" : value.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Enter the desktop's Tailscale HTTPS address.");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || !uri.getHost().toLowerCase(Locale.ROOT).endsWith(".ts.net")
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !("".equals(uri.getRawPath()) || "/".equals(uri.getRawPath()))
                || (uri.getPort() != -1 && (uri.getPort() < 1 || uri.getPort() > 65535))) {
            throw new IllegalArgumentException("Use the HTTPS .ts.net server address, without a path.");
        }
        return URI.create("https://" + uri.getRawAuthority());
    }

    static String percentEncode(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length + 16);
        for (byte raw : bytes) {
            int b = raw & 0xff;
            if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
                    || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.' || b == '~') {
                out.append((char) b);
            } else {
                out.append('%');
                out.append(Character.toUpperCase(HEX[(b >>> 4) & 0x0f]));
                out.append(Character.toUpperCase(HEX[b & 0x0f]));
            }
        }
        return out.toString();
    }

    static String formatBytes(long bytes) {
        if (bytes < 0) return "?";
        if (bytes < 1024) return bytes + " B";
        double kib = bytes / 1024.0;
        if (kib < 1024.0) return String.format(Locale.US, "%.1f KiB", kib);
        double mib = kib / 1024.0;
        if (mib < 1024.0) return String.format(Locale.US, "%.2f MiB", mib);
        return String.format(Locale.US, "%.2f GiB", mib / 1024.0);
    }

    static String toHex(byte[] digest) {
        char[] out = new char[digest.length * 2];
        for (int i = 0; i < digest.length; i++) {
            int b = digest[i] & 0xff;
            out[i * 2] = HEX[(b >>> 4) & 0x0f];
            out[i * 2 + 1] = HEX[b & 0x0f];
        }
        return new String(out);
    }

    static String computeSha256(
            InputStream source,
            long totalBytes,
            ProgressListener listener,
            AtomicBoolean cancelled) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[CHUNK_SIZE];
        long done = 0;
        long lastNotify = 0;
        int n;
        while ((n = source.read(buffer)) != -1) {
            if (cancelled != null && cancelled.get()) {
                throw new IOException("Transfer cancelled.");
            }
            md.update(buffer, 0, n);
            done += n;
            if (listener != null && (done - lastNotify >= 256 * 1024 || done == totalBytes)) {
                lastNotify = done;
                listener.onProgress(done, totalBytes);
            }
        }
        return toHex(md.digest());
    }

    JSONObject info() throws Exception {
        return getJson("/v1/info", 8000, 15000);
    }

    JSONObject info(int connectTimeoutMs, int readTimeoutMs) throws Exception {
        return getJson("/v1/info", connectTimeoutMs, readTimeoutMs);
    }

    JSONObject list(String rootId, String relativePath) throws Exception {
        String query = "/v1/list?root=" + percentEncode(rootId)
                + "&path=" + percentEncode(relativePath == null ? "" : relativePath);
        return getJson(query);
    }

    JSONObject listClipboard() throws Exception {
        return getJson("/v1/clipboard");
    }

    JSONObject shareClipboard(String text, String label) throws Exception {
        if (text == null || text.trim().isEmpty()) {
            throw new IllegalArgumentException("Clipboard text is empty.");
        }
        JSONObject req = new JSONObject();
        req.put("version", 1);
        req.put("text", text);
        req.put("source", "phone");
        if (label != null && !label.trim().isEmpty()) {
            req.put("label", label.trim());
        }
        return postJson("/v1/clipboard", req, 201);
    }

    JSONObject deleteClipboard(String id) throws Exception {
        if (id == null || id.trim().isEmpty()) {
            throw new IllegalArgumentException("Clipboard entry ID is required.");
        }
        return deleteJson("/v1/clipboard?id=" + percentEncode(id.trim()));
    }

    static String extractOpenableUrl(String raw) {
        if (raw == null) return null;
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.length() > 2048) return null;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (Character.isWhitespace(c) || Character.isISOControl(c)) {
                return null;
            }
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        boolean webUrl = lower.startsWith("https://") || lower.startsWith("http://");
        boolean customLink = lower.startsWith("teamy-broker-connect://") || lower.startsWith("teamy-mover://");
        if (!webUrl && !customLink) {
            return null;
        }
        try {
            URI uri = URI.create(trimmed);
            if (webUrl) {
                return (uri.getHost() != null && !uri.getHost().isEmpty()) ? trimmed : null;
            }
            String ssp = uri.getRawSchemeSpecificPart();
            return (ssp != null && ssp.length() > 2) ? trimmed : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    static String formatRelativeAge(long timestampMs, long nowMs) {
        if (timestampMs <= 0L) return "unknown";
        long diffSecs = Math.max(0L, (nowMs - timestampMs) / 1000L);
        if (diffSecs < 10L) return "just now";
        if (diffSecs < 60L) return diffSecs + "s ago";
        if (diffSecs < 3600L) return (diffSecs / 60L) + "m ago";
        if (diffSecs < 86400L) return (diffSecs / 3600L) + "h ago";
        return (diffSecs / 86400L) + "d ago";
    }

    static String clipboardPreview(String raw, int maxChars) {
        if (raw == null || maxChars <= 0) return "";
        StringBuilder out = new StringBuilder();
        boolean prevWs = true;
        boolean truncated = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (Character.isWhitespace(c)) {
                if (!prevWs) {
                    if (out.length() >= maxChars) {
                        truncated = true;
                        break;
                    }
                    out.append(' ');
                    prevWs = true;
                }
            } else if (!Character.isISOControl(c)) {
                if (out.length() >= maxChars) {
                    truncated = true;
                    break;
                }
                out.append(c);
                prevWs = false;
            }
        }
        String clean = out.toString().trim();
        if (truncated) {
            if (clean.length() >= maxChars) {
                clean = clean.substring(0, Math.max(0, maxChars - 1));
            }
            return clean + "…";
        }
        return clean;
    }

    JSONObject checkBackupBatch(JSONArray items) throws Exception {
        JSONObject req = new JSONObject();
        req.put("version", 1);
        req.put("items", items);
        return postJson("/v1/backup/check", req, 200);
    }

    JSONObject listTombstones(long sinceMs) throws Exception {
        return getJson("/v1/backup/tombstones?since=" + sinceMs);
    }

    JSONObject createTombstone(
            String fileSha256,
            String mediaPayloadHash,
            String initiatedBy,
            String scope,
            String reason) throws Exception {
        JSONObject req = new JSONObject();
        req.put("version", 1);
        if (fileSha256 != null && !fileSha256.isEmpty()) {
            req.put("file_sha256", fileSha256);
        }
        req.put("media_payload_hash", mediaPayloadHash);
        req.put("initiated_by", initiatedBy);
        req.put("scope", scope == null ? "forget-everywhere" : scope);
        req.put("reason", reason);
        return postJson("/v1/backup/tombstones", req, 201);
    }

    JSONObject reviveTombstone(String tombstoneId, String initiatedBy, String reason) throws Exception {
        JSONObject req = new JSONObject();
        req.put("version", 1);
        req.put("tombstone_id", tombstoneId);
        req.put("initiated_by", initiatedBy);
        req.put("reason", reason);
        return postJson("/v1/backup/revive", req, 200);
    }

    JSONObject upload(
            String filename,
            long totalBytes,
            String sha256Hex,
            InputStream source,
            ProgressListener listener,
            AtomicBoolean cancelled) throws Exception {
        return upload(filename, totalBytes, sha256Hex, null, null, source, listener, cancelled);
    }

    JSONObject upload(
            String filename,
            long totalBytes,
            String sha256Hex,
            String mediaPayloadSha256Hex,
            String deviceId,
            InputStream source,
            ProgressListener listener,
            AtomicBoolean cancelled) throws Exception {
        String path = "/v1/upload?name=" + percentEncode(filename);
        HttpsURLConnection conn = open(path, "POST", 15000, 60000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/octet-stream");
        if (sha256Hex != null && sha256Hex.matches("[0-9A-Fa-f]{64}")) {
            conn.setRequestProperty("X-Content-Sha256", sha256Hex);
        }
        if (mediaPayloadSha256Hex != null && mediaPayloadSha256Hex.matches("[0-9A-Fa-f]{64}")) {
            conn.setRequestProperty("X-Media-Payload-Sha256", mediaPayloadSha256Hex);
        }
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            conn.setRequestProperty("X-Device-Id", deviceId.trim());
        }
        if (totalBytes >= 0) {
            conn.setFixedLengthStreamingMode(totalBytes);
        } else {
            conn.setChunkedStreamingMode(CHUNK_SIZE);
        }
        try {
            byte[] buffer = new byte[CHUNK_SIZE];
            long sent = 0;
            long lastNotify = 0;
            try (OutputStream out = conn.getOutputStream()) {
                int n;
                while ((n = source.read(buffer)) != -1) {
                    if (cancelled != null && cancelled.get()) {
                        throw new IOException("Transfer cancelled.");
                    }
                    out.write(buffer, 0, n);
                    sent += n;
                    if (listener != null && (sent - lastNotify >= 128 * 1024 || sent == totalBytes)) {
                        lastNotify = sent;
                        listener.onProgress(sent, totalBytes);
                    }
                }
                out.flush();
            }
            if (listener != null) {
                listener.onProgress(sent, totalBytes >= 0 ? totalBytes : sent);
            }
            int code = conn.getResponseCode();
            if (code == 401 || code == 403) throw new AuthRejectedException("Desktop rejected the transfer token.");
            if (code == 409) {
                throw parseTombstoneConflict(conn);
            }
            if (code != 200 && code != 201) {
                throw new HttpStatusException(code, readServerError(conn, code));
            }
            return readJsonBody(conn.getInputStream());
        } finally {
            conn.disconnect();
        }
    }

    DownloadResult download(
            String rootId,
            String relativePath,
            OutputStream destination,
            ProgressListener listener,
            AtomicBoolean cancelled) throws Exception {
        String path = "/v1/download?root=" + percentEncode(rootId)
                + "&path=" + percentEncode(relativePath);
        HttpsURLConnection conn = open(path, "GET", 15000, 60000);
        try {
            int code = conn.getResponseCode();
            if (code == 401 || code == 403) throw new AuthRejectedException("Desktop rejected the transfer token.");
            if (code != 200) {
                throw new HttpStatusException(code, readServerError(conn, code));
            }
            long total = conn.getContentLengthLong();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[CHUNK_SIZE];
            long done = 0;
            long lastNotify = 0;
            try (InputStream in = conn.getInputStream()) {
                int n;
                while ((n = in.read(buffer)) != -1) {
                    if (cancelled != null && cancelled.get()) {
                        throw new IOException("Transfer cancelled.");
                    }
                    destination.write(buffer, 0, n);
                    md.update(buffer, 0, n);
                    done += n;
                    if (listener != null && (done - lastNotify >= 128 * 1024 || done == total)) {
                        lastNotify = done;
                        listener.onProgress(done, total);
                    }
                }
                destination.flush();
            }
            if (listener != null) {
                listener.onProgress(done, total >= 0 ? total : done);
            }
            return new DownloadResult(done, toHex(md.digest()));
        } finally {
            conn.disconnect();
        }
    }

    private JSONObject getJson(String path) throws Exception {
        return getJson(path, 8000, 15000);
    }

    private JSONObject getJson(String path, int connectMs, int readMs) throws Exception {
        HttpsURLConnection conn = open(path, "GET", connectMs, readMs);
        conn.setRequestProperty("Accept", "application/json");
        try {
            int code = conn.getResponseCode();
            if (code == 401 || code == 403) throw new AuthRejectedException("Desktop rejected the transfer token.");
            if (code != 200) {
                throw new HttpStatusException(code, readServerError(conn, code));
            }
            return readJsonBody(conn.getInputStream());
        } finally {
            conn.disconnect();
        }
    }

    private JSONObject deleteJson(String path) throws Exception {
        HttpsURLConnection conn = open(path, "DELETE", 8000, 15000);
        conn.setRequestProperty("Accept", "application/json");
        try {
            int code = conn.getResponseCode();
            if (code == 401 || code == 403) throw new AuthRejectedException("Desktop rejected the transfer token.");
            if (code != 200) {
                throw new HttpStatusException(code, readServerError(conn, code));
            }
            return readJsonBody(conn.getInputStream());
        } finally {
            conn.disconnect();
        }
    }

    private JSONObject postJson(String path, JSONObject payload, int expectedCode) throws Exception {
        byte[] bodyBytes = payload.toString().getBytes(StandardCharsets.UTF_8);
        HttpsURLConnection conn = open(path, "POST", 10000, 30000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Accept", "application/json");
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        conn.setFixedLengthStreamingMode(bodyBytes.length);
        try {
            try (OutputStream out = conn.getOutputStream()) {
                out.write(bodyBytes);
                out.flush();
            }
            int code = conn.getResponseCode();
            if (code == 401 || code == 403) throw new AuthRejectedException("Desktop rejected the transfer token.");
            if (code != expectedCode && code != 200 && code != 201) {
                throw new HttpStatusException(code, readServerError(conn, code));
            }
            return readJsonBody(conn.getInputStream());
        } finally {
            conn.disconnect();
        }
    }

    private HttpsURLConnection open(String path, String method, int connectMs, int readMs) throws IOException {
        HttpsURLConnection conn = (HttpsURLConnection) origin.resolve(path).toURL().openConnection();
        conn.setRequestMethod(method);
        conn.setConnectTimeout(connectMs);
        conn.setReadTimeout(readMs);
        conn.setInstanceFollowRedirects(false);
        conn.setUseCaches(false);
        conn.setRequestProperty("Authorization", "Bearer " + token);
        return conn;
    }

    private static TombstonedException parseTombstoneConflict(HttpsURLConnection conn) {
        InputStream err = conn.getErrorStream();
        if (err != null) {
            try {
                JSONObject obj = readJsonBody(err);
                String msg = obj.optString("error", "Deleted on desktop.");
                JSONObject tomb = obj.optJSONObject("tombstone");
                if (tomb != null) {
                    return new TombstonedException(
                            msg,
                            tomb.optString("tombstone_id", ""),
                            tomb.optString("reason", "deleted"),
                            tomb.optString("initiated_by", "desktop"),
                            tomb.optLong("created_at_unix_ms", 0L));
                }
                return new TombstonedException(msg, "", "deleted", "desktop", 0L);
            } catch (Exception ignored) {
                // Fall back to generic conflict message.
            }
        }
        return new TombstonedException("Desktop refused upload: deleted by tombstone.", "", "deleted", "desktop", 0L);
    }

    private static JSONObject readJsonBody(InputStream stream) throws Exception {
        try (InputStream in = stream) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) {
                if (bytes.size() + n > MAX_JSON_BYTES) {
                    throw new IOException("Desktop returned a response that is too large.");
                }
                bytes.write(buffer, 0, n);
            }
            return new JSONObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    private static String readServerError(HttpsURLConnection conn, int code) {
        InputStream err = conn.getErrorStream();
        if (err != null) {
            try {
                JSONObject obj = readJsonBody(err);
                String msg = obj.optString("error", "");
                if (!msg.isEmpty()) return "Desktop HTTP " + code + ": " + msg;
            } catch (Exception ignored) {
                // Fall back to status code.
            }
        }
        return "Desktop returned HTTP " + code + ".";
    }
}
