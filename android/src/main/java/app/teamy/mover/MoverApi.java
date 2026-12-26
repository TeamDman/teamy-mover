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
        return getJson("/v1/info");
    }

    JSONObject list(String rootId, String relativePath) throws Exception {
        String query = "/v1/list?root=" + percentEncode(rootId)
                + "&path=" + percentEncode(relativePath == null ? "" : relativePath);
        return getJson(query);
    }

    JSONObject upload(
            String filename,
            long totalBytes,
            String sha256Hex,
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
            if (code == 401 || code == 403) throw new IOException("Desktop rejected the transfer token.");
            if (code != 200 && code != 201) {
                throw new IOException(readServerError(conn, code));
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
            if (code == 401 || code == 403) throw new IOException("Desktop rejected the transfer token.");
            if (code != 200) {
                throw new IOException(readServerError(conn, code));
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
        HttpsURLConnection conn = open(path, "GET", 8000, 15000);
        conn.setRequestProperty("Accept", "application/json");
        try {
            int code = conn.getResponseCode();
            if (code == 401 || code == 403) throw new IOException("Desktop rejected the transfer token.");
            if (code != 200) {
                throw new IOException(readServerError(conn, code));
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
