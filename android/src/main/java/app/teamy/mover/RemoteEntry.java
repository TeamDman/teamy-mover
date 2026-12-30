package app.teamy.mover;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

/** Typed representation of one remote entry returned by `GET /v1/list`. */
final class RemoteEntry {
    enum SortMode {
        NEWEST,
        NAME
    }

    final String name;
    final boolean isDir;
    final long size;
    final long modifiedUnixMs;
    final long createdUnixMs;
    final ApkVersionInfo apkVersion;

    RemoteEntry(String name, boolean isDir, long size, long modifiedUnixMs, long createdUnixMs) {
        this(name, isDir, size, modifiedUnixMs, createdUnixMs, null);
    }

    RemoteEntry(
            String name,
            boolean isDir,
            long size,
            long modifiedUnixMs,
            long createdUnixMs,
            ApkVersionInfo apkVersion) {
        this.name = name == null ? "" : name;
        this.isDir = isDir;
        this.size = Math.max(0L, size);
        this.modifiedUnixMs = Math.max(0L, modifiedUnixMs);
        this.createdUnixMs = Math.max(0L, createdUnixMs);
        this.apkVersion = isDir ? null : apkVersion;
    }

    String apkVersionBadge() {
        return apkVersion == null ? "" : apkVersion.displayBadge();
    }

    static RemoteEntry fromJson(JSONObject obj) {
        if (obj == null) return null;
        String name = obj.optString("name", "");
        if (name.isEmpty()) return null;
        boolean isDir = obj.optBoolean("is_dir", false);
        long size = obj.optLong("size", 0L);
        Long msObj = (!obj.isNull("modified_unix_ms") && obj.has("modified_unix_ms"))
                ? Long.valueOf(obj.optLong("modified_unix_ms", 0L))
                : null;
        long modifiedSec = obj.optLong("modified_unix", 0L);
        long modifiedMs = FileTimestampFormatter.resolveModifiedUnixMs(msObj, modifiedSec);
        long createdMs = (!obj.isNull("created_unix_ms") && obj.has("created_unix_ms"))
                ? Math.max(0L, obj.optLong("created_unix_ms", 0L))
                : 0L;
        ApkVersionInfo apkVersion = isDir ? null : ApkVersionInfo.fromJson(obj.optJSONObject("apk_version"));
        return new RemoteEntry(name, isDir, size, modifiedMs, createdMs, apkVersion);
    }

    static List<RemoteEntry> listFromJson(JSONArray array) {
        List<RemoteEntry> entries = new ArrayList<>();
        if (array == null) return entries;
        for (int i = 0; i < array.length(); i++) {
            RemoteEntry entry = fromJson(array.optJSONObject(i));
            if (entry != null) {
                entries.add(entry);
            }
        }
        return entries;
    }

    static List<RemoteEntry> sorted(List<RemoteEntry> source, final SortMode mode) {
        List<RemoteEntry> copy = new ArrayList<>(source);
        final SortMode effective = mode == null ? SortMode.NEWEST : mode;
        Collections.sort(copy, new Comparator<RemoteEntry>() {
            @Override
            public int compare(RemoteEntry a, RemoteEntry b) {
                if (a.isDir != b.isDir) {
                    return a.isDir ? -1 : 1;
                }
                if (effective == SortMode.NEWEST) {
                    int byTime = Long.compare(b.modifiedUnixMs, a.modifiedUnixMs);
                    if (byTime != 0) return byTime;
                }
                int byLower = a.name.toLowerCase(Locale.ROOT).compareTo(b.name.toLowerCase(Locale.ROOT));
                if (byLower != 0) return byLower;
                return a.name.compareTo(b.name);
            }
        });
        return copy;
    }
}
