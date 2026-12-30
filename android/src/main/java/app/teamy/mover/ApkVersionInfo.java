package app.teamy.mover;

import org.json.JSONObject;

/** Parsed Android APK version and package metadata returned by desktop or read locally. */
final class ApkVersionInfo {
    final String packageName;
    final String versionName;
    final Long versionCode;

    private ApkVersionInfo(String packageName, String versionName, Long versionCode) {
        this.packageName = packageName;
        this.versionName = versionName;
        this.versionCode = versionCode;
    }

    static ApkVersionInfo of(String packageName, String versionName, Long versionCode) {
        String cleanPkg = normalizeNonEmpty(packageName);
        String cleanVer = normalizeNonEmpty(versionName);
        Long cleanCode = (versionCode != null && versionCode.longValue() >= 0L) ? versionCode : null;
        if (cleanPkg == null && cleanVer == null && cleanCode == null) {
            return null;
        }
        return new ApkVersionInfo(cleanPkg, cleanVer, cleanCode);
    }

    static ApkVersionInfo fromJson(JSONObject obj) {
        if (obj == null) return null;
        String pkg = obj.isNull("package_name") ? null : parseOptionalString(obj.opt("package_name"));
        String verName = obj.isNull("version_name") ? null : parseOptionalString(obj.opt("version_name"));
        Long verCode = obj.isNull("version_code") ? null : parseOptionalVersionCode(obj.opt("version_code"));
        return of(pkg, verName, verCode);
    }

    static String parseOptionalString(Object raw) {
        if (!(raw instanceof String)) return null;
        return normalizeNonEmpty((String) raw);
    }

    static Long parseOptionalVersionCode(Object raw) {
        if (raw instanceof Long || raw instanceof Integer || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            return value >= 0L ? Long.valueOf(value) : null;
        }
        if (raw instanceof String) {
            String trimmed = ((String) raw).trim();
            if (trimmed.isEmpty()) return null;
            try {
                long value = Long.parseLong(trimmed);
                return value >= 0L ? Long.valueOf(value) : null;
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    boolean hasVersion() {
        return versionName != null || versionCode != null;
    }

    /**
     * Format a concise version pill/prefix matching the desktop format, such as
     * {@code "v0.30 (30)"}, {@code "v0.3.2 (6)"}, {@code "v1.0"}, or {@code "code 30"}.
     */
    String displayBadge() {
        String normalizedName = versionName == null ? null : normalizeVersionPrefix(versionName);
        if (normalizedName != null && versionCode != null) {
            return normalizedName + " (" + versionCode.longValue() + ")";
        }
        if (normalizedName != null) {
            return normalizedName;
        }
        if (versionCode != null) {
            return "code " + versionCode.longValue();
        }
        return "";
    }

    /** Format multi-line version and package details for confirmation dialogs. */
    String formatDialogSummary() {
        StringBuilder out = new StringBuilder();
        String badge = displayBadge();
        if (!badge.isEmpty()) {
            out.append("Version: ").append(badge);
        }
        if (packageName != null) {
            if (out.length() > 0) out.append('\n');
            out.append("Package: ").append(packageName);
        }
        return out.toString();
    }

    private static String normalizeNonEmpty(String raw) {
        if (raw == null) return null;
        String trimmed = raw.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static String normalizeVersionPrefix(String raw) {
        if (raw.length() >= 2
                && (raw.charAt(0) == 'v' || raw.charAt(0) == 'V')
                && Character.isDigit(raw.charAt(1))) {
            return "v" + raw.substring(1);
        }
        return "v" + raw;
    }
}
