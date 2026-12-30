package app.teamy.mover;

import java.util.Calendar;
import java.util.Locale;
import java.util.TimeZone;

/** Pure-Java concise activity timestamp formatter for desktop and phone file rows. */
final class FileTimestampFormatter {
    private static final long MINUTE_MS = 60_000L;
    private static final long HOUR_MS = 3_600_000L;
    private static final long FUTURE_SKEW_TOLERANCE_MS = 2L * MINUTE_MS;
    private static final long FRESH_WINDOW_MS = 15L * MINUTE_MS;
    private static final String[] MONTHS = {
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };

    private FileTimestampFormatter() {}

    /**
     * Resolve effective Unix millisecond timestamp from an entry's optional `modified_unix_ms`
     * and legacy whole-second `modified_unix` fields.
     */
    static long resolveModifiedUnixMs(Long modifiedUnixMs, long modifiedUnixSec) {
        if (modifiedUnixMs != null && modifiedUnixMs.longValue() > 0L) {
            return modifiedUnixMs.longValue();
        }
        if (modifiedUnixSec > 0L) {
            return modifiedUnixSec * 1000L;
        }
        return 0L;
    }

    /** Returns true when a file was modified within the last 15 minutes (allowing minor clock skew). */
    static boolean isFresh(long timestampMs, long nowMs) {
        if (timestampMs <= 0L) return false;
        long diffMs = nowMs - timestampMs;
        return diffMs >= -FUTURE_SKEW_TOLERANCE_MS && diffMs <= FRESH_WINDOW_MS;
    }

    static String formatActivityTimestamp(long timestampMs, long nowMs) {
        return formatActivityTimestamp(timestampMs, nowMs, TimeZone.getDefault());
    }

    /**
     * Format a file modification timestamp into a concise, scannable activity label:
     * - Today / recent: `just now · 17:14`, `35s ago · 17:14`, `2m ago · 17:14`, `3h ago · 14:14`
     * - Yesterday: `Yesterday 19:22`
     * - Same year: `Dec 27 14:40`
     * - Different year: `Dec 27, 2025 14:40`
     * Returns empty string when `timestampMs <= 0`.
     */
    static String formatActivityTimestamp(long timestampMs, long nowMs, TimeZone timeZone) {
        if (timestampMs <= 0L) return "";
        TimeZone tz = timeZone == null ? TimeZone.getDefault() : timeZone;

        Calendar thenCal = Calendar.getInstance(tz, Locale.US);
        thenCal.setTimeInMillis(timestampMs);
        Calendar nowCal = Calendar.getInstance(tz, Locale.US);
        nowCal.setTimeInMillis(nowMs);

        String clock = formatClock(thenCal);
        long diffMs = nowMs - timestampMs;

        // Farther in the future than minor clock skew: show explicit date + clock time.
        if (diffMs < -FUTURE_SKEW_TOLERANCE_MS) {
            return formatAbsoluteDate(thenCal, nowCal, clock);
        }

        // Within the last hour (including across midnight and minor positive clock skew): show relative + clock.
        if (diffMs < HOUR_MS) {
            long diffSecs = Math.max(0L, diffMs / 1000L);
            if (diffSecs < 10L) {
                return "just now · " + clock;
            }
            if (diffSecs < 60L) {
                return diffSecs + "s ago · " + clock;
            }
            return (diffSecs / 60L) + "m ago · " + clock;
        }

        if (isSameDay(thenCal, nowCal)) {
            long hours = Math.max(1L, diffMs / HOUR_MS);
            return hours + "h ago · " + clock;
        }

        Calendar yesterday = (Calendar) nowCal.clone();
        yesterday.add(Calendar.DAY_OF_YEAR, -1);
        if (isSameDay(thenCal, yesterday)) {
            return "Yesterday " + clock;
        }

        return formatAbsoluteDate(thenCal, nowCal, clock);
    }

    static String formatFileMeta(boolean isDir, long sizeBytes, long modifiedMs, long nowMs) {
        return formatFileMeta(isDir, sizeBytes, modifiedMs, nowMs, TimeZone.getDefault());
    }

    static String formatFileMeta(
            boolean isDir,
            long sizeBytes,
            long modifiedMs,
            long nowMs,
            TimeZone timeZone) {
        return formatFileMeta(isDir, sizeBytes, modifiedMs, nowMs, timeZone, null);
    }

    static String formatFileMeta(
            boolean isDir,
            long sizeBytes,
            long modifiedMs,
            long nowMs,
            TimeZone timeZone,
            String apkVersionBadge) {
        String ts = formatActivityTimestamp(modifiedMs, nowMs, timeZone);
        if (isDir) {
            return ts.isEmpty() ? "Folder" : ("Folder · " + ts);
        }
        String size = MoverApi.formatBytes(sizeBytes);
        String base = ts.isEmpty() ? size : (size + " · " + ts);
        if (apkVersionBadge != null && !apkVersionBadge.isEmpty()) {
            return apkVersionBadge + " · " + base;
        }
        return base;
    }

    private static boolean isSameDay(Calendar a, Calendar b) {
        return a.get(Calendar.YEAR) == b.get(Calendar.YEAR)
                && a.get(Calendar.DAY_OF_YEAR) == b.get(Calendar.DAY_OF_YEAR);
    }

    private static String formatClock(Calendar cal) {
        int hour = cal.get(Calendar.HOUR_OF_DAY);
        int minute = cal.get(Calendar.MINUTE);
        return String.format(Locale.US, "%02d:%02d", hour, minute);
    }

    private static String formatAbsoluteDate(Calendar thenCal, Calendar nowCal, String clock) {
        int monthIdx = thenCal.get(Calendar.MONTH);
        String month = (monthIdx >= 0 && monthIdx < MONTHS.length) ? MONTHS[monthIdx] : "???";
        int day = thenCal.get(Calendar.DAY_OF_MONTH);
        int year = thenCal.get(Calendar.YEAR);
        if (year == nowCal.get(Calendar.YEAR)) {
            return month + " " + day + " " + clock;
        }
        return month + " " + day + ", " + year + " " + clock;
    }
}
