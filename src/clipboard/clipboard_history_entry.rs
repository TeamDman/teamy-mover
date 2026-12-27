use super::ClipboardSortMode;
use super::compute_clipboard_sha256;
use super::make_clipboard_preview;
use facet::Facet;

const DEFAULT_PREVIEW_CHARS: usize = 120;

/// One local clipboard history item displayed for intentional sharing in the desktop window.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct ClipboardHistoryEntry {
    /// Stable identifier (`WinRT` clipboard history ID or synthetic digest-backed ID).
    pub id: String,
    /// Full local UTF-8 text payload (held in memory only; never written to usage disk files).
    pub text: String,
    /// Single-line truncated preview for list display.
    pub preview: String,
    /// Lowercase hexadecimal SHA-256 digest of `text`.
    pub sha256: String,
    /// Unix epoch timestamp in milliseconds when Windows captured this clipboard entry.
    pub captured_at_unix_ms: u64,
    /// Number of times the user has copied, re-copied, or shared this entry.
    pub usage_count: u64,
    /// Unix epoch timestamp in milliseconds of the last recorded use.
    pub last_used_unix_ms: u64,
    /// `true` when sourced from `WinRT` Windows Clipboard History; `false` for live Win32 fallback.
    pub from_windows_history: bool,
}

impl ClipboardHistoryEntry {
    /// Construct a new history entry computing its preview and SHA-256 digest.
    #[must_use]
    pub fn new(
        id: String,
        text: String,
        captured_at_unix_ms: u64,
        usage_count: u64,
        last_used_unix_ms: u64,
        from_windows_history: bool,
    ) -> Self {
        let sha256 = compute_clipboard_sha256(&text);
        let preview = make_clipboard_preview(&text, DEFAULT_PREVIEW_CHARS);
        Self {
            id,
            text,
            preview,
            sha256,
            captured_at_unix_ms,
            usage_count,
            last_used_unix_ms,
            from_windows_history,
        }
    }

    /// Sort entries in place according to `mode`.
    pub fn rank_entries(entries: &mut [Self], mode: ClipboardSortMode) {
        entries.sort_by(|lhs, rhs| match mode {
            ClipboardSortMode::Usage => rhs
                .usage_count
                .cmp(&lhs.usage_count)
                .then_with(|| rhs.last_used_unix_ms.cmp(&lhs.last_used_unix_ms))
                .then_with(|| rhs.captured_at_unix_ms.cmp(&lhs.captured_at_unix_ms))
                .then_with(|| lhs.id.cmp(&rhs.id)),
            ClipboardSortMode::Recent => rhs
                .captured_at_unix_ms
                .cmp(&lhs.captured_at_unix_ms)
                .then_with(|| rhs.last_used_unix_ms.cmp(&lhs.last_used_unix_ms))
                .then_with(|| rhs.usage_count.cmp(&lhs.usage_count))
                .then_with(|| lhs.id.cmp(&rhs.id)),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_by_usage_then_recency_and_by_recent_toggle() {
        let mut entries = vec![
            ClipboardHistoryEntry::new(
                "a".to_owned(),
                "oldest-popular".to_owned(),
                100,
                5,
                500,
                true,
            ),
            ClipboardHistoryEntry::new("b".to_owned(), "newest-once".to_owned(), 900, 1, 900, true),
            ClipboardHistoryEntry::new(
                "c".to_owned(),
                "tied-more-recent".to_owned(),
                300,
                5,
                800,
                true,
            ),
            ClipboardHistoryEntry::new(
                "d".to_owned(),
                "never-used-mid".to_owned(),
                600,
                0,
                0,
                false,
            ),
        ];

        ClipboardHistoryEntry::rank_entries(&mut entries, ClipboardSortMode::Usage);
        let usage_order: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(usage_order, vec!["c", "a", "b", "d"]);

        ClipboardHistoryEntry::rank_entries(&mut entries, ClipboardSortMode::Recent);
        let recent_order: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(recent_order, vec!["b", "d", "c", "a"]);
    }
}
