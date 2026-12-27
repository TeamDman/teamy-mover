use super::ClipboardHistoryEntry;
use super::ClipboardHistorySnapshot;
use super::MAX_SHARED_CLIPBOARD_TEXT_BYTES;
use super::compute_clipboard_sha256;
use super::current_unix_ms;
use std::collections::HashSet;

/// Maximum number of Windows Clipboard History entries inspected on each refresh.
pub const MAX_HISTORY_ITEMS_READ: usize = 50;

/// Maximum number of ranked clipboard history items displayed in the desktop window.
pub const MAX_HISTORY_ITEMS_DISPLAYED: usize = 20;

/// 100-nanosecond ticks between `1601-01-01T00:00:00Z` (Windows FILETIME / `WinRT` `DateTime` epoch)
/// and `1970-01-01T00:00:00Z` (Unix epoch).
const WINRT_EPOCH_OFFSET_100NS: i64 = 116_444_736_000_000_000;
const TICKS_PER_MILLISECOND: i64 = 10_000;

/// Convert a `WinRT` `Windows.Foundation.DateTime.UniversalTime` value into Unix epoch milliseconds.
#[must_use]
pub fn winrt_datetime_to_unix_ms(universal_time: i64) -> u64 {
    let since_unix_100ns = universal_time.saturating_sub(WINRT_EPOCH_OFFSET_100NS);
    if since_unix_100ns <= 0 {
        return 0;
    }
    u64::try_from(since_unix_100ns / TICKS_PER_MILLISECOND).unwrap_or(0)
}

/// Read the current system clipboard Unicode text using native Win32 APIs (RAII unlock/close).
///
/// Always run off the GUI render thread when called alongside `WinRT` history reads.
#[must_use]
pub fn read_current_clipboard_text() -> Option<String> {
    #[cfg(windows)]
    {
        read_win32_clipboard_unicode_text()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Read local Windows Clipboard History via `WinRT` `Clipboard::GetHistoryItemsAsync`,
/// supplemented by the current Win32 clipboard text when available.
///
/// Must be called off the UI render thread (for example inside a dedicated worker thread or
/// `spawn_blocking`), as `WinRT` async operations block until completion via `.join()`.
#[must_use]
pub fn read_windows_clipboard_history() -> ClipboardHistorySnapshot {
    #[cfg(windows)]
    {
        read_windows_clipboard_history_platform()
    }
    #[cfg(not(windows))]
    {
        ClipboardHistorySnapshot {
            windows_history_enabled: false,
            status_note: Some("Windows Clipboard History is only available on Windows.".to_owned()),
            entries: Vec::new(),
        }
    }
}

/// Merge the current Win32 clipboard text into an existing history vector if non-empty and unique.
pub(crate) fn merge_current_clipboard_text(
    entries: &mut Vec<ClipboardHistoryEntry>,
    seen_hashes: &mut HashSet<String>,
    current_text: Option<String>,
    now_ms: u64,
) {
    let Some(text) = current_text else {
        return;
    };
    if text.trim().is_empty() || text.len() > MAX_SHARED_CLIPBOARD_TEXT_BYTES {
        return;
    }
    let sha256 = compute_clipboard_sha256(&text);
    if seen_hashes.insert(sha256.clone()) {
        let id = format!("live-{}", &sha256[..16]);
        entries.insert(0, ClipboardHistoryEntry::new(id, text, now_ms, 0, 0, false));
    }
}

#[cfg(windows)]
#[expect(
    clippy::too_many_lines,
    reason = "Sequential WinRT initialization, status handling, item extraction, and Win32 fallback stay clearer together"
)]
fn read_windows_clipboard_history_platform() -> ClipboardHistorySnapshot {
    use windows::ApplicationModel::DataTransfer::Clipboard;
    use windows::ApplicationModel::DataTransfer::ClipboardHistoryItemsResultStatus;
    use windows::ApplicationModel::DataTransfer::StandardDataFormats;
    use windows::Win32::System::WinRT::RO_INIT_MULTITHREADED;
    use windows::Win32::System::WinRT::RoInitialize;
    use windows::Win32::System::WinRT::RoUninitialize;

    struct RoInitGuard(bool);
    impl Drop for RoInitGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Balances a successful `RoInitialize` on this worker thread.
                unsafe { RoUninitialize() };
            }
        }
    }

    // SAFETY: Initializes WinRT MTA on this background thread if not already initialized.
    let ro_ok = unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_ok();
    let _ro_guard = RoInitGuard(ro_ok);

    let history_enabled = Clipboard::IsHistoryEnabled().unwrap_or(false);
    let mut entries = Vec::new();
    let mut seen_hashes = HashSet::new();
    let mut status_note = None;

    if history_enabled {
        match Clipboard::GetHistoryItemsAsync().and_then(|op| op.join()) {
            Ok(result) => match result.Status() {
                Ok(ClipboardHistoryItemsResultStatus::Success) => {
                    let text_format = StandardDataFormats::Text().ok();
                    if let Ok(items) = result.Items() {
                        let count = items.Size().unwrap_or(0);
                        let limit = usize::try_from(count)
                            .unwrap_or(MAX_HISTORY_ITEMS_READ)
                            .min(MAX_HISTORY_ITEMS_READ);
                        for idx in 0..limit {
                            let Ok(index_u32) = u32::try_from(idx) else {
                                break;
                            };
                            let Ok(item) = items.GetAt(index_u32) else {
                                continue;
                            };
                            let Ok(content) = item.Content() else {
                                continue;
                            };
                            if let Some(ref fmt) = text_format
                                && !content.Contains(fmt).unwrap_or(false)
                            {
                                continue;
                            }
                            let Ok(text_op) = content.GetTextAsync() else {
                                continue;
                            };
                            let Ok(hstring) = text_op.join() else {
                                continue;
                            };
                            let text = hstring.to_string_lossy();
                            if text.trim().is_empty()
                                || text.len() > MAX_SHARED_CLIPBOARD_TEXT_BYTES
                            {
                                continue;
                            }
                            let sha256 = compute_clipboard_sha256(&text);
                            if !seen_hashes.insert(sha256.clone()) {
                                continue;
                            }
                            let id = item
                                .Id()
                                .map(|raw| raw.to_string_lossy())
                                .ok()
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| format!("win-{}", &sha256[..16]));
                            let captured_ms = item.Timestamp().map_or_else(
                                |_| current_unix_ms(),
                                |dt| winrt_datetime_to_unix_ms(dt.UniversalTime),
                            );
                            entries.push(ClipboardHistoryEntry::new(
                                id,
                                text,
                                captured_ms,
                                0,
                                0,
                                true,
                            ));
                        }
                    }
                }
                Ok(ClipboardHistoryItemsResultStatus::ClipboardHistoryDisabled) => {
                    status_note = Some(
                        "Windows Clipboard History is disabled. Press Win+V to enable it; live copies still appear here."
                            .to_owned(),
                    );
                }
                Ok(ClipboardHistoryItemsResultStatus::AccessDenied) => {
                    status_note = Some(
                        "Windows denied history access while unfocused. Focus this window and click Refresh."
                            .to_owned(),
                    );
                }
                Ok(other) => {
                    status_note = Some(format!(
                        "Windows Clipboard History returned status {}.",
                        other.0
                    ));
                }
                Err(error) => {
                    status_note = Some(format!(
                        "Could not read Windows Clipboard History status: {error}"
                    ));
                }
            },
            Err(error) => {
                status_note = Some(format!(
                    "Could not query Windows Clipboard History: {error}"
                ));
            }
        }
    } else {
        status_note = Some(
            "Windows Clipboard History is off. Press Win+V to enable it, or copy text while this window is open."
                .to_owned(),
        );
    }

    let current = read_win32_clipboard_unicode_text();
    merge_current_clipboard_text(&mut entries, &mut seen_hashes, current, current_unix_ms());

    ClipboardHistorySnapshot {
        windows_history_enabled: history_enabled,
        status_note,
        entries,
    }
}

#[cfg(windows)]
fn read_win32_clipboard_unicode_text() -> Option<String> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::CloseClipboard;
    use windows::Win32::System::DataExchange::GetClipboardData;
    use windows::Win32::System::DataExchange::IsClipboardFormatAvailable;
    use windows::Win32::System::DataExchange::OpenClipboard;
    use windows::Win32::System::Memory::GlobalLock;
    use windows::Win32::System::Memory::GlobalUnlock;
    use windows::Win32::System::Ole::CF_UNICODETEXT;

    struct ClipboardOpenGuard;
    impl Drop for ClipboardOpenGuard {
        fn drop(&mut self) {
            // SAFETY: Balances a successful `OpenClipboard` call on this thread.
            let _ = unsafe { CloseClipboard() };
        }
    }

    struct GlobalLockGuard(HGLOBAL);
    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            // SAFETY: Balances a successful `GlobalLock` call on `self.0`.
            let _ = unsafe { GlobalUnlock(self.0) };
        }
    }

    let format = u32::from(CF_UNICODETEXT.0);
    // SAFETY: Queries whether Unicode text format is currently available on the clipboard.
    if unsafe { IsClipboardFormatAvailable(format) }.is_err() {
        return None;
    }
    // SAFETY: Opens the system clipboard for reading on this thread; closed by `_open_guard`.
    if unsafe { OpenClipboard(None) }.is_err() {
        return None;
    }
    let _open_guard = ClipboardOpenGuard;

    // SAFETY: Clipboard is open on this thread; returned handle is owned by the system.
    let Ok(handle) = (unsafe { GetClipboardData(format) }) else {
        return None;
    };
    if handle.is_invalid() || handle.0.is_null() {
        return None;
    }
    let hglobal = HGLOBAL(handle.0);
    // SAFETY: Locks the global clipboard memory object until `_lock_guard` drops.
    let ptr = unsafe { GlobalLock(hglobal) }.cast::<u16>();
    if ptr.is_null() {
        return None;
    }
    let _lock_guard = GlobalLockGuard(hglobal);

    let max_units = MAX_SHARED_CLIPBOARD_TEXT_BYTES / 2;
    let mut len = 0_usize;
    while len < max_units {
        // SAFETY: Advancing within locked `CF_UNICODETEXT` NUL-terminated UTF-16 buffer.
        let elem_ptr = unsafe { ptr.add(len) };
        // SAFETY: `elem_ptr` is in-bounds and aligned for `u16` while `_lock_guard` is held.
        let unit = unsafe { *elem_ptr };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `ptr` points to `len` valid UTF-16 code units while `_lock_guard` is held.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_winrt_datetime_to_unix_ms() {
        assert_eq!(winrt_datetime_to_unix_ms(0), 0);
        assert_eq!(winrt_datetime_to_unix_ms(WINRT_EPOCH_OFFSET_100NS), 0);
        let sample_ms: i64 = 1_750_000_123_456;
        let winrt_ticks = WINRT_EPOCH_OFFSET_100NS + sample_ms * TICKS_PER_MILLISECOND;
        assert_eq!(
            winrt_datetime_to_unix_ms(winrt_ticks),
            u64::try_from(sample_ms).unwrap()
        );
    }

    #[test]
    fn merges_live_clipboard_without_duplicating_history() {
        let mut entries = vec![ClipboardHistoryEntry::new(
            "win-1".to_owned(),
            "already-present".to_owned(),
            100,
            0,
            0,
            true,
        )];
        let mut seen = HashSet::new();
        seen.insert(entries[0].sha256.clone());

        merge_current_clipboard_text(
            &mut entries,
            &mut seen,
            Some("already-present".to_owned()),
            200,
        );
        assert_eq!(entries.len(), 1);

        merge_current_clipboard_text(&mut entries, &mut seen, Some("brand-new".to_owned()), 300);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].text, "brand-new");
        assert!(!entries[0].from_windows_history);
    }

    #[cfg(windows)]
    #[test]
    fn windows_history_reader_executes_without_panicking_and_bounds_entries() {
        let snapshot = read_windows_clipboard_history();
        assert!(snapshot.entries.len() <= MAX_HISTORY_ITEMS_READ + 1);
    }
}
