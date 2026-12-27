use super::ClipboardHistoryAvailability;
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

/// Write Unicode text to the system clipboard using native Win32 `CF_UNICODETEXT` APIs.
///
/// # Errors
/// Returns an error if allocating clipboard memory, opening the clipboard, or publishing the
/// Unicode text fails (or on non-Windows platforms).
pub fn write_current_clipboard_text(text: &str) -> eyre::Result<()> {
    #[cfg(windows)]
    {
        write_win32_clipboard_unicode_text(text)
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Err(eyre::eyre!(
            "copying text to the clipboard is only supported on Windows"
        ))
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
            availability: ClipboardHistoryAvailability::Disabled,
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
fn win32_query_failed_snapshot(status_note: String) -> ClipboardHistorySnapshot {
    let mut entries = Vec::new();
    let mut seen_hashes = HashSet::new();
    merge_current_clipboard_text(
        &mut entries,
        &mut seen_hashes,
        read_win32_clipboard_unicode_text(),
        current_unix_ms(),
    );
    ClipboardHistorySnapshot {
        availability: ClipboardHistoryAvailability::QueryFailed,
        status_note: Some(status_note),
        entries,
    }
}

#[cfg(windows)]
fn read_windows_clipboard_history_platform() -> ClipboardHistorySnapshot {
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::WinRT::RO_INIT_SINGLETHREADED;
    use windows::Win32::System::WinRT::RoInitialize;
    use windows::Win32::System::WinRT::RoUninitialize;

    struct RoInitGuard(bool);
    impl Drop for RoInitGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Balances a successful `RoInitialize(RO_INIT_SINGLETHREADED)` on this thread.
                unsafe { RoUninitialize() };
            }
        }
    }

    // `Windows.ApplicationModel.DataTransfer.Clipboard` is a single-threaded WinRT class;
    // activating it from MTA fails with 0x8000001D (`RO_E_MULTITHREADED_NOT_SUPPORTED`).
    // SAFETY: Initializes WinRT STA on this worker thread.
    match unsafe { RoInitialize(RO_INIT_SINGLETHREADED) } {
        Ok(()) => {
            let _ro_guard = RoInitGuard(true);
            read_windows_clipboard_history_on_sta()
        }
        Err(error) if error.code() == RPC_E_CHANGED_MODE => {
            // Current thread is already initialized in an incompatible apartment (e.g. MTA);
            // delegate to a short-lived dedicated STA thread so WinRT activation still succeeds.
            std::thread::Builder::new()
                .name("teamy-mover-winrt-sta".to_owned())
                .spawn(read_windows_clipboard_history_on_fresh_sta)
                .ok()
                .and_then(|handle| handle.join().ok())
                .unwrap_or_else(|| {
                    win32_query_failed_snapshot(
                        "Could not start STA thread to query Windows Clipboard History.".to_owned(),
                    )
                })
        }
        Err(error) => {
            tracing::warn!(%error, "RoInitialize(RO_INIT_SINGLETHREADED) failed");
            win32_query_failed_snapshot(format!(
                "Could not initialize Windows Runtime STA for Clipboard History: {error}"
            ))
        }
    }
}

#[cfg(windows)]
fn read_windows_clipboard_history_on_fresh_sta() -> ClipboardHistorySnapshot {
    use windows::Win32::System::WinRT::RO_INIT_SINGLETHREADED;
    use windows::Win32::System::WinRT::RoInitialize;
    use windows::Win32::System::WinRT::RoUninitialize;

    struct RoInitGuard(bool);
    impl Drop for RoInitGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Balances a successful `RoInitialize(RO_INIT_SINGLETHREADED)` on this thread.
                unsafe { RoUninitialize() };
            }
        }
    }

    // SAFETY: Fresh thread with no prior COM/WinRT apartment; initializes WinRT STA.
    match unsafe { RoInitialize(RO_INIT_SINGLETHREADED) } {
        Ok(()) => {
            let _ro_guard = RoInitGuard(true);
            read_windows_clipboard_history_on_sta()
        }
        Err(error) => {
            tracing::warn!(%error, "RoInitialize(RO_INIT_SINGLETHREADED) failed on STA thread");
            win32_query_failed_snapshot(format!(
                "Could not initialize Windows Runtime STA for Clipboard History: {error}"
            ))
        }
    }
}

#[cfg(windows)]
#[expect(
    clippy::too_many_lines,
    reason = "Sequential WinRT STA status handling, item extraction, and Win32 fallback stay clearer together"
)]
fn read_windows_clipboard_history_on_sta() -> ClipboardHistorySnapshot {
    use windows::ApplicationModel::DataTransfer::Clipboard;
    use windows::ApplicationModel::DataTransfer::ClipboardHistoryItemsResultStatus;
    use windows::ApplicationModel::DataTransfer::StandardDataFormats;

    let mut entries = Vec::new();
    let mut seen_hashes = HashSet::new();
    let mut status_note = None;

    let mut availability = match Clipboard::IsHistoryEnabled() {
        Ok(true) => ClipboardHistoryAvailability::Enabled,
        Ok(false) => {
            status_note = Some(
                "Windows Clipboard History is off. Press Win+V to enable it, or copy text while this window is open."
                    .to_owned(),
            );
            ClipboardHistoryAvailability::Disabled
        }
        Err(error) => {
            tracing::warn!(%error, "Clipboard::IsHistoryEnabled() failed");
            status_note = Some(format!(
                "Could not query Windows Clipboard History status: {error}"
            ));
            ClipboardHistoryAvailability::QueryFailed
        }
    };

    if availability.is_enabled() {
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
                    availability = ClipboardHistoryAvailability::Disabled;
                    status_note = Some(
                        "Windows Clipboard History is disabled. Press Win+V to enable it; live copies still appear here."
                            .to_owned(),
                    );
                }
                Ok(ClipboardHistoryItemsResultStatus::AccessDenied) => {
                    availability = ClipboardHistoryAvailability::EnabledAccessDenied;
                    status_note = Some(
                        "Windows denied history access while unfocused. Focus this window to refresh automatically."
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
    }

    let current = read_win32_clipboard_unicode_text();
    merge_current_clipboard_text(&mut entries, &mut seen_hashes, current, current_unix_ms());

    ClipboardHistorySnapshot {
        availability,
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

#[cfg(windows)]
fn write_win32_clipboard_unicode_text(text: &str) -> eyre::Result<()> {
    use eyre::Context;
    use std::thread;
    use std::time::Duration;
    use windows::Win32::Foundation::GlobalFree;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::CloseClipboard;
    use windows::Win32::System::DataExchange::EmptyClipboard;
    use windows::Win32::System::DataExchange::OpenClipboard;
    use windows::Win32::System::DataExchange::SetClipboardData;
    use windows::Win32::System::Memory::GMEM_MOVEABLE;
    use windows::Win32::System::Memory::GlobalAlloc;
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

    /// Owns an `HGLOBAL` allocated by `GlobalAlloc` until ownership transfers to Windows via
    /// a successful `SetClipboardData` call.
    struct OwnedGlobalMem(Option<HGLOBAL>);
    impl OwnedGlobalMem {
        fn disarm(&mut self) {
            self.0 = None;
        }
    }
    impl Drop for OwnedGlobalMem {
        fn drop(&mut self) {
            if let Some(mem) = self.0.take() {
                // SAFETY: `mem` was allocated by `GlobalAlloc` and never transferred to Windows.
                let _ = unsafe { GlobalFree(Some(mem)) };
            }
        }
    }

    let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| eyre::eyre!("clipboard UTF-16 buffer size overflow"))?;

    // SAFETY: Allocates moveable global memory sized for the NUL-terminated UTF-16 string.
    let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
        .wrap_err("GlobalAlloc failed for clipboard Unicode text")?;
    let mut owned_mem = OwnedGlobalMem(Some(hglobal));

    {
        // SAFETY: Locks our freshly allocated `HGLOBAL` until `_lock_guard` drops before `SetClipboardData`.
        let dest_ptr = unsafe { GlobalLock(hglobal) }.cast::<u16>();
        if dest_ptr.is_null() {
            return Err(eyre::eyre!("GlobalLock returned null for clipboard buffer"));
        }
        let _lock_guard = GlobalLockGuard(hglobal);
        // SAFETY: `dest_ptr` points to `utf16.len()` writable `u16` elements in a disjoint allocation.
        unsafe {
            std::ptr::copy_nonoverlapping(utf16.as_ptr(), dest_ptr, utf16.len());
        }
    }

    let mut opened = false;
    for attempt in 0..5_u8 {
        // SAFETY: Attempts to open the system clipboard on this thread; closed by `_open_guard`.
        if unsafe { OpenClipboard(None) }.is_ok() {
            opened = true;
            break;
        }
        if attempt < 4 {
            thread::sleep(Duration::from_millis(15));
        }
    }
    if !opened {
        return Err(eyre::eyre!(
            "could not open Windows clipboard (another application may be holding it)"
        ));
    }
    let _open_guard = ClipboardOpenGuard;

    // SAFETY: Clipboard is open on this thread.
    unsafe { EmptyClipboard() }.wrap_err("EmptyClipboard failed")?;

    let format = u32::from(CF_UNICODETEXT.0);
    // SAFETY: Clipboard is open and emptied, and `hglobal` is unlocked and contains valid UTF-16.
    unsafe { SetClipboardData(format, Some(HANDLE(hglobal.0))) }
        .wrap_err("SetClipboardData(CF_UNICODETEXT) failed")?;
    // Ownership transferred to Windows on success; do not call `GlobalFree`.
    owned_mem.disarm();
    Ok(())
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
    fn windows_history_reader_activates_sta_without_mta_error_and_bounds_entries() {
        let snapshot = read_windows_clipboard_history();
        assert!(
            !snapshot.availability.is_query_failed(),
            "Clipboard::IsHistoryEnabled() must not fail with STA/MTA activation error (0x8000001D); availability={:?}, note={:?}",
            snapshot.availability,
            snapshot.status_note
        );
        if let Some(ref note) = snapshot.status_note {
            assert!(
                !note.contains("8000001D") && !note.contains("8000001d"),
                "unexpected MTA activation failure: {note}"
            );
        }
        // When Windows user settings have Clipboard History enabled, our STA reader must agree.
        let reg_enabled = std::process::Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Clipboard",
                "/v",
                "EnableClipboardHistory",
            ])
            .output()
            .is_ok_and(|out| {
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("0x1")
            });
        if reg_enabled {
            assert!(
                snapshot.windows_history_enabled(),
                "Windows registry reports EnableClipboardHistory=0x1, so STA reader must report enabled; availability={:?}, note={:?}",
                snapshot.availability,
                snapshot.status_note
            );
        }
        assert!(snapshot.entries.len() <= MAX_HISTORY_ITEMS_READ + 1);

        // Also verify calling from an explicitly MTA-initialized thread falls back to an STA
        // worker cleanly without 0x8000001D.
        let mta_snapshot = std::thread::spawn(|| {
            use windows::Win32::System::WinRT::RO_INIT_MULTITHREADED;
            use windows::Win32::System::WinRT::RoInitialize;
            use windows::Win32::System::WinRT::RoUninitialize;

            // SAFETY: Initializes MTA on this isolated test thread to exercise RPC_E_CHANGED_MODE fallback.
            let inited = unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_ok();
            let result = read_windows_clipboard_history();
            if inited {
                // SAFETY: Balances `RoInitialize(RO_INIT_MULTITHREADED)` on this test thread.
                unsafe { RoUninitialize() };
            }
            result
        })
        .join()
        .expect("MTA fallback test thread should not panic");
        assert!(
            !mta_snapshot.availability.is_query_failed(),
            "MTA fallback must still succeed via dedicated STA thread; availability={:?}, note={:?}",
            mta_snapshot.availability,
            mta_snapshot.status_note
        );
        assert_eq!(
            mta_snapshot.windows_history_enabled(),
            snapshot.windows_history_enabled()
        );
    }
}
