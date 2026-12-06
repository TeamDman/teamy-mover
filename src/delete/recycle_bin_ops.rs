use super::recycle_bin_entry::RecycleBinEntry;
use super::recycle_bin_item_id::RecycleBinItemId;
use crate::reconcile::ReconcileTimestamp;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use jiff::Timestamp;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

/// Serializable request to list items currently in the Windows Recycle Bin.
#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct RecycleBinListRequest {
    #[facet(default)]
    pub drive: Option<String>,
    #[facet(default)]
    pub path_contains: Option<String>,
}

/// Report emitted by `delete recycle-bin list`.
#[derive(Facet, Debug)]
pub struct RecycleBinListReport {
    pub item_count: u64,
    pub total_bytes: u64,
    pub items: Vec<RecycleBinEntry>,
}

/// Serializable request to restore a specific Recycle Bin item back to its original path.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct RecycleBinRestoreRequest {
    pub id: RecycleBinItemId,
    #[facet(default)]
    pub overwrite: bool,
}

/// Report emitted by `delete recycle-bin restore`.
#[derive(Facet, Debug)]
pub struct RecycleBinRestoreReport {
    pub id: RecycleBinItemId,
    pub restored_path: String,
    pub original_size: u64,
}

/// Serializable request to permanently remove a specific item from the Recycle Bin.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct RecycleBinPurgeRequest {
    pub id: RecycleBinItemId,
}

/// Report emitted by `delete recycle-bin purge`.
#[derive(Facet, Debug)]
pub struct RecycleBinPurgeReport {
    pub id: RecycleBinItemId,
    pub original_path: String,
    pub freed_bytes: u64,
}

impl RecycleBinListRequest {
    /// List Recycle Bin entries matching optional drive and substring filters.
    ///
    /// # Errors
    /// Returns an error if querying the current user's SID or scanning Recycle Bin folders fails.
    pub fn execute(&self) -> Result<RecycleBinListReport> {
        let mut items = list_recycle_bin_entries(self.drive.as_deref())?;
        if let Some(substr) = &self.path_contains {
            let needle = substr.to_ascii_lowercase();
            items.retain(|item| item.original_path.to_ascii_lowercase().contains(&needle));
        }
        let total_bytes: u64 = items.iter().map(|item| item.original_size).sum();
        Ok(RecycleBinListReport {
            item_count: items.len() as u64,
            total_bytes,
            items,
        })
    }
}

impl RecycleBinRestoreRequest {
    /// Restore the identified Recycle Bin item back to its recorded original path.
    ///
    /// # Errors
    /// Returns an error if the item is not found, destination already exists without `--overwrite`,
    /// or moving the payload back fails.
    pub fn execute(&self) -> Result<RecycleBinRestoreReport> {
        let entry = find_recycle_bin_entry(&self.id)?;
        let original = PathBuf::from(&entry.original_path);
        let payload = PathBuf::from(&entry.payload_path);
        if !payload.exists() {
            bail!(
                "recycle bin payload '{}' for item '{}' does not exist",
                payload.display(),
                entry.id.as_str()
            );
        }
        if original.exists() {
            if !self.overwrite {
                bail!(
                    "destination '{}' already exists; pass `--overwrite` to replace it",
                    original.display()
                );
            }
            if original.is_dir() {
                fs::remove_dir_all(&original).with_context(|| {
                    format!(
                        "failed to remove existing directory '{}' before restore",
                        original.display()
                    )
                })?;
            } else {
                fs::remove_file(&original).with_context(|| {
                    format!(
                        "failed to remove existing file '{}' before restore",
                        original.display()
                    )
                })?;
            }
        }
        if let Some(parent) = original.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory '{}' for recycle bin restore",
                    parent.display()
                )
            })?;
        }
        fs::rename(&payload, &original).with_context(|| {
            format!(
                "failed to restore '{}' to '{}'",
                payload.display(),
                original.display()
            )
        })?;
        entry.metadata_permanent_path().remove_permanently()?;
        Ok(RecycleBinRestoreReport {
            id: entry.id,
            restored_path: entry.original_path,
            original_size: entry.original_size,
        })
    }
}

impl RecycleBinPurgeRequest {
    /// Permanently remove the identified item (both `$R` payload and `$I` metadata) from the Recycle Bin.
    ///
    /// # Errors
    /// Returns an error if the item is not found or permanent deletion fails.
    pub fn execute(&self) -> Result<RecycleBinPurgeReport> {
        let entry = find_recycle_bin_entry(&self.id)?;
        entry.payload_permanent_path().remove_permanently()?;
        entry.metadata_permanent_path().remove_permanently()?;
        Ok(RecycleBinPurgeReport {
            id: entry.id,
            original_path: entry.original_path,
            freed_bytes: entry.original_size,
        })
    }
}

fn find_recycle_bin_entry(id: &RecycleBinItemId) -> Result<RecycleBinEntry> {
    let drive_hint = id.as_str().split(':').next();
    let entries = list_recycle_bin_entries(drive_hint)?;
    entries
        .into_iter()
        .find(|entry| entry.id.as_str().eq_ignore_ascii_case(id.as_str()))
        .ok_or_else(|| eyre::eyre!("recycle bin item '{}' not found", id.as_str()))
}

#[cfg(windows)]
pub(crate) fn send_path_to_recycle_bin(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::UI::Shell::FO_DELETE;
    use windows::Win32::UI::Shell::FOF_ALLOWUNDO;
    use windows::Win32::UI::Shell::FOF_NOCONFIRMATION;
    use windows::Win32::UI::Shell::FOF_NOERRORUI;
    use windows::Win32::UI::Shell::FOF_SILENT;
    use windows::Win32::UI::Shell::SHFILEOPSTRUCTW;
    use windows::Win32::UI::Shell::SHFileOperationW;
    use windows::core::PCWSTR;

    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    // `SHFileOperationW` does not accept `\\?\` extended-length prefixes.
    let raw = path.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let wide: Vec<u16> = std::ffi::OsStr::new(clean)
        .encode_wide()
        .chain([0_u16, 0_u16])
        .collect();

    let flags = u16::try_from(
        (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI).0,
    )?;
    let mut op = SHFILEOPSTRUCTW {
        hwnd: windows::Win32::Foundation::HWND::default(),
        wFunc: FO_DELETE,
        pFrom: PCWSTR(wide.as_ptr()),
        pTo: PCWSTR::null(),
        fFlags: flags,
        fAnyOperationsAborted: false.into(),
        hNameMappings: std::ptr::null_mut(),
        lpszProgressTitle: PCWSTR::null(),
    };

    // SAFETY: `op.pFrom` points to a valid double-null-terminated UTF-16 buffer live for the call.
    let status = unsafe { SHFileOperationW(&raw mut op) };
    if status != 0 {
        bail!(
            "SHFileOperationW failed moving '{}' to Recycle Bin (code {status})",
            clean
        );
    }
    if op.fAnyOperationsAborted.as_bool() {
        bail!(
            "Recycle Bin operation for '{}' was aborted by the OS",
            clean
        );
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn send_path_to_recycle_bin(path: &Path) -> Result<()> {
    bail!(
        "Recycle Bin operations are only supported on Windows (path '{}')",
        path.display()
    )
}

#[cfg(windows)]
fn list_recycle_bin_entries(drive_filter: Option<&str>) -> Result<Vec<RecycleBinEntry>> {
    let user_sid = current_user_sid_string()?;
    let drives = candidate_drives(drive_filter);
    let mut entries = Vec::new();

    for drive in drives {
        let bin_dir = PathBuf::from(format!(r"{drive}:\$Recycle.Bin\{user_sid}"));
        let Ok(read_dir) = fs::read_dir(&bin_dir) else {
            continue;
        };
        for item in read_dir {
            let Ok(item) = item else {
                continue;
            };
            let file_name = item.file_name();
            let name_str = file_name.to_string_lossy();
            let Some(suffix) = name_str.strip_prefix("$I") else {
                continue;
            };
            let metadata_path = item.path();
            let Ok(bytes) = fs::read(&metadata_path) else {
                continue;
            };
            let Some((original_size, deleted_at, original_path)) = parse_recycle_metadata(&bytes)
            else {
                continue;
            };
            let payload_path = bin_dir.join(format!("$R{suffix}"));
            let is_dir = fs::symlink_metadata(&payload_path)
                .map(|m| m.is_dir())
                .unwrap_or(false);
            let id = RecycleBinItemId::new(format!("{drive}:{name_str}"));
            entries.push(RecycleBinEntry {
                id,
                drive: drive.clone(),
                original_path,
                metadata_path: metadata_path.to_string_lossy().into_owned(),
                payload_path: payload_path.to_string_lossy().into_owned(),
                original_size,
                deleted_at,
                is_dir,
            });
        }
    }

    entries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(entries)
}

#[cfg(not(windows))]
fn list_recycle_bin_entries(_drive_filter: Option<&str>) -> Result<Vec<RecycleBinEntry>> {
    bail!("Recycle Bin inspection is only supported on Windows")
}

#[cfg(windows)]
fn candidate_drives(drive_filter: Option<&str>) -> Vec<String> {
    if let Some(raw) = drive_filter {
        let cleaned = raw
            .trim()
            .trim_end_matches(['\\', '/'])
            .trim_end_matches(':')
            .to_ascii_uppercase();
        if cleaned.len() == 1 && cleaned.as_bytes()[0].is_ascii_alphabetic() {
            return vec![cleaned];
        }
    }
    let mut drives = Vec::new();
    for letter in b'A'..=b'Z' {
        let ch = letter as char;
        let root = format!(r"{ch}:\");
        if Path::new(&root).exists() {
            drives.push(ch.to_string());
        }
    }
    drives
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::GetTokenInformation;
    use windows::Win32::Security::TOKEN_QUERY;
    use windows::Win32::Security::TOKEN_USER;
    use windows::Win32::Security::TokenUser;
    use windows::Win32::System::Threading::GetCurrentProcess;
    use windows::Win32::System::Threading::OpenProcessToken;
    use windows::core::Owned;
    use windows::core::PWSTR;

    // SAFETY: GetCurrentProcess returns a pseudo-handle that does not need to be closed.
    let process = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    // SAFETY: `raw_token` is a valid out-pointer for the process token handle.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw_token) }
        .wrap_err("failed to open current process token for SID lookup")?;
    // SAFETY: `raw_token` is an owned Win32 HANDLE returned by `OpenProcessToken`.
    let token = unsafe { Owned::new(raw_token) };

    let mut needed: u32 = 0;
    // SAFETY: Querying required buffer length with null buffer.
    let _ = unsafe { GetTokenInformation(*token, TokenUser, None, 0, &raw mut needed) };
    if needed == 0 {
        bail!("GetTokenInformation(TokenUser) returned zero buffer size");
    }
    let mut buf = vec![0_u8; needed as usize];
    // SAFETY: `buf` is allocated with `needed` bytes and `token` is valid.
    unsafe {
        GetTokenInformation(
            *token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &raw mut needed,
        )
    }
    .wrap_err("failed to query TokenUser information")?;

    // SAFETY: `buf` holds a `TOKEN_USER` struct populated by `GetTokenInformation`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_pwstr = PWSTR::null();
    // SAFETY: `token_user.User.Sid` is a valid SID pointer owned by `buf`.
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut sid_pwstr) }
        .wrap_err("failed to convert current user SID to string")?;

    // SAFETY: `sid_pwstr` is a valid null-terminated UTF-16 string allocated by Windows.
    let sid_str = unsafe { sid_pwstr.to_string() }
        .wrap_err("failed to decode current user SID UTF-16 string")?;
    // SAFETY: `sid_pwstr` was allocated by `ConvertSidToStringSidW` and must be freed via `LocalFree`.
    let _ = unsafe { LocalFree(Some(windows::Win32::Foundation::HLOCAL(sid_pwstr.0.cast()))) };
    Ok(sid_str)
}

/// Parse a Windows `$I*` Recycle Bin metadata file (version 1 or version 2).
fn parse_recycle_metadata(bytes: &[u8]) -> Option<(u64, ReconcileTimestamp, String)> {
    if bytes.len() < 28 {
        return None;
    }
    let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let original_size = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let filetime = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
    let deleted_at = filetime_to_timestamp(filetime);

    let wide_slice = match version {
        2 => {
            let char_len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
            let byte_len = char_len.checked_mul(2)?;
            let end = 28_usize.checked_add(byte_len)?;
            if bytes.len() < end {
                return None;
            }
            &bytes[28..end]
        }
        1 => &bytes[24..],
        _ => return None,
    };

    let mut code_units = Vec::with_capacity(wide_slice.len() / 2);
    for chunk in wide_slice.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        code_units.push(unit);
    }
    let original_path = String::from_utf16_lossy(&code_units);
    if original_path.is_empty() {
        return None;
    }
    Some((original_size, deleted_at, original_path))
}

fn filetime_to_timestamp(filetime_100ns: u64) -> ReconcileTimestamp {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_secs = i64::try_from(filetime_100ns / 10_000_000).unwrap_or(0);
    let subsec_nanos = i32::try_from((filetime_100ns % 10_000_000) * 100).unwrap_or(0);
    let unix_secs = total_secs.saturating_sub(EPOCH_DIFF_SECS);
    Timestamp::new(unix_secs, subsec_nanos)
        .map(ReconcileTimestamp::from_timestamp)
        .unwrap_or_else(|_| ReconcileTimestamp::now())
}
