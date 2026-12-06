//! File timestamps, Windows attributes, and NTFS Alternate Data Streams (ADS)
//! inspection, comparison, and replication attached to `FileMetadataSnapshot`.

use super::alternate_stream_name::AlternateStreamName;
use super::read_only_path::ReadOnlyPath;
use super::windows_file_attributes::WindowsFileAttributes;
use super::write_enabled_path::WriteEnabledPath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::fs::FileTimes;
use std::fs::OpenOptions;
use std::fs::{self};
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

#[cfg(windows)]
use std::os::windows::fs::FileTimesExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const STREAM_INFO_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct FileMetadataSnapshot {
    #[facet(default)]
    pub created_unix_nanos: Option<i64>,
    #[facet(default)]
    pub modified_unix_nanos: Option<i64>,
    #[facet(default)]
    pub windows_attributes: Option<WindowsFileAttributes>,
    #[facet(default)]
    pub named_streams: Vec<AlternateStreamName>,
}

impl FileMetadataSnapshot {
    /// Capture timestamps, preserved Windows attributes, and optionally named ADS for any read-only path.
    ///
    /// # Errors
    /// Returns an error if file metadata or Windows stream enumeration fails.
    pub fn capture(path: impl Into<ReadOnlyPath>, include_streams: bool) -> Result<Self> {
        let path = path.into();
        let meta = path
            .metadata()
            .with_context(|| format!("failed to read metadata for '{}'", path.display()))?;
        let created_unix_nanos = meta.created().ok().and_then(system_time_to_unix_nanos);
        let modified_unix_nanos = meta.modified().ok().and_then(system_time_to_unix_nanos);
        let windows_attributes = read_windows_attributes(&meta);
        let named_streams = if include_streams {
            list_named_streams(path)?
        } else {
            Vec::new()
        };

        Ok(Self {
            created_unix_nanos,
            modified_unix_nanos,
            windows_attributes,
            named_streams,
        })
    }

    #[must_use]
    pub fn timestamps_differ_from(&self, other: &Self) -> bool {
        let mod_differs = self.modified_unix_nanos.is_some()
            && self.modified_unix_nanos != other.modified_unix_nanos;
        #[cfg(windows)]
        let created_differs = self.created_unix_nanos.is_some()
            && self.created_unix_nanos != other.created_unix_nanos;
        #[cfg(not(windows))]
        let created_differs = false;
        mod_differs || created_differs
    }

    #[must_use]
    pub fn attributes_differ_from(&self, other: &Self) -> bool {
        self.windows_attributes.is_some() && self.windows_attributes != other.windows_attributes
    }

    /// Apply captured timestamps (created + modified) onto any write-enabled target path.
    ///
    /// # Errors
    /// Returns an error if opening the target handle or setting file times fails.
    pub fn apply_timestamps_to(&self, target: impl Into<WriteEnabledPath>) -> Result<()> {
        if self.created_unix_nanos.is_none() && self.modified_unix_nanos.is_none() {
            return Ok(());
        }
        let target = target.into();
        clear_readonly_if_set(target.clone())?;
        let dest_path = target.as_path();
        let mut times = FileTimes::new();
        if let Some(modified) = self.modified_unix_nanos {
            times = times.set_modified(unix_nanos_to_system_time(modified));
        }
        #[cfg(windows)]
        if let Some(created) = self.created_unix_nanos {
            times = times.set_created(unix_nanos_to_system_time(created));
        }
        let file = OpenOptions::new()
            .write(true)
            .open(dest_path)
            .with_context(|| {
                format!(
                    "failed to open '{}' to apply timestamps",
                    dest_path.display()
                )
            })?;
        file.set_times(times)
            .with_context(|| format!("failed to set timestamps on '{}'", dest_path.display()))?;
        Ok(())
    }

    /// Apply preserved Windows file attributes onto any write-enabled target path.
    ///
    /// # Errors
    /// Returns an error if updating attributes fails.
    #[cfg(windows)]
    pub fn apply_attributes_to(&self, target: impl Into<WriteEnabledPath>) -> Result<()> {
        let Some(target_masked) = self.windows_attributes else {
            return Ok(());
        };
        let target = target.into();
        let dest_path = target.as_path();
        let current = fs::metadata(dest_path)
            .with_context(|| format!("failed to read attributes on '{}'", dest_path.display()))?
            .file_attributes();
        let updated = target_masked.merge_into_raw(current);
        if updated != current {
            set_windows_attributes_raw(dest_path, updated)?;
        }
        Ok(())
    }

    /// No-op on non-Windows platforms.
    ///
    /// # Errors
    /// Never returns an error on non-Windows platforms.
    #[cfg(not(windows))]
    pub fn apply_attributes_to(&self, _target: impl Into<WriteEnabledPath>) -> Result<()> {
        Ok(())
    }
}

fn system_time_to_unix_nanos(time: SystemTime) -> Option<i64> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_nanos()).ok(),
        Err(err) => i64::try_from(err.duration().as_nanos())
            .ok()
            .and_then(i64::checked_neg),
    }
}

fn unix_nanos_to_system_time(nanos: i64) -> SystemTime {
    if nanos >= 0 {
        UNIX_EPOCH + Duration::from_nanos(nanos.cast_unsigned())
    } else {
        UNIX_EPOCH - Duration::from_nanos(nanos.unsigned_abs())
    }
}

#[cfg(windows)]
fn read_windows_attributes(meta: &fs::Metadata) -> Option<WindowsFileAttributes> {
    Some(WindowsFileAttributes::from_raw_masked(
        meta.file_attributes(),
    ))
}

#[cfg(not(windows))]
fn read_windows_attributes(_meta: &fs::Metadata) -> Option<WindowsFileAttributes> {
    None
}

/// Clear the Windows `FILE_ATTRIBUTE_READONLY` bit if set so a write-enabled target can be updated.
///
/// # Errors
/// Returns an error if reading or clearing attributes fails.
#[cfg(windows)]
pub fn clear_readonly_if_set(target: impl Into<WriteEnabledPath>) -> Result<()> {
    let target = target.into();
    let path = target.as_path();
    let Ok(meta) = fs::metadata(path) else {
        return Ok(());
    };
    let attrs = meta.file_attributes();
    if WindowsFileAttributes::is_readonly_raw(attrs) {
        set_windows_attributes_raw(path, WindowsFileAttributes::clear_readonly_raw(attrs))?;
    }
    Ok(())
}

/// No-op on non-Windows platforms.
///
/// # Errors
/// Never returns an error on non-Windows platforms.
#[cfg(not(windows))]
pub fn clear_readonly_if_set(_target: impl Into<WriteEnabledPath>) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn set_windows_attributes_raw(path: &Path, attrs: u32) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::SetFileAttributesW;
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated and lives for the duration of the synchronous Win32 call.
    unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(attrs)) }
        .with_context(|| {
            format!(
                "failed to set Windows file attributes 0x{attrs:x} on '{}'",
                path.display()
            )
        })?;
    Ok(())
}

#[cfg(windows)]
pub fn list_named_streams(path: impl Into<ReadOnlyPath>) -> Result<Vec<AlternateStreamName>> {
    use windows::Win32::Foundation::ERROR_HANDLE_EOF;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Foundation::SetLastError;
    use windows::Win32::Storage::FileSystem::FileStreamInfo;
    use windows::Win32::Storage::FileSystem::GetFileInformationByHandleEx;

    let path = path.into();
    let file = path
        .open_read()
        .with_context(|| format!("failed to open '{}' to list streams", path.display()))?;
    let mut buffer = vec![0_u64; STREAM_INFO_BUFFER_BYTES / std::mem::size_of::<u64>()];
    // SAFETY: SetLastError writes thread-local error state synchronously.
    unsafe { SetLastError(ERROR_SUCCESS) };
    // SAFETY: `file` handle is live and `buffer` is 8-byte aligned with exact byte length.
    let call_result = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileStreamInfo,
            buffer.as_mut_ptr().cast(),
            u32::try_from(STREAM_INFO_BUFFER_BYTES)?,
        )
    };
    // SAFETY: GetLastError reads thread-local error state immediately after the call.
    let last_error = unsafe { GetLastError() };
    let empty_buffer = || buffer.iter().all(|word| *word == 0);

    match call_result {
        Ok(()) if last_error == ERROR_HANDLE_EOF && empty_buffer() => return Ok(Vec::new()),
        Ok(()) => {}
        Err(err)
            if err.code() == windows::core::HRESULT::from_win32(ERROR_HANDLE_EOF.0)
                && empty_buffer() =>
        {
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to enumerate streams for '{}'", path.display()));
        }
    }

    // SAFETY: `buffer` is initialized and this byte slice does not outlive `buffer`.
    let bytes = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), STREAM_INFO_BUFFER_BYTES)
    };
    parse_named_stream_records(bytes)
}

#[cfg(windows)]
fn parse_named_stream_records(bytes: &[u8]) -> Result<Vec<AlternateStreamName>> {
    use windows::Win32::Storage::FileSystem::FILE_STREAM_INFO;

    let name_offset = std::mem::offset_of!(FILE_STREAM_INFO, StreamName);
    let mut streams = Vec::new();
    let mut cursor: usize = 0;

    loop {
        if cursor.saturating_add(name_offset) > bytes.len() {
            break;
        }
        let next = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into()?);
        let name_len =
            usize::try_from(u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into()?))?;
        let name_start = cursor + name_offset;
        let name_end = name_start.saturating_add(name_len);
        if name_end <= bytes.len() && name_len.is_multiple_of(2) {
            let utf16: Vec<u16> = bytes[name_start..name_end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            let full_name = String::from_utf16_lossy(&utf16);
            if let Some(parsed) = AlternateStreamName::from_ntfs_record(&full_name) {
                streams.push(parsed);
            }
        }
        if next == 0 {
            break;
        }
        cursor = cursor.saturating_add(usize::try_from(next)?);
    }

    streams.sort();
    Ok(streams)
}

#[cfg(not(windows))]
pub fn list_named_streams(_path: impl Into<ReadOnlyPath>) -> Result<Vec<AlternateStreamName>> {
    Ok(Vec::new())
}

fn streams_bytes_equal(left_stream: &Path, right_stream: &Path) -> Result<bool> {
    let mut f1 = File::open(left_stream)
        .with_context(|| format!("failed to open stream '{}'", left_stream.display()))?;
    let mut f2 = File::open(right_stream)
        .with_context(|| format!("failed to open stream '{}'", right_stream.display()))?;
    let mut b1 = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut b2 = vec![0_u8; STREAM_CHUNK_BYTES];
    loop {
        let n1 = f1.read(&mut b1)?;
        let n2 = f2.read(&mut b2)?;
        if n1 == 0 && n2 == 0 {
            return Ok(true);
        }
        if n1 != n2 || b1[..n1] != b2[..n2] {
            return Ok(false);
        }
    }
}

/// Compare all named Alternate Data Streams between two read-only paths byte-for-byte.
///
/// # Errors
/// Returns an error if stream reading fails.
pub fn named_streams_differ(
    left: impl Into<ReadOnlyPath>,
    right: impl Into<ReadOnlyPath>,
    left_streams: &[AlternateStreamName],
    right_streams: &[AlternateStreamName],
) -> Result<bool> {
    if left_streams != right_streams {
        return Ok(true);
    }
    let left = left.into();
    let right = right.into();
    for stream in left_streams {
        let left_ads = stream.attach_to(left.as_path());
        let right_ads = stream.attach_to(right.as_path());
        if !streams_bytes_equal(&left_ads, &right_ads)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Replicate named Alternate Data Streams from a read-only source onto a write-enabled target.
///
/// # Errors
/// Returns an error if copying, verifying, or removing a named stream fails.
pub fn sync_named_streams(
    source: impl Into<ReadOnlyPath>,
    target: impl Into<WriteEnabledPath>,
) -> Result<()> {
    let source = source.into();
    let target = target.into();
    clear_readonly_if_set(target.clone())?;
    let source_streams = list_named_streams(source.clone())?;
    let target_streams = list_named_streams(target.as_read_only())?;

    for stale in target_streams
        .iter()
        .filter(|stream| !source_streams.contains(stream))
    {
        let stale_path = stale.attach_to(target.as_path());
        fs::remove_file(&stale_path)
            .with_context(|| format!("failed to remove stale stream '{}'", stale_path.display()))?;
    }

    for stream in &source_streams {
        let src = stream.attach_to(source.as_path());
        let dst = stream.attach_to(target.as_path());
        let mut reader =
            File::open(&src).with_context(|| format!("failed to open '{}'", src.display()))?;
        let mut writer =
            File::create(&dst).with_context(|| format!("failed to create '{}'", dst.display()))?;
        let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()?;
        drop(writer);
        if !streams_bytes_equal(&src, &dst)? {
            eyre::bail!(
                "post-copy verification failed for alternate data stream '{}'",
                dst.display()
            );
        }
    }

    Ok(())
}
