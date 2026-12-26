use facet::Facet;
use std::path::Path;

/// Read-only Windows NTFS volume serial and 64-bit file index (`FRN`) for tracking a file
/// across in-place metadata edits or moves within the same volume.
#[derive(Clone, Copy, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct NtfsFileIdentity {
    /// Volume serial number (`dwVolumeSerialNumber`).
    pub volume_serial: u32,
    /// 64-bit file index (`nFileIndexHigh << 32 | nFileIndexLow`).
    pub file_index: u64,
}

impl NtfsFileIdentity {
    /// Inspect `path` and return its NTFS `(volume_serial, file_index)` when available on Windows.
    /// Returns `None` on non-Windows platforms or if the path cannot be queried.
    #[cfg(windows)]
    #[must_use]
    pub fn read_from_path(path: &Path) -> Option<Self> {
        use std::fs::File;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
        use windows::Win32::Storage::FileSystem::GetFileInformationByHandle;

        let file = File::open(path).ok()?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` owns a live Windows handle for the duration of the call, and
        // `info` is an initialized, writable `BY_HANDLE_FILE_INFORMATION` output struct.
        let status =
            unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &raw mut info) };
        status.ok()?;
        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        if file_index == 0 {
            return None;
        }
        Some(Self {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        })
    }

    /// Returns `None` on non-Windows platforms.
    #[cfg(not(windows))]
    #[must_use]
    pub const fn read_from_path(_path: &Path) -> Option<Self> {
        None
    }
}
