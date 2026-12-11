use eyre::Context;
use eyre::Result;
use std::fs;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Capability path scoped strictly to permanent filesystem deletion.
///
/// Intentionally distinct from `RecyclePath` and `OraclePath`:
/// cannot be constructed from an `OraclePath`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermanentDeletePath(PathBuf);

impl Deref for PermanentDeletePath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for PermanentDeletePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl PermanentDeletePath {
    pub(crate) fn from_root_join(path: PathBuf) -> Self {
        Self(path)
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Permanently delete this file or empty directory without following symlinks.
    ///
    /// # Errors
    /// Returns an error if clearing read-only attributes or removing the entry fails.
    pub fn remove_permanently(&self) -> Result<()> {
        let meta = match fs::symlink_metadata(&self.0) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to inspect '{}' before permanent deletion",
                        self.0.display()
                    )
                });
            }
        };

        if meta.file_type().is_symlink() {
            // Never traverse a symlink; unlink the reparse point itself.
            if meta.is_dir() {
                fs::remove_dir(&self.0).with_context(|| {
                    format!("failed to unlink directory symlink '{}'", self.0.display())
                })?;
            } else {
                fs::remove_file(&self.0).with_context(|| {
                    format!("failed to unlink file symlink '{}'", self.0.display())
                })?;
            }
            return Ok(());
        }

        clear_readonly_for_delete(&self.0)?;
        if meta.is_dir() {
            fs::remove_dir_all(&self.0).with_context(|| {
                format!(
                    "failed to permanently remove directory '{}'",
                    self.0.display()
                )
            })?;
        } else {
            fs::remove_file(&self.0).with_context(|| {
                format!("failed to permanently remove file '{}'", self.0.display())
            })?;
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) fn clear_readonly_for_delete(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
    use windows::Win32::Storage::FileSystem::GetFileAttributesW;
    use windows::Win32::Storage::FileSystem::INVALID_FILE_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::SetFileAttributesW;
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 path.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Ok(());
    }
    if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let cleared = attrs & !FILE_ATTRIBUTE_READONLY.0;
        // SAFETY: `wide` is a valid null-terminated UTF-16 path.
        unsafe {
            SetFileAttributesW(
                PCWSTR(wide.as_ptr()),
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(cleared),
            )
        }
        .with_context(|| {
            format!(
                "failed to clear read-only attribute on '{}'",
                path.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn clear_readonly_for_delete(_path: &Path) -> Result<()> {
    Ok(())
}
