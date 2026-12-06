use super::recycle_bin_ops::send_path_to_recycle_bin;
use eyre::Result;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Capability path scoped strictly to moving a file into the OS Recycle Bin.
///
/// Intentionally distinct from `PermanentDeletePath` and `OraclePath`:
/// this type exposes ONLY recycle-bin removal, never permanent deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecyclePath(PathBuf);

impl Deref for RecyclePath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for RecyclePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl RecyclePath {
    pub(crate) fn from_root_join(path: PathBuf) -> Self {
        Self(path)
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Move this path into the OS Recycle Bin.
    ///
    /// # Errors
    /// Returns an error if the OS shell recycle operation fails.
    pub fn send_to_recycle_bin(&self) -> Result<()> {
        send_path_to_recycle_bin(&self.0)
    }
}
