use eyre::ensure;
use facet::Facet;

/// Explicit source or destination endpoint participating in a cross-device copy plan.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields, rename_all = "kebab-case")]
#[repr(u8)]
pub enum DeviceEndpoint {
    /// Local Windows path (NTFS Alternate Data Streams supported on NTFS volumes).
    LocalWindows {
        /// Local filesystem path on Windows.
        path: String,
    },
    /// Remote Android device path accessed via Storage Access Framework or `MediaStore`
    /// (single unnamed data stream only; NTFS ADS not supported).
    RemoteAndroid {
        /// Logical Android device identifier or label.
        device_id: String,
        /// Target bucket or logical root (for example `Downloads/TeamyMover` or `inbox`).
        bucket: String,
        /// Forward-slash relative path within `bucket`.
        relative_path: String,
    },
    /// Remote Linux host path (POSIX single data stream; NTFS ADS not supported).
    RemoteLinux {
        /// Remote host identifier.
        host: String,
        /// Destination path on the Linux host.
        path: String,
    },
}

impl DeviceEndpoint {
    /// Returns `true` when this endpoint can represent Windows NTFS Alternate Data Streams.
    #[must_use]
    pub const fn supports_ntfs_ads(&self) -> bool {
        matches!(self, Self::LocalWindows { .. })
    }

    /// Validate basic syntactic safety of the endpoint fields.
    ///
    /// # Errors
    /// Returns an error if required fields are empty, contain NUL/control characters, or use
    /// unsafe traversal segments on remote relative paths.
    pub fn validate(&self) -> eyre::Result<()> {
        match self {
            Self::LocalWindows { path } => {
                ensure!(
                    !path.trim().is_empty(),
                    "local-windows path must not be empty"
                );
                ensure!(
                    !path.contains('\0') && !path.chars().any(char::is_control),
                    "local-windows path must not contain control characters"
                );
            }
            Self::RemoteAndroid {
                device_id,
                bucket,
                relative_path,
            } => {
                ensure!(
                    !device_id.trim().is_empty(),
                    "remote-android device_id must not be empty"
                );
                ensure!(
                    !bucket.trim().is_empty(),
                    "remote-android bucket must not be empty"
                );
                validate_remote_relative_path(relative_path)?;
            }
            Self::RemoteLinux { host, path } => {
                ensure!(
                    !host.trim().is_empty(),
                    "remote-linux host must not be empty"
                );
                ensure!(
                    !path.trim().is_empty(),
                    "remote-linux path must not be empty"
                );
                ensure!(
                    !path.contains('\0') && !path.chars().any(char::is_control),
                    "remote-linux path must not contain control characters"
                );
            }
        }
        Ok(())
    }
}

fn validate_remote_relative_path(rel: &str) -> eyre::Result<()> {
    let trimmed = rel.trim();
    ensure!(
        !trimmed.is_empty(),
        "remote relative_path must not be empty"
    );
    ensure!(
        !trimmed.contains('\\')
            && !trimmed.contains('\0')
            && !trimmed.chars().any(char::is_control),
        "remote relative_path must use forward slashes without control characters"
    );
    ensure!(
        !trimmed.starts_with('/'),
        "remote relative_path must be relative, not absolute"
    );
    for seg in trimmed.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "remote relative_path must not contain empty or traversal segments"
        );
    }
    Ok(())
}
