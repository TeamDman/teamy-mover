use crate::mobile_serve::MobileServerConfig;
use std::path::Path;
use std::path::PathBuf;

/// Redacted validation state of the configured bearer token file inspected off the render thread.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum TokenFileStatus {
    /// Background inspection has not completed yet.
    #[default]
    Checking,
    /// File exists and contains a valid 64-character hexadecimal bearer token.
    Valid { path: PathBuf },
    /// File does not exist yet (will be generated with CSPRNG entropy on next server start).
    Missing { path: PathBuf },
    /// File exists but failed validation or could not be read.
    Invalid { path: PathBuf, reason: String },
}

impl TokenFileStatus {
    /// Inspect `path` off the UI render thread without ever returning secret token bytes.
    #[must_use]
    pub(crate) fn inspect(path: &Path) -> Self {
        if !path.exists() {
            return Self::Missing {
                path: path.to_path_buf(),
            };
        }
        match MobileServerConfig::validate_token_file(path) {
            Ok(()) => Self::Valid {
                path: path.to_path_buf(),
            },
            Err(error) => Self::Invalid {
                path: path.to_path_buf(),
                reason: error.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn inspects_missing_valid_and_invalid_token_files() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let token_path = tmp.path().join("token.txt");

        assert_eq!(
            TokenFileStatus::inspect(&token_path),
            TokenFileStatus::Missing {
                path: token_path.clone()
            }
        );

        MobileServerConfig::ensure_token_file(&token_path)?;
        assert_eq!(
            TokenFileStatus::inspect(&token_path),
            TokenFileStatus::Valid {
                path: token_path.clone()
            }
        );

        let bad_path = tmp.path().join("bad-token.txt");
        fs::write(&bad_path, b"not-a-valid-token")?;
        assert!(matches!(
            TokenFileStatus::inspect(&bad_path),
            TokenFileStatus::Invalid { .. }
        ));
        Ok(())
    }
}
