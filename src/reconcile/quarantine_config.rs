use super::destination_path::DestinationPath;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::quarantine_mode::QuarantineMode;
use super::quarantine_path::QuarantinePath;
use super::relative_path::RelativePath;
use super::write_mode::copy_destination_to_quarantine_verified;
use chrono::Utc;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use teamy_cancellation::CancellationScope;

static QUARANTINE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Validated quarantine configuration. Makes invalid `(None, mode)` states unrepresentable.
#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum QuarantineConfig {
    /// Do not quarantine overwritten destination files.
    #[default]
    Disabled,
    /// Quarantine overwritten destination files into `root` using `mode`.
    Enabled {
        root: QuarantinePath,
        mode: QuarantineMode,
    },
}

impl QuarantineConfig {
    /// Apply an optional runtime mode override, failing closed if quarantine is disabled.
    ///
    /// # Errors
    /// Returns an error if `mode_override` is `Some` while quarantine is `Disabled`.
    pub fn with_mode_override(self, mode_override: Option<QuarantineMode>) -> Result<Self> {
        match (self, mode_override) {
            (Self::Disabled, Some(_)) => {
                eyre::bail!(
                    "cannot override --quarantine-mode when the plan has quarantine disabled"
                );
            }
            (Self::Disabled, None) => Ok(Self::Disabled),
            (Self::Enabled { root, mode }, override_mode) => Ok(Self::Enabled {
                root,
                mode: override_mode.unwrap_or(mode),
            }),
        }
    }

    /// Quarantine `dest_path` if quarantine is enabled, returning whether a quarantine file was created.
    ///
    /// # Errors
    /// Returns an error if quarantine copy, verification, or rename fails.
    pub fn quarantine_if_enabled(
        &self,
        destination: &DestinationPath,
        relative_path: &RelativePath,
        cancellation_scope: &CancellationScope,
    ) -> Result<bool> {
        let Self::Enabled { root, mode } = self else {
            return Ok(false);
        };
        if !destination.exists() {
            return Ok(false);
        }

        let target = root.join_relative(relative_path);
        let Some(quarantine_path) =
            unique_quarantine_path(&target, destination, cancellation_scope)?
        else {
            return Ok(false);
        };
        if let Some(parent) = quarantine_path.as_path().parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create quarantine directory '{}'",
                    parent.display()
                )
            })?;
        }

        match mode {
            QuarantineMode::Copy => {
                copy_destination_to_quarantine_verified(
                    destination,
                    &quarantine_path,
                    cancellation_scope,
                )?;
                Ok(true)
            }
            QuarantineMode::Rename => {
                fs::rename(destination.as_path(), quarantine_path.as_path()).with_context(|| {
                    format!(
                        "failed to rename '{}' to quarantine '{}'",
                        destination.as_path().display(),
                        quarantine_path.as_path().display()
                    )
                })?;
                Ok(true)
            }
            QuarantineMode::Auto => {
                match fs::rename(destination.as_path(), quarantine_path.as_path()) {
                    Ok(()) => Ok(true),
                    Err(rename_err) => {
                        tracing::debug!(
                            error = %rename_err,
                            dest = %destination.as_path().display(),
                            quarantine = %quarantine_path.as_path().display(),
                            "quarantine rename fell back to byte-verified copy"
                        );
                        copy_destination_to_quarantine_verified(
                            destination,
                            &quarantine_path,
                            cancellation_scope,
                        )?;
                        Ok(true)
                    }
                }
            }
        }
    }
}

fn unique_quarantine_path(
    base_quarantine_path: &QuarantinePath,
    destination: &DestinationPath,
    cancellation_scope: &CancellationScope,
) -> Result<Option<QuarantinePath>> {
    if !base_quarantine_path.exists() {
        return Ok(Some(base_quarantine_path.clone()));
    }
    let compare =
        FileByteCompareRequest::new(destination.as_path(), base_quarantine_path.as_path());
    if compare.execute(cancellation_scope)? == FileByteCompareResult::Identical {
        return Ok(None);
    }
    let seq = QUARANTINE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = base_quarantine_path
        .as_path()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("quarantined");
    Ok(Some(QuarantinePath::from_path(
        &base_quarantine_path.as_path().with_file_name(format!(
            "{file_name}.prev-{}-{seq}",
            Utc::now().timestamp()
        )),
    )))
}
