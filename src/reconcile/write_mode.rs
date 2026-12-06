use super::destination_path::DestinationPath;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_byte_compare_request::read_chunk;
use super::file_metadata_snapshot::clear_readonly_if_set;
use super::oracle_path::OraclePath;
use super::read_only_path::ReadOnlyPath;
use super::write_enabled_path::WriteEnabledPath;
use arbitrary::Arbitrary;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::fs::OpenOptions;
use std::fs::{self};
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use teamy_cancellation::CancellationScope;

const PATCH_CHUNK_BYTES: usize = 1024 * 1024;
static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Strategy for writing oracle bytes into a destination file.
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum WriteMode {
    /// Write oracle bytes to a sibling temporary file, sync, and rename into place.
    #[default]
    TempRename,
    /// Stream oracle and destination in aligned chunks and write only differing runs in place.
    InPlacePatch,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteMetrics {
    pub bytes_written: u64,
    pub bytes_skipped_equal: u64,
}

impl WriteMode {
    /// Replicate `oracle` bytes into `destination` using this write strategy.
    ///
    /// # Errors
    /// Returns an error if creating parent directories, writing, syncing, or renaming fails.
    pub fn write_from_oracle(
        self,
        oracle: &OraclePath,
        destination: &DestinationPath,
        cancellation_scope: &CancellationScope,
    ) -> Result<WriteMetrics> {
        match self {
            Self::TempRename => write_via_temp_rename(oracle, destination, cancellation_scope),
            Self::InPlacePatch => write_in_place_patch(oracle, destination, cancellation_scope),
        }
    }
}

/// Copy any read-only source into a write-enabled target, sync, and byte-verify.
///
/// # Errors
/// Returns an error if IO fails, cancellation is requested, or post-copy verification mismatches.
pub fn copy_file_verified(
    src: impl Into<ReadOnlyPath>,
    dst: impl Into<WriteEnabledPath>,
    cancellation_scope: &CancellationScope,
) -> Result<u64> {
    let src = src.into();
    let dst = dst.into();
    if let Some(parent) = dst.as_path().parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory '{}'", parent.display()))?;
    }
    let mut reader = src
        .open_read()
        .with_context(|| format!("failed to open '{}'", src.display()))?;
    let mut writer = File::create(dst.as_path())
        .with_context(|| format!("failed to create '{}'", dst.display()))?;
    let mut buf = vec![0_u8; PATCH_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        cancellation_scope.bail_if_cancelled()?;
        let n = read_chunk(&mut reader, &mut buf)
            .with_context(|| format!("failed reading '{}'", src.display()))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .with_context(|| format!("failed writing '{}'", dst.display()))?;
        total = total.saturating_add(n as u64);
    }
    writer
        .sync_all()
        .with_context(|| format!("failed syncing '{}'", dst.display()))?;
    drop(writer);

    let compare = FileByteCompareRequest::new(src.clone(), dst.as_read_only());
    match compare.execute(cancellation_scope)? {
        FileByteCompareResult::Identical => Ok(total),
        FileByteCompareResult::Differ {
            first_diff_offset, ..
        } => {
            eyre::bail!(
                "post-copy verification failed between '{}' and '{}' at byte offset {}",
                src.display(),
                dst.display(),
                first_diff_offset
            );
        }
    }
}

pub(crate) fn write_direct_create(
    oracle: &OraclePath,
    destination: &DestinationPath,
    cancellation_scope: &CancellationScope,
) -> Result<WriteMetrics> {
    let bytes_written = copy_file_verified(oracle, destination, cancellation_scope)?;
    Ok(WriteMetrics {
        bytes_written,
        bytes_skipped_equal: 0,
    })
}

pub(crate) fn write_via_temp_rename(
    oracle: &OraclePath,
    destination: &DestinationPath,
    cancellation_scope: &CancellationScope,
) -> Result<WriteMetrics> {
    let dest_path = destination.as_path();
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create destination directory '{}'", parent.display())
        })?;
    }
    let seq = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = dest_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let tmp_path = dest_path.with_file_name(format!(
        ".teamy-mover-staging-{file_name}-{}-{seq}",
        std::process::id()
    ));
    let staged = WriteEnabledPath::from_staging_path(tmp_path.clone());

    let bytes_written = match copy_file_verified(oracle, staged, cancellation_scope) {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if destination.exists() {
        clear_readonly_if_set(destination)?;
        if let Err(err) = fs::remove_file(dest_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "failed to remove existing destination '{}' before atomic rename",
                    dest_path.display()
                )
            });
        }
    }

    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to move staged file '{}' into '{}'",
                tmp_path.display(),
                dest_path.display()
            )
        });
    }

    Ok(WriteMetrics {
        bytes_written,
        bytes_skipped_equal: 0,
    })
}

pub(crate) fn write_in_place_patch(
    oracle: &OraclePath,
    destination: &DestinationPath,
    cancellation_scope: &CancellationScope,
) -> Result<WriteMetrics> {
    let oracle_path = oracle.as_path();
    let dest_path = destination.as_path();
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create destination directory '{}'", parent.display())
        })?;
    }
    clear_readonly_if_set(destination)?;

    let oracle_len = oracle
        .metadata()
        .with_context(|| format!("failed to stat oracle file '{}'", oracle_path.display()))?
        .len();
    let mut oracle_file = oracle
        .open_read()
        .with_context(|| format!("failed to open oracle file '{}'", oracle_path.display()))?;
    let mut dest_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dest_path)
        .with_context(|| {
            format!(
                "failed to open destination file '{}' for in-place patching",
                dest_path.display()
            )
        })?;

    let mut oracle_buf = vec![0_u8; PATCH_CHUNK_BYTES];
    let mut dest_buf = vec![0_u8; PATCH_CHUNK_BYTES];
    let mut offset: u64 = 0;
    let mut bytes_written: u64 = 0;
    let mut bytes_skipped_equal: u64 = 0;

    loop {
        cancellation_scope.bail_if_cancelled()?;
        let n_oracle = read_chunk(&mut oracle_file, &mut oracle_buf)
            .with_context(|| format!("failed reading oracle '{}'", oracle_path.display()))?;
        if n_oracle == 0 {
            break;
        }
        dest_file.seek(SeekFrom::Start(offset)).with_context(|| {
            format!(
                "failed seeking destination '{}' to offset {offset}",
                dest_path.display()
            )
        })?;
        let n_dest = read_chunk(&mut dest_file, &mut dest_buf[..n_oracle])
            .with_context(|| format!("failed reading destination '{}'", dest_path.display()))?;

        if n_dest == n_oracle && oracle_buf[..n_oracle] == dest_buf[..n_oracle] {
            bytes_skipped_equal = bytes_skipped_equal.saturating_add(n_oracle as u64);
        } else {
            dest_file.seek(SeekFrom::Start(offset)).with_context(|| {
                format!(
                    "failed seeking destination '{}' to write offset {offset}",
                    dest_path.display()
                )
            })?;
            dest_file
                .write_all(&oracle_buf[..n_oracle])
                .with_context(|| {
                    format!(
                        "failed writing patch chunk to '{}' at offset {offset}",
                        dest_path.display()
                    )
                })?;
            bytes_written = bytes_written.saturating_add(n_oracle as u64);
        }

        offset = offset.saturating_add(n_oracle as u64);
    }

    dest_file
        .set_len(oracle_len)
        .with_context(|| format!("failed setting length of '{}'", dest_path.display()))?;
    dest_file
        .sync_all()
        .with_context(|| format!("failed syncing '{}'", dest_path.display()))?;

    Ok(WriteMetrics {
        bytes_written,
        bytes_skipped_equal,
    })
}
