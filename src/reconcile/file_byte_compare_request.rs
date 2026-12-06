use super::read_only_path::ReadOnlyPath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::io::Read;
use std::pin::Pin;
use teamy_cancellation::CancellationScope;
use tokio::fs::File as AsyncFile;
use tokio::io::AsyncReadExt;

const MIN_COMPARE_CHUNK_BYTES: usize = 4 * 1024;
const MAX_COMPARE_CHUNK_BYTES: usize = 256 * 1024;

/// Serializable strictly read-only request to compare two files byte-for-byte without hashing shortcuts.
///
/// Implements `IntoFuture` so callers can `.await` directly with parallel chunk reads across drives.
#[must_use = "FileByteCompareRequest does nothing unless executed or awaited"]
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct FileByteCompareRequest {
    pub left: ReadOnlyPath,
    pub right: ReadOnlyPath,
}

/// Outcome of a full byte-for-byte comparison between two files.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum FileByteCompareResult {
    Identical,
    Differ {
        first_diff_offset: u64,
        equal_bytes: u64,
    },
}

impl FileByteCompareRequest {
    pub fn new(left: impl Into<ReadOnlyPath>, right: impl Into<ReadOnlyPath>) -> Self {
        Self {
            left: left.into(),
            right: right.into(),
        }
    }

    /// Execute the byte-for-byte comparison asynchronously, reading both files in parallel.
    ///
    /// # Errors
    /// Returns an error if either file cannot be opened/read or cancellation is requested.
    pub async fn execute_async(
        &self,
        cancellation_scope: Option<&CancellationScope>,
    ) -> Result<FileByteCompareResult> {
        let (mut left_file, mut right_file) = tokio::try_join!(
            async {
                AsyncFile::open(self.left.as_path())
                    .await
                    .with_context(|| format!("failed to open file '{}'", self.left.display()))
            },
            async {
                AsyncFile::open(self.right.as_path())
                    .await
                    .with_context(|| format!("failed to open file '{}'", self.right.display()))
            }
        )?;

        let (left_meta, right_meta) = tokio::try_join!(
            async {
                left_file
                    .metadata()
                    .await
                    .with_context(|| format!("failed to stat file '{}'", self.left.display()))
            },
            async {
                right_file
                    .metadata()
                    .await
                    .with_context(|| format!("failed to stat file '{}'", self.right.display()))
            }
        )?;

        let max_len = left_meta.len().max(right_meta.len());
        if max_len == 0 {
            return Ok(FileByteCompareResult::Identical);
        }
        let chunk_size = usize::try_from(max_len)
            .unwrap_or(MAX_COMPARE_CHUNK_BYTES)
            .clamp(MIN_COMPARE_CHUNK_BYTES, MAX_COMPARE_CHUNK_BYTES);

        let mut left_buf = vec![0_u8; chunk_size];
        let mut right_buf = vec![0_u8; chunk_size];
        let mut offset: u64 = 0;
        let mut first_diff: Option<u64> = None;
        let mut equal_bytes: u64 = 0;

        loop {
            if let Some(scope) = cancellation_scope {
                scope.bail_if_cancelled()?;
            }
            let (n_left, n_right) = tokio::try_join!(
                async {
                    read_chunk_async(&mut left_file, &mut left_buf)
                        .await
                        .with_context(|| format!("failed reading file '{}'", self.left.display()))
                },
                async {
                    read_chunk_async(&mut right_file, &mut right_buf)
                        .await
                        .with_context(|| format!("failed reading file '{}'", self.right.display()))
                }
            )?;

            if n_left == 0 && n_right == 0 {
                break;
            }

            let common = n_left.min(n_right);
            if left_buf[..common] == right_buf[..common] {
                equal_bytes = equal_bytes.saturating_add(common as u64);
            } else {
                for idx in 0..common {
                    if left_buf[idx] == right_buf[idx] {
                        equal_bytes = equal_bytes.saturating_add(1);
                    } else if first_diff.is_none() {
                        first_diff = Some(offset.saturating_add(idx as u64));
                    }
                }
            }

            if n_left != n_right && first_diff.is_none() {
                first_diff = Some(offset.saturating_add(common as u64));
            }

            offset = offset.saturating_add(n_left.max(n_right) as u64);
        }

        match first_diff {
            None => Ok(FileByteCompareResult::Identical),
            Some(first_diff_offset) => Ok(FileByteCompareResult::Differ {
                first_diff_offset,
                equal_bytes,
            }),
        }
    }

    /// Execute the byte-for-byte comparison from synchronous callers, running parallel reads
    /// on the active Tokio runtime when available.
    ///
    /// # Errors
    /// Returns an error if either file cannot be opened/read or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<FileByteCompareResult> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| {
                handle.block_on(self.execute_async(Some(cancellation_scope)))
            });
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .wrap_err("failed to build temporary tokio runtime for parallel byte compare")?;
        runtime.block_on(self.execute_async(Some(cancellation_scope)))
    }
}

impl IntoFuture for FileByteCompareRequest {
    type Output = Result<FileByteCompareResult>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'static>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move { self.execute_async(None).await })
    }
}

async fn read_chunk_async(file: &mut AsyncFile, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..]).await?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

pub(crate) fn read_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}
