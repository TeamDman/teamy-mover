use super::read_only_path::ReadOnlyPath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::io::Read;
use teamy_cancellation::CancellationScope;

const COMPARE_CHUNK_BYTES: usize = 256 * 1024;

/// Serializable strictly read-only request to compare two files byte-for-byte without hashing shortcuts.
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
    #[must_use]
    pub fn new(left: impl Into<ReadOnlyPath>, right: impl Into<ReadOnlyPath>) -> Self {
        Self {
            left: left.into(),
            right: right.into(),
        }
    }

    /// Execute the byte-for-byte comparison cooperatively respecting cancellation.
    ///
    /// # Errors
    /// Returns an error if either file cannot be opened/read or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<FileByteCompareResult> {
        let mut left_file = self
            .left
            .open_read()
            .with_context(|| format!("failed to open file '{}'", self.left.display()))?;
        let mut right_file = self
            .right
            .open_read()
            .with_context(|| format!("failed to open file '{}'", self.right.display()))?;

        let mut left_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
        let mut right_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
        let mut offset: u64 = 0;
        let mut first_diff: Option<u64> = None;
        let mut equal_bytes: u64 = 0;

        loop {
            cancellation_scope.bail_if_cancelled()?;
            let n_left = read_chunk(&mut left_file, &mut left_buf)
                .with_context(|| format!("failed reading file '{}'", self.left.display()))?;
            let n_right = read_chunk(&mut right_file, &mut right_buf)
                .with_context(|| format!("failed reading file '{}'", self.right.display()))?;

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
