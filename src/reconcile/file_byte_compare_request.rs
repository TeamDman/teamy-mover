use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use teamy_cancellation::CancellationScope;

const COMPARE_CHUNK_BYTES: usize = 256 * 1024;

/// Serializable request to compare two files byte-for-byte without hashing shortcuts.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct FileByteCompareRequest {
    pub oracle_path: String,
    pub destination_path: String,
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
    pub fn new(oracle_path: &Path, destination_path: &Path) -> Self {
        Self {
            oracle_path: oracle_path.to_string_lossy().into_owned(),
            destination_path: destination_path.to_string_lossy().into_owned(),
        }
    }

    /// Execute the byte-for-byte comparison cooperatively respecting cancellation.
    ///
    /// # Errors
    /// Returns an error if either file cannot be opened/read or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<FileByteCompareResult> {
        let oracle_path = Path::new(&self.oracle_path);
        let dest_path = Path::new(&self.destination_path);
        let mut oracle_file = File::open(oracle_path)
            .with_context(|| format!("failed to open oracle file '{}'", oracle_path.display()))?;
        let mut dest_file = File::open(dest_path)
            .with_context(|| format!("failed to open destination file '{}'", dest_path.display()))?;

        let mut oracle_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
        let mut dest_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
        let mut offset: u64 = 0;
        let mut first_diff: Option<u64> = None;
        let mut equal_bytes: u64 = 0;

        loop {
            cancellation_scope.bail_if_cancelled()?;
            let n_oracle = read_chunk(&mut oracle_file, &mut oracle_buf).with_context(|| {
                format!("failed reading oracle file '{}'", oracle_path.display())
            })?;
            let n_dest = read_chunk(&mut dest_file, &mut dest_buf).with_context(|| {
                format!("failed reading destination file '{}'", dest_path.display())
            })?;

            if n_oracle == 0 && n_dest == 0 {
                break;
            }

            let common = n_oracle.min(n_dest);
            if oracle_buf[..common] == dest_buf[..common] {
                equal_bytes = equal_bytes.saturating_add(common as u64);
            } else {
                for idx in 0..common {
                    if oracle_buf[idx] == dest_buf[idx] {
                        equal_bytes = equal_bytes.saturating_add(1);
                    } else if first_diff.is_none() {
                        first_diff = Some(offset.saturating_add(idx as u64));
                    }
                }
            }

            if n_oracle != n_dest && first_diff.is_none() {
                first_diff = Some(offset.saturating_add(common as u64));
            }

            offset = offset.saturating_add(n_oracle.max(n_dest) as u64);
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
