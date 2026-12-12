use super::expected_subdir::ExpectedSubdir;
use super::expected_subdir::validate_leaf_name;
use super::permanent_delete_path::clear_readonly_for_delete;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

/// Compact recursive manifest of expected children inside a directory planned for deletion.
///
/// At `delete apply` time, every live entry under the target directory must belong to this tree
/// (`actual ⊆ expected`). Any unexpected file, subdirectory, symlink, or NTFS reparse point causes
/// the directory deletion to abort fail-closed. Expected entries that are already absent on disk
/// are permitted.
#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ExpectedDirNode {
    /// Expected regular file names directly inside this directory.
    #[facet(default)]
    pub files: Vec<String>,
    /// Expected subdirectories directly inside this directory and their expected contents.
    #[facet(default)]
    pub dirs: Vec<ExpectedSubdir>,
}

impl ExpectedDirNode {
    /// Validate that all file and subdirectory names in this manifest are safe single-segment names.
    ///
    /// # Errors
    /// Returns an error if any name contains separators, traversal segments, or is empty.
    pub fn validate_names(&self) -> Result<()> {
        for file in &self.files {
            validate_leaf_name(file)?;
        }
        for dir in &self.dirs {
            dir.validate_names()?;
        }
        Ok(())
    }

    /// Build an `ExpectedDirNode` snapshot by walking `dir` without following symlinks or junctions.
    ///
    /// # Errors
    /// Returns an error if reading any directory fails or a symlink/reparse point is encountered.
    pub fn capture_from_dir(dir: &Path, cancellation: &CancellationScope) -> Result<Self> {
        let meta = fs::symlink_metadata(dir)
            .with_context(|| format!("failed to inspect directory '{}'", dir.display()))?;
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            bail!(
                "refusing to capture symlink or reparse point '{}' as expected directory",
                dir.display()
            );
        }
        if !meta.is_dir() {
            bail!(
                "path '{}' is not a directory and cannot be captured as an expected tree",
                dir.display()
            );
        }
        let (files, dirs) = capture_children(dir, cancellation)?;
        Ok(Self { files, dirs })
    }

    /// Verify that the live directory at `dir` contains ONLY entries permitted by `self`
    /// (`actual ⊆ expected`) and contains no symlinks or NTFS reparse points.
    ///
    /// Returns `Ok(false)` if `dir` is already missing (`NotFound`), `Ok(true)` if `dir` exists
    /// and passes verification, or `Err` if any unexpected entry, reparse point, or I/O error is found.
    ///
    /// # Errors
    /// Returns an error if `dir` is not a real directory, contains an unexpected child or reparse
    /// point, fails to read, or cancellation is requested.
    pub fn verify_directory_subset(
        &self,
        dir: &Path,
        cancellation: &CancellationScope,
    ) -> Result<bool> {
        self.verify_directory_subset_with_progress(dir, cancellation, &mut |_| {})
    }

    /// Verify `actual ⊆ expected` while reporting verified file counts in small batches via
    /// `on_verified_files` so live progress UIs stay smooth on huge directories.
    ///
    /// # Errors
    /// Returns an error if `dir` is not a real directory, contains an unexpected child or reparse
    /// point, fails to read, or cancellation is requested.
    #[expect(
        clippy::too_many_lines,
        reason = "iterative expected-children directory verification keeps symlink, subset, and error checks readable in one pass"
    )]
    pub fn verify_directory_subset_with_progress(
        &self,
        dir: &Path,
        cancellation: &CancellationScope,
        on_verified_files: &mut impl FnMut(u64),
    ) -> Result<bool> {
        const VERIFY_BATCH: u64 = 64;
        cancellation.bail_if_cancelled()?;
        let meta = match fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to inspect planned directory '{}' before deletion",
                        dir.display()
                    )
                });
            }
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            bail!(
                "refusing to delete '{}': planned directory is a symlink or NTFS reparse point",
                dir.display()
            );
        }
        if !meta.is_dir() {
            bail!(
                "refusing to delete '{}': expected a directory, found a non-directory entry",
                dir.display()
            );
        }

        let mut stack: Vec<(PathBuf, &[String], &[ExpectedSubdir])> =
            vec![(dir.to_path_buf(), &self.files, &self.dirs)];
        let mut pending_verified: u64 = 0;

        while let Some((current_dir, expected_files, expected_dirs)) = stack.pop() {
            cancellation.bail_if_cancelled()?;
            let allowed_files: HashSet<String> = expected_files
                .iter()
                .map(|name| normalize_child_key(name))
                .collect();
            let allowed_dirs: HashMap<String, &ExpectedSubdir> = expected_dirs
                .iter()
                .map(|sub| (normalize_child_key(&sub.name), sub))
                .collect();

            let read_dir = match fs::read_dir(&current_dir) {
                Ok(rd) => rd,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to read directory '{}' during expected-children verification",
                            current_dir.display()
                        )
                    });
                }
            };

            for item in read_dir {
                cancellation.bail_if_cancelled()?;
                let item = item.with_context(|| {
                    format!(
                        "failed to iterate directory '{}' during expected-children verification",
                        current_dir.display()
                    )
                })?;
                let child_path = item.path();
                let child_name = item.file_name().to_string_lossy().into_owned();
                let child_key = normalize_child_key(&child_name);

                let child_meta = match fs::symlink_metadata(&child_path) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "failed to inspect '{}' during expected-children verification",
                                child_path.display()
                            )
                        });
                    }
                };

                if child_meta.file_type().is_symlink() || is_reparse_point(&child_meta) {
                    bail!(
                        "aborting directory delete for '{}': unexpected symlink or NTFS reparse point '{}' found inside planned directory",
                        dir.display(),
                        child_path.display()
                    );
                }

                if child_meta.is_dir() {
                    if let Some(matched) = allowed_dirs.get(&child_key) {
                        stack.push((child_path, &matched.files, &matched.dirs));
                    } else {
                        bail!(
                            "aborting directory delete for '{}': unexpected subdirectory '{}' is not in the delete plan's expected children",
                            dir.display(),
                            child_path.display()
                        );
                    }
                } else if !allowed_files.contains(&child_key) {
                    bail!(
                        "aborting directory delete for '{}': unexpected file '{}' is not in the delete plan's expected children",
                        dir.display(),
                        child_path.display()
                    );
                } else {
                    pending_verified = pending_verified.saturating_add(1);
                    if pending_verified >= VERIFY_BATCH {
                        on_verified_files(pending_verified);
                        pending_verified = 0;
                    }
                }
            }
        }

        if pending_verified > 0 {
            on_verified_files(pending_verified);
        }

        Ok(true)
    }

    /// Permanently remove `dir` ONLY after verifying `actual ⊆ expected`, deleting expected files
    /// first and removing directories bottom-up via `fs::remove_dir` (never blind `remove_dir_all`)
    /// so even a concurrently created unexpected file prevents removing its parent directory.
    ///
    /// # Errors
    /// Returns an error if verification fails, any expected entry cannot be deleted, a concurrent
    /// unexpected entry leaves a directory non-empty, or cancellation is requested.
    pub fn remove_verified_permanently(
        &self,
        dir: &Path,
        cancellation: &CancellationScope,
    ) -> Result<()> {
        self.remove_verified_permanently_with_progress(
            dir,
            cancellation,
            &mut |_| {},
            &mut |_, _| {},
        )
    }

    /// Permanently remove `dir` after verifying `actual ⊆ expected`, reporting verified and
    /// deleted file/byte progress incrementally.
    ///
    /// # Errors
    /// Returns an error if verification fails, any expected entry cannot be deleted, a concurrent
    /// unexpected entry leaves a directory non-empty, or cancellation is requested.
    pub fn remove_verified_permanently_with_progress(
        &self,
        dir: &Path,
        cancellation: &CancellationScope,
        on_verified_files: &mut impl FnMut(u64),
        on_deleted_files: &mut impl FnMut(u64, u64),
    ) -> Result<()> {
        if !self.verify_directory_subset_with_progress(dir, cancellation, on_verified_files)? {
            return Ok(());
        }

        remove_dir_contents_verified(dir, &self.files, &self.dirs, cancellation, on_deleted_files)?;
        clear_readonly_for_delete(dir)?;
        match fs::remove_dir(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| {
                format!(
                    "failed to remove verified directory '{}' (may contain concurrently added unexpected files)",
                    dir.display()
                )
            }),
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "bottom-up verified deletion keeps reparse, unexpected-child, readonly, and progress checks inline"
)]
fn remove_dir_contents_verified(
    current_dir: &Path,
    expected_files: &[String],
    expected_dirs: &[ExpectedSubdir],
    cancellation: &CancellationScope,
    on_deleted_files: &mut impl FnMut(u64, u64),
) -> Result<()> {
    cancellation.bail_if_cancelled()?;
    let allowed_files: HashSet<String> = expected_files
        .iter()
        .map(|name| normalize_child_key(name))
        .collect();
    let allowed_dirs: HashMap<String, &ExpectedSubdir> = expected_dirs
        .iter()
        .map(|sub| (normalize_child_key(&sub.name), sub))
        .collect();

    let read_dir = match fs::read_dir(current_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to read directory '{}' during permanent deletion",
                    current_dir.display()
                )
            });
        }
    };

    for item in read_dir {
        cancellation.bail_if_cancelled()?;
        let item = item.with_context(|| {
            format!(
                "failed to iterate directory '{}' during permanent deletion",
                current_dir.display()
            )
        })?;
        let child_path = item.path();
        let child_name = item.file_name().to_string_lossy().into_owned();
        let child_key = normalize_child_key(&child_name);

        let child_meta = match fs::symlink_metadata(&child_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to inspect '{}' during permanent deletion",
                        child_path.display()
                    )
                });
            }
        };

        if child_meta.file_type().is_symlink() || is_reparse_point(&child_meta) {
            bail!(
                "aborting permanent deletion: unexpected symlink or NTFS reparse point '{}' appeared in '{}'",
                child_path.display(),
                current_dir.display()
            );
        }

        if child_meta.is_dir() {
            let Some(matched) = allowed_dirs.get(&child_key) else {
                bail!(
                    "aborting permanent deletion: unexpected subdirectory '{}' appeared in '{}'",
                    child_path.display(),
                    current_dir.display()
                );
            };
            remove_dir_contents_verified(
                &child_path,
                &matched.files,
                &matched.dirs,
                cancellation,
                on_deleted_files,
            )?;
            clear_readonly_for_delete(&child_path)?;
            match fs::remove_dir(&child_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to remove verified subdirectory '{}'",
                            child_path.display()
                        )
                    });
                }
            }
        } else {
            if !allowed_files.contains(&child_key) {
                bail!(
                    "aborting permanent deletion: unexpected file '{}' appeared in '{}'",
                    child_path.display(),
                    current_dir.display()
                );
            }
            let file_len = child_meta.len();
            clear_readonly_for_delete(&child_path)?;
            match fs::remove_file(&child_path) {
                Ok(()) => {
                    on_deleted_files(1, file_len);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    on_deleted_files(1, 0);
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to permanently remove file '{}'",
                            child_path.display()
                        )
                    });
                }
            }
        }
    }

    Ok(())
}

fn capture_children(
    dir: &Path,
    cancellation: &CancellationScope,
) -> Result<(Vec<String>, Vec<ExpectedSubdir>)> {
    cancellation.bail_if_cancelled()?;
    let mut files = Vec::new();
    let mut dirs = Vec::new();

    for item in fs::read_dir(dir)
        .with_context(|| format!("failed to read directory '{}'", dir.display()))?
    {
        cancellation.bail_if_cancelled()?;
        let item = item.with_context(|| format!("failed to read entry in '{}'", dir.display()))?;
        let child_path = item.path();
        let name = item.file_name().to_string_lossy().into_owned();
        validate_leaf_name(&name)?;
        let meta = fs::symlink_metadata(&child_path)
            .with_context(|| format!("failed to inspect '{}'", child_path.display()))?;
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            bail!(
                "refusing to include symlink or reparse point '{}' in expected directory tree",
                child_path.display()
            );
        }
        if meta.is_dir() {
            let (sub_files, sub_dirs) = capture_children(&child_path, cancellation)?;
            dirs.push(ExpectedSubdir {
                name,
                files: sub_files,
                dirs: sub_dirs,
            });
        } else {
            files.push(name);
        }
    }

    files.sort();
    dirs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((files, dirs))
}

#[cfg(windows)]
fn normalize_child_key(name: &str) -> String {
    name.to_ascii_lowercase()
}

#[cfg(not(windows))]
fn normalize_child_key(name: &str) -> String {
    name.to_string()
}

#[cfg(windows)]
pub(crate) fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}
