use super::ClipboardUsageRecord;
use super::clipboard_usage_disk_state::ClipboardUsageDiskState;
use eyre::Context;
use eyre::ensure;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

const USAGE_SCHEMA_VERSION: u32 = 1;
const MAX_TRACKED_HASHES: usize = 512;
const USAGE_FILENAME: &str = "clipboard-usage.json";

/// Lightweight local usage-frequency and recency tracker keyed exclusively by content SHA-256.
///
/// Raw clipboard text is never written to disk by this store.
#[derive(Debug)]
pub struct ClipboardUsageStore {
    path: PathBuf,
    records: HashMap<String, ClipboardUsageRecord>,
}

impl ClipboardUsageStore {
    /// Open or initialize the hash-only usage store at `path`.
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read or fails schema validation.
    pub fn open(path: impl Into<PathBuf>) -> eyre::Result<Self> {
        let path = path.into();
        let mut records = HashMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).with_context(|| {
                format!("failed reading clipboard usage store '{}'", path.display())
            })?;
            let disk: ClipboardUsageDiskState = facet_json::from_str(&raw).map_err(|err| {
                eyre::eyre!(
                    "invalid clipboard usage JSON at '{}': {err}",
                    path.display()
                )
            })?;
            ensure!(
                disk.version == USAGE_SCHEMA_VERSION,
                "unsupported clipboard usage schema version {} (expected {USAGE_SCHEMA_VERSION})",
                disk.version
            );
            for rec in disk.records {
                if is_valid_sha256(&rec.sha256) {
                    records.insert(rec.sha256.clone(), rec);
                }
            }
        }
        Ok(Self { path, records })
    }

    /// Create an in-memory fallback store pointing at `path` (used when an existing file is unreadable).
    #[must_use]
    pub fn empty(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            records: HashMap::new(),
        }
    }

    /// Default per-user path for `clipboard-usage.json` inside the local app data directory.
    #[must_use]
    pub fn default_path() -> PathBuf {
        default_app_data_dir().join(USAGE_FILENAME)
    }

    /// Look up `(usage_count, last_used_unix_ms)` for a content SHA-256 digest.
    #[must_use]
    pub fn stats(&self, sha256: &str) -> (u64, u64) {
        self.records
            .get(sha256)
            .map_or((0, 0), |rec| (rec.usage_count, rec.last_used_unix_ms))
    }

    /// Increment usage count and update recency for `sha256`, returning `(usage_count, last_used_unix_ms)`.
    pub fn record_use(&mut self, sha256: &str, now_unix_ms: u64) -> (u64, u64) {
        if !is_valid_sha256(sha256) {
            return (0, 0);
        }
        let entry = self
            .records
            .entry(sha256.to_owned())
            .or_insert_with(|| ClipboardUsageRecord {
                sha256: sha256.to_owned(),
                usage_count: 0,
                last_used_unix_ms: 0,
            });
        entry.usage_count = entry.usage_count.saturating_add(1);
        entry.last_used_unix_ms = entry.last_used_unix_ms.max(now_unix_ms);
        let result = (entry.usage_count, entry.last_used_unix_ms);
        self.prune_if_needed();
        result
    }

    /// Atomically persist the hash-only usage table to disk.
    ///
    /// # Errors
    /// Returns an error if creating the parent directory or replacing the file fails.
    pub fn save(&self) -> eyre::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed creating clipboard usage directory '{}'",
                    parent.display()
                )
            })?;
        }
        let mut records: Vec<ClipboardUsageRecord> = self.records.values().cloned().collect();
        records.sort_by(|lhs, rhs| {
            rhs.last_used_unix_ms
                .cmp(&lhs.last_used_unix_ms)
                .then_with(|| rhs.usage_count.cmp(&lhs.usage_count))
                .then_with(|| lhs.sha256.cmp(&rhs.sha256))
        });
        records.truncate(MAX_TRACKED_HASHES);

        let disk = ClipboardUsageDiskState {
            version: USAGE_SCHEMA_VERSION,
            records,
        };
        let encoded = facet_json::to_string_pretty(&disk)
            .map_err(|err| eyre::eyre!("failed serializing clipboard usage store: {err}"))?;
        let temp = self
            .path
            .with_extension(format!("tmp-{}", std::process::id()));
        let write_res: eyre::Result<()> = (|| {
            fs::write(&temp, encoded)?;
            fs::rename(&temp, &self.path)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_res
            .with_context(|| format!("failed saving clipboard usage '{}'", self.path.display()))
    }

    /// Backing file path for this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn prune_if_needed(&mut self) {
        if self.records.len() <= MAX_TRACKED_HASHES {
            return;
        }
        let mut ordered: Vec<(String, u64, u64)> = self
            .records
            .values()
            .map(|r| (r.sha256.clone(), r.last_used_unix_ms, r.usage_count))
            .collect();
        ordered.sort_by(|lhs, rhs| rhs.1.cmp(&lhs.1).then_with(|| rhs.2.cmp(&lhs.2)));
        for (evict_sha, _, _) in ordered.into_iter().skip(MAX_TRACKED_HASHES) {
            self.records.remove(&evict_sha);
        }
    }
}

/// Resolve the per-user local application data directory for `teamy-mover`.
#[must_use]
pub fn default_app_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        return PathBuf::from(local_app_data).join("teamy-mover");
    }
    #[cfg(not(windows))]
    if let Some(xdg) = env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("teamy-mover");
    }
    if let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("teamy-mover");
    }
    env::temp_dir().join("teamy-mover")
}

fn is_valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::compute_clipboard_sha256;
    use tempfile::TempDir;

    #[test]
    fn persists_only_hashes_and_counts_never_raw_text() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("clipboard-usage.json");
        let secret = "super-sensitive-connection-string-never-on-disk";
        let digest = compute_clipboard_sha256(secret);

        let mut store = ClipboardUsageStore::open(&path)?;
        assert_eq!(store.stats(&digest), (0, 0));
        assert_eq!(store.record_use(&digest, 1_000), (1, 1_000));
        assert_eq!(store.record_use(&digest, 2_500), (2, 2_500));
        store.save()?;

        let on_disk = fs::read_to_string(&path)?;
        assert!(!on_disk.contains(secret));
        assert!(on_disk.contains(&digest));

        let reopened = ClipboardUsageStore::open(&path)?;
        assert_eq!(reopened.stats(&digest), (2, 2_500));
        Ok(())
    }
}
