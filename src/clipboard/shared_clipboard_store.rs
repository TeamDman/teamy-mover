use super::SharedClipboardEntry;
use super::compute_clipboard_sha256;
use super::current_unix_ms;
use super::normalize_clipboard_label;
use super::normalize_clipboard_source;
use super::shared_clipboard_disk_state::SharedClipboardDiskState;
use eyre::Context;
use eyre::ensure;
use std::cmp::Reverse;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// Maximum number of intentionally shared clipboard entries retained concurrently.
pub const MAX_SHARED_CLIPBOARD_ENTRIES: usize = 64;

/// Maximum UTF-8 byte length of a single intentionally shared clipboard entry (256 KiB).
pub const MAX_SHARED_CLIPBOARD_TEXT_BYTES: usize = 256 * 1024;

const SHARED_CLIPBOARD_SCHEMA_VERSION: u32 = 1;

/// Thread-safe bounded store of clipboard snippets the user has explicitly chosen to share.
///
/// Unshared desktop clipboard history is never placed in this store or written to disk.
#[derive(Debug)]
pub struct SharedClipboardStore {
    entries: Mutex<Vec<SharedClipboardEntry>>,
    persist_path: Option<PathBuf>,
    change_version: AtomicU64,
}

impl Default for SharedClipboardStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedClipboardStore {
    /// Create an in-memory shared clipboard store (cleared automatically on process exit).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            persist_path: None,
            change_version: AtomicU64::new(0),
        }
    }

    /// Open an optionally persisted shared clipboard store at `path`.
    ///
    /// Fails closed on malformed JSON, unknown fields, or unsupported versions.
    ///
    /// # Errors
    /// Returns an error if the existing file cannot be read or fails schema validation.
    pub fn open_persisted(path: impl Into<PathBuf>) -> eyre::Result<Self> {
        let persist_path = path.into();
        let mut loaded = Vec::new();
        if persist_path.exists() {
            let raw = fs::read_to_string(&persist_path).with_context(|| {
                format!(
                    "failed reading shared clipboard store '{}'",
                    persist_path.display()
                )
            })?;
            let state: SharedClipboardDiskState = facet_json::from_str(&raw).map_err(|err| {
                eyre::eyre!(
                    "invalid shared clipboard JSON at '{}': {err}",
                    persist_path.display()
                )
            })?;
            ensure!(
                state.version == SHARED_CLIPBOARD_SCHEMA_VERSION,
                "unsupported shared clipboard schema version {} (expected {SHARED_CLIPBOARD_SCHEMA_VERSION})",
                state.version
            );
            loaded = state.entries;
            loaded.sort_by_key(|entry| Reverse(entry.shared_at_unix_ms));
            loaded.truncate(MAX_SHARED_CLIPBOARD_ENTRIES);
        }
        Ok(Self {
            entries: Mutex::new(loaded),
            persist_path: Some(persist_path),
            change_version: AtomicU64::new(0),
        })
    }

    /// Monotonic counter incremented on every mutation for fast UI change detection.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.change_version.load(Ordering::Acquire)
    }

    /// Intentionally publish or refresh a text snippet in the shared clipboard store.
    ///
    /// Duplicate content (identical SHA-256) is deduplicated idempotently, refreshing its
    /// timestamp, source, optional label, and recency position.
    ///
    /// # Errors
    /// Returns an error if `text` is blank or exceeds [`MAX_SHARED_CLIPBOARD_TEXT_BYTES`],
    /// if `source` or `label` is invalid, or if persistence fails.
    pub fn share(
        &self,
        text: String,
        source: &str,
        label: Option<&str>,
    ) -> eyre::Result<SharedClipboardEntry> {
        self.share_at(text, source, label, current_unix_ms())
    }

    /// Intentionally publish or refresh a text snippet using an explicit Unix millisecond timestamp.
    ///
    /// # Errors
    /// Returns an error if validation fails or optional persistence fails.
    pub fn share_at(
        &self,
        text: String,
        source: &str,
        label: Option<&str>,
        now_unix_ms: u64,
    ) -> eyre::Result<SharedClipboardEntry> {
        ensure!(
            !text.trim().is_empty(),
            "clipboard text must not be empty or whitespace-only"
        );
        ensure!(
            text.len() <= MAX_SHARED_CLIPBOARD_TEXT_BYTES,
            "clipboard text exceeds maximum of {MAX_SHARED_CLIPBOARD_TEXT_BYTES} bytes"
        );
        let normalized_source = normalize_clipboard_source(source)?;
        let normalized_label = normalize_clipboard_label(label)?;
        let sha256 = compute_clipboard_sha256(&text);
        let id = SharedClipboardEntry::id_from_sha256(&sha256);

        let entry = {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_poison| eyre::eyre!("shared clipboard store lock poisoned"))?;
            let existing_label = if let Some(pos) = guard.iter().position(|e| e.sha256 == sha256) {
                let previous = guard.remove(pos);
                previous.label
            } else {
                None
            };
            let entry = SharedClipboardEntry {
                id,
                text,
                sha256,
                source: normalized_source,
                shared_at_unix_ms: now_unix_ms,
                label: normalized_label.or(existing_label),
            };
            guard.insert(0, entry.clone());
            guard.sort_by_key(|item| Reverse(item.shared_at_unix_ms));
            guard.truncate(MAX_SHARED_CLIPBOARD_ENTRIES);
            if let Some(path) = &self.persist_path {
                persist_entries(path, &guard)?;
            }
            entry
        };

        self.change_version.fetch_add(1, Ordering::Release);
        Ok(entry)
    }

    /// Return all currently shared entries ordered most-recently-shared first.
    #[must_use]
    pub fn list(&self) -> Vec<SharedClipboardEntry> {
        self.entries.lock().map_or_default(|guard| guard.clone())
    }

    /// Return the number of currently shared entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |guard| guard.len())
    }

    /// Return `true` when no clipboard entries are currently shared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Check whether a content digest is currently shared.
    #[must_use]
    pub fn contains_sha256(&self, sha256: &str) -> bool {
        self.entries
            .lock()
            .is_ok_and(|guard| guard.iter().any(|entry| entry.sha256 == sha256))
    }

    /// Unshare an entry by its `id`. Returns `true` if an entry was removed.
    pub fn remove(&self, id: &str) -> bool {
        let removed = {
            let Ok(mut guard) = self.entries.lock() else {
                return false;
            };
            let before = guard.len();
            guard.retain(|entry| entry.id != id);
            let changed = guard.len() != before;
            if changed && let Some(path) = &self.persist_path {
                let _ = persist_entries(path, &guard);
            }
            changed
        };
        if removed {
            self.change_version.fetch_add(1, Ordering::Release);
        }
        removed
    }

    /// Unshare an entry matching `sha256`. Returns `true` if an entry was removed.
    pub fn remove_by_sha256(&self, sha256: &str) -> bool {
        let removed = {
            let Ok(mut guard) = self.entries.lock() else {
                return false;
            };
            let before = guard.len();
            guard.retain(|entry| entry.sha256 != sha256);
            let changed = guard.len() != before;
            if changed && let Some(path) = &self.persist_path {
                let _ = persist_entries(path, &guard);
            }
            changed
        };
        if removed {
            self.change_version.fetch_add(1, Ordering::Release);
        }
        removed
    }

    /// Remove all currently shared clipboard entries.
    pub fn clear(&self) {
        let changed = {
            let Ok(mut guard) = self.entries.lock() else {
                return;
            };
            if guard.is_empty() {
                return;
            }
            guard.clear();
            if let Some(path) = &self.persist_path {
                let _ = persist_entries(path, &guard);
            }
            true
        };
        if changed {
            self.change_version.fetch_add(1, Ordering::Release);
        }
    }
}

fn persist_entries(path: &Path, entries: &[SharedClipboardEntry]) -> eyre::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed creating directory for shared clipboard store '{}'",
                parent.display()
            )
        })?;
    }
    let payload = SharedClipboardDiskState {
        version: SHARED_CLIPBOARD_SCHEMA_VERSION,
        entries: entries.to_vec(),
    };
    let encoded = facet_json::to_string_pretty(&payload)
        .map_err(|err| eyre::eyre!("failed serializing shared clipboard store: {err}"))?;
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    let write_res: eyre::Result<()> = (|| {
        fs::write(&temp, encoded)?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_res.with_context(|| format!("failed writing shared clipboard store '{}'", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn dedups_by_sha256_enforces_limits_and_unshares() -> eyre::Result<()> {
        let store = SharedClipboardStore::new();
        assert!(store.is_empty());

        let first = store.share_at("postgres://example".to_owned(), "desktop", Some("db"), 100)?;
        let second = store.share_at("https://example.org".to_owned(), "phone", None, 200)?;
        assert_eq!(store.len(), 2);
        assert_eq!(store.list()[0].id, second.id);

        // Re-sharing identical text updates timestamp and moves it to the front.
        let refreshed = store.share_at("postgres://example".to_owned(), "desktop", None, 300)?;
        assert_eq!(refreshed.id, first.id);
        assert_eq!(refreshed.label.as_deref(), Some("db"));
        assert_eq!(store.len(), 2);
        assert_eq!(store.list()[0].id, first.id);
        assert_eq!(store.list()[0].shared_at_unix_ms, 300);

        // Reject blank and oversized payloads.
        let _err = store
            .share("   \n\t ".to_owned(), "desktop", None)
            .unwrap_err();
        let oversized = "x".repeat(MAX_SHARED_CLIPBOARD_TEXT_BYTES + 1);
        let _err = store.share(oversized, "desktop", None).unwrap_err();

        // Remove by id and sha256.
        assert!(store.remove(&first.id));
        assert!(!store.remove(&first.id));
        assert!(store.remove_by_sha256(&second.sha256));
        assert!(store.is_empty());
        Ok(())
    }

    #[test]
    fn evicts_oldest_beyond_capacity_and_roundtrips_persisted_file() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("shared-clipboard.json");
        let store = SharedClipboardStore::open_persisted(&path)?;
        for idx in 0..(MAX_SHARED_CLIPBOARD_ENTRIES + 5) {
            store.share_at(
                format!("snippet-{idx}"),
                "desktop",
                None,
                1_000 + u64::try_from(idx)?,
            )?;
        }
        assert_eq!(store.len(), MAX_SHARED_CLIPBOARD_ENTRIES);
        assert_eq!(store.list()[0].text, "snippet-68");

        let reopened = SharedClipboardStore::open_persisted(&path)?;
        assert_eq!(reopened.len(), MAX_SHARED_CLIPBOARD_ENTRIES);
        assert_eq!(reopened.list()[0].text, "snippet-68");
        Ok(())
    }
}
