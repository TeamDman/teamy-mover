use super::MobileServerConfig;
use crate::backup::BackupLedgerStore;
use crate::paths::normalized_path_key;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::RwLock;

type LiveServerPair = (Arc<MobileServerConfig>, Arc<Mutex<BackupLedgerStore>>);

/// Thread-safe, hot-reloadable runtime configuration and backup ledger handle shared between
/// the live HTTP server and the desktop UI.
#[derive(Clone, Debug)]
pub struct LiveMobileServerConfig {
    state: Arc<RwLock<LiveServerPair>>,
}

impl LiveMobileServerConfig {
    /// Open and validate the initial backup ledger for `config`, returning a live handle whose
    /// active roots, inbox, title, upload limit, and backup ledger can be swapped atomically at
    /// runtime without restarting the HTTP listener.
    ///
    /// # Errors
    /// Returns an error if the configured backup ledger cannot be opened or fails schema checks.
    pub fn open(config: Arc<MobileServerConfig>) -> eyre::Result<Self> {
        let ledger = BackupLedgerStore::open(config.ledger_path())?;
        Ok(Self {
            state: Arc::new(RwLock::new((config, Arc::new(Mutex::new(ledger))))),
        })
    }

    /// Snapshot the currently active [`MobileServerConfig`] without holding the lock across I/O.
    #[must_use]
    pub fn snapshot_config(&self) -> Arc<MobileServerConfig> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.0)
    }

    /// Snapshot the currently active [`BackupLedgerStore`] handle.
    #[must_use]
    pub fn snapshot_ledger(&self) -> Arc<Mutex<BackupLedgerStore>> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.1)
    }

    /// Atomically snapshot both the currently active configuration and its matching backup ledger.
    #[must_use]
    pub fn snapshot(&self) -> (Arc<MobileServerConfig>, Arc<Mutex<BackupLedgerStore>>) {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        (Arc::clone(&guard.0), Arc::clone(&guard.1))
    }

    /// Atomically hot-reload the active [`MobileServerConfig`] (inbox, read-only roots, title,
    /// upload limit, and backup ledger path) for all subsequent HTTP requests.
    ///
    /// If the backup ledger path changed, the new ledger is opened and validated before taking
    /// the write lock so a broken ledger never disrupts the running server.
    ///
    /// # Errors
    /// Returns an error if the new backup ledger cannot be opened or fails schema validation.
    pub fn reload_config(&self, new_config: MobileServerConfig) -> eyre::Result<()> {
        let new_config = Arc::new(new_config);
        let new_ledger_key = normalized_path_key(&new_config.ledger_path().display().to_string());

        let mut prepared_ledger: Option<Arc<Mutex<BackupLedgerStore>>> = None;
        loop {
            let current_ledger_key = {
                let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                normalized_path_key(&guard.0.ledger_path().display().to_string())
            };

            if prepared_ledger.is_none() && current_ledger_key != new_ledger_key {
                let opened = BackupLedgerStore::open(new_config.ledger_path())?;
                prepared_ledger = Some(Arc::new(Mutex::new(opened)));
            }

            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let active_ledger_key =
                normalized_path_key(&guard.0.ledger_path().display().to_string());
            let ledger_changed = active_ledger_key != new_ledger_key;
            if ledger_changed && prepared_ledger.is_none() {
                drop(guard);
                let opened = BackupLedgerStore::open(new_config.ledger_path())?;
                prepared_ledger = Some(Arc::new(Mutex::new(opened)));
                continue;
            }

            guard.0 = Arc::clone(&new_config);
            if ledger_changed && let Some(next_ledger) = prepared_ledger.take() {
                guard.1 = next_ledger;
            }
            drop(guard);

            tracing::info!(
                title = %new_config.title(),
                inbox = %new_config.inbox().path().display(),
                roots = new_config.roots().len(),
                max_upload_bytes = new_config.max_upload_bytes(),
                ledger_reloaded = ledger_changed,
                "Hot-reloaded live mobile transfer server configuration"
            );
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile_serve::MobileShareRoot;
    use std::fs;
    use tempfile::TempDir;

    fn test_token() -> [u8; 64] {
        *b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }

    #[test]
    fn reload_preserves_ledger_when_path_unchanged_and_reloads_when_changed() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let inbox_a = tmp.path().join("inbox-a");
        let inbox_b = tmp.path().join("inbox-b");
        let share_a = tmp.path().join("share-a");
        let ledger_a = tmp.path().join("ledger-a.ndjson");
        let ledger_b = tmp.path().join("ledger-b.ndjson");
        let corrupt_ledger = tmp.path().join("corrupt-ledger.ndjson");
        fs::create_dir_all(&inbox_a)?;
        fs::create_dir_all(&inbox_b)?;
        fs::create_dir_all(&share_a)?;
        fs::write(&corrupt_ledger, b"{not valid json\n")?;

        let cfg_a = MobileServerConfig::new_for_test(
            "Desktop A".to_owned(),
            7356,
            64 * 1024,
            test_token(),
            vec![MobileShareRoot::open(
                "inbox".to_owned(),
                None,
                &inbox_a,
                true,
            )?],
        )?
        .with_ledger_path(ledger_a.clone());

        let live = LiveMobileServerConfig::open(Arc::new(cfg_a))?;
        let initial_ledger_ptr = Arc::as_ptr(&live.snapshot_ledger());

        // Same ledger path reuses existing Arc<Mutex<BackupLedgerStore>> while swapping inbox/roots/title.
        let cfg_same_ledger = MobileServerConfig::new_for_test(
            "Desktop B".to_owned(),
            7356,
            128 * 1024,
            test_token(),
            vec![
                MobileShareRoot::open("inbox".to_owned(), None, &inbox_b, true)?,
                MobileShareRoot::open("share-1".to_owned(), None, &share_a, false)?,
            ],
        )?
        .with_ledger_path(ledger_a);

        live.reload_config(cfg_same_ledger)?;
        assert_eq!(live.snapshot_config().title(), "Desktop B");
        assert_eq!(live.snapshot_config().max_upload_bytes(), 128 * 1024);
        assert_eq!(live.snapshot_config().roots().len(), 2);
        assert_eq!(Arc::as_ptr(&live.snapshot_ledger()), initial_ledger_ptr);

        // Corrupt ledger reload fails cleanly and leaves active config intact.
        let cfg_corrupt = MobileServerConfig::new_for_test(
            "Should Not Apply".to_owned(),
            7356,
            256 * 1024,
            test_token(),
            vec![MobileShareRoot::open(
                "inbox".to_owned(),
                None,
                &inbox_a,
                true,
            )?],
        )?
        .with_ledger_path(corrupt_ledger);
        let _ = live.reload_config(cfg_corrupt).unwrap_err();
        assert_eq!(live.snapshot_config().title(), "Desktop B");
        assert_eq!(Arc::as_ptr(&live.snapshot_ledger()), initial_ledger_ptr);

        // Distinct valid ledger path opens a fresh ledger instance atomically.
        let cfg_new_ledger = MobileServerConfig::new_for_test(
            "Desktop C".to_owned(),
            7356,
            256 * 1024,
            test_token(),
            vec![MobileShareRoot::open(
                "inbox".to_owned(),
                None,
                &inbox_b,
                true,
            )?],
        )?
        .with_ledger_path(ledger_b.clone());
        live.reload_config(cfg_new_ledger)?;
        assert_eq!(live.snapshot_config().title(), "Desktop C");
        assert_eq!(live.snapshot_config().ledger_path(), ledger_b.as_path());
        assert_ne!(Arc::as_ptr(&live.snapshot_ledger()), initial_ledger_ptr);
        Ok(())
    }
}
