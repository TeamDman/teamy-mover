use super::BACKUP_LEDGER_VERSION;
use super::BackupCheckVerdict;
use super::BackupLedgerEnvelope;
use super::BackupLedgerEvent;
use super::BackupLedgerSummary;
use super::BackupPresentRecord;
use super::BackupTombstoneRecord;
use super::NtfsFileIdentity;
use super::TombstoneScope;
use eyre::Context;
use eyre::bail;
use eyre::ensure;
use jiff::Timestamp;
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::fs::OpenOptions;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

/// Durable append-only NDJSON backup receipt and tombstone ledger with in-memory indexes.
#[derive(Debug)]
pub struct BackupLedgerStore {
    ledger_path: PathBuf,
    total_events: usize,
    by_media_hash: HashMap<String, Vec<BackupPresentRecord>>,
    by_file_sha256: HashMap<String, Vec<BackupPresentRecord>>,
    latest_by_path: HashMap<String, BackupPresentRecord>,
    lineage_pairs: HashSet<(String, String)>,
    tombstones: HashMap<String, BackupTombstoneRecord>,
    tombstone_seq: u64,
}

impl BackupLedgerStore {
    /// Open an existing backup ledger NDJSON file or initialize a new empty store at `path`.
    ///
    /// Fails closed on malformed JSON, unknown fields, or unsupported schema versions.
    ///
    /// # Errors
    /// Returns an error if reading or validating existing ledger lines fails.
    pub fn open(path: impl Into<PathBuf>) -> eyre::Result<Self> {
        let ledger_path = path.into();
        let mut store = Self {
            ledger_path: ledger_path.clone(),
            total_events: 0,
            by_media_hash: HashMap::new(),
            by_file_sha256: HashMap::new(),
            latest_by_path: HashMap::new(),
            lineage_pairs: HashSet::new(),
            tombstones: HashMap::new(),
            tombstone_seq: 0,
        };

        if !ledger_path.exists() {
            return Ok(store);
        }

        let file = fs::File::open(&ledger_path)
            .with_context(|| format!("failed to open backup ledger '{}'", ledger_path.display()))?;
        let reader = BufReader::new(file);
        for (line_idx, line_res) in reader.lines().enumerate() {
            let line_num = line_idx + 1;
            let raw = line_res.with_context(|| {
                format!(
                    "failed reading line {line_num} of backup ledger '{}'",
                    ledger_path.display()
                )
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let envelope: BackupLedgerEnvelope = facet_json::from_str(trimmed).map_err(|err| {
                eyre::eyre!(
                    "invalid backup ledger record at {}:{} ({err})",
                    ledger_path.display(),
                    line_num
                )
            })?;
            ensure!(
                envelope.version == BACKUP_LEDGER_VERSION,
                "unsupported backup ledger version {} at {}:{} (expected {})",
                envelope.version,
                ledger_path.display(),
                line_num,
                BACKUP_LEDGER_VERSION
            );
            store.apply_event(envelope.event)?;
        }

        Ok(store)
    }

    /// Path to the backing NDJSON ledger file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.ledger_path
    }

    /// Look up the latest recorded present metadata for a desktop path (used by `index-dir`
    /// to skip re-hashing unchanged files).
    #[must_use]
    pub fn latest_for_path(&self, path: &str) -> Option<&BackupPresentRecord> {
        self.latest_by_path.get(path)
    }

    /// Append a `Present` event (and an automatic `Lineage` link if the same `media_payload_hash`
    /// was previously seen under a different raw `file_sha256`).
    ///
    /// Returns `true` if a new `Lineage` link was also recorded.
    ///
    /// # Errors
    /// Returns an error if hashes are invalid or appending to the ledger file fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit domain fields for a Present ledger event avoid creating a parameter bag"
    )]
    pub fn record_present(
        &mut self,
        file_sha256: &str,
        media_payload_hash: &str,
        size_bytes: u64,
        path: &str,
        ntfs_identity: Option<NtfsFileIdentity>,
        modified_unix_ms: Option<i64>,
        origin_device: &str,
    ) -> eyre::Result<bool> {
        let norm_file = normalize_sha256(file_sha256, "file_sha256")?;
        let norm_media = normalize_sha256(media_payload_hash, "media_payload_hash")?;
        ensure!(!path.trim().is_empty(), "present path must not be empty");
        ensure!(
            !origin_device.trim().is_empty(),
            "origin_device must not be empty"
        );
        let now_ms = now_unix_ms();

        // Check whether an earlier raw digest exists for the same media payload (e.g. pre-tagging).
        let prior_origin = self
            .by_media_hash
            .get(&norm_media)
            .and_then(|records| {
                records
                    .iter()
                    .find(|rec| rec.file_sha256 != norm_file)
                    .map(|rec| rec.file_sha256.clone())
            })
            .filter(|origin| {
                !self
                    .lineage_pairs
                    .contains(&(origin.clone(), norm_file.clone()))
            });

        let mut lineage_added = false;
        if let Some(origin_file_sha256) = prior_origin {
            let lineage_event = BackupLedgerEvent::Lineage {
                origin_file_sha256,
                derived_file_sha256: norm_file.clone(),
                media_payload_hash: norm_media.clone(),
                reason: "matching-media-payload-hash".to_owned(),
                recorded_at_unix_ms: now_ms,
            };
            self.append_and_apply(lineage_event)?;
            lineage_added = true;
        }

        let event = BackupLedgerEvent::Present {
            file_sha256: norm_file,
            media_payload_hash: norm_media,
            size_bytes,
            path: path.to_owned(),
            volume_serial: ntfs_identity.map(|id| id.volume_serial),
            file_index: ntfs_identity.map(|id| id.file_index),
            modified_unix_ms,
            origin_device: origin_device.trim().to_owned(),
            recorded_at_unix_ms: now_ms,
        };
        self.append_and_apply(event)?;
        Ok(lineage_added)
    }

    /// Append an intentional `Tombstone` event and return the projected tombstone record.
    ///
    /// # Errors
    /// Returns an error if hashes or labels are invalid or appending fails.
    pub fn record_tombstone(
        &mut self,
        file_sha256: Option<&str>,
        media_payload_hash: &str,
        initiated_by: &str,
        scope: TombstoneScope,
        reason: &str,
    ) -> eyre::Result<BackupTombstoneRecord> {
        let norm_media = normalize_sha256(media_payload_hash, "media_payload_hash")?;
        let norm_file = match file_sha256 {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_sha256(raw, "file_sha256")?),
            _ => None,
        };
        ensure!(
            !initiated_by.trim().is_empty(),
            "initiated_by must not be empty"
        );
        ensure!(
            !reason.trim().is_empty(),
            "tombstone reason must not be empty"
        );

        let now_ms = now_unix_ms();
        self.tombstone_seq = self.tombstone_seq.saturating_add(1);
        let short_media = &norm_media[..12];
        let tombstone_id = format!("ts-{now_ms}-{short_media}-{}", self.tombstone_seq);

        let event = BackupLedgerEvent::Tombstone {
            tombstone_id: tombstone_id.clone(),
            file_sha256: norm_file,
            media_payload_hash: norm_media,
            initiated_by: initiated_by.trim().to_owned(),
            scope,
            reason: reason.trim().to_owned(),
            created_at_unix_ms: now_ms,
        };
        self.append_and_apply(event)?;
        self.tombstones
            .get(&tombstone_id)
            .cloned()
            .ok_or_else(|| eyre::eyre!("tombstone {tombstone_id} missing after append"))
    }

    /// Append a `Revived` event superseding an existing tombstone.
    ///
    /// # Errors
    /// Returns an error if `tombstone_id` is unknown, fields are empty, or appending fails.
    pub fn record_revive(
        &mut self,
        tombstone_id: &str,
        initiated_by: &str,
        reason: &str,
    ) -> eyre::Result<BackupTombstoneRecord> {
        let trimmed_id = tombstone_id.trim();
        ensure!(
            self.tombstones.contains_key(trimmed_id),
            "unknown tombstone_id '{trimmed_id}'"
        );
        ensure!(
            !initiated_by.trim().is_empty(),
            "initiated_by must not be empty"
        );
        ensure!(!reason.trim().is_empty(), "revive reason must not be empty");

        let event = BackupLedgerEvent::Revived {
            tombstone_id: trimmed_id.to_owned(),
            initiated_by: initiated_by.trim().to_owned(),
            reason: reason.trim().to_owned(),
            created_at_unix_ms: now_unix_ms(),
        };
        self.append_and_apply(event)?;
        self.tombstones
            .get(trimmed_id)
            .cloned()
            .ok_or_else(|| eyre::eyre!("tombstone '{trimmed_id}' missing after revive"))
    }

    /// Return the newest active propagating (`forget-everywhere`, not revived) tombstone
    /// matching either `media_payload_hash` or `file_sha256`.
    #[must_use]
    pub fn active_tombstone_for(
        &self,
        file_sha256: Option<&str>,
        media_payload_hash: Option<&str>,
    ) -> Option<&BackupTombstoneRecord> {
        self.tombstones
            .values()
            .filter(|rec| {
                rec.is_active_propagating() && rec.matches_hashes(file_sha256, media_payload_hash)
            })
            .max_by_key(|rec| rec.created_at_unix_ms)
    }

    /// Return all active propagating tombstones created strictly after `since_unix_ms`
    /// (or all active propagating tombstones when `since_unix_ms <= 0`), sorted oldest-first.
    #[must_use]
    pub fn active_tombstones_since(&self, since_unix_ms: i64) -> Vec<BackupTombstoneRecord> {
        let mut out: Vec<BackupTombstoneRecord> = self
            .tombstones
            .values()
            .filter(|rec| {
                rec.is_active_propagating()
                    && (since_unix_ms <= 0 || rec.created_at_unix_ms > since_unix_ms)
            })
            .cloned()
            .collect();
        out.sort_by(|lhs, rhs| {
            lhs.created_at_unix_ms
                .cmp(&rhs.created_at_unix_ms)
                .then_with(|| lhs.tombstone_id.cmp(&rhs.tombstone_id))
        });
        out
    }

    /// Resolve whether a candidate file is `Present`, `Tombstoned`, or `Missing` on desktop.
    ///
    /// Active propagating tombstones take precedence over missing files so peers never silently
    /// re-upload intentionally deleted photos. Vanished paths without an intentional tombstone
    /// report `Missing { vanished_unrecorded: true, .. }` and are never auto-tombstoned.
    #[must_use]
    pub fn check_item(
        &self,
        file_sha256: Option<&str>,
        media_payload_hash: Option<&str>,
    ) -> BackupCheckVerdict {
        let norm_file = file_sha256.map(str::to_ascii_lowercase);
        let norm_media = media_payload_hash.map(str::to_ascii_lowercase);

        if let Some(tombstone) =
            self.active_tombstone_for(norm_file.as_deref(), norm_media.as_deref())
        {
            return BackupCheckVerdict::Tombstoned {
                tombstone: tombstone.clone(),
            };
        }

        let mut last_known: Option<&BackupPresentRecord> = None;
        if let Some(media) = norm_media.as_deref()
            && let Some(records) = self.by_media_hash.get(media)
        {
            for rec in records.iter().rev() {
                if rec.exists_on_disk_fast() {
                    return BackupCheckVerdict::Present {
                        existing_path: rec.path.clone(),
                    };
                }
                if last_known.is_none_or(|prev| rec.recorded_at_unix_ms > prev.recorded_at_unix_ms)
                {
                    last_known = Some(rec);
                }
            }
        }
        if let Some(file_hash) = norm_file.as_deref()
            && let Some(records) = self.by_file_sha256.get(file_hash)
        {
            for rec in records.iter().rev() {
                if rec.exists_on_disk_fast() {
                    return BackupCheckVerdict::Present {
                        existing_path: rec.path.clone(),
                    };
                }
                if last_known.is_none_or(|prev| rec.recorded_at_unix_ms > prev.recorded_at_unix_ms)
                {
                    last_known = Some(rec);
                }
            }
        }

        if let Some(vanished) = last_known {
            BackupCheckVerdict::Missing {
                vanished_unrecorded: true,
                last_known_path: Some(vanished.path.clone()),
            }
        } else {
            BackupCheckVerdict::Missing {
                vanished_unrecorded: false,
                last_known_path: None,
            }
        }
    }

    /// Return aggregate ledger counters.
    #[must_use]
    pub fn summary(&self) -> BackupLedgerSummary {
        let active_tombstones = self
            .tombstones
            .values()
            .filter(|rec| rec.is_active_propagating())
            .count();
        let revived_tombstones = self.tombstones.values().filter(|rec| rec.revived).count();
        let total_present_records = self.by_media_hash.values().map(Vec::len).sum();
        BackupLedgerSummary {
            ledger_path: self.ledger_path.display().to_string(),
            total_events: self.total_events,
            unique_media_present: self.by_media_hash.len(),
            total_present_records,
            active_tombstones,
            revived_tombstones,
            lineage_links: self.lineage_pairs.len(),
        }
    }

    fn append_and_apply(&mut self, event: BackupLedgerEvent) -> eyre::Result<()> {
        if let Some(parent) = self.ledger_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory for backup ledger '{}'",
                    self.ledger_path.display()
                )
            })?;
        }
        let envelope = BackupLedgerEnvelope::new(event.clone());
        let mut line = facet_json::to_string(&envelope)
            .wrap_err("failed serializing backup ledger event to JSON")?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.ledger_path)
            .with_context(|| {
                format!(
                    "failed to open backup ledger '{}' for append",
                    self.ledger_path.display()
                )
            })?;
        file.write_all(line.as_bytes()).with_context(|| {
            format!(
                "failed appending to backup ledger '{}'",
                self.ledger_path.display()
            )
        })?;
        file.sync_data().with_context(|| {
            format!(
                "failed syncing backup ledger '{}'",
                self.ledger_path.display()
            )
        })?;

        self.apply_event(event)
    }

    fn apply_event(&mut self, event: BackupLedgerEvent) -> eyre::Result<()> {
        self.total_events = self.total_events.saturating_add(1);
        match event {
            BackupLedgerEvent::Present {
                file_sha256,
                media_payload_hash,
                size_bytes,
                path,
                volume_serial,
                file_index,
                modified_unix_ms,
                origin_device,
                recorded_at_unix_ms,
            } => {
                let norm_file = normalize_sha256(&file_sha256, "file_sha256")?;
                let norm_media = normalize_sha256(&media_payload_hash, "media_payload_hash")?;
                let ntfs_identity = match (volume_serial, file_index) {
                    (Some(vs), Some(fi)) if fi != 0 => Some(NtfsFileIdentity {
                        volume_serial: vs,
                        file_index: fi,
                    }),
                    _ => None,
                };
                let record = BackupPresentRecord {
                    file_sha256: norm_file.clone(),
                    media_payload_hash: norm_media.clone(),
                    size_bytes,
                    path: path.clone(),
                    ntfs_identity,
                    modified_unix_ms,
                    origin_device,
                    recorded_at_unix_ms,
                };
                self.by_media_hash
                    .entry(norm_media)
                    .or_default()
                    .push(record.clone());
                self.by_file_sha256
                    .entry(norm_file)
                    .or_default()
                    .push(record.clone());
                self.latest_by_path.insert(path, record);
            }
            BackupLedgerEvent::Lineage {
                origin_file_sha256,
                derived_file_sha256,
                media_payload_hash,
                ..
            } => {
                let origin = normalize_sha256(&origin_file_sha256, "origin_file_sha256")?;
                let derived = normalize_sha256(&derived_file_sha256, "derived_file_sha256")?;
                let _ = normalize_sha256(&media_payload_hash, "media_payload_hash")?;
                self.lineage_pairs.insert((origin, derived));
            }
            BackupLedgerEvent::Tombstone {
                tombstone_id,
                file_sha256,
                media_payload_hash,
                initiated_by,
                scope,
                reason,
                created_at_unix_ms,
            } => {
                let norm_media = normalize_sha256(&media_payload_hash, "media_payload_hash")?;
                let norm_file = match file_sha256 {
                    Some(raw) => Some(normalize_sha256(&raw, "file_sha256")?),
                    None => None,
                };
                self.tombstone_seq = self.tombstone_seq.saturating_add(1);
                self.tombstones.insert(
                    tombstone_id.clone(),
                    BackupTombstoneRecord {
                        tombstone_id,
                        file_sha256: norm_file,
                        media_payload_hash: norm_media,
                        initiated_by,
                        scope,
                        reason,
                        created_at_unix_ms,
                        revived: false,
                    },
                );
            }
            BackupLedgerEvent::Revived { tombstone_id, .. } => {
                let Some(record) = self.tombstones.get_mut(&tombstone_id) else {
                    bail!("revived event references unknown tombstone_id '{tombstone_id}'");
                };
                record.revived = true;
            }
        }
        Ok(())
    }
}

/// Validate and normalize a 64-character hex `SHA-256` string to lowercase.
///
/// # Errors
/// Returns an error if `raw` is not exactly 64 ASCII hex characters.
pub fn normalize_sha256(raw: &str, field_name: &str) -> eyre::Result<String> {
    let trimmed = raw.trim();
    ensure!(
        trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "{field_name} must be 64 hexadecimal characters"
    );
    Ok(trimmed.to_ascii_lowercase())
}

fn now_unix_ms() -> i64 {
    Timestamp::now().as_millisecond()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::FileHashBundle;
    use tempfile::TempDir;

    fn sample_jpeg(tag: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8];
        if let Some(payload) = tag {
            let len = u16::try_from(payload.len() + 2).expect("tag fits u16");
            bytes.push(0xFF);
            bytes.push(0xE1);
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(payload);
        }
        bytes.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x00, 0x01]);
        bytes.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA, 0xBB, 0xFF, 0xD9]);
        bytes
    }

    #[expect(
        clippy::too_many_lines,
        reason = "End-to-end lifecycle test exercising present, tag lineage, vanish, tombstone, reload, and revive in sequence"
    )]
    #[test]
    fn ledger_preserves_identity_across_tags_vanish_tombstone_and_revive() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let ledger_path = tmp.path().join("backup-ledger.ndjson");
        let photo_path = tmp.path().join("IMG_0001.jpg");

        let original_bytes = sample_jpeg(None);
        fs::write(&photo_path, &original_bytes)?;
        let orig_hashes = FileHashBundle::compute_from_path(&photo_path)?;
        let ntfs = NtfsFileIdentity::read_from_path(&photo_path);

        let mut store = BackupLedgerStore::open(&ledger_path)?;
        let added_lineage = store.record_present(
            &orig_hashes.file_sha256,
            &orig_hashes.media_payload_hash,
            orig_hashes.size_bytes,
            &photo_path.display().to_string(),
            ntfs,
            None,
            "phone-1",
        )?;
        assert!(!added_lineage);

        // Phone checks original photo -> Present
        let verdict = store.check_item(
            Some(&orig_hashes.file_sha256),
            Some(&orig_hashes.media_payload_hash),
        );
        assert!(matches!(verdict, BackupCheckVerdict::Present { .. }));

        // Simulate tagging the photo on desktop (different raw file SHA-256, same media_payload_hash)
        let tagged_path = tmp.path().join("tagged").join("IMG_0001.jpg");
        fs::create_dir_all(tagged_path.parent().expect("parent"))?;
        fs::write(&tagged_path, sample_jpeg(Some(b"XMP:sunset;beach")))?;
        fs::remove_file(&photo_path)?;
        let tagged_hashes = FileHashBundle::compute_from_path(&tagged_path)?;
        assert_ne!(orig_hashes.file_sha256, tagged_hashes.file_sha256);
        assert_eq!(
            orig_hashes.media_payload_hash,
            tagged_hashes.media_payload_hash
        );

        let added_lineage = store.record_present(
            &tagged_hashes.file_sha256,
            &tagged_hashes.media_payload_hash,
            tagged_hashes.size_bytes,
            &tagged_path.display().to_string(),
            NtfsFileIdentity::read_from_path(&tagged_path),
            None,
            "desktop-index",
        )?;
        assert!(added_lineage);

        // Phone still has untagged original file_sha256 -> resolves Present via media_payload_hash!
        let verdict = store.check_item(
            Some(&orig_hashes.file_sha256),
            Some(&orig_hashes.media_payload_hash),
        );
        assert_eq!(
            verdict,
            BackupCheckVerdict::Present {
                existing_path: tagged_path.display().to_string()
            }
        );

        // Unrecorded vanish (Explorer delete outside teamy-mover) -> Missing { vanished_unrecorded: true }
        fs::remove_file(&tagged_path)?;
        let verdict = store.check_item(
            Some(&orig_hashes.file_sha256),
            Some(&orig_hashes.media_payload_hash),
        );
        assert_eq!(
            verdict,
            BackupCheckVerdict::Missing {
                vanished_unrecorded: true,
                last_known_path: Some(tagged_path.display().to_string()),
            }
        );

        // Local-only tombstone does NOT block peer
        let _local = store.record_tombstone(
            Some(&tagged_hashes.file_sha256),
            &tagged_hashes.media_payload_hash,
            "desktop",
            TombstoneScope::LocalOnly,
            "freed-space",
        )?;
        assert!(matches!(
            store.check_item(
                Some(&orig_hashes.file_sha256),
                Some(&orig_hashes.media_payload_hash)
            ),
            BackupCheckVerdict::Missing { .. }
        ));

        // Intentional forget-everywhere tombstone blocks zombie push and survives reload
        let tomb = store.record_tombstone(
            Some(&tagged_hashes.file_sha256),
            &tagged_hashes.media_payload_hash,
            "desktop",
            TombstoneScope::ForgetEverywhere,
            "blurry-photo",
        )?;
        drop(store);

        let mut reloaded = BackupLedgerStore::open(&ledger_path)?;
        let verdict = reloaded.check_item(
            Some(&orig_hashes.file_sha256),
            Some(&orig_hashes.media_payload_hash),
        );
        assert!(matches!(
            verdict,
            BackupCheckVerdict::Tombstoned { ref tombstone } if tombstone.tombstone_id == tomb.tombstone_id
        ));
        assert_eq!(reloaded.active_tombstones_since(0).len(), 1);

        // Revive supersedes tombstone
        let revived = reloaded.record_revive(&tomb.tombstone_id, "phone-1", "keep-anyway")?;
        assert!(revived.revived);
        assert_eq!(reloaded.active_tombstones_since(0).len(), 0);
        assert!(matches!(
            reloaded.check_item(
                Some(&orig_hashes.file_sha256),
                Some(&orig_hashes.media_payload_hash)
            ),
            BackupCheckVerdict::Missing { .. }
        ));
        Ok(())
    }

    #[test]
    fn ledger_fails_closed_on_unknown_version_or_field() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let bad_ver = tmp.path().join("bad-version.ndjson");
        fs::write(
            &bad_ver,
            "{\"version\":99,\"event\":{\"revived\":{\"tombstone_id\":\"x\",\"initiated_by\":\"a\",\"reason\":\"b\",\"created_at_unix_ms\":1}}}\n",
        )?;
        let _err = BackupLedgerStore::open(&bad_ver).unwrap_err();

        let bad_field = tmp.path().join("bad-field.ndjson");
        fs::write(
            &bad_field,
            "{\"version\":1,\"extra\":true,\"event\":{\"revived\":{\"tombstone_id\":\"x\",\"initiated_by\":\"a\",\"reason\":\"b\",\"created_at_unix_ms\":1}}}\n",
        )?;
        let _err = BackupLedgerStore::open(&bad_field).unwrap_err();
        Ok(())
    }
}
