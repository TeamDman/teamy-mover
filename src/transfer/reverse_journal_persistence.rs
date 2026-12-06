//! Ordered reverse-journal persistence coordinator.
//!
//! This module supplies no operational filesystem backend, lock, protected
//! anchor or same-UID isolation. Implementors must establish those guarantees
//! independently; a sidecar head in the same rollback domain as the log is
//! not an independent anchor. No result here authorizes publication.

use super::linux_reverse_journal::Binding;
use super::linux_reverse_journal::Head;
use super::linux_reverse_journal::InspectedState;
use super::linux_reverse_journal::Phase;
use super::linux_reverse_journal::Transition;
use super::linux_reverse_journal::append;
use super::linux_reverse_journal::initial;
use super::linux_reverse_journal::inspect_state;
use eyre::Result;
use eyre::ensure;
use sha2::Digest;
use sha2::Sha256;
use std::fmt;

const HEAD_MAGIC: &[u8; 4] = b"TMH1";
const MAX_HEAD: usize = 512;

/// Storage whose caller holds the stable transaction lock and has independently
/// qualified ancestry, identities, permissions and same-UID trust boundary.
/// Every replacement must atomically replace only the protected named object,
/// synchronize file and necessary directory metadata, and return only after
/// the operation has completed. A timeout must not return while a worker still
/// owns relevant handles; quarantine them until completion or process exit.
/// Missing objects return `None`; malformed or inaccessible objects are errors.
pub trait JournalBackend {
    /// Exclusively create and synchronize a stable initialization claim tied
    /// to the locked transaction. An existing claim must reject another fresh
    /// attempt across process restarts. If creation or synchronization fails,
    /// retain/poison ownership until explicit local reconciliation.
    ///
    /// # Errors
    /// Returns an error for an existing claim or uncertain creation/sync.
    fn claim_initialization_and_sync(&mut self) -> Result<()>;
    /// Read no more than the accepted 1 MiB journal limit before allocation.
    ///
    /// # Errors
    /// Returns an error for inaccessible or oversized data.
    fn read_log(&mut self) -> Result<Option<Vec<u8>>>;
    /// Read no more than the accepted bounded head envelope before allocation.
    ///
    /// # Errors
    /// Returns an error for inaccessible or oversized data.
    fn read_head(&mut self) -> Result<Option<Vec<u8>>>;
    /// Atomically replace and synchronize the journal and parent metadata.
    ///
    /// # Errors
    /// Returns an error if replacement or synchronization fails or is uncertain.
    fn replace_log_and_sync(&mut self, data: &[u8]) -> Result<()>;
    /// Atomically replace and synchronize the head and parent metadata.
    ///
    /// # Errors
    /// Returns an error if replacement or synchronization fails or is uncertain.
    fn replace_head_and_sync(&mut self, data: &[u8]) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::linux_reverse_journal::Approval;
    use crate::transfer::linux_reverse_journal::Identity;
    use std::cell::RefCell;
    use std::rc::Rc;

    const TX: &str = "0123456789abcdef0123456789abcdef";
    #[derive(Default)]
    struct Disk {
        claimed: bool,
        log: Option<Vec<u8>>,
        head: Option<Vec<u8>>,
        anchor: Option<Head>,
        writes: Vec<&'static str>,
        fail: Option<&'static str>,
    }
    struct Backend(Rc<RefCell<Disk>>);
    struct Anchor(Rc<RefCell<Disk>>);

    impl JournalBackend for Backend {
        fn claim_initialization_and_sync(&mut self) -> Result<()> {
            let mut disk = self.0.borrow_mut();
            ensure!(!disk.claimed, "existing initialization claim");
            disk.claimed = true;
            Ok(())
        }
        fn read_log(&mut self) -> Result<Option<Vec<u8>>> {
            Ok(self.0.borrow().log.clone())
        }
        fn read_head(&mut self) -> Result<Option<Vec<u8>>> {
            Ok(self.0.borrow().head.clone())
        }
        fn replace_log_and_sync(&mut self, data: &[u8]) -> Result<()> {
            let mut disk = self.0.borrow_mut();
            disk.writes.push("log");
            if disk.fail == Some("log") {
                eyre::bail!("synthetic failure");
            }
            if disk.fail == Some("lie_log") {
                return Ok(());
            }
            disk.log = Some(data.to_vec());
            Ok(())
        }
        fn replace_head_and_sync(&mut self, data: &[u8]) -> Result<()> {
            let mut disk = self.0.borrow_mut();
            disk.writes.push("head");
            if disk.fail == Some("head") {
                eyre::bail!("synthetic failure");
            }
            if disk.fail == Some("lie_head") {
                return Ok(());
            }
            disk.head = Some(data.to_vec());
            Ok(())
        }
    }
    impl HeadAnchor for Anchor {
        fn read_anchor(&mut self) -> Result<Option<Head>> {
            Ok(self.0.borrow().anchor.clone())
        }
        fn advance_anchor_and_sync(&mut self, previous: Option<&Head>, next: &Head) -> Result<()> {
            let mut disk = self.0.borrow_mut();
            disk.writes.push("anchor");
            ensure!(disk.anchor.as_ref() == previous, "anchor conflict");
            if disk.fail == Some("anchor") {
                eyre::bail!("synthetic failure");
            }
            if disk.fail == Some("lie_anchor") {
                return Ok(());
            }
            disk.anchor = Some(next.clone());
            Ok(())
        }
    }

    fn binding() -> Binding {
        let file_hash = format!("{:x}", Sha256::digest(b"abc"));
        let raw = format!(
            r#"{{"aggregate_bytes":3,"expires_unix":1000,"file_count":1,"files":[{{"id":"one","name":"one.jar","sha256":"{file_hash}","size":3}}],"transaction_id":"{TX}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        Binding::from_approval(&Approval {
            protocol: "teamy-mover-reverse-v1",
            direction: "windows-to-linux",
            manifest: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: TX,
            client_pin: &"3".repeat(64),
            server_pin: &"4".repeat(64),
            destination_parent: Identity {
                device: 1,
                inode: 2,
            },
            final_name: "destination",
            now_unix: 1,
        })
        .unwrap()
    }

    #[test]
    fn synchronizes_log_then_head_then_anchor_and_reopens() {
        let disk = Rc::new(RefCell::new(Disk::default()));
        let (mut backend, mut anchor) = (Backend(disk.clone()), Anchor(disk.clone()));
        let binding = binding();
        {
            let mut store =
                JournalStore::initialize(&mut backend, &mut anchor, &binding, 1).unwrap();
            assert_eq!(store.inspect().unwrap().phase(), Phase::Approved);
            store
                .advance(
                    Transition::Stage(Identity {
                        device: 1,
                        inode: 3,
                    }),
                    1,
                )
                .unwrap();
        }
        assert_eq!(
            disk.borrow().writes,
            ["log", "head", "anchor", "log", "head", "anchor"]
        );
        let mut reopened = JournalStore::reopen(&mut backend, &mut anchor, &binding).unwrap();
        assert_eq!(
            reopened.inspect().unwrap().stage(),
            Some(&Identity {
                device: 1,
                inode: 3
            })
        );
    }

    #[test]
    fn failures_poison_writer_and_never_retry_automatically() {
        for failure in ["log", "head", "anchor", "lie_log", "lie_head", "lie_anchor"] {
            let disk = Rc::new(RefCell::new(Disk::default()));
            let (mut backend, mut anchor) = (Backend(disk.clone()), Anchor(disk.clone()));
            let binding = binding();
            let mut store =
                JournalStore::initialize(&mut backend, &mut anchor, &binding, 1).unwrap();
            disk.borrow_mut().fail = Some(failure);
            assert!(
                store
                    .advance(
                        Transition::Stage(Identity {
                            device: 1,
                            inode: 3
                        }),
                        1
                    )
                    .is_err()
            );
            let count = disk.borrow().writes.len();
            assert!(store.inspect().is_err());
            assert_eq!(disk.borrow().writes.len(), count);
        }
    }

    #[test]
    fn interrupted_initialization_does_not_become_a_fresh_transaction() {
        for failure in ["log", "head", "anchor"] {
            let disk = Rc::new(RefCell::new(Disk::default()));
            let (mut backend, mut anchor) = (Backend(disk.clone()), Anchor(disk.clone()));
            let binding = binding();
            disk.borrow_mut().fail = Some(failure);
            assert!(JournalStore::initialize(&mut backend, &mut anchor, &binding, 1).is_err());
            disk.borrow_mut().fail = None;
            assert!(JournalStore::initialize(&mut backend, &mut anchor, &binding, 1).is_err());
            assert!(JournalStore::reopen(&mut backend, &mut anchor, &binding).is_err());
        }
    }

    #[test]
    fn protected_anchor_rejects_rollback_of_both_valid_files() {
        let disk = Rc::new(RefCell::new(Disk::default()));
        let (mut backend, mut anchor) = (Backend(disk.clone()), Anchor(disk.clone()));
        let binding = binding();
        let (old_log, old_head);
        {
            let mut store =
                JournalStore::initialize(&mut backend, &mut anchor, &binding, 1).unwrap();
            old_log = disk.borrow().log.clone();
            old_head = disk.borrow().head.clone();
            store
                .advance(
                    Transition::Stage(Identity {
                        device: 1,
                        inode: 3,
                    }),
                    1,
                )
                .unwrap();
        }
        disk.borrow_mut().log = old_log;
        disk.borrow_mut().head = old_head;
        assert!(JournalStore::reopen(&mut backend, &mut anchor, &binding).is_err());
    }

    #[test]
    fn head_codec_rejects_truncation_corruption_and_unknown_fields() {
        let head = Head {
            sequence: 5,
            sha256: "1".repeat(64),
        };
        let frame = encode_head(&head).unwrap();
        assert_eq!(decode_head(&frame).unwrap(), head);
        for end in 0..frame.len() {
            assert!(decode_head(&frame[..end]).is_err());
        }
        let mut corrupt = frame.clone();
        corrupt[10] ^= 1;
        assert!(decode_head(&corrupt).is_err());
        let payload = std::str::from_utf8(&frame[8..frame.len() - 32]).unwrap();
        let unknown = format!("{},\"unknown\":1}}", &payload[..payload.len() - 1]);
        let mut fake = HEAD_MAGIC.to_vec();
        fake.extend_from_slice(&u32::try_from(unknown.len()).unwrap().to_be_bytes());
        fake.extend_from_slice(unknown.as_bytes());
        fake.extend_from_slice(&Sha256::digest(&fake));
        assert!(decode_head(&fake).is_err());
    }
}

/// Independently authenticated, durably synchronized, rollback-resistant head
/// authority. It must not share a rollback domain with the journal/head files.
/// Every method returns only after any operation is settled. A fake or local
/// unprotected implementation invalidates recovery guarantees. No production
/// implementation is supplied here.
pub trait HeadAnchor {
    /// Read the independently protected current head.
    ///
    /// # Errors
    /// Returns an error if the anchor is inaccessible or invalid.
    fn read_anchor(&mut self) -> Result<Option<Head>>;
    /// Conditionally advance and synchronize the independent protected head.
    ///
    /// # Errors
    /// Returns an error for conflict, failed synchronization or uncertainty.
    fn advance_anchor_and_sync(&mut self, previous: Option<&Head>, next: &Head) -> Result<()>;
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Encode a versioned, canonical and checksummed head for the protected backend.
/// A checksum detects corruption, not unauthorized replacement or rollback.
///
/// # Errors
/// Rejects an invalid digest or oversized encoding.
pub fn encode_head(head: &Head) -> Result<Vec<u8>> {
    ensure!(valid_digest(&head.sha256), "invalid journal head");
    let payload = facet_json::to_string(head)?;
    ensure!(payload.len() <= MAX_HEAD, "head exceeds limit");
    let mut output = Vec::with_capacity(8 + payload.len() + 32);
    output.extend_from_slice(HEAD_MAGIC);
    output.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    output.extend_from_slice(payload.as_bytes());
    output.extend_from_slice(&Sha256::digest(&output));
    Ok(output)
}

/// Decode a strict bounded head; this does not authenticate it.
///
/// # Errors
/// Rejects unknown fields, corruption, truncation or noncanonical data.
pub fn decode_head(bytes: &[u8]) -> Result<Head> {
    ensure!(
        bytes.len() >= 40 && bytes.len() <= 8 + MAX_HEAD + 32 && &bytes[..4] == HEAD_MAGIC,
        "invalid head envelope"
    );
    let len = u32::from_be_bytes(bytes[4..8].try_into()?) as usize;
    ensure!(
        len <= MAX_HEAD && 8 + len + 32 == bytes.len(),
        "invalid head length"
    );
    ensure!(
        Sha256::digest(&bytes[..8 + len]).as_slice() == &bytes[8 + len..],
        "head checksum mismatch"
    );
    let payload = &bytes[8..8 + len];
    let head: Head =
        facet_json::from_slice(payload).map_err(|_error| eyre::eyre!("invalid head"))?;
    ensure!(
        valid_digest(&head.sha256) && facet_json::to_string(&head)?.as_bytes() == payload,
        "invalid head encoding"
    );
    Ok(head)
}

/// Borrowed coordinator. The backend and anchor remain owned by the caller on
/// errors so the lock and resources are not silently discarded. The caller
/// must retain them through resolution of any uncertain I/O.
pub struct JournalStore<'a, B, A> {
    backend: &'a mut B,
    anchor: &'a mut A,
    binding: &'a Binding,
    log: Vec<u8>,
    head: Head,
    poisoned: bool,
}

impl<B, A> fmt::Debug for JournalStore<'_, B, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalStore").finish_non_exhaustive()
    }
}

impl<'a, B: JournalBackend, A: HeadAnchor> JournalStore<'a, B, A> {
    /// Return the retained backend for identity comparison only. This does not
    /// revalidate its filesystem handles or establish lock ownership.
    #[must_use]
    pub fn backend(&self) -> &B {
        self.backend
    }

    /// Compare the complete approval binding, failing closed for a poisoned
    /// store. This is not a substitute for inspecting persisted state.
    #[must_use]
    pub fn matches_binding(&self, binding: &Binding) -> bool {
        !self.poisoned && self.binding == binding
    }

    /// Start only when the locked ownership record and both independent stores
    /// are known empty. Once the durable claim begins, failures require local
    /// inspection and must not be retried as a fresh transaction without
    /// reconciliation. Validation before the claim performs no writes.
    ///
    /// # Errors
    /// Rejects existing or inaccessible data, invalid approval, and failed I/O.
    pub fn initialize(
        backend: &'a mut B,
        anchor: &'a mut A,
        binding: &'a Binding,
        now_unix: u64,
    ) -> Result<Self> {
        let next = initial(binding, now_unix)?;
        let encoded = encode_head(&next.head)?;
        backend.claim_initialization_and_sync()?;
        ensure!(
            backend.read_log()?.is_none()
                && backend.read_head()?.is_none()
                && anchor.read_anchor()?.is_none(),
            "transaction already exists or requires inspection"
        );
        backend.replace_log_and_sync(&next.log)?;
        backend.replace_head_and_sync(&encoded)?;
        anchor.advance_anchor_and_sync(None, &next.head)?;
        ensure!(
            backend.read_log()?.as_deref() == Some(next.log.as_slice())
                && backend.read_head()?.as_deref() == Some(encoded.as_slice())
                && anchor.read_anchor()?.as_ref() == Some(&next.head),
            "persisted journal does not match candidate"
        );
        Ok(Self {
            backend,
            anchor,
            binding,
            log: next.log,
            head: next.head,
            poisoned: false,
        })
    }

    /// Reopen only after lock acquisition and an independently protected anchor
    /// agrees with both the protected head file and the complete journal.
    /// No network listener or execution starts as a consequence.
    ///
    /// # Errors
    /// Rejects missing, corrupt, truncated, rolled-back or mismatched evidence.
    pub fn reopen(backend: &'a mut B, anchor: &'a mut A, binding: &'a Binding) -> Result<Self> {
        let log = backend
            .read_log()?
            .ok_or_else(|| eyre::eyre!("journal missing"))?;
        let head = decode_head(
            &backend
                .read_head()?
                .ok_or_else(|| eyre::eyre!("head missing"))?,
        )?;
        let anchored = anchor
            .read_anchor()?
            .ok_or_else(|| eyre::eyre!("anchor missing"))?;
        ensure!(head == anchored, "head differs from independent anchor");
        inspect_state(&log, binding, &head)?;
        Ok(Self {
            backend,
            anchor,
            binding,
            log,
            head,
            poisoned: false,
        })
    }

    /// Inspect in-memory assertions after checking all three stored copies.
    ///
    /// # Errors
    /// Rejects a poisoned store or any mutation or mismatch.
    pub fn inspect(&mut self) -> Result<InspectedState> {
        ensure!(!self.poisoned, "journal needs inspection");
        self.poisoned = true;
        let disk_log = self
            .backend
            .read_log()?
            .ok_or_else(|| eyre::eyre!("journal missing"))?;
        let disk_head = decode_head(
            &self
                .backend
                .read_head()?
                .ok_or_else(|| eyre::eyre!("head missing"))?,
        )?;
        let anchored = self
            .anchor
            .read_anchor()?
            .ok_or_else(|| eyre::eyre!("anchor missing"))?;
        ensure!(
            disk_log == self.log && disk_head == self.head && anchored == self.head,
            "journal storage changed"
        );
        let state = inspect_state(&disk_log, self.binding, &self.head)?;
        self.poisoned = false;
        Ok(state)
    }

    /// Persist one qualified transition in log, head, then anchor order. The
    /// caller must establish each transition's filesystem preconditions. A
    /// read mismatch or uncertain write poisons the store; validation failures
    /// before a write leave it usable. Mismatched evidence is not repaired.
    ///
    /// # Errors
    /// Rejects expired approval, invalid state, conflicting storage or failed I/O.
    pub fn advance(&mut self, transition: Transition, now_unix: u64) -> Result<Phase> {
        self.inspect()?;
        let next = append(&self.log, self.binding, &self.head, transition, now_unix)?;
        let phase = inspect_state(&next.log, self.binding, &next.head)?.phase();
        let encoded = encode_head(&next.head)?;
        self.poisoned = true;
        self.backend.replace_log_and_sync(&next.log)?;
        self.backend.replace_head_and_sync(&encoded)?;
        self.anchor
            .advance_anchor_and_sync(Some(&self.head), &next.head)?;
        ensure!(
            self.backend.read_log()?.as_deref() == Some(next.log.as_slice())
                && self.backend.read_head()?.as_deref() == Some(encoded.as_slice())
                && self.anchor.read_anchor()?.as_ref() == Some(&next.head),
            "persisted journal does not match candidate"
        );
        self.log = next.log;
        self.head = next.head;
        self.poisoned = false;
        Ok(phase)
    }
}
