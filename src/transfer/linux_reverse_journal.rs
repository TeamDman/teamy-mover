//! Reverse-transfer journal model and strict framed codec.
//!
//! No function in this module acquires an OS lock, protects or syncs a head,
//! writes a journal, qualifies filesystem identities or authorizes publication.
//! In particular the expected head must come from independent protected state,
//! not be recomputed from the journal during recovery. If persistence of either
//! journal or head is uncertain, retain the transaction for local inspection.

use crate::transfer::manifest::parse_approved_manifest;
use crate::transfer::manifest::valid_component;
use eyre::Result;
use eyre::ensure;
use facet::Facet;
use sha2::Digest;
use sha2::Sha256;
use std::collections::BTreeSet;
use std::fmt;

const MAGIC: &[u8; 4] = b"TMR2";
const MAX_FRAME: usize = 256 * 1024;
const MAX_LOG: usize = 1024 * 1024;
const PROTOCOL: &str = "teamy-mover-reverse-v1";
const DIRECTION: &str = "windows-to-linux";

/// A filesystem identity independently checked on a retained handle.
#[derive(Clone, Debug, Facet, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct Identity {
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Facet, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
struct ApprovedFile {
    id: String,
    name: String,
    size: u64,
    sha256: String,
}

/// Immutable local approval. Constructed from the canonical approved manifest,
/// before any stage or staged-file identity exists.
#[derive(Clone, Facet, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct Binding {
    protocol: String,
    direction: String,
    transaction_id: String,
    manifest: String,
    manifest_sha256: String,
    client_pin: String,
    server_pin: String,
    expires_unix: u64,
    destination_parent: Identity,
    final_name: String,
    files: Vec<ApprovedFile>,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding").finish_non_exhaustive()
    }
}

/// Local inputs must be protected independently of any peer-provided values.
pub struct Approval<'a> {
    pub protocol: &'a str,
    pub direction: &'a str,
    pub manifest: &'a [u8],
    pub manifest_sha256: &'a str,
    pub transaction_id: &'a str,
    pub client_pin: &'a str,
    pub server_pin: &'a str,
    pub destination_parent: Identity,
    pub final_name: &'a str,
    pub now_unix: u64,
}

impl fmt::Debug for Approval<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approval").finish_non_exhaustive()
    }
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Binding {
    /// Build the fixed binding from a validated locally approved manifest.
    /// Handle qualification and approval provenance remain caller obligations.
    ///
    /// # Errors
    /// Rejects an invalid manifest, digest, transaction, pins, parent or name.
    pub fn from_approval(approval: &Approval<'_>) -> Result<Self> {
        ensure!(
            approval.protocol == PROTOCOL && approval.direction == DIRECTION,
            "invalid approved direction"
        );
        let manifest = parse_approved_manifest(
            approval.manifest,
            approval.manifest_sha256,
            approval.transaction_id,
            approval.now_unix,
        )?;
        ensure!(
            hex(approval.client_pin, 64) && hex(approval.server_pin, 64),
            "invalid certificate pin"
        );
        ensure!(
            approval.destination_parent.inode != 0 && valid_component(approval.final_name),
            "invalid destination binding"
        );
        Ok(Self {
            protocol: PROTOCOL.to_owned(),
            direction: DIRECTION.to_owned(),
            transaction_id: approval.transaction_id.to_owned(),
            manifest: std::str::from_utf8(approval.manifest)?.to_owned(),
            manifest_sha256: approval.manifest_sha256.to_owned(),
            client_pin: approval.client_pin.to_owned(),
            server_pin: approval.server_pin.to_owned(),
            expires_unix: manifest.expires_unix(),
            destination_parent: approval.destination_parent.clone(),
            final_name: approval.final_name.to_owned(),
            files: manifest
                .files()
                .map(|file| ApprovedFile {
                    id: file.id().to_owned(),
                    name: file.name().to_owned(),
                    size: file.size(),
                    sha256: file.sha256().to_owned(),
                })
                .collect(),
        })
    }

    /// Return the locally approved transaction identifier.
    #[must_use]
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }

    /// Return the digest of the locally approved canonical manifest.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Return the approved final output component.
    #[must_use]
    pub fn final_name(&self) -> &str {
        &self.final_name
    }

    /// Return the approved absolute expiry in Unix seconds.
    #[must_use]
    pub const fn expires_unix(&self) -> u64 {
        self.expires_unix
    }

    /// Return the locally approved destination-parent identity.
    #[must_use]
    pub const fn destination_parent(&self) -> &Identity {
        &self.destination_parent
    }

    /// Inspect the canonical manifest represented in this binding. The result
    /// is not a new authorization and may be expired; callers must separately
    /// enforce expiry and provenance before mutating any filesystem object.
    ///
    /// # Errors
    /// Rejects any invalid binding or manifest mismatch.
    pub fn manifest(&self) -> Result<crate::transfer::manifest::ApprovedManifest> {
        validate_binding(self)?;
        parse_approved_manifest(
            self.manifest.as_bytes(),
            &self.manifest_sha256,
            &self.transaction_id,
            0,
        )
    }
}

fn validate_binding(binding: &Binding) -> Result<()> {
    ensure!(
        binding.protocol == PROTOCOL && binding.direction == DIRECTION,
        "invalid direction"
    );
    ensure!(
        hex(&binding.client_pin, 64) && hex(&binding.server_pin, 64),
        "invalid certificate pin"
    );
    ensure!(
        binding.destination_parent.inode != 0 && valid_component(&binding.final_name),
        "invalid destination binding"
    );
    // Zero allows local inspection after expiry; mutation separately checks time.
    let manifest = parse_approved_manifest(
        binding.manifest.as_bytes(),
        &binding.manifest_sha256,
        &binding.transaction_id,
        0,
    )?;
    let files: Vec<_> = manifest
        .files()
        .map(|file| ApprovedFile {
            id: file.id().to_owned(),
            name: file.name().to_owned(),
            size: file.size(),
            sha256: file.sha256().to_owned(),
        })
        .collect();
    ensure!(
        manifest.expires_unix() == binding.expires_unix && files == binding.files,
        "binding differs from approved manifest"
    );
    Ok(())
}

/// Journal states; a state alone does not prove a filesystem operation.
#[derive(Clone, Copy, Debug, Facet, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Approved,
    Receiving,
    Verified,
    CommitIntent,
    Published,
    ReceiptRecorded,
}

#[derive(Clone, Facet, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
struct StagedFile {
    id: String,
    identity: Identity,
}

#[derive(Clone, Facet, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
struct Record {
    version: u32,
    sequence: u64,
    binding: Binding,
    phase: Phase,
    stage: Option<Identity>,
    files: Vec<StagedFile>,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record").finish_non_exhaustive()
    }
}

/// Expected full-log identity obtained from independently protected state.
/// The caller must authenticate, protect against replacement and rollback, and
/// durably synchronize that state. A digest alone cannot prevent malicious
/// replacement of both the log and the head.
#[derive(Clone, Facet, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct Head {
    pub sequence: u64,
    pub sha256: String,
}

impl fmt::Debug for Head {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Head").finish_non_exhaustive()
    }
}

/// In-memory candidate requiring protected persistence of both pieces.
/// Never use this result as proof of completed I/O or publication.
pub struct Candidate {
    pub log: Vec<u8>,
    pub head: Head,
}
impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidate").finish_non_exhaustive()
    }
}

fn encode(record: &Record) -> Result<Vec<u8>> {
    let payload = facet_json::to_string(record)?;
    ensure!(payload.len() <= MAX_FRAME, "record too large");
    let mut frame = Vec::with_capacity(8 + payload.len() + 32);
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    frame.extend_from_slice(payload.as_bytes());
    frame.extend_from_slice(&Sha256::digest(&frame));
    Ok(frame)
}

fn candidate(log: Vec<u8>, sequence: u64) -> Candidate {
    let sha256 = format!("{:x}", Sha256::digest(&log));
    Candidate {
        log,
        head: Head { sequence, sha256 },
    }
}

/// Create an initial record with no stage or staged-file identity.
///
/// # Errors
/// Rejects an oversized or invalid serialized record.
pub fn initial(binding: &Binding, now_unix: u64) -> Result<Candidate> {
    validate_binding(binding)?;
    ensure!(now_unix < binding.expires_unix, "approval expired");
    Ok(candidate(
        encode(&Record {
            version: 2,
            sequence: 0,
            binding: binding.clone(),
            phase: Phase::Approved,
            stage: None,
            files: Vec::new(),
        })?,
        0,
    ))
}

fn valid_transition(old: &Record, new: &Record) -> bool {
    if old.sequence.checked_add(1) != Some(new.sequence) || old.binding != new.binding {
        return false;
    }
    // Exactly one stage creation, file admission, or phase change per record.
    if old.phase == Phase::Approved && new.phase == Phase::Approved && old.stage.is_none() {
        return new.stage.as_ref().is_some_and(|stage| {
            stage.inode != 0
                && stage.device == old.binding.destination_parent.device
                && *stage != old.binding.destination_parent
        }) && new.files == old.files;
    }
    if old.phase == Phase::Receiving
        && new.phase == Phase::Receiving
        && old.stage == new.stage
        && new.files.len() == old.files.len() + 1
        && new.files.starts_with(&old.files)
    {
        let Some(file) = new.files.last() else {
            return false;
        };
        let Some(stage) = old.stage.as_ref() else {
            return false;
        };
        return old
            .binding
            .files
            .iter()
            .any(|approved| approved.id == file.id)
            && !old
                .files
                .iter()
                .any(|previous| previous.id == file.id || previous.identity == file.identity)
            && file.identity.inode != 0
            && file.identity.device == stage.device
            && file.identity != *stage
            && file.identity != old.binding.destination_parent;
    }
    if old.stage != new.stage || old.files != new.files {
        return false;
    }
    match (old.phase, new.phase) {
        (Phase::Approved, Phase::Receiving) => old.stage.is_some() && old.files.is_empty(),
        (Phase::Receiving, Phase::Verified) => old.files.len() == old.binding.files.len(),
        (Phase::Verified, Phase::CommitIntent)
        | (Phase::CommitIntent, Phase::Published)
        | (Phase::Published, Phase::ReceiptRecorded) => true,
        _ => false,
    }
}

fn inspect_record(log: &[u8], binding: &Binding, expected: &Head) -> Result<Record> {
    validate_binding(binding)?;
    ensure!(
        !log.is_empty() && log.len() <= MAX_LOG && hex(&expected.sha256, 64),
        "invalid journal or protected head"
    );
    ensure!(
        format!("{:x}", Sha256::digest(log)) == expected.sha256,
        "journal does not match protected head"
    );
    let mut offset = 0_usize;
    let mut previous: Option<Record> = None;
    while offset < log.len() {
        ensure!(
            log.len() - offset >= 8 && &log[offset..offset + 4] == MAGIC,
            "invalid journal header"
        );
        let length = u32::from_be_bytes(log[offset + 4..offset + 8].try_into()?) as usize;
        ensure!(length <= MAX_FRAME, "record too large");
        let end = offset
            .checked_add(8)
            .and_then(|n| n.checked_add(length))
            .and_then(|n| n.checked_add(32))
            .ok_or_else(|| eyre::eyre!("record overflow"))?;
        ensure!(end <= log.len(), "truncated journal record");
        let payload_end = end - 32;
        ensure!(
            Sha256::digest(&log[offset..payload_end]).as_slice() == &log[payload_end..end],
            "journal checksum mismatch"
        );
        let payload = &log[offset + 8..payload_end];
        let record: Record = facet_json::from_slice(payload)
            .map_err(|_error| eyre::eyre!("invalid journal record"))?;
        ensure!(
            facet_json::to_string(&record)?.as_bytes() == payload
                && record.version == 2
                && record.binding == *binding,
            "invalid record binding or encoding"
        );
        if let Some(old) = &previous {
            ensure!(valid_transition(old, &record), "invalid journal transition");
        } else {
            ensure!(
                record.sequence == 0
                    && record.phase == Phase::Approved
                    && record.stage.is_none()
                    && record.files.is_empty(),
                "invalid initial record"
            );
        }
        previous = Some(record);
        offset = end;
    }
    let last = previous.ok_or_else(|| eyre::eyre!("empty journal"))?;
    ensure!(
        last.sequence == expected.sequence,
        "journal sequence does not match protected head"
    );
    Ok(last)
}

/// Verify every record against an independently protected expected head.
/// Never derive that head from the journal when reopening for recovery.
///
/// # Errors
/// Rejects missing, truncated, corrupt, unbound, reordered or conflicting data.
pub fn inspect(log: &[u8], binding: &Binding, expected: &Head) -> Result<Phase> {
    Ok(inspect_record(log, binding, expected)?.phase)
}

/// Read-only inspection result. It represents journal assertions, not proof of
/// current filesystem identities or permission to publish.
pub struct InspectedState {
    record: Record,
}

impl fmt::Debug for InspectedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectedState").finish_non_exhaustive()
    }
}

impl InspectedState {
    /// Compare the complete local approval binding that was checked during
    /// inspection. This does not requalify filesystem identities or permissions.
    #[must_use]
    pub fn matches_binding(&self, binding: &Binding) -> bool {
        self.record.binding == *binding
    }

    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.record.phase
    }

    #[must_use]
    pub const fn stage(&self) -> Option<&Identity> {
        self.record.stage.as_ref()
    }

    /// Return journaled identities in admission order; callers must compare
    /// them with qualified live handles and approved contents independently.
    #[must_use]
    pub fn files(&self) -> impl ExactSizeIterator<Item = (&str, &Identity)> {
        self.record
            .files
            .iter()
            .map(|file| (file.id.as_str(), &file.identity))
    }
}

/// Inspect bound phase and staged identities using an independently protected
/// head. The returned assertions are not a publication permit.
///
/// # Errors
/// Rejects a malformed or mismatched journal, binding or expected head.
pub fn inspect_state(log: &[u8], binding: &Binding, expected: &Head) -> Result<InspectedState> {
    Ok(InspectedState {
        record: inspect_record(log, binding, expected)?,
    })
}

/// One identity admission or phase transition. The caller must prove the
/// corresponding operation has happened, with required ordering and handles.
#[derive(Clone)]
pub enum Transition {
    Stage(Identity),
    File { id: String, identity: Identity },
    Advance(Phase),
}
impl fmt::Debug for Transition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transition").finish_non_exhaustive()
    }
}

/// Prepare a next record and expected head without performing filesystem I/O.
/// On uncertain persistence, do not use either old or new head as proof; inspect.
///
/// # Errors
/// Rejects mismatched protected heads, unsafe transitions, or oversized output.
pub fn append(
    log: &[u8],
    binding: &Binding,
    expected: &Head,
    transition: Transition,
    now_unix: u64,
) -> Result<Candidate> {
    ensure!(now_unix < binding.expires_unix, "approval expired");
    let old = inspect_record(log, binding, expected)?;
    let mut next = old.clone();
    next.sequence = old
        .sequence
        .checked_add(1)
        .ok_or_else(|| eyre::eyre!("sequence overflow"))?;
    match transition {
        Transition::Stage(identity) => next.stage = Some(identity),
        Transition::File { id, identity } => next.files.push(StagedFile { id, identity }),
        Transition::Advance(phase) => next.phase = phase,
    }
    ensure!(valid_transition(&old, &next), "invalid journal transition");
    let frame = encode(&next)?;
    ensure!(
        log.len()
            .checked_add(frame.len())
            .is_some_and(|n| n <= MAX_LOG),
        "journal too large"
    );
    let mut result = log.to_vec();
    result.extend_from_slice(&frame);
    Ok(candidate(result, next.sequence))
}

/// Return approved IDs observed in the validated log. This does not verify file
/// contents or grant permission to publish.
///
/// # Errors
/// Rejects any invalid record or mismatch with the protected expected head.
pub fn staged_ids(log: &[u8], binding: &Binding, expected: &Head) -> Result<BTreeSet<String>> {
    Ok(inspect_record(log, binding, expected)?
        .files
        .into_iter()
        .map(|file| file.id)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_forged_but_checksummed_records_even_with_matching_head() {
        let transaction = "0123456789abcdef0123456789abcdef";
        let hash = format!("{:x}", Sha256::digest(b"abc"));
        let raw = format!(
            r#"{{"aggregate_bytes":3,"expires_unix":1000,"file_count":1,"files":[{{"id":"one","name":"one.jar","sha256":"{hash}","size":3}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let b = Binding::from_approval(&Approval {
            protocol: PROTOCOL,
            direction: DIRECTION,
            manifest: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: transaction,
            client_pin: &"3".repeat(64),
            server_pin: &"4".repeat(64),
            destination_parent: Identity {
                device: 1,
                inode: 2,
            },
            final_name: "destination",
            now_unix: 1,
        })
        .unwrap();
        let first = initial(&b, 1).unwrap();
        let state = inspect_state(&first.log, &b, &first.head).unwrap();
        assert!(state.matches_binding(&b));
        let mut other_binding = b.clone();
        other_binding.final_name = "different".into();
        assert!(!state.matches_binding(&other_binding));
        for (sequence, phase, version) in [
            (2, Phase::Receiving, 2),
            (1, Phase::CommitIntent, 2),
            (1, Phase::Receiving, 3),
        ] {
            let bad = Record {
                version,
                sequence,
                binding: b.clone(),
                phase,
                stage: Some(Identity {
                    device: 1,
                    inode: 3,
                }),
                files: Vec::new(),
            };
            let mut log = first.log.clone();
            log.extend(encode(&bad).unwrap());
            let head = candidate(log.clone(), sequence).head;
            assert!(inspect(&log, &b, &head).is_err());
        }
        let mut altered = b.clone();
        altered.files[0].name = "other.jar".into();
        assert!(initial(&altered, 1).is_err());
        let payload = std::str::from_utf8(&first.log[8..first.log.len() - 32]).unwrap();
        for text in [
            format!("{},\"unknown\":1}}", &payload[..payload.len() - 1]),
            format!(" {payload}"),
        ] {
            let mut frame = MAGIC.to_vec();
            frame.extend_from_slice(&u32::try_from(text.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(text.as_bytes());
            frame.extend_from_slice(&Sha256::digest(&frame));
            let head = candidate(frame.clone(), 0).head;
            assert!(inspect(&frame, &b, &head).is_err());
        }
        let transition = Transition::File {
            id: "secret-file-id".into(),
            identity: Identity {
                device: 1,
                inode: 4,
            },
        };
        assert!(!format!("{transition:?}").contains("secret-file-id"));
    }
}
