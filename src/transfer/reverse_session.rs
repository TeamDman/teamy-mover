//! In-memory reverse-transfer receiver sequencing; no transport or publication.
//!
//! Authentication, server-side immutable source post-checks, local approval of
//! the discriminator, trusted time and monotonic deadlines are caller duties.
//! In particular, a peer's terminal message is meaningful only when received
//! over the approved authenticated channel after the source post-checks.

use super::manifest::ApprovedManifest;
use super::manifest::parse_approved_manifest;
use super::reverse_wire::ReverseTerminal;
use super::verified_stream::FileVerifier;
use eyre::Result;
use eyre::bail;
use eyre::ensure;
use std::collections::HashSet;
use std::fmt;
use std::io::Write;

/// Fixed discriminator for the separate version-one desktop-to-cloud service.
pub const REVERSE_PROTOCOL: &str = "teamy-mover-reverse-v1";

/// In-memory sender byte and post-check sequencing, not source qualification.
/// Caller must retain an immutable qualified handle and record only the exact
/// bytes successfully sent over the authenticated channel.
pub struct ReverseSentVerifier {
    manifest: ApprovedManifest,
    digest: String,
    id: String,
    verifier: FileVerifier<std::io::Sink>,
    failed: bool,
}

impl fmt::Debug for ReverseSentVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseSentVerifier")
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl ReverseSentVerifier {
    /// Prepare one locally approved file. This does not authenticate approval.
    ///
    /// # Errors
    /// Rejects a mismatched approval, protocol, expiry, or unknown file ID.
    pub fn new(
        manifest_bytes: &[u8],
        approved_digest: &str,
        approved_transaction: &str,
        approved_protocol: &str,
        id: &str,
        now_unix: u64,
    ) -> Result<Self> {
        ensure!(
            approved_protocol == REVERSE_PROTOCOL,
            "wrong approved protocol"
        );
        let manifest = parse_approved_manifest(
            manifest_bytes,
            approved_digest,
            approved_transaction,
            now_unix,
        )?;
        let file = manifest
            .files()
            .find(|file| file.id() == id)
            .ok_or_else(|| eyre::eyre!("file ID is not approved"))?;
        let verifier = FileVerifier::new(file, std::io::sink());
        Ok(Self {
            manifest,
            digest: approved_digest.to_owned(),
            id: id.to_owned(),
            verifier,
            failed: false,
        })
    }

    /// Record bytes successfully sent; any failure permanently poisons this state.
    ///
    /// # Errors
    /// Rejects expiry, excessive bytes, or an oversized chunk.
    pub fn record_sent(&mut self, bytes: &[u8], now_unix: u64) -> Result<()> {
        ensure!(!self.failed, "sender verification failed");
        if now_unix >= self.manifest.expires_unix() {
            self.failed = true;
            bail!("manifest has expired");
        }
        if let Err(error) = self.verifier.push(bytes) {
            self.failed = true;
            return Err(error);
        }
        Ok(())
    }

    /// Return a terminal only after byte verification and source post-checks.
    /// The closure performs the required source checks and returns trusted UTC
    /// time sampled after they finish; this helper cannot qualify the closure.
    /// Caller must also enforce monotonic deadlines and expiry at transmission.
    ///
    /// # Errors
    /// Rejects expiry, poisoned or incomplete bytes, or a failed source check.
    pub fn finish(self, post_check: impl FnOnce() -> Result<u64>) -> Result<ReverseTerminal> {
        ensure!(!self.failed, "sender verification failed");
        self.verifier.finish()?;
        let now_unix = post_check()?;
        ensure!(
            now_unix < self.manifest.expires_unix(),
            "manifest has expired"
        );
        Ok(ReverseTerminal {
            protocol: REVERSE_PROTOCOL.to_owned(),
            transaction_id: self.manifest.transaction_id().to_owned(),
            manifest_sha256: self.digest,
            file_id: self.id,
        })
    }
}

struct Active<W> {
    id: String,
    verifier: FileVerifier<W>,
}

struct AwaitingTerminal<W> {
    id: String,
    output: W,
}

/// The receiver's byte and terminal sequencing, not a publication permit.
///
/// All operations require a trusted UTC time. The caller must enforce the
/// separate monotonic session, idle and handshake deadlines and authentication.
pub struct ReverseSession<W> {
    manifest: ApprovedManifest,
    digest: String,
    begun: bool,
    completed: HashSet<String>,
    active: Option<Active<W>>,
    awaiting: Option<AwaitingTerminal<W>>,
    failed_sinks: Vec<W>,
    failed: bool,
}

impl<W> fmt::Debug for ReverseSession<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseSession")
            .field("begun", &self.begun)
            .field("completed_count", &self.completed.len())
            .field("has_active_body", &self.active.is_some())
            .field("awaiting_terminal", &self.awaiting.is_some())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<W: Write> ReverseSession<W> {
    /// Construct from separately approved local inputs, including the direction.
    ///
    /// # Errors
    /// Rejects the wrong discriminator, expired or invalid manifest, or mismatched
    /// digest or transaction. The approval's provenance must be checked by caller.
    pub fn new(
        manifest_bytes: &[u8],
        approved_digest: &str,
        approved_transaction: &str,
        approved_protocol: &str,
        now_unix: u64,
    ) -> Result<Self> {
        ensure!(
            approved_protocol == REVERSE_PROTOCOL,
            "wrong approved protocol"
        );
        let manifest = parse_approved_manifest(
            manifest_bytes,
            approved_digest,
            approved_transaction,
            now_unix,
        )?;
        Ok(Self {
            manifest,
            digest: approved_digest.to_owned(),
            begun: false,
            completed: HashSet::new(),
            active: None,
            awaiting: None,
            failed_sinks: Vec::new(),
            failed: false,
        })
    }

    fn fail(&mut self) {
        self.failed = true;
    }

    fn checkpoint(&mut self, now_unix: u64) -> Result<()> {
        ensure!(!self.failed, "reverse session has failed");
        if now_unix >= self.manifest.expires_unix() {
            self.fail();
            bail!("manifest has expired");
        }
        Ok(())
    }

    fn matches_binding(&self, protocol: &str, transaction: &str, digest: &str) -> bool {
        protocol == REVERSE_PROTOCOL
            && transaction == self.manifest.transaction_id()
            && digest == self.digest
    }

    /// Begin once with the approved protocol, transaction and manifest binding.
    ///
    /// # Errors
    /// Rejects expiry, mismatched binding or repeated begin; errors poison the session.
    pub fn begin(
        &mut self,
        protocol: &str,
        transaction: &str,
        digest: &str,
        now_unix: u64,
    ) -> Result<()> {
        self.checkpoint(now_unix)?;
        if self.begun || !self.matches_binding(protocol, transaction, digest) {
            self.fail();
            bail!("invalid begin binding or state");
        }
        self.begun = true;
        Ok(())
    }

    /// Begin one approved file with a caller-qualified staging sink.
    ///
    /// # Errors
    /// Rejects unknown, overlapping or duplicate IDs, invalid state, or expiry.
    pub fn begin_file(&mut self, id: &str, sink: W, now_unix: u64) -> Result<()> {
        if let Err(error) = self.checkpoint(now_unix) {
            self.failed_sinks.push(sink);
            return Err(error);
        }
        if !self.begun
            || self.active.is_some()
            || self.awaiting.is_some()
            || self.completed.contains(id)
        {
            self.failed_sinks.push(sink);
            self.fail();
            bail!("invalid file state");
        }
        let Some(file) = self.manifest.files().find(|file| file.id() == id) else {
            self.failed_sinks.push(sink);
            self.fail();
            bail!("file ID is not approved");
        };
        self.active = Some(Active {
            id: id.to_owned(),
            verifier: FileVerifier::new(file, sink),
        });
        Ok(())
    }

    /// Check and write one chunk, bounded by the approved size and 16 KiB.
    ///
    /// # Errors
    /// Rejects expiry, missing stream, oversize/corrupt I/O or sink failure.
    pub fn push(&mut self, bytes: &[u8], now_unix: u64) -> Result<()> {
        self.checkpoint(now_unix)?;
        let Some(active) = self.active.as_mut() else {
            self.fail();
            bail!("no active file stream");
        };
        if let Err(error) = active.verifier.push(bytes) {
            self.fail();
            return Err(error);
        }
        Ok(())
    }

    /// Note a clean end of stream and verify bytes. This does not complete a file.
    ///
    /// # Errors
    /// Rejects expiry, missing stream, wrong length/hash or sink flush failure.
    pub fn stream_finished(&mut self, now_unix: u64) -> Result<()> {
        self.checkpoint(now_unix)?;
        let Some(active) = self.active.take() else {
            self.fail();
            bail!("no active file stream");
        };
        match active.verifier.finish_preserving() {
            Ok(output) => {
                self.awaiting = Some(AwaitingTerminal {
                    id: active.id,
                    output,
                });
                Ok(())
            }
            Err((sink, error)) => {
                self.failed_sinks.push(sink);
                self.fail();
                Err(error)
            }
        }
    }

    /// Accept a success terminal from the approved authenticated service.
    ///
    /// Caller must only invoke this after receiving a terminal success on the
    /// authenticated channel; server code must issue it only after source
    /// post-checks. A raw peer message or this method does not prove either.
    /// The returned sink still requires staging and publication qualification.
    ///
    /// # Errors
    /// Rejects expiry, premature, duplicate or mismatched terminal success.
    pub fn terminal_success(&mut self, terminal: &ReverseTerminal, now_unix: u64) -> Result<W> {
        self.checkpoint(now_unix)?;
        if !self.matches_binding(
            &terminal.protocol,
            &terminal.transaction_id,
            &terminal.manifest_sha256,
        ) || self
            .awaiting
            .as_ref()
            .is_none_or(|pending| pending.id != terminal.file_id)
        {
            self.fail();
            bail!("invalid or premature terminal success");
        }
        let pending = self
            .awaiting
            .take()
            .ok_or_else(|| eyre::eyre!("no pending terminal"))?;
        self.completed.insert(pending.id);
        Ok(pending.output)
    }

    /// Poison the session after cancellation, transport loss or terminal error.
    pub fn abort(&mut self) {
        self.fail();
    }

    /// Reports only that each byte stream and terminal succeeded, not that it
    /// is safe or authorized to publish the destination.
    #[must_use]
    pub fn all_files_checked(&mut self, now_unix: u64) -> bool {
        self.checkpoint(now_unix).is_ok()
            && self.begun
            && self.active.is_none()
            && self.awaiting.is_none()
            && self.completed.len() == self.manifest.files().len()
    }
}

#[cfg(test)]
mod tests {
    use super::REVERSE_PROTOCOL;
    use super::ReverseSentVerifier;
    use super::ReverseSession;
    use crate::transfer::reverse_wire::ReverseBinding;
    use crate::transfer::reverse_wire::ReverseTerminal;
    use sha2::Digest;
    use sha2::Sha256;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn terminal(protocol: &str, transaction: &str, digest: &str, id: &str) -> ReverseTerminal {
        ReverseTerminal {
            protocol: protocol.to_owned(),
            transaction_id: transaction.to_owned(),
            manifest_sha256: digest.to_owned(),
            file_id: id.to_owned(),
        }
    }

    fn fixture() -> (String, String) {
        let hash = format!("{:x}", Sha256::digest(b"hello"));
        let manifest = format!(
            r#"{{"aggregate_bytes":5,"expires_unix":100,"file_count":1,"files":[{{"id":"one","name":"a.bin","sha256":"{hash}","size":5}}],"transaction_id":"{ID}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(manifest.as_bytes()));
        (manifest, digest)
    }

    fn session() -> (ReverseSession<Vec<u8>>, String) {
        let (manifest, digest) = fixture();
        let session =
            ReverseSession::new(manifest.as_bytes(), &digest, ID, REVERSE_PROTOCOL, 1).unwrap();
        (session, digest)
    }

    fn active() -> (ReverseSession<Vec<u8>>, String) {
        let (mut session, digest) = session();
        session.begin(REVERSE_PROTOCOL, ID, &digest, 1).unwrap();
        session.begin_file("one", Vec::new(), 1).unwrap();
        (session, digest)
    }

    #[test]
    fn sender_terminal_requires_exact_bytes_and_successful_post_check() {
        let (manifest, digest) = fixture();
        let make = || {
            ReverseSentVerifier::new(manifest.as_bytes(), &digest, ID, REVERSE_PROTOCOL, "one", 1)
                .unwrap()
        };
        let mut failed = make();
        failed.record_sent(b"hello", 1).unwrap();
        assert!(
            failed
                .finish(|| Err(eyre::eyre!("source changed")))
                .is_err()
        );
        let mut expired = make();
        expired.record_sent(b"hello", 1).unwrap();
        assert!(expired.finish(|| Ok(100)).is_err());
        let mut incomplete = make();
        incomplete.record_sent(b"hell", 1).unwrap();
        assert!(incomplete.finish(|| Ok(1)).is_err());
        let mut good = make();
        good.record_sent(b"hello", 1).unwrap();
        let actual = good.finish(|| Ok(1)).unwrap();
        assert_eq!(actual, terminal(REVERSE_PROTOCOL, ID, &digest, "one"));
    }

    #[test]
    fn sender_debug_omits_manifest_and_binding_details() {
        let (manifest, digest) = fixture();
        let sender =
            ReverseSentVerifier::new(manifest.as_bytes(), &digest, ID, REVERSE_PROTOCOL, "one", 1)
                .unwrap();
        let text = format!("{sender:?}");
        let body_hash = format!("{:x}", Sha256::digest(b"hello"));
        for secret in [&digest, ID, "a.bin", "one", &body_hash] {
            assert!(!text.contains(secret));
        }
        assert!(text.contains("ReverseSentVerifier"));
    }

    #[test]
    fn wire_debug_omits_all_binding_details() {
        let (_, digest) = fixture();
        let binding = ReverseBinding {
            protocol: REVERSE_PROTOCOL.to_owned(),
            transaction_id: ID.to_owned(),
            manifest_sha256: digest.clone(),
        };
        let terminal = terminal(REVERSE_PROTOCOL, ID, &digest, "one");
        for text in [format!("{binding:?}"), format!("{terminal:?}")] {
            for secret in [REVERSE_PROTOCOL, ID, &digest, "one"] {
                assert!(!text.contains(secret));
            }
        }
    }

    #[test]
    fn verified_bytes_require_bound_terminal_success() {
        let (mut session, digest) = active();
        session.push(b"hello", 1).unwrap();
        session.stream_finished(1).unwrap();
        assert!(!session.all_files_checked(1));
        assert_eq!(
            session
                .terminal_success(&terminal(REVERSE_PROTOCOL, ID, &digest, "one"), 1)
                .unwrap(),
            b"hello"
        );
        assert!(session.all_files_checked(1));
        assert!(session.begin_file("one", Vec::new(), 1).is_err());
        assert!(!session.all_files_checked(1));
    }

    #[test]
    fn failed_or_lost_terminal_never_completes() {
        for _ in 0..2 {
            let (mut session, _) = active();
            session.push(b"hello", 1).unwrap();
            session.stream_finished(1).unwrap();
            // Error post-check and lost response both abort without a success terminal.
            session.abort();
            assert!(!session.all_files_checked(1));
        }
        let (mut session, digest) = active();
        session.push(b"hello", 1).unwrap();
        assert!(
            session
                .terminal_success(&terminal(REVERSE_PROTOCOL, ID, &digest, "one"), 1)
                .is_err()
        );
        assert!(session.stream_finished(1).is_err());
        assert!(!session.all_files_checked(1));
    }

    #[test]
    fn terminal_binding_mismatch_permanently_poisons() {
        for (protocol, transaction, digest, id) in [
            ("upload", ID, "good", "one"),
            (REVERSE_PROTOCOL, "other", "good", "one"),
            (REVERSE_PROTOCOL, ID, "wrong", "one"),
            (REVERSE_PROTOCOL, ID, "good", "other"),
        ] {
            let (mut session, actual) = active();
            session.push(b"hello", 1).unwrap();
            session.stream_finished(1).unwrap();
            let candidate = if digest == "good" { &actual } else { digest };
            assert!(
                session
                    .terminal_success(&terminal(protocol, transaction, candidate, id), 1)
                    .is_err()
            );
            assert!(
                session
                    .terminal_success(&terminal(REVERSE_PROTOCOL, ID, &actual, "one"), 1)
                    .is_err()
            );
            assert!(!session.all_files_checked(1));
        }
    }

    #[test]
    fn rejects_unapproved_protocol_and_begin_binding() {
        let (manifest, digest) = fixture();
        assert!(
            ReverseSession::<Vec<u8>>::new(manifest.as_bytes(), &digest, ID, "upload", 1).is_err()
        );
        let (mut session, digest) = session();
        assert!(
            session
                .begin(REVERSE_PROTOCOL, ID, &"0".repeat(64), 1)
                .is_err()
        );
        assert!(session.begin(REVERSE_PROTOCOL, ID, &digest, 1).is_err());
    }

    #[test]
    fn rejects_expiry_invalid_bodies_and_overlapping_requests() {
        let (mut session, digest) = active();
        session.push(b"hello", 1).unwrap();
        session.stream_finished(1).unwrap();
        assert!(
            session
                .terminal_success(&terminal(REVERSE_PROTOCOL, ID, &digest, "one"), 100)
                .is_err()
        );
        assert!(!session.all_files_checked(1));
        for body in [b"HELLO".as_slice(), b"hell".as_slice()] {
            let (mut session, _) = active();
            session.push(body, 1).unwrap();
            assert!(session.stream_finished(1).is_err());
            assert!(!session.all_files_checked(1));
        }
        let (mut session, _) = active();
        assert!(session.push(&vec![0; 16 * 1024 + 1], 1).is_err());
        assert!(!session.all_files_checked(1));
        let (mut session, _) = active();
        assert!(session.begin_file("one", Vec::new(), 1).is_err());
        assert!(!session.all_files_checked(1));
    }
}
