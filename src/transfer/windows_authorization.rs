//! Protected authorization-record verification for the reverse source.
//!
//! The expected digest must come from an independently authorized protected
//! launcher. This module does not independently establish that provenance.

use super::manifest::{MAX_MANIFEST_BYTES, valid_component};
use super::windows_source::BootstrapSpec;
use eyre::{Result, ensure};
use facet::Facet;
use sha2::{Digest, Sha256};

const PRODUCTION_PURPOSE: &str = "teamy-mover-reverse-production-v1";
#[cfg(test)]
const SYNTHETIC_PURPOSE: &str = "teamy-mover-reverse-synthetic-v1";
const ORIGINAL_SCOPE: &str = "same-account-original-source-ancestry-and-confidentiality";
const ORIGINAL_UNTIL: &str = "verified-capture-and-original-io-settled";
const RETAINED_SCOPE: &str = "same-account-snapshot-authorization-manifest-map-config-credentials-ancestry-process-memory-handles-ipc";
const RETAINED_UNTIL: &str = "provisioning-through-transport-settled-or-quarantine-process-exit";

/// Selection supplied at the trusted operator entry. Its provenance and the
/// required protection are assumptions to be established outside this type.
pub(crate) struct ProtectedLauncherApproval {
    expected_record_sha256: String,
    record_name: String,
    claim_directory_identity: super::windows_lock::FileIdentity,
    purpose: Purpose,
    provenance: std::sync::Arc<dyn Send + Sync>,
}

/// Actual operator consent and protected delivery are obligations of the
/// trusted operator or launcher, not facts established by this value.
pub(crate) struct OperatorAuthorization {
    record_name: String,
    expected_record_sha256: String,
    claim_directory_identity: super::windows_lock::FileIdentity,
    guard: std::sync::Arc<dyn Send + Sync>,
}

/// Keep the separately supplied launch selection alive with the transaction.
/// This is ownership and identity for rechecks, not evidence of consent.
struct OperatorInputLifetime {
    _record_name: String,
    _expected_record_sha256: String,
    _claim_directory_identity: super::windows_lock::FileIdentity,
}

impl OperatorAuthorization {
    /// Called at the audited standalone entry only after its operator supplies
    /// the exact selection and explicitly accepts the documented scope. The
    /// caller must actually be authorized and must protect the launch inputs;
    /// arguments, acknowledgements and record hashes do not prove that fact.
    pub(crate) fn from_trusted_entry(
        record_name: String,
        expected_record_sha256: String,
        claim_directory_identity: super::windows_lock::FileIdentity,
    ) -> Result<Self> {
        ensure!(
            valid_component(&record_name)
                && lowercase_hex(&expected_record_sha256, 64)
                && claim_directory_identity.volume_serial != 0
                && claim_directory_identity.file_index != 0,
            "invalid protected operator selection"
        );
        let guard = std::sync::Arc::new(OperatorInputLifetime {
            _record_name: record_name.clone(),
            _expected_record_sha256: expected_record_sha256.clone(),
            _claim_directory_identity: claim_directory_identity,
        });
        Ok(Self {
            record_name,
            expected_record_sha256,
            claim_directory_identity,
            guard,
        })
    }
}

enum Purpose {
    Production,
    #[cfg(test)]
    Synthetic,
}

impl Purpose {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Production => PRODUCTION_PURPOSE,
            #[cfg(test)]
            Self::Synthetic => SYNTHETIC_PURPOSE,
        }
    }
}

impl ProtectedLauncherApproval {
    /// Consume separately established operator authority and its protected
    /// digest. This consumes the launch selection; it does not independently
    /// authenticate the operator or establish the required noninterference.
    pub(crate) fn from_protected_operator(authority: OperatorAuthorization) -> Result<Self> {
        ensure!(
            valid_component(&authority.record_name)
                && lowercase_hex(&authority.expected_record_sha256, 64)
                && authority.claim_directory_identity.volume_serial != 0
                && authority.claim_directory_identity.file_index != 0,
            "invalid protected operator selection"
        );
        Ok(Self {
            expected_record_sha256: authority.expected_record_sha256,
            record_name: authority.record_name,
            claim_directory_identity: authority.claim_directory_identity,
            purpose: Purpose::Production,
            provenance: authority.guard,
        })
    }

    pub(crate) fn record_name(&self) -> &str {
        &self.record_name
    }
    pub(crate) fn expected_digest(&self) -> &str {
        &self.expected_record_sha256
    }

    #[cfg(test)]
    pub(crate) fn synthetic(
        record_name: &str,
        bytes: &[u8],
        claim_directory_identity: super::windows_lock::FileIdentity,
    ) -> Self {
        Self {
            expected_record_sha256: format!("{:x}", Sha256::digest(bytes)),
            record_name: record_name.to_owned(),
            claim_directory_identity,
            purpose: Purpose::Synthetic,
            provenance: std::sync::Arc::new(()),
        }
    }
}

/// Values independently parsed from the protected configuration policy.
#[derive(Clone, Copy)]
pub(crate) struct PolicyBinding<'a> {
    pub(crate) protocol: &'a str,
    pub(crate) direction: &'a str,
    pub(crate) transaction_id: &'a str,
    pub(crate) manifest_sha256: &'a str,
    pub(crate) process_user_sid_sha256: &'a str,
    pub(crate) target: &'a str,
    pub(crate) client_pin: &'a str,
    pub(crate) server_pin: &'a str,
    pub(crate) source_components: &'a [String],
    pub(crate) snapshot_components: &'a [String],
    pub(crate) source_map_name: &'a str,
    pub(crate) source_map_sha256: &'a str,
    pub(crate) server_certificate_name: &'a str,
    pub(crate) server_certificate_sha256: &'a str,
    pub(crate) client_root_name: &'a str,
    pub(crate) client_root_sha256: &'a str,
    pub(crate) server_key_name: &'a str,
    pub(crate) server_key_sha256: &'a str,
}

pub(crate) fn verify_policy(
    record: &AuthorizationRecord,
    policy: &PolicyBinding<'_>,
) -> Result<()> {
    ensure!(
        record.protocol == policy.protocol
            && record.direction == policy.direction
            && record.transaction_id == policy.transaction_id
            && record.manifest_sha256 == policy.manifest_sha256
            && record.process_user_sid_sha256 == policy.process_user_sid_sha256
            && record.target == policy.target
            && record.client_pin == policy.client_pin
            && record.server_pin == policy.server_pin
            && record.source_components == policy.source_components
            && record.snapshot_components == policy.snapshot_components
            && record.source_map_name == policy.source_map_name
            && record.source_map_sha256 == policy.source_map_sha256
            && record.server_certificate_name == policy.server_certificate_name
            && record.server_certificate_sha256 == policy.server_certificate_sha256
            && record.client_root_name == policy.client_root_name
            && record.client_root_sha256 == policy.client_root_sha256
            && record.server_key_name == policy.server_key_name
            && record.server_key_sha256 == policy.server_key_sha256,
        "authorization does not match protected source policy"
    );
    Ok(())
}

/// The order is part of the local canonical serialization. Values remain
/// private and must not be included in logs or Debug output.
#[derive(Facet)]
#[facet(deny_unknown_fields)]
pub(crate) struct AuthorizationRecord {
    pub(crate) anchor_components: Vec<String>,
    pub(crate) anchor_file_id: u64,
    pub(crate) anchor_volume: u32,
    pub(crate) approval_id: String,
    pub(crate) client_pin: String,
    pub(crate) client_root_name: String,
    pub(crate) client_root_sha256: String,
    pub(crate) claim_directory_components: Vec<String>,
    pub(crate) claim_directory_file_id: u64,
    pub(crate) claim_directory_volume: u32,
    pub(crate) config_components: Vec<String>,
    pub(crate) config_name: String,
    pub(crate) config_sha256: String,
    pub(crate) direction: String,
    pub(crate) drive: String,
    pub(crate) expires_unix: u64,
    pub(crate) manifest_name: String,
    pub(crate) manifest_sha256: String,
    pub(crate) original_scope: String,
    pub(crate) original_until: String,
    pub(crate) not_before_unix: u64,
    pub(crate) process_user_sid_sha256: String,
    pub(crate) protocol: String,
    pub(crate) purpose: String,
    pub(crate) replay_claim_id: String,
    pub(crate) retained_scope: String,
    pub(crate) retained_until: String,
    pub(crate) root_file_id: u64,
    pub(crate) root_volume: u32,
    pub(crate) server_certificate_name: String,
    pub(crate) server_certificate_sha256: String,
    pub(crate) server_key_name: String,
    pub(crate) server_key_sha256: String,
    pub(crate) server_pin: String,
    pub(crate) snapshot_components: Vec<String>,
    pub(crate) source_components: Vec<String>,
    pub(crate) source_map_name: String,
    pub(crate) source_map_sha256: String,
    pub(crate) target: String,
    pub(crate) transaction_id: String,
    pub(crate) version: u32,
}

/// Parsed bytes bound to the separate launcher-selected digest. This still is
/// not consent or proof of crash-safe replay prevention.
pub(crate) struct VerifiedAuthorizationRecord {
    record: AuthorizationRecord,
    expected_record_sha256: String,
    launcher_provenance: std::sync::Arc<dyn Send + Sync>,
}

impl VerifiedAuthorizationRecord {
    pub(crate) fn record(&self) -> &AuthorizationRecord {
        &self.record
    }

    pub(crate) fn check_time(&self, now_unix: u64) -> Result<()> {
        ensure!(
            self.record.not_before_unix <= now_unix && now_unix < self.record.expires_unix,
            "authorization expired or not yet valid"
        );
        Ok(())
    }
}

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verify exact approved record bytes and bind their local inputs. This checks
/// content, not human consent, launcher authenticity or crash-safe replay.
#[expect(
    clippy::too_many_lines,
    reason = "check the complete protected record binding together"
)]
pub(crate) fn verify_record(
    bytes: &[u8],
    launcher: &ProtectedLauncherApproval,
    spec: &BootstrapSpec,
    drive: &str,
    anchor_components: &[String],
    now_unix: u64,
) -> Result<VerifiedAuthorizationRecord> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_MANIFEST_BYTES,
        "invalid authorization size"
    );
    ensure!(
        valid_component(&launcher.record_name)
            && lowercase_hex(&launcher.expected_record_sha256, 64),
        "invalid protected launcher selection"
    );
    ensure!(
        format!("{:x}", Sha256::digest(bytes)) == launcher.expected_record_sha256,
        "authorization digest mismatch"
    );
    let record: AuthorizationRecord = facet_json::from_slice(bytes)
        .map_err(|_error| eyre::eyre!("invalid authorization record"))?;
    ensure!(
        facet_json::to_string(&record)?.as_bytes() == bytes,
        "authorization record is not canonical"
    );
    ensure!(
        record.version == 1
            && record.purpose == launcher.purpose.as_str()
            && record.protocol == super::reverse_session::REVERSE_PROTOCOL
            && record.direction == "windows-to-linux"
            && record.original_scope == ORIGINAL_SCOPE
            && record.original_until == ORIGINAL_UNTIL
            && record.retained_scope == RETAINED_SCOPE
            && record.retained_until == RETAINED_UNTIL,
        "authorization purpose or trust scope mismatch"
    );
    ensure!(
        record.not_before_unix <= now_unix
            && now_unix < record.expires_unix
            && record.expires_unix == spec.expires_unix
            && record.expires_unix < (1_u64 << 53),
        "authorization expired or not yet valid"
    );
    ensure!(
        record.root_volume == spec.root_identity.volume_serial
            && record.root_file_id == spec.root_identity.file_index
            && record.anchor_volume == spec.anchor_identity.volume_serial
            && record.anchor_file_id == spec.anchor_identity.file_index
            && record.drive == drive
            && record.anchor_components == anchor_components
            && record.config_components == spec.config_components
            && record.config_name == spec.config_name
            && record.manifest_name == spec.manifest_name
            && record.config_sha256 == spec.config_sha256
            && record.manifest_sha256 == spec.manifest_sha256
            && record.transaction_id == spec.transaction_id
            && record.replay_claim_id == spec.transaction_id
            && record.claim_directory_volume == launcher.claim_directory_identity.volume_serial
            && record.claim_directory_file_id == launcher.claim_directory_identity.file_index
            && lowercase_hex(&record.approval_id, 32),
        "authorization selection mismatch"
    );
    ensure!(
        !record.anchor_components.is_empty()
            && record.anchor_components.len() <= 64
            && record
                .anchor_components
                .iter()
                .all(|part| valid_component(part))
            && record.config_components.len() <= 64
            && record
                .config_components
                .iter()
                .all(|part| valid_component(part))
            && record.claim_directory_components.len() <= 64
            && record
                .claim_directory_components
                .iter()
                .all(|part| valid_component(part))
            && record.claim_directory_volume == record.anchor_volume
            && record.claim_directory_file_id != 0
            && record.source_components.len() <= 64
            && record
                .source_components
                .iter()
                .all(|part| valid_component(part))
            && record.snapshot_components.len() <= 64
            && record
                .snapshot_components
                .iter()
                .all(|part| valid_component(part))
            && [
                &record.config_name,
                &record.manifest_name,
                &record.source_map_name,
                &record.server_certificate_name,
                &record.client_root_name,
                &record.server_key_name
            ]
            .iter()
            .all(|name| valid_component(name))
            && [
                &record.config_sha256,
                &record.manifest_sha256,
                &record.source_map_sha256,
                &record.client_pin,
                &record.server_pin,
                &record.process_user_sid_sha256,
                &record.server_certificate_sha256,
                &record.client_root_sha256,
                &record.server_key_sha256
            ]
            .iter()
            .all(|value| lowercase_hex(value, 64))
            && record.target.len() <= 128,
        "invalid authorization fields"
    );
    Ok(VerifiedAuthorizationRecord {
        record,
        expected_record_sha256: launcher.expected_record_sha256.clone(),
        launcher_provenance: std::sync::Arc::clone(&launcher.provenance),
    })
}

/// Atomically create the deterministic local claim and synchronize its file.
/// Existing or uncertain claims block reuse. Successful synchronization is
/// not proof that absence after a crash or rollback is authoritative.
pub(crate) fn create_local_claim(
    parent: &std::fs::File,
    parent_identity: super::windows_lock::FileIdentity,
    verified: &VerifiedAuthorizationRecord,
    launcher: &ProtectedLauncherApproval,
    check: &dyn Fn() -> Result<()>,
) -> Result<super::windows_lock::ExclusiveFile> {
    use std::io::Write;
    check()?;
    ensure!(
        verified.expected_record_sha256 == launcher.expected_record_sha256
            && std::sync::Arc::ptr_eq(&verified.launcher_provenance, &launcher.provenance)
            && verified.record.replay_claim_id == verified.record.transaction_id
            && parent_identity.volume_serial == verified.record.claim_directory_volume
            && parent_identity.file_index == verified.record.claim_directory_file_id
            && parent_identity == launcher.claim_directory_identity
            && super::windows_lock::directory_identity(parent)? == parent_identity
            && lowercase_hex(&verified.record.transaction_id, 32),
        "claim binding mismatch"
    );
    let name = format!("reverse-{}.claim", verified.record.transaction_id);
    let mut claim =
        super::windows_acl::create_private_file_checked(parent, parent_identity, &name, check)?;
    check()?;
    let content = format!(
        "teamy-reverse-claim-v1\n{}\n{}\n",
        verified.record.transaction_id, launcher.expected_record_sha256
    );
    let mut written = 0;
    while written < content.len() {
        check()?;
        let count = claim.file_mut().write(&content.as_bytes()[written..])?;
        check()?;
        ensure!(count > 0, "claim write made no progress");
        written += count;
    }
    claim.file_mut().sync_all()?;
    check()?;
    claim.verify()?;
    Ok(claim)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::transfer::windows_lock::FileIdentity;

    fn spec() -> BootstrapSpec {
        BootstrapSpec {
            anchor: r"C:\Synthetic\Anchor".into(),
            root_identity: FileIdentity {
                volume_serial: 1,
                file_index: 2,
            },
            anchor_identity: FileIdentity {
                volume_serial: 1,
                file_index: 3,
            },
            config_components: vec!["config".into()],
            config_name: "policy.json".into(),
            config_sha256: "a".repeat(64),
            manifest_name: "manifest.json".into(),
            manifest_sha256: "b".repeat(64),
            transaction_id: "c".repeat(32),
            expires_unix: 4102444800,
        }
    }

    pub(crate) fn record(spec: &BootstrapSpec) -> AuthorizationRecord {
        AuthorizationRecord {
            anchor_components: vec!["Synthetic".into(), "Anchor".into()],
            anchor_file_id: spec.anchor_identity.file_index,
            anchor_volume: spec.anchor_identity.volume_serial,
            approval_id: "d".repeat(32),
            client_pin: "1".repeat(64),
            client_root_name: "client.der".into(),
            client_root_sha256: "2".repeat(64),
            claim_directory_components: vec!["claims".into()],
            claim_directory_file_id: 4,
            claim_directory_volume: spec.anchor_identity.volume_serial,
            config_components: spec.config_components.clone(),
            config_name: spec.config_name.clone(),
            config_sha256: spec.config_sha256.clone(),
            direction: "windows-to-linux".into(),
            drive: "C".into(),
            expires_unix: spec.expires_unix,
            manifest_name: spec.manifest_name.clone(),
            manifest_sha256: spec.manifest_sha256.clone(),
            original_scope: ORIGINAL_SCOPE.into(),
            original_until: ORIGINAL_UNTIL.into(),
            not_before_unix: 1,
            process_user_sid_sha256: "3".repeat(64),
            protocol: super::super::reverse_session::REVERSE_PROTOCOL.into(),
            purpose: SYNTHETIC_PURPOSE.into(),
            replay_claim_id: spec.transaction_id.clone(),
            retained_scope: RETAINED_SCOPE.into(),
            retained_until: RETAINED_UNTIL.into(),
            root_file_id: spec.root_identity.file_index,
            root_volume: spec.root_identity.volume_serial,
            server_certificate_name: "server.der".into(),
            server_certificate_sha256: "4".repeat(64),
            server_key_name: "server.pk8".into(),
            server_key_sha256: "5".repeat(64),
            server_pin: "6".repeat(64),
            snapshot_components: vec!["snapshots".into()],
            source_components: vec!["sources".into()],
            source_map_name: "map.json".into(),
            source_map_sha256: "7".repeat(64),
            target: "100.64.0.1:1234".into(),
            transaction_id: spec.transaction_id.clone(),
            version: 1,
        }
    }

    fn launcher(bytes: &[u8]) -> ProtectedLauncherApproval {
        ProtectedLauncherApproval::synthetic(
            "approval.json",
            bytes,
            FileIdentity {
                volume_serial: 1,
                file_index: 4,
            },
        )
    }

    #[test]
    fn operator_selection_binds_independent_digest_and_production_purpose() {
        let spec = spec();
        let mut record = record(&spec);
        record.purpose = PRODUCTION_PURPOSE.into();
        let bytes = facet_json::to_string(&record).unwrap().into_bytes();
        let identity = FileIdentity {
            volume_serial: 1,
            file_index: 4,
        };
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let selected = OperatorAuthorization::from_trusted_entry(
            "authorization.json".into(),
            digest,
            identity,
        )
        .unwrap();
        let approval = ProtectedLauncherApproval::from_protected_operator(selected).unwrap();
        let components = vec!["Synthetic".to_owned(), "Anchor".to_owned()];
        assert!(verify_record(&bytes, &approval, &spec, "C", &components, 2).is_ok());
        let mut changed = bytes.clone();
        changed.push(b' ');
        assert!(verify_record(&changed, &approval, &spec, "C", &components, 2).is_err());
        let wrong_claim = OperatorAuthorization::from_trusted_entry(
            "authorization.json".into(),
            format!("{:x}", Sha256::digest(&bytes)),
            FileIdentity {
                volume_serial: 1,
                file_index: 5,
            },
        )
        .unwrap();
        let wrong_claim = ProtectedLauncherApproval::from_protected_operator(wrong_claim).unwrap();
        assert!(verify_record(&bytes, &wrong_claim, &spec, "C", &components, 2).is_err());
        assert!(
            OperatorAuthorization::from_trusted_entry("../record".into(), "a".repeat(64), identity)
                .is_err()
        );
        assert!(
            OperatorAuthorization::from_trusted_entry("record".into(), "A".repeat(64), identity)
                .is_err()
        );
        assert!(
            OperatorAuthorization::from_trusted_entry(
                "record".into(),
                "a".repeat(64),
                FileIdentity {
                    volume_serial: 1,
                    file_index: 0
                }
            )
            .is_err()
        );
    }

    #[test]
    fn synthetic_record_requires_exact_digest_selection_and_scope() {
        let spec = spec();
        let mut record = record(&spec);
        let bytes = facet_json::to_string(&record).unwrap().into_bytes();
        let approval = launcher(&bytes);
        let components = vec!["Synthetic".to_owned(), "Anchor".to_owned()];
        assert!(verify_record(&bytes, &approval, &spec, "C", &components, 2).is_ok());
        let mut changed = bytes.clone();
        changed.push(b' ');
        assert!(verify_record(&changed, &approval, &spec, "C", &components, 2).is_err());
        assert!(verify_record(&changed, &launcher(&changed), &spec, "C", &components, 2).is_err());
        record.purpose = PRODUCTION_PURPOSE.into();
        let changed = facet_json::to_string(&record).unwrap().into_bytes();
        assert!(verify_record(&changed, &launcher(&changed), &spec, "C", &components, 2).is_err());
        record.purpose = SYNTHETIC_PURPOSE.into();
        record.original_until = "indefinite".into();
        let changed = facet_json::to_string(&record).unwrap().into_bytes();
        assert!(verify_record(&changed, &launcher(&changed), &spec, "C", &components, 2).is_err());
    }

    #[test]
    fn synthetic_record_rejects_selection_expiry_and_unknown_fields() {
        let spec = spec();
        let mut record = record(&spec);
        let components = vec!["Synthetic".to_owned(), "Anchor".to_owned()];
        record.anchor_file_id ^= 1;
        let bytes = facet_json::to_string(&record).unwrap().into_bytes();
        assert!(verify_record(&bytes, &launcher(&bytes), &spec, "C", &components, 2).is_err());
        record.anchor_file_id ^= 1;
        let bytes = facet_json::to_string(&record).unwrap().into_bytes();
        assert!(
            verify_record(
                &bytes,
                &launcher(&bytes),
                &spec,
                "C",
                &components,
                spec.expires_unix
            )
            .is_err()
        );
        let mut text = String::from_utf8(bytes).unwrap();
        text.pop();
        text.push_str(",\"unexpected\":true}");
        let bytes = text.into_bytes();
        assert!(verify_record(&bytes, &launcher(&bytes), &spec, "C", &components, 2).is_err());
    }

    #[test]
    fn verified_record_rechecks_not_before_after_clock_change() {
        let spec = spec();
        let mut record = record(&spec);
        record.not_before_unix = 10;
        let bytes = facet_json::to_string(&record).unwrap().into_bytes();
        let approval = launcher(&bytes);
        let components = vec!["Synthetic".to_owned(), "Anchor".to_owned()];
        let verified = verify_record(&bytes, &approval, &spec, "C", &components, 11).unwrap();
        assert!(verified.check_time(9).is_err());
        assert!(verified.check_time(spec.expires_unix).is_err());
    }

    #[test]
    fn protected_policy_must_match_endpoint_mapping_and_credentials() {
        let spec = spec();
        let record = record(&spec);
        let policy = PolicyBinding {
            protocol: &record.protocol,
            direction: &record.direction,
            transaction_id: &record.transaction_id,
            manifest_sha256: &record.manifest_sha256,
            process_user_sid_sha256: &record.process_user_sid_sha256,
            target: &record.target,
            client_pin: &record.client_pin,
            server_pin: &record.server_pin,
            source_components: &record.source_components,
            snapshot_components: &record.snapshot_components,
            source_map_name: &record.source_map_name,
            source_map_sha256: &record.source_map_sha256,
            server_certificate_name: &record.server_certificate_name,
            server_certificate_sha256: &record.server_certificate_sha256,
            client_root_name: &record.client_root_name,
            client_root_sha256: &record.client_root_sha256,
            server_key_name: &record.server_key_name,
            server_key_sha256: &record.server_key_sha256,
        };
        verify_policy(&record, &policy).unwrap();
        assert!(
            verify_policy(
                &record,
                &PolicyBinding {
                    target: "100.64.0.2:1234",
                    ..policy
                }
            )
            .is_err()
        );
        assert!(
            verify_policy(
                &record,
                &PolicyBinding {
                    source_map_sha256: "0",
                    ..policy
                }
            )
            .is_err()
        );
        assert!(
            verify_policy(
                &record,
                &PolicyBinding {
                    server_key_sha256: "0",
                    ..policy
                }
            )
            .is_err()
        );
    }

    #[test]
    fn synthetic_local_claim_rejects_concurrent_and_later_reuse() {
        let root = tempfile::tempdir().unwrap();
        let parent = super::super::windows_acl::create_synthetic_private_directory(
            &root.path().join("claims"),
        )
        .unwrap();
        let identity = super::super::windows_lock::directory_identity(&parent).unwrap();
        let mut spec = spec();
        spec.anchor_identity.volume_serial = identity.volume_serial;
        spec.root_identity.volume_serial = identity.volume_serial;
        let mut record = record(&spec);
        record.claim_directory_volume = identity.volume_serial;
        record.claim_directory_file_id = identity.file_index;
        let bytes = facet_json::to_string(&record).unwrap().into_bytes();
        let approval = ProtectedLauncherApproval::synthetic("approval.json", &bytes, identity);
        let components = vec!["Synthetic".to_owned(), "Anchor".to_owned()];
        let verified = verify_record(&bytes, &approval, &spec, "C", &components, 2).unwrap();
        let other = super::super::windows_acl::create_synthetic_private_directory(
            &root.path().join("other"),
        )
        .unwrap();
        let other_identity = super::super::windows_lock::directory_identity(&other).unwrap();
        assert!(
            create_local_claim(&other, other_identity, &verified, &approval, &|| Ok(())).is_err()
        );
        let claim =
            create_local_claim(&parent, identity, &verified, &approval, &|| Ok(())).unwrap();
        assert!(create_local_claim(&parent, identity, &verified, &approval, &|| Ok(())).is_err());
        drop(claim);
        assert!(create_local_claim(&parent, identity, &verified, &approval, &|| Ok(())).is_err());
    }
}
