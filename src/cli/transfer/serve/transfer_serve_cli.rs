//! Windows-only early entry for the proposed reverse transaction.
//! The transport remains unavailable for production until independently qualified.

use crate::transfer::manifest::valid_component;
use crate::transfer::reverse_server::{ReversePreRuntimeProof, ReverseTransportPermit};
use crate::transfer::windows_authorization::{OperatorAuthorization, ProtectedLauncherApproval};
use crate::transfer::windows_lock::FileIdentity;
use crate::transfer::windows_runtime_owner::{OwnerExit, OwnerStatus, launch_owned_transaction};
use crate::transfer::windows_source::BootstrapSpec;
use eyre::{Result, ensure};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;

const HELP: &str = "teamy-mover transfer serve --anchor PATH --root-volume N --root-file-id N --anchor-volume N --anchor-file-id N --config-dir COMPONENTS --config-name NAME --config-sha256 HEX --manifest-name NAME --manifest-sha256 HEX --authorization-name NAME --authorization-sha256 HEX --claim-volume N --claim-file-id N --transaction HEX --expires-unix N --ack-same-account-noninterference\nThe authorized operator must independently supply the record digest and stable claim-directory identity, and protect launch inputs. The acknowledgement covers same-account original source, ancestry and confidentiality through verified capture and settled original I/O; and snapshot, authorization, manifest, mapping, configuration, credentials, ancestry, process memory, handles and IPC from provisioning through transport settlement, or throughout quarantine until process exit. It does not protect against untrusted other principals. The manifest and record must be in the approved configuration directory. The service is not transport-qualified and currently refuses execution.";

struct ServeArgs {
    anchor: PathBuf,
    root_identity: FileIdentity,
    identity: FileIdentity,
    config_components: Vec<String>,
    config_name: String,
    config_sha256: String,
    manifest_name: String,
    manifest_sha256: String,
    authorization_name: String,
    authorization_sha256: String,
    claim_identity: FileIdentity,
    transaction: String,
    expires_unix: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "validate all early operator inputs together"
)]
fn parse(args: &[OsString]) -> Result<ServeArgs> {
    ensure!(args.len() <= 33, "too many serve arguments");
    let mut values = std::collections::BTreeMap::new();
    let mut acknowledged = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let key = arg
            .to_str()
            .ok_or_else(|| eyre::eyre!("invalid serve option"))?;
        if key == "--ack-same-account-noninterference" {
            ensure!(!acknowledged, "duplicate acknowledgement");
            acknowledged = true;
            continue;
        }
        ensure!(
            matches!(
                key,
                "--anchor"
                    | "--root-volume"
                    | "--root-file-id"
                    | "--anchor-volume"
                    | "--anchor-file-id"
                    | "--config-dir"
                    | "--config-name"
                    | "--config-sha256"
                    | "--manifest-name"
                    | "--manifest-sha256"
                    | "--authorization-name"
                    | "--authorization-sha256"
                    | "--claim-volume"
                    | "--claim-file-id"
                    | "--transaction"
                    | "--expires-unix"
            ),
            "unknown serve option"
        );
        let value = iter
            .next()
            .ok_or_else(|| eyre::eyre!("missing serve option value"))?;
        ensure!(
            value.len() <= 32768 && values.insert(key, value).is_none(),
            "duplicate or oversized serve value"
        );
    }
    ensure!(
        acknowledged,
        "same-account noninterference acknowledgement is required"
    );
    let take = |name: &str| {
        values
            .get(name)
            .copied()
            .ok_or_else(|| eyre::eyre!("missing required serve option: {name}"))
    };
    let text = |name: &str| -> Result<String> {
        Ok(take(name)?
            .to_str()
            .ok_or_else(|| eyre::eyre!("invalid serve value"))?
            .to_owned())
    };
    let config_components: Vec<_> = text("--config-dir")?
        .split('/')
        .map(str::to_owned)
        .collect();
    let config_name = text("--config-name")?;
    let manifest_name = text("--manifest-name")?;
    let authorization_name = text("--authorization-name")?;
    ensure!(
        !config_components.is_empty()
            && config_components.len() <= 64
            && config_components.iter().all(|v| valid_component(v))
            && valid_component(&config_name)
            && valid_component(&manifest_name),
        "invalid config components"
    );
    let config_sha256 = text("--config-sha256")?;
    let manifest_sha256 = text("--manifest-sha256")?;
    let authorization_sha256 = text("--authorization-sha256")?;
    let transaction = text("--transaction")?;
    let hex = |v: &str, len| {
        v.len() == len
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    ensure!(
        hex(&config_sha256, 64)
            && hex(&manifest_sha256, 64)
            && hex(&authorization_sha256, 64)
            && valid_component(&authorization_name)
            && hex(&transaction, 32),
        "invalid approval digest or transaction"
    );
    Ok(ServeArgs {
        anchor: PathBuf::from(take("--anchor")?),
        root_identity: FileIdentity {
            volume_serial: text("--root-volume")?.parse()?,
            file_index: text("--root-file-id")?.parse()?,
        },
        identity: FileIdentity {
            volume_serial: text("--anchor-volume")?.parse()?,
            file_index: text("--anchor-file-id")?.parse()?,
        },
        config_components,
        config_name,
        config_sha256,
        manifest_name,
        manifest_sha256,
        authorization_name,
        authorization_sha256,
        claim_identity: FileIdentity {
            volume_serial: text("--claim-volume")?.parse()?,
            file_index: text("--claim-file-id")?.parse()?,
        },
        transaction,
        expires_unix: text("--expires-unix")?.parse()?,
    })
}

/// The source selection is supplied by the trusted operator at the entry.
/// It is not independent proof that the operator has the required authority.
fn operator_approval(args: &ServeArgs) -> Result<std::sync::Arc<ProtectedLauncherApproval>> {
    let operator = OperatorAuthorization::from_trusted_entry(
        args.authorization_name.clone(),
        args.authorization_sha256.clone(),
        args.claim_identity,
    )?;
    Ok(std::sync::Arc::new(
        ProtectedLauncherApproval::from_protected_operator(operator)?,
    ))
}

/// Still closed until the actual transport and executable profile are qualified.
fn require_transport_qualification() -> Result<ReverseTransportPermit> {
    eyre::bail!("reverse transport is not qualified for production")
}

fn run(
    args: ServeArgs,
    preflight: ReversePreRuntimeProof,
    trust: std::sync::Arc<ProtectedLauncherApproval>,
    permit: ReverseTransportPermit,
) -> Result<()> {
    let spec = BootstrapSpec {
        anchor: args.anchor,
        root_identity: args.root_identity,
        anchor_identity: args.identity,
        config_components: args.config_components,
        config_name: args.config_name,
        config_sha256: args.config_sha256,
        manifest_name: args.manifest_name,
        manifest_sha256: args.manifest_sha256,
        transaction_id: args.transaction,
        expires_unix: args.expires_unix,
    };
    let ticket = launch_owned_transaction(
        spec,
        preflight,
        trust,
        permit,
        crate::transfer::blocking_io::BlockingIoGate::default(),
        Duration::from_secs(30),
    )?;
    loop {
        match ticket.poll()? {
            OwnerStatus::Running => std::thread::sleep(Duration::from_millis(100)),
            OwnerStatus::Joined(OwnerExit::SourceVerifiedControlClosed) => eyre::bail!(
                "local source verification and channel send/close completed; control closure was observed and owner joined, but transport settlement remains unqualified"
            ),
            OwnerStatus::Joined(OwnerExit::SourceVerifiedDeadline) => eyre::bail!(
                "local source verification and channel send/close completed; deadline was observed and owner joined, but transport settlement remains unqualified"
            ),
            OwnerStatus::Joined(_) => {
                eyre::bail!("reverse service stopped; transaction outcome is unverified")
            }
            OwnerStatus::Quarantined => eyre::bail!("reverse service shutdown is quarantined"),
        }
    }
}

/// Recognize only this exact Windows entry before error reporting, Figue,
/// logging, signal threads, or any Tokio runtime is initialized.
fn is_serve_entry(first: Option<&OsStr>, second: Option<&OsStr>) -> bool {
    first == Some(OsStr::new("transfer")) && second == Some(OsStr::new("serve"))
}

pub(crate) fn try_invoke_early() -> Result<bool> {
    let mut args = std::env::args_os().skip(1);
    if !is_serve_entry(args.next().as_deref(), args.next().as_deref()) {
        return Ok(false);
    }
    let rest: Vec<_> = args.take(34).collect();
    if rest.len() == 1 && rest[0] == OsStr::new("--help") {
        println!("{HELP}");
        return Ok(true);
    }
    let args = parse(&rest)?;
    let qualification = operator_approval(&args)?;
    let permit = require_transport_qualification()?;
    let preflight = ReversePreRuntimeProof::install_before_runtime()?;
    run(args, preflight, qualification, permit)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_remains_closed() {
        assert!(require_transport_qualification().is_err());
    }

    #[test]
    fn entry_recognizes_only_the_exact_early_command() {
        assert!(is_serve_entry(
            Some(OsStr::new("transfer")),
            Some(OsStr::new("serve"))
        ));
        assert!(!is_serve_entry(
            Some(OsStr::new("transfer")),
            Some(OsStr::new("send"))
        ));
        assert!(!is_serve_entry(
            Some(OsStr::new("--verbose")),
            Some(OsStr::new("transfer"))
        ));
    }

    #[test]
    fn parser_requires_explicit_bounded_approvals() {
        assert!(parse(&[]).is_err());
        assert!(parse(&[OsString::from("--unexpected")]).is_err());
        assert!(
            parse(&[
                OsString::from("--ack-same-account-noninterference"),
                OsString::from("--ack-same-account-noninterference")
            ])
            .is_err()
        );
    }

    #[test]
    fn parser_accepts_complete_explicit_input_without_opening_files() {
        let args = [
            "--anchor",
            "C:\\synthetic\\anchor",
            "--root-volume",
            "1",
            "--root-file-id",
            "1",
            "--anchor-volume",
            "1",
            "--anchor-file-id",
            "2",
            "--config-dir",
            "configuration",
            "--config-name",
            "policy.json",
            "--config-sha256",
            &"a".repeat(64),
            "--manifest-name",
            "manifest.json",
            "--manifest-sha256",
            &"b".repeat(64),
            "--authorization-name",
            "authorization.json",
            "--authorization-sha256",
            &"d".repeat(64),
            "--claim-volume",
            "1",
            "--claim-file-id",
            "4",
            "--transaction",
            &"c".repeat(32),
            "--expires-unix",
            "4102444800",
            "--ack-same-account-noninterference",
        ]
        .into_iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
        let parsed = parse(&args).unwrap();
        let approval = operator_approval(&parsed).unwrap();
        assert_eq!(approval.record_name(), "authorization.json");
        assert_eq!(approval.expected_digest(), "d".repeat(64));
    }
}
