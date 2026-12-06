//! Synthetic tests for the reverse journal model; no persistence or publication.
use sha2::Digest;
use sha2::Sha256;
use teamy_mover::transfer::linux_reverse_journal::Approval;
use teamy_mover::transfer::linux_reverse_journal::Binding;
use teamy_mover::transfer::linux_reverse_journal::Candidate;
use teamy_mover::transfer::linux_reverse_journal::Identity;
use teamy_mover::transfer::linux_reverse_journal::Phase;
use teamy_mover::transfer::linux_reverse_journal::Transition;
use teamy_mover::transfer::linux_reverse_journal::append;
use teamy_mover::transfer::linux_reverse_journal::initial;
use teamy_mover::transfer::linux_reverse_journal::inspect;
use teamy_mover::transfer::linux_reverse_journal::inspect_state;
use teamy_mover::transfer::linux_reverse_journal::staged_ids;

const TRANSACTION: &str = "0123456789abcdef0123456789abcdef";

fn binding() -> Binding {
    let hash = format!("{:x}", Sha256::digest(b"abc"));
    let raw = format!(
        r#"{{"aggregate_bytes":3,"expires_unix":1000,"file_count":1,"files":[{{"id":"one","name":"one.jar","sha256":"{hash}","size":3}}],"transaction_id":"{TRANSACTION}","version":1}}"#
    );
    let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
    Binding::from_approval(&Approval {
        protocol: "teamy-mover-reverse-v1",
        direction: "windows-to-linux",
        manifest: raw.as_bytes(),
        manifest_sha256: &digest,
        transaction_id: TRANSACTION,
        client_pin: &"3".repeat(64),
        server_pin: &"4".repeat(64),
        destination_parent: Identity {
            device: 1,
            inode: 2,
        },
        final_name: "approved",
        now_unix: 1,
    })
    .unwrap()
}

fn next(c: &Candidate, binding: &Binding, transition: Transition) -> Candidate {
    append(&c.log, binding, &c.head, transition, 1).unwrap()
}

#[test]
fn binds_initial_before_stage_and_then_monotonically_admits_identities() {
    let b = binding();
    let initial = initial(&b, 1).unwrap();
    assert_eq!(
        inspect(&initial.log, &b, &initial.head).unwrap(),
        Phase::Approved
    );
    assert!(
        append(
            &initial.log,
            &b,
            &initial.head,
            Transition::Advance(Phase::Receiving),
            1
        )
        .is_err()
    );
    let stage = next(
        &initial,
        &b,
        Transition::Stage(Identity {
            device: 1,
            inode: 3,
        }),
    );
    let receiving = next(&stage, &b, Transition::Advance(Phase::Receiving));
    assert!(
        append(
            &receiving.log,
            &b,
            &receiving.head,
            Transition::Advance(Phase::Verified),
            1
        )
        .is_err()
    );
    let file = next(
        &receiving,
        &b,
        Transition::File {
            id: "one".into(),
            identity: Identity {
                device: 1,
                inode: 4,
            },
        },
    );
    let snapshot = inspect_state(&file.log, &b, &file.head).unwrap();
    assert!(snapshot.matches_binding(&b));
    assert_eq!(snapshot.phase(), Phase::Receiving);
    assert_eq!(
        snapshot.stage(),
        Some(&Identity {
            device: 1,
            inode: 3
        })
    );
    assert_eq!(
        snapshot.files().next(),
        Some((
            "one",
            &Identity {
                device: 1,
                inode: 4
            }
        ))
    );
    assert_eq!(
        staged_ids(&file.log, &b, &file.head)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["one"]
    );
    assert!(
        append(
            &file.log,
            &b,
            &file.head,
            Transition::File {
                id: "one".into(),
                identity: Identity {
                    device: 1,
                    inode: 5
                }
            },
            1
        )
        .is_err()
    );
    let verified = next(&file, &b, Transition::Advance(Phase::Verified));
    let intent = next(&verified, &b, Transition::Advance(Phase::CommitIntent));
    let published = next(&intent, &b, Transition::Advance(Phase::Published));
    let receipt = next(&published, &b, Transition::Advance(Phase::ReceiptRecorded));
    assert_eq!(
        inspect(&receipt.log, &b, &receipt.head).unwrap(),
        Phase::ReceiptRecorded
    );
}

#[test]
fn protected_head_rejects_complete_valid_suffix_loss_and_torn_or_changed_data() {
    let b = binding();
    let first = initial(&b, 1).unwrap();
    let second = next(
        &first,
        &b,
        Transition::Stage(Identity {
            device: 1,
            inode: 3,
        }),
    );
    assert!(inspect(&first.log, &b, &second.head).is_err());
    assert!(inspect(&second.log, &b, &first.head).is_err());
    for end in 0..second.log.len() {
        assert!(inspect(&second.log[..end], &b, &second.head).is_err());
    }
    let mut changed = second.log.clone();
    changed[12] ^= 1;
    assert!(inspect(&changed, &b, &second.head).is_err());
    let mut wrong_head = second.head.clone();
    wrong_head.sequence += 1;
    assert!(inspect(&second.log, &b, &wrong_head).is_err());
}

#[test]
fn rejects_invalid_ids_identities_transitions_and_expiry() {
    let b = binding();
    assert!(initial(&b, 1000).is_err());
    let first = initial(&b, 1).unwrap();
    for identity in [
        Identity {
            device: 2,
            inode: 3,
        },
        Identity {
            device: 1,
            inode: 2,
        },
        Identity {
            device: 1,
            inode: 0,
        },
    ] {
        assert!(append(&first.log, &b, &first.head, Transition::Stage(identity), 1).is_err());
    }
    let stage = next(
        &first,
        &b,
        Transition::Stage(Identity {
            device: 1,
            inode: 3,
        }),
    );
    let receiving = next(&stage, &b, Transition::Advance(Phase::Receiving));
    for (id, identity) in [
        (
            "other",
            Identity {
                device: 1,
                inode: 4,
            },
        ),
        (
            "one",
            Identity {
                device: 2,
                inode: 4,
            },
        ),
        (
            "one",
            Identity {
                device: 1,
                inode: 3,
            },
        ),
    ] {
        assert!(
            append(
                &receiving.log,
                &b,
                &receiving.head,
                Transition::File {
                    id: id.into(),
                    identity
                },
                1
            )
            .is_err()
        );
    }
    assert!(
        append(
            &receiving.log,
            &b,
            &receiving.head,
            Transition::File {
                id: "one".into(),
                identity: Identity {
                    device: 1,
                    inode: 4
                }
            },
            1000
        )
        .is_err()
    );
}

#[test]
fn diagnostics_redact_approval_and_journal_contents() {
    let b = binding();
    let first = initial(&b, 1).unwrap();
    for debug in [
        format!("{b:?}"),
        format!("{:?}", first.head),
        format!("{first:?}"),
    ] {
        assert!(!debug.contains("one.jar"));
        assert!(!debug.contains(TRANSACTION));
    }
}
