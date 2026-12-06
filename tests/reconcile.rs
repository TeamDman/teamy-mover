use std::fs;
use teamy_cancellation::CancellationToken;
use teamy_mover::reconcile::DestinationPath;
use teamy_mover::reconcile::ExcludePrefix;
use teamy_mover::reconcile::ExistingFileWriteMode;
use teamy_mover::reconcile::MissingFileWriteMode;
use teamy_mover::reconcile::OraclePath;
use teamy_mover::reconcile::PlanFilePath;
use teamy_mover::reconcile::PreservationPolicy;
use teamy_mover::reconcile::QuarantineConfig;
use teamy_mover::reconcile::QuarantineMode;
use teamy_mover::reconcile::QuarantinePath;
use teamy_mover::reconcile::RECONCILE_PLAN_V1;
use teamy_mover::reconcile::RECONCILE_PLAN_V2;
use teamy_mover::reconcile::ReconcileApplyRequest;
use teamy_mover::reconcile::ReconcileFailure;
use teamy_mover::reconcile::ReconcilePlanRequest;
use teamy_mover::reconcile::ReconcilePlanV1;
use teamy_mover::reconcile::ReconcilePlanV2;
use teamy_mover::reconcile::ReconcileUpgradeRequest;
use teamy_mover::reconcile::ReconcileVerifyRequest;
use teamy_mover::reconcile::StateFilePath;
use teamy_mover::reconcile::TargetPrefix;
use teamy_mover::reconcile::WriteMode;
use teamy_mover::reconcile::WritePolicy;
use tempfile::TempDir;

#[test]
fn reconcile_plan_apply_quarantine_and_verify_end_to_end() {
    let dir = TempDir::new().unwrap();
    let oracle = dir.path().join("oracle");
    let dest = dir.path().join("dest");
    let quarantine = dir.path().join("quarantine");
    let plan_file = dir.path().join("reconcile.plan.json");
    let state_file = dir.path().join("reconcile.state.json");

    fs::create_dir_all(oracle.join(".config/opencode")).unwrap();
    fs::create_dir_all(oracle.join(".gemini/protected")).unwrap();
    fs::create_dir_all(dest.join(".config/opencode")).unwrap();
    fs::create_dir_all(dest.join(".gemini/protected")).unwrap();

    fs::write(
        oracle.join(".config/opencode/opencode.json"),
        b"{\"provider\":\"subq\"}",
    )
    .unwrap();
    fs::write(oracle.join(".config/same.txt"), b"identical bytes").unwrap();
    fs::write(dest.join(".config/same.txt"), b"identical bytes").unwrap();
    fs::write(
        oracle.join(".config/opencode/service.json"),
        b"{\"good\":true}",
    )
    .unwrap();
    fs::write(
        dest.join(".config/opencode/service.json"),
        b"{\"good\":false}",
    )
    .unwrap();
    fs::write(oracle.join(".gemini/protected/chat.db"), b"older-8pm").unwrap();
    fs::write(dest.join(".gemini/protected/chat.db"), b"newer-9pm").unwrap();

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let plan_report = ReconcilePlanRequest {
                oracle_root: OraclePath::from_path(&oracle),
                destination_root: DestinationPath::from_path(&dest),
                plan_file: PlanFilePath::from_path(&plan_file),
                quarantine: QuarantineConfig::Enabled {
                    root: QuarantinePath::from_path(&quarantine),
                    mode: QuarantineMode::Copy,
                },
                write_policy: WritePolicy {
                    missing: MissingFileWriteMode::TempRename,
                    existing: ExistingFileWriteMode::TempRename,
                },
                preservation: PreservationPolicy {
                    timestamps: false,
                    attributes: false,
                    streams: false,
                },
                exclude_prefixes: vec![ExcludePrefix::parse(".gemini/protected").unwrap()],
                fail_fast: false,
            }
            .execute(&scope)?;

            assert_eq!(plan_report.summary.total_oracle_files, 4);
            assert_eq!(plan_report.summary.missing_count, 1);
            assert_eq!(plan_report.summary.identical_count, 1);
            assert_eq!(plan_report.summary.differing_count, 1);
            assert_eq!(plan_report.summary.excluded_count, 1);

            let first_apply = ReconcileApplyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: true,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)?;
            assert_eq!(first_apply.applied_this_run, 1);
            assert_eq!(first_apply.skipped_overwrites, 1);

            let second_apply = ReconcileApplyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)?;
            assert_eq!(second_apply.resumed_already_completed, 1);
            assert_eq!(second_apply.applied_this_run, 1);
            assert_eq!(second_apply.quarantined_this_run, 1);
            assert_eq!(second_apply.failed, Vec::<ReconcileFailure>::new());
            assert_eq!(
                fs::read(quarantine.join(".config/opencode/service.json"))?,
                b"{\"good\":false}"
            );
            assert_eq!(
                fs::read(dest.join(".config/opencode/service.json"))?,
                b"{\"good\":true}"
            );
            assert_eq!(
                fs::read(dest.join(".gemini/protected/chat.db"))?,
                b"newer-9pm"
            );

            let verify = ReconcileVerifyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
            }
            .execute(&scope)?;
            assert!(verify.all_verified);
            assert_eq!(verify.verified_identical, 3);
            assert_eq!(verify.skipped_excluded, 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn reconcile_in_place_patch_skips_equal_chunks() {
    let dir = TempDir::new().unwrap();
    let oracle = dir.path().join("oracle");
    let dest = dir.path().join("dest");
    let quarantine = dir.path().join("quarantine");
    let plan_file = dir.path().join("patch.plan.json");
    let state_file = dir.path().join("patch.state.json");

    fs::create_dir_all(&oracle).unwrap();
    fs::create_dir_all(&dest).unwrap();

    let mut oracle_bytes = vec![0xAA_u8; 2 * 1024 * 1024];
    let mut dest_bytes = vec![0xAA_u8; 2 * 1024 * 1024];
    for byte in &mut oracle_bytes[1024 * 1024..] {
        *byte = 0xBB;
    }
    for byte in &mut dest_bytes[1024 * 1024..] {
        *byte = 0xCC;
    }
    fs::write(oracle.join("big.bin"), &oracle_bytes).unwrap();
    fs::write(dest.join("big.bin"), &dest_bytes).unwrap();

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            ReconcilePlanRequest {
                oracle_root: OraclePath::from_path(&oracle),
                destination_root: DestinationPath::from_path(&dest),
                plan_file: PlanFilePath::from_path(&plan_file),
                quarantine: QuarantineConfig::Enabled {
                    root: QuarantinePath::from_path(&quarantine),
                    mode: QuarantineMode::Copy,
                },
                write_policy: WritePolicy {
                    missing: MissingFileWriteMode::TempRename,
                    existing: ExistingFileWriteMode::InPlacePatch,
                },
                preservation: PreservationPolicy::default(),
                exclude_prefixes: Vec::new(),
                fail_fast: false,
            }
            .execute(&scope)?;

            let apply = ReconcileApplyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)?;

            assert_eq!(apply.applied_this_run, 1);
            assert_eq!(apply.bytes_skipped_equal_in_place, 1024 * 1024);
            assert_eq!(apply.bytes_written_this_run, 1024 * 1024);
            assert_eq!(fs::read(quarantine.join("big.bin"))?, dest_bytes);

            let verify = ReconcileVerifyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
            }
            .execute(&scope)?;
            assert!(verify.all_verified);
            Ok(())
        })
        .unwrap();
}

#[cfg(windows)]
#[test]
fn reconcile_replicates_timestamps_attributes_and_alternate_data_streams() {
    use std::fs::FileTimes;
    use std::fs::OpenOptions;
    use std::os::windows::fs::FileTimesExt;
    use std::time::Duration;
    use std::time::UNIX_EPOCH;

    let dir = TempDir::new().unwrap();
    let oracle = dir.path().join("oracle");
    let dest = dir.path().join("dest");
    let plan_file = dir.path().join("meta.plan.json");
    let state_file = dir.path().join("meta.state.json");

    fs::create_dir_all(&oracle).unwrap();
    fs::create_dir_all(&dest).unwrap();

    let oracle_file = oracle.join("note.txt");
    let dest_file = dest.join("note.txt");
    fs::write(&oracle_file, b"same body bytes").unwrap();
    fs::write(&dest_file, b"same body bytes").unwrap();

    fs::write(
        format!("{}:Zone.Identifier", oracle_file.display()),
        b"[ZoneTransfer]\r\nZoneId=3\r\n",
    )
    .unwrap();
    fs::write(format!("{}:StaleStream", dest_file.display()), b"stale").unwrap();

    let historical = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let times = FileTimes::new()
        .set_modified(historical)
        .set_created(historical);
    OpenOptions::new()
        .write(true)
        .open(&oracle_file)
        .unwrap()
        .set_times(times)
        .unwrap();

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let plan = ReconcilePlanRequest {
                oracle_root: OraclePath::from_path(&oracle),
                destination_root: DestinationPath::from_path(&dest),
                plan_file: PlanFilePath::from_path(&plan_file),
                quarantine: QuarantineConfig::Disabled,
                write_policy: WritePolicy {
                    missing: MissingFileWriteMode::TempRename,
                    existing: ExistingFileWriteMode::TempRename,
                },
                preservation: PreservationPolicy::default(),
                exclude_prefixes: Vec::new(),
                fail_fast: false,
            }
            .execute(&scope)?;

            assert_eq!(plan.summary.metadata_only_count, 1);
            assert_eq!(plan.summary.differing_count, 0);

            let apply = ReconcileApplyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)?;
            assert_eq!(apply.applied_this_run, 1);
            assert_eq!(apply.metadata_only_applied, 1);
            assert_eq!(apply.bytes_written_this_run, 0);

            assert_eq!(
                fs::read(format!("{}:Zone.Identifier", dest_file.display()))?,
                b"[ZoneTransfer]\r\nZoneId=3\r\n"
            );
            assert!(!std::path::Path::new(&format!("{}:StaleStream", dest_file.display())).exists());

            let verify = ReconcileVerifyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
            }
            .execute(&scope)?;
            assert!(verify.all_verified);
            assert_eq!(verify.verified_identical, 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn reconcile_upgrade_v1_plan_to_v2_and_update_write_policy() {
    let dir = TempDir::new().unwrap();
    let oracle = dir.path().join("oracle");
    let dest = dir.path().join("dest");
    let quarantine = dir.path().join("quarantine");
    let plan_file = dir.path().join("legacy-v1.plan.json");
    let state_file = dir.path().join("legacy-v1.state.json");

    fs::create_dir_all(&oracle).unwrap();
    fs::create_dir_all(&dest).unwrap();

    fs::write(oracle.join("new.txt"), b"brand new file").unwrap();
    let mut oracle_big = vec![0xAA_u8; 2 * 1024 * 1024];
    let mut dest_big = vec![0xAA_u8; 2 * 1024 * 1024];
    for byte in &mut oracle_big[1024 * 1024..] {
        *byte = 0xBB;
    }
    for byte in &mut dest_big[1024 * 1024..] {
        *byte = 0xCC;
    }
    fs::write(oracle.join("existing.bin"), &oracle_big).unwrap();
    fs::write(dest.join("existing.bin"), &dest_big).unwrap();

    let plan_path = PlanFilePath::from_path(&plan_file);
    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            ReconcilePlanRequest {
                oracle_root: OraclePath::from_path(&oracle),
                destination_root: DestinationPath::from_path(&dest),
                plan_file: plan_path.clone(),
                quarantine: QuarantineConfig::Enabled {
                    root: QuarantinePath::from_path(&quarantine),
                    mode: QuarantineMode::Copy,
                },
                write_policy: WritePolicy {
                    missing: MissingFileWriteMode::TempRename,
                    existing: ExistingFileWriteMode::TempRename,
                },
                preservation: PreservationPolicy {
                    timestamps: false,
                    attributes: false,
                    streams: false,
                },
                exclude_prefixes: Vec::new(),
                fail_fast: false,
            }
            .execute(&scope)?;

            // Downgrade the freshly planned v2 file into a v1 persisted plan to exercise upgrade.
            let generated_v2 = ReconcilePlanV2::load(&plan_path)?;
            let v1 = ReconcilePlanV1 {
                version: RECONCILE_PLAN_V1,
                created_at: generated_v2.created_at,
                oracle_root: generated_v2.oracle_root,
                destination_root: generated_v2.destination_root,
                quarantine: generated_v2.quarantine,
                write_mode: WriteMode::TempRename,
                preservation: generated_v2.preservation,
                exclude_prefixes: generated_v2.exclude_prefixes,
                skipped_symlinks: generated_v2.skipped_symlinks,
                summary: generated_v2.summary,
                entries: generated_v2.entries,
            };
            v1.save_atomic(&plan_path)?;

            let apply_v1_err = ReconcileApplyRequest {
                plan_file: plan_path.clone(),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)
            .expect_err("v1 plan must fail closed during apply until upgraded");
            assert!(format!("{apply_v1_err:#}").contains("reconcile upgrade"));

            let upgrade_report = ReconcileUpgradeRequest {
                plan_file: plan_path.clone(),
                output_plan_file: plan_path.clone(),
                missing_write_mode: Some(MissingFileWriteMode::TempRename),
                existing_write_mode: Some(ExistingFileWriteMode::InPlacePatch),
                quarantine_mode: None,
            }
            .execute()?;
            assert_eq!(upgrade_report.previous_version, RECONCILE_PLAN_V1);
            assert_eq!(upgrade_report.new_version, RECONCILE_PLAN_V2);
            assert_eq!(
                upgrade_report.write_policy,
                WritePolicy {
                    missing: MissingFileWriteMode::TempRename,
                    existing: ExistingFileWriteMode::InPlacePatch,
                }
            );
            assert_eq!(upgrade_report.entry_count, 2);

            let apply = ReconcileApplyRequest {
                plan_file: plan_path.clone(),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)?;
            assert_eq!(apply.applied_this_run, 2);
            assert_eq!(apply.quarantined_this_run, 1);
            assert_eq!(apply.bytes_skipped_equal_in_place, 1024 * 1024);
            assert_eq!(apply.bytes_written_this_run, 14 + (1024 * 1024));

            let verify = ReconcileVerifyRequest {
                plan_file: plan_path,
            }
            .execute(&scope)?;
            assert!(verify.all_verified);
            assert_eq!(verify.verified_identical, 2);
            Ok(())
        })
        .unwrap();
}

#[test]
fn reconcile_apply_with_targets_applies_only_matching_paths() {
    let dir = TempDir::new().unwrap();
    let oracle = dir.path().join("oracle");
    let dest = dir.path().join("dest");
    let quarantine = dir.path().join("quarantine");
    let plan_file = dir.path().join("target.plan.json");
    let state_file = dir.path().join("target.state.json");

    fs::create_dir_all(oracle.join(".codex")).unwrap();
    fs::create_dir_all(dest.join(".codex")).unwrap();
    fs::write(oracle.join(".codex/config.toml"), b"oracle-config").unwrap();
    fs::write(dest.join(".codex/config.toml"), b"dest-default").unwrap();
    fs::write(oracle.join(".codex/other.toml"), b"oracle-other").unwrap();
    fs::write(dest.join(".codex/other.toml"), b"dest-other").unwrap();

    let plan_path = PlanFilePath::from_path(&plan_file);
    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            ReconcilePlanRequest {
                oracle_root: OraclePath::from_path(&oracle),
                destination_root: DestinationPath::from_path(&dest),
                plan_file: plan_path.clone(),
                quarantine: QuarantineConfig::Enabled {
                    root: QuarantinePath::from_path(&quarantine),
                    mode: QuarantineMode::Copy,
                },
                write_policy: WritePolicy::default(),
                preservation: PreservationPolicy {
                    timestamps: false,
                    attributes: false,
                    streams: false,
                },
                exclude_prefixes: Vec::new(),
                fail_fast: false,
            }
            .execute(&scope)?;

            // Unmatched target must fail closed before touching anything.
            let unmatched_err = ReconcileApplyRequest {
                plan_file: plan_path.clone(),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: vec![TargetPrefix::parse(".codex/does-not-exist.toml").unwrap()],
                allow_plan_errors: false,
            }
            .execute(&scope)
            .expect_err("unmatched target must fail closed");
            assert!(format!("{unmatched_err:#}").contains("did not match any entry"));

            let apply = ReconcileApplyRequest {
                plan_file: plan_path,
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: vec![TargetPrefix::parse(".codex\\config.toml").unwrap()],
                allow_plan_errors: false,
            }
            .execute(&scope)?;

            assert_eq!(apply.applied_this_run, 1);
            assert_eq!(apply.quarantined_this_run, 1);
            assert_eq!(apply.skipped_untargeted, 1);
            assert_eq!(fs::read(dest.join(".codex/config.toml"))?, b"oracle-config");
            assert_eq!(
                fs::read(quarantine.join(".codex/config.toml"))?,
                b"dest-default"
            );
            assert_eq!(fs::read(dest.join(".codex/other.toml"))?, b"dest-other");
            Ok(())
        })
        .unwrap();
}

#[cfg(windows)]
#[test]
fn reconcile_plan_records_locked_file_and_apply_requires_ack() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    let dir = TempDir::new().unwrap();
    let oracle = dir.path().join("oracle");
    let dest = dir.path().join("dest");
    let plan_file = dir.path().join("locked.plan.json");
    let state_file = dir.path().join("locked.state.json");

    fs::create_dir_all(&oracle).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::write(oracle.join("ok.txt"), b"hello-ok").unwrap();
    fs::write(oracle.join("locked.dat"), b"oracle-locked").unwrap();
    fs::write(dest.join("locked.dat"), b"dest-locked").unwrap();

    // Hold destination file with share_mode(0) so planning encounters OS sharing violation (error 32).
    let _exclusive_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(dest.join("locked.dat"))
        .unwrap();

    let plan_path = PlanFilePath::from_path(&plan_file);
    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let plan_report = ReconcilePlanRequest {
                oracle_root: OraclePath::from_path(&oracle),
                destination_root: DestinationPath::from_path(&dest),
                plan_file: plan_path.clone(),
                quarantine: QuarantineConfig::Disabled,
                write_policy: WritePolicy::default(),
                preservation: PreservationPolicy::default(),
                exclude_prefixes: Vec::new(),
                fail_fast: false,
            }
            .execute(&scope)?;

            assert_eq!(plan_report.summary.total_oracle_files, 2);
            assert_eq!(plan_report.summary.missing_count, 1);
            assert_eq!(plan_report.summary.plan_error_count, 1);
            assert_eq!(plan_report.plan_errors_preview.len(), 1);
            assert_eq!(
                plan_report.plan_errors_preview[0].relative_path.as_str(),
                "locked.dat"
            );

            // Apply MUST refuse unless --allow-plan-errors is explicitly set.
            let refused = ReconcileApplyRequest {
                plan_file: plan_path.clone(),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: false,
            }
            .execute(&scope)
            .expect_err("apply must refuse plans with plan_errors unless acknowledged");
            assert!(format!("{refused:#}").contains("--allow-plan-errors"));

            // With --allow-plan-errors, apply skips the locked entry and restores ok.txt cleanly.
            let applied = ReconcileApplyRequest {
                plan_file: plan_path,
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                missing_write_mode_override: None,
                existing_write_mode_override: None,
                targets: Vec::new(),
                allow_plan_errors: true,
            }
            .execute(&scope)?;
            assert_eq!(applied.applied_this_run, 1);
            assert_eq!(applied.skipped_plan_errors, 1);
            assert_eq!(fs::read(dest.join("ok.txt"))?, b"hello-ok");
            Ok(())
        })
        .unwrap();
}
