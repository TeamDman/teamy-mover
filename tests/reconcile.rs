use std::fs;
use teamy_cancellation::CancellationToken;
use teamy_mover::reconcile::DestinationPath;
use teamy_mover::reconcile::ExcludePrefix;
use teamy_mover::reconcile::OraclePath;
use teamy_mover::reconcile::PlanFilePath;
use teamy_mover::reconcile::PreservationPolicy;
use teamy_mover::reconcile::QuarantineConfig;
use teamy_mover::reconcile::QuarantineMode;
use teamy_mover::reconcile::QuarantinePath;
use teamy_mover::reconcile::ReconcileApplyRequest;
use teamy_mover::reconcile::ReconcileFailure;
use teamy_mover::reconcile::ReconcilePlanRequest;
use teamy_mover::reconcile::ReconcileVerifyRequest;
use teamy_mover::reconcile::StateFilePath;
use teamy_mover::reconcile::WriteMode;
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
                write_mode: WriteMode::TempRename,
                preservation: PreservationPolicy {
                    timestamps: false,
                    attributes: false,
                    streams: false,
                },
                exclude_prefixes: vec![ExcludePrefix::parse(".gemini/protected").unwrap()],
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
                write_mode_override: None,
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
                write_mode_override: None,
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
                write_mode: WriteMode::InPlacePatch,
                preservation: PreservationPolicy::default(),
                exclude_prefixes: Vec::new(),
            }
            .execute(&scope)?;

            let apply = ReconcileApplyRequest {
                plan_file: PlanFilePath::from_path(&plan_file),
                state_file: StateFilePath::from_path(&state_file),
                only_missing: false,
                fail_fast: true,
                quarantine_mode_override: None,
                write_mode_override: None,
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
                write_mode: WriteMode::TempRename,
                preservation: PreservationPolicy::default(),
                exclude_prefixes: Vec::new(),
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
                write_mode_override: None,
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
