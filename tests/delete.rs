use std::fs;
use teamy_cancellation::CancellationToken;
use teamy_mover::delete::DeleteApplyRequest;
use teamy_mover::delete::DeleteMode;
use teamy_mover::delete::DeletePlanRequest;
use teamy_mover::delete::DeleteRootPath;
use teamy_mover::reconcile::ExcludePrefix;
use teamy_mover::reconcile::PlanFilePath;
use teamy_mover::reconcile::StateFilePath;
use teamy_mover::reconcile::TargetPrefix;
use tempfile::TempDir;

#[test]
fn delete_plan_refuses_protected_roots() {
    let dir = TempDir::new().unwrap();
    let plan_file = dir.path().join("protected.plan.json");

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            if let Ok(profile) = std::env::var("USERPROFILE") {
                let err = DeletePlanRequest {
                    root: DeleteRootPath::new(profile),
                    plan_file: PlanFilePath::from_path(&plan_file),
                    mode: DeleteMode::RecycleBin,
                    exclude_prefixes: Vec::new(),
                    fail_fast: true,
                }
                .execute(&scope)
                .expect_err("USERPROFILE must be rejected as a protected root");
                assert!(format!("{err:#}").contains("protected root"));
            }

            #[cfg(windows)]
            {
                let err = DeletePlanRequest {
                    root: DeleteRootPath::new(r"C:\"),
                    plan_file: PlanFilePath::from_path(&plan_file),
                    mode: DeleteMode::Permanent,
                    exclude_prefixes: Vec::new(),
                    fail_fast: true,
                }
                .execute(&scope)
                .expect_err("drive root C:\\ must be rejected");
                assert!(
                    format!("{err:#}").contains("root"),
                    "unexpected error: {err:#}"
                );
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn delete_permanent_plan_target_resume_and_prune_empty_dirs() {
    let dir = TempDir::new().unwrap();
    let target_root = dir.path().join("to_delete");
    let plan_file = dir.path().join("delete.plan.json");
    let state_file = dir.path().join("delete.state.json");

    fs::create_dir_all(target_root.join("sub/nested")).unwrap();
    fs::create_dir_all(target_root.join("keep")).unwrap();
    fs::write(target_root.join("sub/nested/a.txt"), b"alpha").unwrap();
    fs::write(target_root.join("sub/b.txt"), b"bravo-bytes").unwrap();
    fs::write(target_root.join("keep/safe.txt"), b"must-stay").unwrap();

    let plan_path = PlanFilePath::from_path(&plan_file);
    let state_path = StateFilePath::from_path(&state_file);

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let plan = DeletePlanRequest {
                root: DeleteRootPath::from_path(&target_root),
                plan_file: plan_path.clone(),
                mode: DeleteMode::Permanent,
                exclude_prefixes: vec![ExcludePrefix::parse("keep").unwrap()],
                fail_fast: true,
            }
            .execute(&scope)?;

            assert_eq!(plan.summary.total_files, 3);
            assert_eq!(plan.summary.delete_count, 2);
            assert_eq!(plan.summary.excluded_count, 1);
            assert_eq!(plan.summary.total_bytes_to_delete, 5 + 11);

            // First pass: delete only `sub/nested/a.txt` using `--target`.
            let first = DeleteApplyRequest {
                plan_file: plan_path.clone(),
                state_file: state_path.clone(),
                fail_fast: true,
                targets: vec![TargetPrefix::parse("sub/nested/a.txt").unwrap()],
                allow_plan_errors: false,
                prune_empty_dirs: true,
            }
            .execute(&scope)?;
            assert_eq!(first.deleted_this_run, 1);
            assert_eq!(first.skipped_untargeted, 2);
            assert!(!target_root.join("sub/nested/a.txt").exists());
            assert!(target_root.join("sub/b.txt").exists());
            assert!(target_root.join("keep/safe.txt").exists());

            // Second pass: resume and delete the remaining planned file.
            let second = DeleteApplyRequest {
                plan_file: plan_path,
                state_file: state_path,
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: true,
            }
            .execute(&scope)?;
            assert_eq!(second.resumed_already_completed, 1);
            assert_eq!(second.deleted_this_run, 1);
            assert_eq!(second.skipped_excluded, 1);
            assert!(!target_root.join("sub/b.txt").exists());
            assert_eq!(fs::read(target_root.join("keep/safe.txt"))?, b"must-stay");
            Ok(())
        })
        .unwrap();
}

#[cfg(windows)]
#[test]
fn delete_recycle_bin_plan_apply_verify_restore_and_purge_end_to_end() {
    use teamy_mover::delete::RecycleBinListRequest;
    use teamy_mover::delete::RecycleBinPurgeRequest;
    use teamy_mover::delete::RecycleBinRestoreRequest;

    let dir = TempDir::new().unwrap();
    let target_root = dir.path().join("recycle_me");
    let plan_file = dir.path().join("recycle.plan.json");
    let state_file_1 = dir.path().join("recycle-1.state.json");
    let state_file_2 = dir.path().join("recycle-2.state.json");

    let unique_name = format!(
        "teamy-mover-recycle-test-{}.txt",
        std::process::id()
    );
    fs::create_dir_all(&target_root).unwrap();
    let file_path = target_root.join(&unique_name);
    let payload = b"recycle bin roundtrip verification payload";
    fs::write(&file_path, payload).unwrap();

    let plan_path = PlanFilePath::from_path(&plan_file);
    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let plan = DeletePlanRequest {
                root: DeleteRootPath::from_path(&target_root),
                plan_file: plan_path.clone(),
                mode: DeleteMode::RecycleBin,
                exclude_prefixes: Vec::new(),
                fail_fast: true,
            }
            .execute(&scope)?;
            assert_eq!(plan.summary.delete_count, 1);

            // 1. Move file into the Windows Recycle Bin via `delete apply`.
            let apply_1 = DeleteApplyRequest {
                plan_file: plan_path.clone(),
                state_file: StateFilePath::from_path(&state_file_1),
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: false,
            }
            .execute(&scope)?;
            assert_eq!(apply_1.deleted_this_run, 1);
            assert!(!file_path.exists());

            // 2. Verify the item actually landed in the Windows Recycle Bin.
            let listed = RecycleBinListRequest {
                drive: None,
                path_contains: Some(unique_name.clone()),
            }
            .execute()?;
            assert_eq!(
                listed.item_count, 1,
                "expected recycled test file to appear in Windows Recycle Bin"
            );
            let entry = &listed.items[0];
            assert_eq!(entry.original_size, payload.len() as u64);

            // 3. Restore the item from the Recycle Bin and verify bytes match.
            let restored = RecycleBinRestoreRequest {
                id: entry.id.clone(),
                overwrite: false,
            }
            .execute()?;
            assert_eq!(restored.original_size, payload.len() as u64);
            assert_eq!(fs::read(&file_path)?, payload);

            let listed_after_restore = RecycleBinListRequest {
                drive: None,
                path_contains: Some(unique_name.clone()),
            }
            .execute()?;
            assert_eq!(listed_after_restore.item_count, 0);

            // 4. Recycle it a second time, then permanently purge ONLY this test item from the Recycle Bin.
            let apply_2 = DeleteApplyRequest {
                plan_file: plan_path,
                state_file: StateFilePath::from_path(&state_file_2),
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: false,
            }
            .execute(&scope)?;
            assert_eq!(apply_2.deleted_this_run, 1);
            assert!(!file_path.exists());

            let listed_again = RecycleBinListRequest {
                drive: None,
                path_contains: Some(unique_name.clone()),
            }
            .execute()?;
            assert_eq!(listed_again.item_count, 1);

            let purged = RecycleBinPurgeRequest {
                id: listed_again.items[0].id.clone(),
            }
            .execute()?;
            assert_eq!(purged.freed_bytes, payload.len() as u64);

            let listed_after_purge = RecycleBinListRequest {
                drive: None,
                path_contains: Some(unique_name),
            }
            .execute()?;
            assert_eq!(listed_after_purge.item_count, 0);
            Ok(())
        })
        .unwrap();
}
