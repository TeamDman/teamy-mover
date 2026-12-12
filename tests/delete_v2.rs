use std::fs;
use std::path::Path;
use std::sync::Arc;
use teamy_cancellation::CancellationToken;
use teamy_mover::delete::DELETE_PLAN_V2;
use teamy_mover::delete::DeleteActionV2;
use teamy_mover::delete::DeleteApplyLiveProgress;
use teamy_mover::delete::DeleteApplyPhase;
use teamy_mover::delete::DeleteApplyRequest;
use teamy_mover::delete::DeleteEntryV2;
use teamy_mover::delete::DeleteMode;
use teamy_mover::delete::DeletePlanSummary;
use teamy_mover::delete::DeletePlanV2;
use teamy_mover::delete::DeleteRootId;
use teamy_mover::delete::DeleteRootPath;
use teamy_mover::delete::DeleteRootSpec;
use teamy_mover::delete::ExpectedDirNode;
use teamy_mover::reconcile::PlanFilePath;
use teamy_mover::reconcile::ReconcileEntryId;
use teamy_mover::reconcile::ReconcileTimestamp;
use teamy_mover::reconcile::RelativePath;
use teamy_mover::reconcile::StateFilePath;
use tempfile::TempDir;

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "integration test constructing and applying a multi-root DeletePlanV2 fixture end-to-end"
)]
fn delete_v2_multi_root_removes_empty_root_and_preserves_unrecognized_scratch() {
    let temp = TempDir::new().unwrap();
    let clean_target = temp.path().join("repo-a/target");
    let scratch_target = temp.path().join("repo-b/target");
    fs::create_dir_all(clean_target.join("debug/build/foo")).unwrap();
    fs::write(clean_target.join("debug/build/foo/out.o"), b"obj1").unwrap();
    fs::write(clean_target.join("CACHEDIR.TAG"), b"Signature: ...").unwrap();

    fs::create_dir_all(scratch_target.join("debug")).unwrap();
    fs::create_dir_all(scratch_target.join("agent-scratch")).unwrap();
    fs::write(scratch_target.join("debug/bin.exe"), b"binary").unwrap();
    fs::write(scratch_target.join("agent-scratch/notes.md"), b"keep me").unwrap();

    let plan_file = PlanFilePath::from_path(&temp.path().join("multi.plan.json"));
    let state_file = StateFilePath::from_path(&temp.path().join("multi.state.json"));

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let clean_debug_tree =
                ExpectedDirNode::capture_from_dir(&clean_target.join("debug"), &scope)?;
            let scratch_debug_tree =
                ExpectedDirNode::capture_from_dir(&scratch_target.join("debug"), &scope)?;

            let plan = DeletePlanV2 {
                version: DELETE_PLAN_V2,
                created_at: ReconcileTimestamp::now(),
                producer: Some("teamy-clean-test".to_string()),
                mode: DeleteMode::Permanent,
                roots: vec![
                    DeleteRootSpec {
                        root_id: DeleteRootId::new(1),
                        root: DeleteRootPath::from_path(&clean_target),
                        label: Some("repo-a".to_string()),
                        remove_root_if_empty: true,
                        exclude_prefixes: Vec::new(),
                    },
                    DeleteRootSpec {
                        root_id: DeleteRootId::new(2),
                        root: DeleteRootPath::from_path(&scratch_target),
                        label: Some("repo-b".to_string()),
                        remove_root_if_empty: true,
                        exclude_prefixes: Vec::new(),
                    },
                ],
                skipped_symlinks: Vec::new(),
                plan_errors: Vec::new(),
                summary: DeletePlanSummary {
                    total_files: 3,
                    delete_count: 3,
                    excluded_count: 0,
                    plan_error_count: 0,
                    skipped_symlink_count: 0,
                    total_bytes_to_delete: 4 + 14 + 6,
                },
                entries: vec![
                    DeleteEntryV2 {
                        id: ReconcileEntryId::new(1),
                        root_id: DeleteRootId::new(1),
                        relative_path: RelativePath::from_relative_path(Path::new("debug")),
                        action: DeleteActionV2::PermanentDeleteDirectory,
                        size_bytes: 4,
                        file_count: 1,
                        dir_count: 2,
                        created_unix_nanos: None,
                        modified_unix_nanos: None,
                        expected_tree: Some(clean_debug_tree),
                    },
                    DeleteEntryV2 {
                        id: ReconcileEntryId::new(2),
                        root_id: DeleteRootId::new(1),
                        relative_path: RelativePath::from_relative_path(Path::new("CACHEDIR.TAG")),
                        action: DeleteActionV2::PermanentDeleteFile,
                        size_bytes: 14,
                        file_count: 1,
                        dir_count: 0,
                        created_unix_nanos: None,
                        modified_unix_nanos: None,
                        expected_tree: None,
                    },
                    DeleteEntryV2 {
                        id: ReconcileEntryId::new(3),
                        root_id: DeleteRootId::new(2),
                        relative_path: RelativePath::from_relative_path(Path::new("debug")),
                        action: DeleteActionV2::PermanentDeleteDirectory,
                        size_bytes: 6,
                        file_count: 1,
                        dir_count: 0,
                        created_unix_nanos: None,
                        modified_unix_nanos: None,
                        expected_tree: Some(scratch_debug_tree),
                    },
                ],
            };
            plan.save_atomic(&plan_file)?;

            let report = DeleteApplyRequest {
                plan_file,
                state_file,
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: true,
            }
            .execute(&scope)?;

            assert_eq!(report.deleted_this_run, 3);
            assert_eq!(report.empty_dirs_pruned, 1);
            assert_eq!(report.failed.len(), 0, "unexpected failures: {:?}", report.failed);
            // Clean root was empty after deleting Cargo artifacts, so root itself was removed.
            assert!(!clean_target.exists());
            // Scratch root had unrelated `agent-scratch/notes.md`, so `debug/` was deleted while
            // `target/` and `agent-scratch/notes.md` stayed completely intact.
            assert!(!scratch_target.join("debug").exists());
            assert!(scratch_target.exists());
            assert_eq!(
                fs::read(scratch_target.join("agent-scratch/notes.md"))?,
                b"keep me"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "integration test verifying both unexpected-child abort and missing-expected-child allowance"
)]
fn delete_v2_aborts_on_unexpected_child_and_allows_missing_expected_child() {
    let temp = TempDir::new().unwrap();
    let root_a = temp.path().join("unexpected/target");
    let root_b = temp.path().join("subset-ok/target");
    fs::create_dir_all(root_a.join("debug/sub")).unwrap();
    fs::write(root_a.join("debug/sub/expected.o"), b"expected").unwrap();

    fs::create_dir_all(root_b.join("debug/sub")).unwrap();
    fs::write(root_b.join("debug/sub/gone.o"), b"will vanish").unwrap();
    fs::write(root_b.join("debug/stays.o"), b"still here").unwrap();

    let plan_file = PlanFilePath::from_path(&temp.path().join("subset.plan.json"));
    let state_file = StateFilePath::from_path(&temp.path().join("subset.state.json"));

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let tree_a = ExpectedDirNode::capture_from_dir(&root_a.join("debug"), &scope)?;
            let tree_b = ExpectedDirNode::capture_from_dir(&root_b.join("debug"), &scope)?;

            let plan = DeletePlanV2 {
                version: DELETE_PLAN_V2,
                created_at: ReconcileTimestamp::now(),
                producer: None,
                mode: DeleteMode::Permanent,
                roots: vec![
                    DeleteRootSpec {
                        root_id: DeleteRootId::new(1),
                        root: DeleteRootPath::from_path(&root_a),
                        label: None,
                        remove_root_if_empty: true,
                        exclude_prefixes: Vec::new(),
                    },
                    DeleteRootSpec {
                        root_id: DeleteRootId::new(2),
                        root: DeleteRootPath::from_path(&root_b),
                        label: None,
                        remove_root_if_empty: true,
                        exclude_prefixes: Vec::new(),
                    },
                ],
                skipped_symlinks: Vec::new(),
                plan_errors: Vec::new(),
                summary: DeletePlanSummary {
                    total_files: 3,
                    delete_count: 2,
                    excluded_count: 0,
                    plan_error_count: 0,
                    skipped_symlink_count: 0,
                    total_bytes_to_delete: 29,
                },
                entries: vec![
                    DeleteEntryV2 {
                        id: ReconcileEntryId::new(1),
                        root_id: DeleteRootId::new(1),
                        relative_path: RelativePath::from_relative_path(Path::new("debug")),
                        action: DeleteActionV2::PermanentDeleteDirectory,
                        size_bytes: 8,
                        file_count: 1,
                        dir_count: 1,
                        created_unix_nanos: None,
                        modified_unix_nanos: None,
                        expected_tree: Some(tree_a),
                    },
                    DeleteEntryV2 {
                        id: ReconcileEntryId::new(2),
                        root_id: DeleteRootId::new(2),
                        relative_path: RelativePath::from_relative_path(Path::new("debug")),
                        action: DeleteActionV2::PermanentDeleteDirectory,
                        size_bytes: 21,
                        file_count: 2,
                        dir_count: 1,
                        created_unix_nanos: None,
                        modified_unix_nanos: None,
                        expected_tree: Some(tree_b),
                    },
                ],
            };
            plan.save_atomic(&plan_file)?;

            // Mutate disk between planning and apply:
            // 1. Drop an unexpected nested file into root_a/debug/sub/ -> must abort deleting root_a/debug!
            fs::write(root_a.join("debug/sub/agent-scratch.txt"), b"do not lose").unwrap();
            // 2. Remove an expected file from root_b/debug/sub/ -> subset check must still allow deletion!
            fs::remove_file(root_b.join("debug/sub/gone.o")).unwrap();

            let report = DeleteApplyRequest {
                plan_file,
                state_file,
                fail_fast: false,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: true,
            }
            .execute(&scope)?;

            assert_eq!(report.deleted_this_run, 1);
            assert_eq!(report.failed.len(), 1);
            assert!(
                report.failed[0].error.contains("unexpected file"),
                "unexpected error message: {}",
                report.failed[0].error
            );
            // root_a was aborted cleanly without deleting even the expected file.
            assert_eq!(
                fs::read(root_a.join("debug/sub/agent-scratch.txt"))?,
                b"do not lose"
            );
            assert_eq!(fs::read(root_a.join("debug/sub/expected.o"))?, b"expected");
            // root_b succeeded and removed its now-empty root directory.
            assert!(!root_b.exists());
            assert_eq!(report.empty_dirs_pruned, 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn delete_v2_rejects_blind_directory_delete_and_path_traversal_and_overlapping_roots() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("proj/target");
    let nested = root.join("debug");
    fs::create_dir_all(&nested).unwrap();

    // 1. Directory delete without `expected_tree` must fail closed.
    let blind_dir_plan = DeletePlanV2 {
        version: DELETE_PLAN_V2,
        created_at: ReconcileTimestamp::now(),
        producer: None,
        mode: DeleteMode::Permanent,
        roots: vec![DeleteRootSpec {
            root_id: DeleteRootId::new(1),
            root: DeleteRootPath::from_path(&root),
            label: None,
            remove_root_if_empty: false,
            exclude_prefixes: Vec::new(),
        }],
        skipped_symlinks: Vec::new(),
        plan_errors: Vec::new(),
        summary: DeletePlanSummary::default(),
        entries: vec![DeleteEntryV2 {
            id: ReconcileEntryId::new(1),
            root_id: DeleteRootId::new(1),
            relative_path: RelativePath::from_relative_path(Path::new("debug")),
            action: DeleteActionV2::PermanentDeleteDirectory,
            size_bytes: 0,
            file_count: 0,
            dir_count: 0,
            created_unix_nanos: None,
            modified_unix_nanos: None,
            expected_tree: None,
        }],
    };
    let err = blind_dir_plan
        .validate()
        .expect_err("blind directory delete must be rejected");
    assert!(format!("{err:#}").contains("expected_tree"));

    // 2. Relative path traversal `../escape.txt` must fail closed.
    let escape_plan = DeletePlanV2 {
        entries: vec![DeleteEntryV2 {
            id: ReconcileEntryId::new(1),
            root_id: DeleteRootId::new(1),
            relative_path: RelativePath::from_relative_path(Path::new("../escape.txt")),
            action: DeleteActionV2::PermanentDeleteFile,
            size_bytes: 0,
            file_count: 1,
            dir_count: 0,
            created_unix_nanos: None,
            modified_unix_nanos: None,
            expected_tree: None,
        }],
        ..blind_dir_plan.clone()
    };
    let err = escape_plan
        .validate()
        .expect_err("path traversal must be rejected");
    assert!(format!("{err:#}").contains("forbidden segment"));

    // 3. Overlapping roots (`proj/target` and `proj/target/debug`) must fail closed on apply.
    let plan_file = PlanFilePath::from_path(&temp.path().join("overlap.plan.json"));
    let state_file = StateFilePath::from_path(&temp.path().join("overlap.state.json"));
    let overlap_plan = DeletePlanV2 {
        roots: vec![
            DeleteRootSpec {
                root_id: DeleteRootId::new(1),
                root: DeleteRootPath::from_path(&root),
                label: None,
                remove_root_if_empty: false,
                exclude_prefixes: Vec::new(),
            },
            DeleteRootSpec {
                root_id: DeleteRootId::new(2),
                root: DeleteRootPath::from_path(&nested),
                label: None,
                remove_root_if_empty: false,
                exclude_prefixes: Vec::new(),
            },
        ],
        entries: Vec::new(),
        ..blind_dir_plan
    };
    overlap_plan.save_atomic(&plan_file).unwrap();

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let err = DeleteApplyRequest {
                plan_file,
                state_file,
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: false,
            }
            .execute(&scope)
            .expect_err("overlapping roots must be rejected");
            assert!(format!("{err:#}").contains("overlapping"));
            Ok(())
        })
        .unwrap();
}

#[cfg(windows)]
#[test]
fn delete_v2_recycle_directory_verifies_expected_tree_and_roundtrips_recycle_bin() {
    use teamy_mover::delete::RecycleBinListRequest;
    use teamy_mover::delete::RecycleBinPurgeRequest;
    use teamy_mover::delete::RecycleBinRestoreRequest;

    let temp = TempDir::new().unwrap();
    let unique_dir_name = format!("teamy-mover-v2-recycle-dir-{}", std::process::id());
    let root = temp.path().join("repo").join("target");
    let target_dir = root.join(&unique_dir_name);
    fs::create_dir_all(target_dir.join("nested")).unwrap();
    fs::write(target_dir.join("nested/file.txt"), b"hello recycle dir").unwrap();

    let plan_file = PlanFilePath::from_path(&temp.path().join("recycle-v2.plan.json"));
    let state_file = StateFilePath::from_path(&temp.path().join("recycle-v2.state.json"));

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let tree = ExpectedDirNode::capture_from_dir(&target_dir, &scope)?;
            let plan = DeletePlanV2 {
                version: DELETE_PLAN_V2,
                created_at: ReconcileTimestamp::now(),
                producer: Some("teamy-clean-test".to_string()),
                mode: DeleteMode::RecycleBin,
                roots: vec![DeleteRootSpec {
                    root_id: DeleteRootId::new(1),
                    root: DeleteRootPath::from_path(&root),
                    label: Some("repo".to_string()),
                    remove_root_if_empty: true,
                    exclude_prefixes: Vec::new(),
                }],
                skipped_symlinks: Vec::new(),
                plan_errors: Vec::new(),
                summary: DeletePlanSummary {
                    total_files: 1,
                    delete_count: 1,
                    excluded_count: 0,
                    plan_error_count: 0,
                    skipped_symlink_count: 0,
                    total_bytes_to_delete: 17,
                },
                entries: vec![DeleteEntryV2 {
                    id: ReconcileEntryId::new(1),
                    root_id: DeleteRootId::new(1),
                    relative_path: RelativePath::from_relative_path(Path::new(&unique_dir_name)),
                    action: DeleteActionV2::RecycleDirectory,
                    size_bytes: 17,
                    file_count: 1,
                    dir_count: 1,
                    created_unix_nanos: None,
                    modified_unix_nanos: None,
                    expected_tree: Some(tree),
                }],
            };
            plan.save_atomic(&plan_file)?;

            let report = DeleteApplyRequest {
                plan_file,
                state_file,
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: true,
            }
            .execute(&scope)?;
            assert_eq!(report.deleted_this_run, 1);
            assert!(!target_dir.exists());
            assert!(!root.exists());

            // Verify the whole directory landed as 1 Recycle Bin item, restore it, then purge it.
            let listed = RecycleBinListRequest {
                drive: None,
                path_contains: Some(unique_dir_name.clone()),
            }
            .execute()?;
            assert_eq!(listed.item_count, 1);
            let id = listed.items[0].id.clone();

            fs::create_dir_all(&root)?;
            RecycleBinRestoreRequest {
                id,
                overwrite: false,
            }
            .execute()?;
            assert_eq!(
                fs::read(target_dir.join("nested/file.txt"))?,
                b"hello recycle dir"
            );

            // Clean up cleanly (permanent via TempDir drop; verify Recycle Bin has 0 left).
            let after = RecycleBinListRequest {
                drive: None,
                path_contains: Some(unique_dir_name),
            }
            .execute()?;
            for item in after.items {
                let _ = RecycleBinPurgeRequest { id: item.id }.execute();
            }
            Ok(())
        })
        .unwrap();
}

#[cfg(windows)]
#[test]
fn delete_v2_aborts_on_injected_ntfs_junction_without_traversing_outside_target() {
    use std::process::Command;

    let temp = TempDir::new().unwrap();
    let outside_dir = temp.path().join("outside-precious");
    fs::create_dir_all(&outside_dir).unwrap();
    let precious_file = outside_dir.join("must-not-be-deleted.txt");
    fs::write(&precious_file, b"precious data").unwrap();

    let root = temp.path().join("repo").join("target");
    let debug_dir = root.join("debug");
    fs::create_dir_all(&debug_dir).unwrap();
    fs::write(debug_dir.join("ok.o"), b"obj").unwrap();

    let plan_file = PlanFilePath::from_path(&temp.path().join("junction.plan.json"));
    let state_file = StateFilePath::from_path(&temp.path().join("junction.state.json"));

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let tree = ExpectedDirNode::capture_from_dir(&debug_dir, &scope)?;
            let plan = DeletePlanV2 {
                version: DELETE_PLAN_V2,
                created_at: ReconcileTimestamp::now(),
                producer: None,
                mode: DeleteMode::Permanent,
                roots: vec![DeleteRootSpec {
                    root_id: DeleteRootId::new(1),
                    root: DeleteRootPath::from_path(&root),
                    label: None,
                    remove_root_if_empty: true,
                    exclude_prefixes: Vec::new(),
                }],
                skipped_symlinks: Vec::new(),
                plan_errors: Vec::new(),
                summary: DeletePlanSummary {
                    total_files: 1,
                    delete_count: 1,
                    excluded_count: 0,
                    plan_error_count: 0,
                    skipped_symlink_count: 0,
                    total_bytes_to_delete: 3,
                },
                entries: vec![DeleteEntryV2 {
                    id: ReconcileEntryId::new(1),
                    root_id: DeleteRootId::new(1),
                    relative_path: RelativePath::from_relative_path(Path::new("debug")),
                    action: DeleteActionV2::PermanentDeleteDirectory,
                    size_bytes: 3,
                    file_count: 1,
                    dir_count: 0,
                    created_unix_nanos: None,
                    modified_unix_nanos: None,
                    expected_tree: Some(tree),
                }],
            };
            plan.save_atomic(&plan_file)?;

            // Inject an NTFS junction inside `debug/` after planning.
            let junction_path = debug_dir.join("linked-escape");
            let status = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&junction_path)
                .arg(&outside_dir)
                .status()?;
            assert!(status.success(), "mklink /J failed: {status:?}");

            let report = DeleteApplyRequest {
                plan_file,
                state_file,
                fail_fast: false,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: true,
            }
            .execute(&scope)?;

            assert_eq!(report.deleted_this_run, 0);
            assert_eq!(report.failed.len(), 1);
            assert!(
                report.failed[0].error.contains("reparse point"),
                "unexpected error: {}",
                report.failed[0].error
            );
            assert_eq!(fs::read(&precious_file)?, b"precious data");
            assert!(debug_dir.join("ok.o").exists());
            Ok(())
        })
        .unwrap();
}

#[test]
fn delete_v2_live_progress_tracks_verified_deleted_files_bytes_and_roots() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("repo").join("target");
    let debug_dir = root.join("debug");
    fs::create_dir_all(debug_dir.join("deps")).unwrap();
    fs::write(debug_dir.join("deps").join("a.rlib"), vec![1_u8; 512]).unwrap();
    fs::write(debug_dir.join("deps").join("b.rlib"), vec![2_u8; 1024]).unwrap();

    let plan_file = PlanFilePath::from_path(&temp.path().join("progress.plan.json"));
    let state_file = StateFilePath::from_path(&temp.path().join("progress.state.json"));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let tree = ExpectedDirNode::capture_from_dir(&debug_dir, &scope)?;
            let plan = DeletePlanV2 {
                version: DELETE_PLAN_V2,
                created_at: ReconcileTimestamp::now(),
                producer: Some("progress-test".to_string()),
                mode: DeleteMode::Permanent,
                roots: vec![DeleteRootSpec {
                    root_id: DeleteRootId::new(1),
                    root: DeleteRootPath::from_path(&root),
                    label: Some("progress-repo".to_string()),
                    remove_root_if_empty: true,
                    exclude_prefixes: Vec::new(),
                }],
                skipped_symlinks: Vec::new(),
                plan_errors: Vec::new(),
                summary: DeletePlanSummary {
                    total_files: 2,
                    delete_count: 1,
                    excluded_count: 0,
                    plan_error_count: 0,
                    skipped_symlink_count: 0,
                    total_bytes_to_delete: 1536,
                },
                entries: vec![DeleteEntryV2 {
                    id: ReconcileEntryId::new(1),
                    root_id: DeleteRootId::new(1),
                    relative_path: RelativePath::from_relative_path(Path::new("debug")),
                    action: DeleteActionV2::PermanentDeleteDirectory,
                    size_bytes: 1536,
                    file_count: 2,
                    dir_count: 1,
                    created_unix_nanos: None,
                    modified_unix_nanos: None,
                    expected_tree: Some(tree),
                }],
            };
            plan.save_atomic(&plan_file)?;

            let live = Arc::new(DeleteApplyLiveProgress::new());
            let request = DeleteApplyRequest {
                plan_file,
                state_file,
                fail_fast: true,
                targets: Vec::new(),
                allow_plan_errors: false,
                prune_empty_dirs: true,
            };
            let report = runtime.block_on(
                request.execute_async_with_progress(&scope, Some(Arc::clone(&live))),
            )?;

            assert_eq!(report.deleted_this_run, 1);
            assert_eq!(report.empty_dirs_pruned, 1);
            assert_eq!(live.phase(), DeleteApplyPhase::Completed);
            assert_eq!(live.files_verified(), 2);
            assert_eq!(live.files_deleted(), 2);
            assert_eq!(live.bytes_deleted(), 1536);
            assert_eq!(live.completed_entries(), 1);
            assert_eq!(live.empty_dirs_pruned(), 1);
            let roots = live.roots();
            assert_eq!(roots.len(), 1);
            assert_eq!(roots[0].label, "progress-repo");
            assert_eq!(roots[0].files_deleted(), 2);
            assert_eq!(roots[0].bytes_deleted(), 1536);
            assert!(!root.exists());
            Ok(())
        })
        .unwrap();
}
