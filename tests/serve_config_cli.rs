use std::fs;
use std::process::Command;
use teamy_mover::mobile_serve::ConnectionStringReport;
use teamy_mover::mobile_serve::ServeConfigReport;
use teamy_mover::mobile_serve::ServeConfigResetReport;
use teamy_mover::mobile_serve::ServeShareListReport;
use tempfile::TempDir;

fn mover_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_teamy-mover"))
}

#[expect(
    clippy::too_many_lines,
    reason = "End-to-end CLI test walks the full show -> set -> share -> connection-string -> redacted show -> reset lifecycle"
)]
#[test]
fn config_show_set_share_and_reset_round_trip_without_leaking_token() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let config_file = tmp.path().join("serve-config.json");
    let inbox_dir = tmp.path().join("inbox");
    let token_file = tmp.path().join("mobile-serve-token.txt");
    let ledger_file = tmp.path().join("backup-ledger.ndjson");
    let share_one = tmp.path().join("ShareOne");
    let share_two = tmp.path().join("ShareTwo");
    fs::create_dir_all(&inbox_dir)?;
    fs::create_dir_all(&share_one)?;
    fs::create_dir_all(&share_two)?;
    fs::write(&ledger_file, b"")?;

    let config_arg = config_file.display().to_string();

    // 1. Initial `config show` reports config_exists = false with defaults.
    let show_initial = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "show",
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(
        show_initial.status.success(),
        "{}",
        String::from_utf8_lossy(&show_initial.stderr)
    );
    let initial_report: ServeConfigReport = facet_json::from_slice(&show_initial.stdout)?;
    assert!(!initial_report.config_exists);
    assert_eq!(initial_report.port, 7356);
    assert_eq!(initial_report.max_upload_mib, 2048);

    // 2. `config set` persists validated values and normalizes Tailscale origin.
    let set_out = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "set",
            "--config-file",
            &config_arg,
            "--inbox-dir",
            &inbox_dir.display().to_string(),
            "--token-file",
            &token_file.display().to_string(),
            "--ledger-file",
            &ledger_file.display().to_string(),
            "--port",
            "7405",
            "--max-upload-mib",
            "512",
            "--title",
            "Test Workstation",
            "--tailscale-origin",
            "https://Desk.Example.ts.net:8444/",
        ])
        .output()?;
    assert!(
        set_out.status.success(),
        "{}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_report: ServeConfigReport = facet_json::from_slice(&set_out.stdout)?;
    assert!(set_report.config_exists);
    assert_eq!(set_report.port, 7405);
    assert_eq!(set_report.max_upload_mib, 512);
    assert_eq!(set_report.title.as_deref(), Some("Test Workstation"));
    assert_eq!(
        set_report.tailscale_origin.as_deref(),
        Some("https://desk.example.ts.net:8444")
    );

    // 3. `config share add/list/remove/clear` deduplicates and persists.
    let add_one = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "share",
            "add",
            &share_one.display().to_string(),
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(
        add_one.status.success(),
        "{}",
        String::from_utf8_lossy(&add_one.stderr)
    );
    let add_one_report: ServeShareListReport = facet_json::from_slice(&add_one.stdout)?;
    assert_eq!(add_one_report.action, "add");
    assert!(add_one_report.changed);
    assert_eq!(add_one_report.read_dirs.len(), 1);

    let add_dup = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "share",
            "add",
            &share_one.display().to_string(),
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(add_dup.status.success());
    let add_dup_report: ServeShareListReport = facet_json::from_slice(&add_dup.stdout)?;
    assert!(!add_dup_report.changed);
    assert_eq!(add_dup_report.read_dirs.len(), 1);

    let add_two = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "share",
            "add",
            &share_two.display().to_string(),
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(add_two.status.success());
    let add_two_report: ServeShareListReport = facet_json::from_slice(&add_two.stdout)?;
    assert!(add_two_report.changed);
    assert_eq!(add_two_report.read_dirs.len(), 2);

    let list_out = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "share",
            "list",
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(list_out.status.success());
    let list_report: ServeShareListReport = facet_json::from_slice(&list_out.stdout)?;
    assert_eq!(list_report.read_dirs.len(), 2);

    let remove_one = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "share",
            "remove",
            &share_one.display().to_string(),
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(remove_one.status.success());
    let remove_report: ServeShareListReport = facet_json::from_slice(&remove_one.stdout)?;
    assert!(remove_report.changed);
    assert_eq!(remove_report.read_dirs.len(), 1);

    let clear_out = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "share",
            "clear",
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(clear_out.status.success());
    let clear_report: ServeShareListReport = facet_json::from_slice(&clear_out.stdout)?;
    assert!(clear_report.changed);
    assert_eq!(clear_report.read_dirs, Vec::<String>::new());

    // 4. Create token via `config connection-string`, then verify `config show` never prints token.
    let conn_out = mover_bin()
        .args([
            "--output-format",
            "text",
            "config",
            "connection-string",
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(
        conn_out.status.success(),
        "{}",
        String::from_utf8_lossy(&conn_out.stderr)
    );
    let raw_token = fs::read_to_string(&token_file)?;
    assert_eq!(raw_token.len(), 64);
    assert_eq!(
        String::from_utf8_lossy(&conn_out.stdout).trim(),
        format!("teamy-mover:v1 https://desk.example.ts.net:8444 {raw_token}")
    );

    for fmt in ["json", "text"] {
        let show_after = mover_bin()
            .args([
                "--output-format",
                fmt,
                "config",
                "show",
                "--config-file",
                &config_arg,
            ])
            .output()?;
        assert!(show_after.status.success());
        let stdout = String::from_utf8_lossy(&show_after.stdout);
        assert!(
            !stdout.contains(&raw_token),
            "config show ({fmt}) must never expose raw bearer token"
        );
    }

    // 5. `config reset` deletes ONLY serve-config.json and preserves inbox, token, and ledger.
    let reset_first = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "reset",
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(reset_first.status.success());
    let reset_report: ServeConfigResetReport = facet_json::from_slice(&reset_first.stdout)?;
    assert!(reset_report.removed);
    assert!(!config_file.exists());
    assert!(inbox_dir.is_dir());
    assert!(token_file.is_file());
    assert!(ledger_file.is_file());

    let reset_second = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "reset",
            "--config-file",
            &config_arg,
        ])
        .output()?;
    assert!(reset_second.status.success());
    let reset_second_report: ServeConfigResetReport = facet_json::from_slice(&reset_second.stdout)?;
    assert!(!reset_second_report.removed);
    Ok(())
}

#[test]
fn config_connection_string_supports_json_quiet_and_reports_missing_origin() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let config_file = tmp.path().join("serve-config.json");
    let token_file = tmp.path().join("mobile-serve-token.txt");
    let config_arg = config_file.display().to_string();
    let token_arg = token_file.display().to_string();

    // Explicit origin with JSON output
    let json_out = mover_bin()
        .args([
            "--output-format",
            "json",
            "config",
            "connection-string",
            "--config-file",
            &config_arg,
            "--token-file",
            &token_arg,
            "--tailscale-origin",
            "https://peer.example.ts.net:8444",
        ])
        .output()?;
    assert!(
        json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report: ConnectionStringReport = facet_json::from_slice(&json_out.stdout)?;
    let raw_token = fs::read_to_string(&token_file)?;
    assert_eq!(report.origin, "https://peer.example.ts.net:8444");
    assert_eq!(
        report.connection_string,
        format!("teamy-mover:v1 https://peer.example.ts.net:8444 {raw_token}")
    );
    assert!(!report.copied);

    // `--quiet` suppresses stdout
    let quiet_out = mover_bin()
        .args([
            "config",
            "connection-string",
            "--config-file",
            &config_arg,
            "--token-file",
            &token_arg,
            "--tailscale-origin",
            "https://peer.example.ts.net:8444",
            "--quiet",
        ])
        .output()?;
    assert!(quiet_out.status.success());
    assert_eq!(quiet_out.stdout, Vec::<u8>::new());

    // Missing origin on an unconfigured port produces an actionable error
    let missing_out = mover_bin()
        .args([
            "config",
            "connection-string",
            "--config-file",
            &config_arg,
            "--token-file",
            &token_arg,
            "--port",
            "59997",
        ])
        .output()?;
    assert!(!missing_out.status.success());
    assert_eq!(missing_out.stdout, Vec::<u8>::new());
    let stderr = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        stderr.contains("tailscale serve --bg --https=8444 http://127.0.0.1:59997"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        stderr.contains("--tailscale-origin"),
        "unexpected stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn config_rejects_invalid_and_conflicting_inputs() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let config_file = tmp.path().join("serve-config.json");
    let config_arg = config_file.display().to_string();

    for (args, expected) in [
        (
            vec![
                "config",
                "set",
                "--config-file",
                &config_arg,
                "--title",
                "Desk",
                "--clear-title",
            ],
            "cannot specify both --title and --clear-title",
        ),
        (
            vec![
                "config",
                "set",
                "--config-file",
                &config_arg,
                "--tailscale-origin",
                "https://peer.example.ts.net:8444",
                "--clear-tailscale-origin",
            ],
            "cannot specify both --tailscale-origin and --clear-tailscale-origin",
        ),
        (
            vec![
                "config",
                "set",
                "--config-file",
                &config_arg,
                "--tailscale-origin",
                "http://insecure.example.ts.net:8444",
            ],
            "invalid --tailscale-origin",
        ),
        (
            vec![
                "config",
                "share",
                "add",
                "definitely-does-not-exist-dir-99999",
                "--config-file",
                &config_arg,
            ],
            "share root does not exist",
        ),
    ] {
        let out = mover_bin().args(args).output()?;
        assert!(!out.status.success());
        assert_eq!(out.stdout, Vec::<u8>::new());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected),
            "expected `{expected}` in stderr, got:\n{stderr}"
        );
    }
    Ok(())
}
