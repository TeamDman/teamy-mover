use bytes::Bytes;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use http_body_util::BodyExt;
use http_body_util::Full;
use hyper::Method;
use hyper::Request;
use hyper::StatusCode;
use hyper::client::conn::http1;
use hyper::header::AUTHORIZATION;
use hyper::header::CONTENT_LENGTH;
use hyper_util::rt::TokioIo;
use sha2::Digest;
use sha2::Sha256;
use std::io::Write;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::UNIX_EPOCH;
use teamy_cancellation::CancellationToken;
use teamy_mover::backup::BackupIndexDirReport;
use teamy_mover::backup::BackupLedgerStore;
use teamy_mover::backup::BackupTombstoneRecord;
use teamy_mover::backup::FileHashBundle;
use teamy_mover::backup::TombstoneScope;
use teamy_mover::clipboard::MAX_SHARED_CLIPBOARD_TEXT_BYTES;
use teamy_mover::clipboard::SharedClipboardEntry;
use teamy_mover::clipboard::SharedClipboardStore;
use teamy_mover::mobile_serve::ApkVersionInfo;
use teamy_mover::mobile_serve::LiveMobileServerConfig;
use teamy_mover::mobile_serve::MobileBackupCheckItem;
use teamy_mover::mobile_serve::MobileBackupCheckRequest;
use teamy_mover::mobile_serve::MobileBackupCheckResponse;
use teamy_mover::mobile_serve::MobileClipboardListResponse;
use teamy_mover::mobile_serve::MobileCreateTombstoneRequest;
use teamy_mover::mobile_serve::MobileDeleteClipboardRequest;
use teamy_mover::mobile_serve::MobileDeleteClipboardResponse;
use teamy_mover::mobile_serve::MobileInfoResponse;
use teamy_mover::mobile_serve::MobileListResponse;
use teamy_mover::mobile_serve::MobileReviveRequest;
use teamy_mover::mobile_serve::MobileServerConfig;
use teamy_mover::mobile_serve::MobileShareClipboardRequest;
use teamy_mover::mobile_serve::MobileShareRoot;
use teamy_mover::mobile_serve::MobileTombstoneListResponse;
use teamy_mover::mobile_serve::MobileUploadResponse;
use teamy_mover::mobile_serve::MobileUploadTombstonedResponse;
use teamy_mover::mobile_serve::serve_on_listener;
use teamy_mover::mobile_serve::serve_on_listener_with_clipboard;
use teamy_mover::mobile_serve::serve_on_listener_with_live_state;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::net::TcpStream;

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn send_request(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    auth: Option<&str>,
    extra_sha256: Option<&str>,
    body: Vec<u8>,
) -> eyre::Result<(StatusCode, Vec<u8>)> {
    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
    let _driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header("host", format!("127.0.0.1:{}", addr.port()));
    if let Some(token) = auth {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(sha) = extra_sha256 {
        builder = builder.header("x-content-sha256", sha);
    }
    if !body.is_empty() {
        builder = builder.header(CONTENT_LENGTH, body.len().to_string());
    }
    let req = builder.body(Full::new(Bytes::from(body)))?;
    let res = sender.send_request(req).await?;
    let status = res.status();
    let collected = res.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, collected))
}

#[expect(
    clippy::too_many_lines,
    reason = "End-to-end HTTP mobile serve test exercises auth, uploads without clobber, digest checks, traversal, limits, and downloads"
)]
#[tokio::test]
async fn mobile_serve_authenticates_uploads_without_clobber_and_downloads() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let inbox_dir = tmp.path().join("inbox");
    let share_dir = tmp.path().join("share");
    let sub_dir = share_dir.join("nested");
    std::fs::create_dir_all(&inbox_dir)?;
    std::fs::create_dir_all(&sub_dir)?;
    std::fs::write(sub_dir.join("notes.txt"), b"hello from desktop")?;

    let mut token_bytes = [0_u8; 64];
    token_bytes.copy_from_slice(TEST_TOKEN.as_bytes());
    let config = MobileServerConfig::new_for_test(
        "Test Desktop".to_owned(),
        0,
        64 * 1024,
        token_bytes,
        vec![
            MobileShareRoot::open(
                "inbox".to_owned(),
                Some("Inbox".to_owned()),
                &inbox_dir,
                true,
            )?,
            MobileShareRoot::open(
                "share-1".to_owned(),
                Some("Shared".to_owned()),
                &share_dir,
                false,
            )?,
        ],
    )?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_task = tokio::spawn(async move {
        server_cancel
            .with_async_scope(|scope| async move {
                serve_on_listener(listener, Arc::new(config), &scope).await
            })
            .await
    });

    // 1. Unauthorized rejected
    let (status, _) = send_request(addr, Method::GET, "/v1/info", None, None, Vec::new()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. GET /v1/info
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let info: MobileInfoResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(info.version, 1);
    assert_eq!(info.title, "Test Desktop");
    assert_eq!(info.roots.len(), 2);
    assert!(info.roots[0].writable);
    assert!(!info.roots[1].writable);

    // 3. Upload with valid SHA-256
    let payload = b"instagram-export-sample-bytes-12345".to_vec();
    let sha = format!("{:x}", Sha256::digest(&payload));
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=meta%20export.zip",
        Some(TEST_TOKEN),
        Some(&sha),
        payload.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let uploaded: MobileUploadResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(uploaded.saved_name, "meta export.zip");
    assert_eq!(uploaded.bytes, u64::try_from(payload.len())?);
    assert_eq!(uploaded.sha256, sha);
    assert_eq!(std::fs::read(inbox_dir.join("meta export.zip"))?, payload);

    // 4. Duplicate upload never clobbers existing file
    let payload_v2 = b"second-version-should-not-clobber".to_vec();
    let sha_v2 = format!("{:x}", Sha256::digest(&payload_v2));
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=meta%20export.zip",
        Some(TEST_TOKEN),
        Some(&sha_v2),
        payload_v2.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let uploaded_v2: MobileUploadResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(uploaded_v2.saved_name, "meta export (2).zip");
    assert_eq!(std::fs::read(inbox_dir.join("meta export.zip"))?, payload);
    assert_eq!(
        std::fs::read(inbox_dir.join("meta export (2).zip"))?,
        payload_v2
    );

    // 5. Mismatched SHA-256 rejected and leaves no staging file behind
    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=corrupt.bin",
        Some(TEST_TOKEN),
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        b"bad".to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!inbox_dir.join("corrupt.bin").exists());
    for entry in std::fs::read_dir(&inbox_dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".teamy-mover-upload-"),
            "staging file leaked: {name}"
        );
    }

    // 6. Invalid filenames and traversal rejected
    for bad_name in ["..%2Fescape.txt", "CON.txt", "a%2Fb.txt"] {
        let (status, _) = send_request(
            addr,
            Method::POST,
            &format!("/v1/upload?name={bad_name}"),
            Some(TEST_TOKEN),
            None,
            b"x".to_vec(),
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_name}"
        );
    }

    // 7. Oversized upload rejected
    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=huge.bin",
        Some(TEST_TOKEN),
        None,
        vec![0_u8; 64 * 1024 + 1],
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 8. List and download from read-only nested share, rejecting traversal
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1&path=nested",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let listing: MobileListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "notes.txt");

    let (status, _) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1&path=..%2Finbox",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, dl_bytes) = send_request(
        addr,
        Method::GET,
        "/v1/download?root=share-1&path=nested/notes.txt",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dl_bytes, b"hello from desktop");

    cancel.request_cancel("test complete");
    server_task.await??;
    Ok(())
}

fn build_test_jpeg(app1_payload: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xD8];
    if let Some(payload) = app1_payload {
        let len = u16::try_from(payload.len() + 2).expect("segment length fits");
        bytes.push(0xFF);
        bytes.push(0xE1);
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(payload);
    }
    bytes.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x00, 0x01]);
    bytes.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x42, 0xFF, 0x00, 0x99, 0xFF, 0xD9,
    ]);
    bytes
}

#[expect(
    clippy::too_many_lines,
    reason = "End-to-end HTTP backup lifecycle test covers seed, batch check, upload, tombstone, conflict, and revive"
)]
#[tokio::test]
async fn mobile_serve_backup_idempotency_tag_lineage_tombstone_and_revive() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let inbox_dir = tmp.path().join("inbox");
    let seeded_dir = tmp.path().join("onedrive-camera-roll");
    let ledger_path = tmp.path().join("backup-ledger.ndjson");
    std::fs::create_dir_all(&inbox_dir)?;
    std::fs::create_dir_all(&seeded_dir)?;

    // Seed an already-tagged copy on desktop before starting the server.
    let phone_jpeg = build_test_jpeg(None);
    let desktop_tagged_jpeg = build_test_jpeg(Some(
        b"http://ns.adobe.com/xap/1.0/\0<dc:subject>family</dc:subject>",
    ));
    let seeded_photo = seeded_dir.join("IMG_2026.jpg");
    std::fs::write(&seeded_photo, &desktop_tagged_jpeg)?;
    let phone_hashes = FileHashBundle::compute_from_bytes(&phone_jpeg);
    let desktop_hashes = FileHashBundle::compute_from_bytes(&desktop_tagged_jpeg);
    assert_ne!(phone_hashes.file_sha256, desktop_hashes.file_sha256);
    assert_eq!(
        phone_hashes.media_payload_hash,
        desktop_hashes.media_payload_hash
    );

    let seed_cancel = CancellationToken::new();
    {
        let mut ledger = BackupLedgerStore::open(&ledger_path)?;
        let report = seed_cancel.with_scope(|scope| {
            BackupIndexDirReport::execute(&seeded_dir, &mut ledger, "desktop-seed", &scope)
        })?;
        assert_eq!(report.files_newly_indexed, 1);
    };

    let mut token_bytes = [0_u8; 64];
    token_bytes.copy_from_slice(TEST_TOKEN.as_bytes());
    let config = MobileServerConfig::new_for_test(
        "Backup Desktop".to_owned(),
        0,
        256 * 1024,
        token_bytes,
        vec![MobileShareRoot::open(
            "inbox".to_owned(),
            Some("Inbox".to_owned()),
            &inbox_dir,
            true,
        )?],
    )?
    .with_ledger_path(ledger_path.clone());

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_task = tokio::spawn(async move {
        server_cancel
            .with_async_scope(|scope| async move {
                serve_on_listener(listener, Arc::new(config), &scope).await
            })
            .await
    });

    // 1. /v1/info advertises backup_enabled
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let info: MobileInfoResponse = facet_json::from_slice(&bytes)?;
    assert!(info.backup_enabled);

    // 2. Batch check resolves tagged desktop copy as present and new photo as missing
    let new_photo = build_test_jpeg(Some(b"unique-new"));
    let mut new_photo_modified = new_photo.clone();
    // Flip a scan byte so it has a distinct media_payload_hash
    let scan_idx = new_photo_modified.len() - 4;
    new_photo_modified[scan_idx] ^= 0x11;
    let new_hashes = FileHashBundle::compute_from_bytes(&new_photo_modified);

    let check_req = MobileBackupCheckRequest {
        version: 1,
        items: vec![
            MobileBackupCheckItem {
                client_id: "seeded-1".to_owned(),
                file_sha256: Some(phone_hashes.file_sha256.clone()),
                media_payload_hash: Some(phone_hashes.media_payload_hash.clone()),
                size_bytes: Some(phone_hashes.size_bytes),
                filename: Some("IMG_2026.jpg".to_owned()),
            },
            MobileBackupCheckItem {
                client_id: "new-2".to_owned(),
                file_sha256: Some(new_hashes.file_sha256.clone()),
                media_payload_hash: Some(new_hashes.media_payload_hash.clone()),
                size_bytes: Some(new_hashes.size_bytes),
                filename: Some("IMG_2027.jpg".to_owned()),
            },
        ],
    };
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/backup/check",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&check_req)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let check_resp: MobileBackupCheckResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(check_resp.results.len(), 2);
    assert_eq!(check_resp.results[0].status, "present");
    assert_eq!(check_resp.results[1].status, "missing");
    assert!(!check_resp.results[1].vanished_unrecorded);

    // 3. Upload new photo -> 201 Created, auto-recorded in ledger -> next check is present
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=IMG_2027.jpg",
        Some(TEST_TOKEN),
        Some(&new_hashes.file_sha256),
        new_photo_modified.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let uploaded: MobileUploadResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(
        uploaded.media_payload_hash.as_deref(),
        Some(new_hashes.media_payload_hash.as_str())
    );

    let single_check = MobileBackupCheckRequest {
        version: 1,
        items: vec![MobileBackupCheckItem {
            client_id: "new-2".to_owned(),
            file_sha256: Some(new_hashes.file_sha256.clone()),
            media_payload_hash: Some(new_hashes.media_payload_hash.clone()),
            size_bytes: Some(new_hashes.size_bytes),
            filename: Some("IMG_2027.jpg".to_owned()),
        }],
    };
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/backup/check",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&single_check)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let after_upload: MobileBackupCheckResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(after_upload.results[0].status, "present");

    // 4. Create intentional forget-everywhere tombstone for new photo
    let tomb_req = MobileCreateTombstoneRequest {
        version: 1,
        file_sha256: Some(new_hashes.file_sha256.clone()),
        media_payload_hash: new_hashes.media_payload_hash.clone(),
        initiated_by: "desktop-review".to_owned(),
        scope: TombstoneScope::ForgetEverywhere,
        reason: "blurry-shot".to_owned(),
    };
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/backup/tombstones",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&tomb_req)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let tomb: BackupTombstoneRecord = facet_json::from_slice(&bytes)?;
    assert_eq!(tomb.reason, "blurry-shot");

    // 5. GET /v1/backup/tombstones returns the active tombstone
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/backup/tombstones?since=0",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let tomb_list: MobileTombstoneListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(tomb_list.tombstones.len(), 1);
    assert_eq!(tomb_list.tombstones[0].tombstone_id, tomb.tombstone_id);

    // 6. Check returns tombstoned; zombie upload fails with 409 Conflict (with AND without digest header)
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/backup/check",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&single_check)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let tomb_check: MobileBackupCheckResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(tomb_check.results[0].status, "tombstoned");
    assert_eq!(
        tomb_check.results[0].tombstone_id.as_deref(),
        Some(tomb.tombstone_id.as_str())
    );

    // Fast pre-stream 409 (with header)
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=IMG_2027_zombie1.jpg",
        Some(TEST_TOKEN),
        Some(&new_hashes.file_sha256),
        new_photo_modified.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let conflict: MobileUploadTombstonedResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(conflict.code, "tombstoned");
    assert!(!inbox_dir.join("IMG_2027_zombie1.jpg").exists());

    // Authoritative post-stream 409 (without header)
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=IMG_2027_zombie2.jpg",
        Some(TEST_TOKEN),
        None,
        new_photo_modified.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let conflict2: MobileUploadTombstonedResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(conflict2.code, "tombstoned");
    assert!(!inbox_dir.join("IMG_2027_zombie2.jpg").exists());

    // 7. Revive tombstone -> unblocks upload!
    let revive_req = MobileReviveRequest {
        version: 1,
        tombstone_id: tomb.tombstone_id.clone(),
        initiated_by: "phone-1".to_owned(),
        reason: "keep-on-phone".to_owned(),
    };
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/backup/revive",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&revive_req)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let revived: BackupTombstoneRecord = facet_json::from_slice(&bytes)?;
    assert!(revived.revived);

    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=IMG_2027_revived.jpg",
        Some(TEST_TOKEN),
        Some(&new_hashes.file_sha256),
        new_photo_modified,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    assert!(inbox_dir.join("IMG_2027_revived.jpg").exists());

    cancel.request_cancel("test complete");
    server_task.await??;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "End-to-end HTTP clipboard sharing test verifies auth, live desktop/phone sync, dedup, limits, and deletion routes"
)]
#[tokio::test]
async fn mobile_serve_clipboard_sharing_requires_auth_and_shares_live_store() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let inbox_dir = tmp.path().join("inbox");
    std::fs::create_dir_all(&inbox_dir)?;

    let mut token_bytes = [0_u8; 64];
    token_bytes.copy_from_slice(TEST_TOKEN.as_bytes());
    let config = MobileServerConfig::new_for_test(
        "Clipboard Desktop".to_owned(),
        0,
        64 * 1024,
        token_bytes,
        vec![MobileShareRoot::open(
            "inbox".to_owned(),
            Some("Inbox".to_owned()),
            &inbox_dir,
            true,
        )?],
    )?;

    let shared_store = Arc::new(SharedClipboardStore::new());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_store = Arc::clone(&shared_store);
    let server_task = tokio::spawn(async move {
        server_cancel
            .with_async_scope(|scope| async move {
                serve_on_listener_with_clipboard(listener, Arc::new(config), server_store, &scope)
                    .await
            })
            .await
    });

    // 1. Unauthorized clipboard endpoints rejected.
    for (method, uri) in [
        (Method::GET, "/v1/clipboard"),
        (Method::POST, "/v1/clipboard"),
        (Method::DELETE, "/v1/clipboard?id=clip-deadbeef"),
        (Method::POST, "/v1/clipboard/delete"),
    ] {
        let (status, _) = send_request(addr, method, uri, None, None, Vec::new()).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // 2. /v1/info advertises clipboard_enabled and /v1/clipboard starts strictly empty.
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let info: MobileInfoResponse = facet_json::from_slice(&bytes)?;
    assert!(info.clipboard_enabled);

    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let initial: MobileClipboardListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(initial.version, 1);
    assert_eq!(initial.items, Vec::new());

    // 3. Desktop intentionally shares an entry into the shared store -> immediately visible over HTTP.
    let desktop_entry = shared_store.share(
        "https://docs.example.test/connect".to_owned(),
        "desktop",
        Some("Docs"),
    )?;
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let listed: MobileClipboardListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0], desktop_entry);

    // 4. Phone shares a snippet via POST /v1/clipboard -> 201 Created and visible in desktop store.
    let share_req = MobileShareClipboardRequest {
        version: 1,
        text: "phone-snippet-42".to_owned(),
        source: Some("phone".to_owned()),
        label: Some("From phone".to_owned()),
    };
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&share_req)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let phone_entry: SharedClipboardEntry = facet_json::from_slice(&bytes)?;
    assert_eq!(phone_entry.source, "phone");
    assert_eq!(phone_entry.text, "phone-snippet-42");
    assert_eq!(phone_entry.label.as_deref(), Some("From phone"));
    assert_eq!(shared_store.len(), 2);

    // 5. Re-sharing identical text deduplicates idempotently.
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&share_req)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let dedup_entry: SharedClipboardEntry = facet_json::from_slice(&bytes)?;
    assert_eq!(dedup_entry.id, phone_entry.id);
    assert_eq!(shared_store.len(), 2);

    // 6. Reject empty text, invalid source, unsupported version, and > 256 KiB payload.
    let bad_empty = MobileShareClipboardRequest {
        version: 1,
        text: "   \n ".to_owned(),
        source: Some("phone".to_owned()),
        label: None,
    };
    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&bad_empty)?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let bad_source = MobileShareClipboardRequest {
        version: 1,
        text: "ok".to_owned(),
        source: Some("unknown".to_owned()),
        label: None,
    };
    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&bad_source)?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let too_big = MobileShareClipboardRequest {
        version: 1,
        text: "a".repeat(MAX_SHARED_CLIPBOARD_TEXT_BYTES + 1),
        source: Some("phone".to_owned()),
        label: None,
    };
    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/clipboard",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&too_big)?,
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 7. DELETE /v1/clipboard?id=... removes desktop entry idempotently.
    let (status, bytes) = send_request(
        addr,
        Method::DELETE,
        &format!("/v1/clipboard?id={}", desktop_entry.id),
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let del_resp: MobileDeleteClipboardResponse = facet_json::from_slice(&bytes)?;
    assert!(del_resp.removed);
    assert_eq!(shared_store.len(), 1);

    let (status, bytes) = send_request(
        addr,
        Method::DELETE,
        &format!("/v1/clipboard?id={}", desktop_entry.id),
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let del_again: MobileDeleteClipboardResponse = facet_json::from_slice(&bytes)?;
    assert!(!del_again.removed);

    // 8. POST /v1/clipboard/delete fallback removes phone entry.
    let del_post = MobileDeleteClipboardRequest {
        version: 1,
        id: phone_entry.id.clone(),
    };
    let (status, bytes) = send_request(
        addr,
        Method::POST,
        "/v1/clipboard/delete",
        Some(TEST_TOKEN),
        None,
        facet_json::to_vec(&del_post)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let del_post_resp: MobileDeleteClipboardResponse = facet_json::from_slice(&bytes)?;
    assert!(del_post_resp.removed);
    assert!(shared_store.is_empty());

    cancel.request_cancel("test complete");
    server_task.await??;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "Live hot-reload integration test verifies /v1/info, /v1/list, /v1/download, /v1/upload, ledger swap, and failed-reload preservation on one listener"
)]
#[tokio::test]
async fn mobile_serve_hot_reloads_config_without_restarting_listener() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let inbox_a = tmp.path().join("inbox-a");
    let inbox_b = tmp.path().join("inbox-b");
    let share_one = tmp.path().join("share-one");
    let ledger_a = tmp.path().join("ledger-a.ndjson");
    let ledger_b = tmp.path().join("ledger-b.ndjson");
    let corrupt_ledger = tmp.path().join("corrupt.ndjson");
    std::fs::create_dir_all(&inbox_a)?;
    std::fs::create_dir_all(&inbox_b)?;
    std::fs::create_dir_all(&share_one)?;
    std::fs::write(inbox_a.join("before.txt"), b"from-inbox-a")?;
    std::fs::write(inbox_b.join("after.txt"), b"from-inbox-b")?;
    std::fs::write(share_one.join("shared.txt"), b"hello-shared")?;
    std::fs::write(&corrupt_ledger, b"{broken json\n")?;

    let mut token_bytes = [0_u8; 64];
    token_bytes.copy_from_slice(TEST_TOKEN.as_bytes());

    let initial_config = MobileServerConfig::new_for_test(
        "Initial Desktop".to_owned(),
        0,
        64 * 1024,
        token_bytes,
        vec![MobileShareRoot::open(
            "inbox".to_owned(),
            Some("Inbox".to_owned()),
            &inbox_a,
            true,
        )?],
    )?
    .with_ledger_path(ledger_a);

    let live_config = LiveMobileServerConfig::open(Arc::new(initial_config))?;
    let shared_store = Arc::new(SharedClipboardStore::new());

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_live = live_config.clone();
    let server_store = Arc::clone(&shared_store);
    let server_task = tokio::spawn(async move {
        server_cancel
            .with_async_scope(|scope| async move {
                serve_on_listener_with_live_state(listener, server_live, server_store, &scope).await
            })
            .await
    });

    // 1. Before reload: initial title, 1 root (inbox), lists inbox-a contents.
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let info_before: MobileInfoResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(info_before.title, "Initial Desktop");
    assert_eq!(info_before.max_upload_bytes, 64 * 1024);
    assert_eq!(info_before.roots.len(), 1);
    assert_eq!(info_before.roots[0].id, "inbox");

    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=inbox",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let list_before: MobileListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(list_before.entries.len(), 1);
    assert_eq!(list_before.entries[0].name, "before.txt");

    let (status, _) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 2. Hot-reload config with new inbox, new read-only share, new title, larger limit, and new ledger.
    let reloaded_config = MobileServerConfig::new_for_test(
        "Reloaded Desktop".to_owned(),
        0,
        128 * 1024,
        token_bytes,
        vec![
            MobileShareRoot::open("inbox".to_owned(), Some("Inbox".to_owned()), &inbox_b, true)?,
            MobileShareRoot::open(
                "share-1".to_owned(),
                Some("Share One".to_owned()),
                &share_one,
                false,
            )?,
        ],
    )?
    .with_ledger_path(ledger_b.clone());
    live_config.reload_config(reloaded_config)?;

    // 3. Same listener immediately reflects updated /v1/info, /v1/list, /v1/download, and /v1/upload!
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let info_after: MobileInfoResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(info_after.title, "Reloaded Desktop");
    assert_eq!(info_after.max_upload_bytes, 128 * 1024);
    assert_eq!(info_after.roots.len(), 2);
    assert_eq!(info_after.roots[0].id, "inbox");
    assert!(info_after.roots[0].writable);
    assert_eq!(info_after.roots[1].id, "share-1");
    assert!(!info_after.roots[1].writable);

    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=inbox",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let list_inbox_after: MobileListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(list_inbox_after.entries.len(), 1);
    assert_eq!(list_inbox_after.entries[0].name, "after.txt");

    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let list_share_after: MobileListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(list_share_after.entries.len(), 1);
    assert_eq!(list_share_after.entries[0].name, "shared.txt");

    let (status, dl_bytes) = send_request(
        addr,
        Method::GET,
        "/v1/download?root=share-1&path=shared.txt",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dl_bytes, b"hello-shared");

    let upload_payload = b"lands-in-inbox-b".to_vec();
    let (status, _) = send_request(
        addr,
        Method::POST,
        "/v1/upload?name=fresh.txt",
        Some(TEST_TOKEN),
        None,
        upload_payload.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(std::fs::read(inbox_b.join("fresh.txt"))?, upload_payload);
    assert!(!inbox_a.join("fresh.txt").exists());
    assert!(ledger_b.is_file());

    // 4. Failed reload (corrupt ledger) preserves active reloaded state on the live server.
    let bad_config = MobileServerConfig::new_for_test(
        "Broken Config".to_owned(),
        0,
        64 * 1024,
        token_bytes,
        vec![MobileShareRoot::open(
            "inbox".to_owned(),
            None,
            &inbox_a,
            true,
        )?],
    )?
    .with_ledger_path(corrupt_ledger);
    let _ = live_config.reload_config(bad_config).unwrap_err();

    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/info",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let info_still_good: MobileInfoResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(info_still_good.title, "Reloaded Desktop");
    assert_eq!(info_still_good.roots.len(), 2);

    cancel.request_cancel("test complete");
    server_task.await??;
    Ok(())
}

fn write_file_with_modified_ms(
    path: &std::path::Path,
    bytes: &[u8],
    unix_ms: u64,
) -> eyre::Result<()> {
    std::fs::write(path, bytes)?;
    std::fs::File::options()
        .write(true)
        .open(path)?
        .set_modified(UNIX_EPOCH + Duration::from_millis(unix_ms))?;
    Ok(())
}

#[tokio::test]
async fn mobile_serve_list_includes_timestamps_and_sorts_newest_first() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let inbox_dir = tmp.path().join("inbox");
    let share_dir = tmp.path().join("builds");
    std::fs::create_dir_all(&inbox_dir)?;
    std::fs::create_dir_all(share_dir.join("archive"))?;

    let older_ms: u64 = 1_760_000_000_250;
    let newer_ms: u64 = 1_760_000_600_750;
    write_file_with_modified_ms(
        &share_dir.join("teamy-mover-android-0.3.1.apk"),
        b"old-apk-bytes",
        older_ms,
    )?;
    write_file_with_modified_ms(
        &share_dir.join("teamy-mover-android-0.3.2-signed.apk"),
        b"new-apk-bytes-longer",
        newer_ms,
    )?;
    write_file_with_modified_ms(&share_dir.join("alpha-release.apk"), b"alpha", newer_ms)?;

    let mut token_bytes = [0_u8; 64];
    token_bytes.copy_from_slice(TEST_TOKEN.as_bytes());
    let config = MobileServerConfig::new_for_test(
        "Timestamp Desktop".to_owned(),
        0,
        64 * 1024,
        token_bytes,
        vec![
            MobileShareRoot::open(
                "inbox".to_owned(),
                Some("Inbox".to_owned()),
                &inbox_dir,
                true,
            )?,
            MobileShareRoot::open(
                "share-1".to_owned(),
                Some("Builds".to_owned()),
                &share_dir,
                false,
            )?,
        ],
    )?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_task = tokio::spawn(async move {
        server_cancel
            .with_async_scope(|scope| async move {
                serve_on_listener(listener, Arc::new(config), &scope).await
            })
            .await
    });

    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    let raw_json = std::str::from_utf8(&bytes)?;
    assert!(raw_json.contains("\"modified_unix_ms\""));
    assert!(raw_json.contains("\"modified_unix\""));

    let listing: MobileListResponse = facet_json::from_slice(&bytes)?;
    let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "archive",
            "alpha-release.apk",
            "teamy-mover-android-0.3.2-signed.apk",
            "teamy-mover-android-0.3.1.apk",
        ]
    );

    assert!(listing.entries[0].is_dir);
    assert!(listing.entries[0].modified_unix_ms.is_some_and(|ms| ms > 0));

    let expected_newer_ms = i64::try_from(newer_ms)?;
    let expected_older_ms = i64::try_from(older_ms)?;
    assert_eq!(listing.entries[1].modified_unix_ms, Some(expected_newer_ms));
    assert_eq!(listing.entries[1].modified_unix, expected_newer_ms / 1000);
    assert_eq!(listing.entries[2].modified_unix_ms, Some(expected_newer_ms));
    assert_eq!(listing.entries[2].modified_unix, expected_newer_ms / 1000);
    assert_eq!(listing.entries[3].modified_unix_ms, Some(expected_older_ms));
    assert_eq!(listing.entries[3].modified_unix, expected_older_ms / 1000);

    #[cfg(windows)]
    for entry in &listing.entries {
        assert!(
            entry.created_unix_ms.is_some_and(|ms| ms > 0),
            "expected Windows created_unix_ms on {}",
            entry.name
        );
    }

    cancel.request_cancel("test complete");
    server_task.await??;
    Ok(())
}

fn build_synthetic_axml(package_name: &str, version_name: &str, version_code: u32) -> Vec<u8> {
    let strings = [
        "versionCode",
        "versionName",
        "http://schemas.android.com/apk/res/android",
        "manifest",
        "package",
        package_name,
        version_name,
    ];

    let mut offsets = Vec::with_capacity(strings.len());
    let mut str_data = Vec::new();
    for s in strings {
        offsets.push(u32::try_from(str_data.len()).expect("offset fits"));
        let units: Vec<u16> = s.encode_utf16().collect();
        str_data.extend_from_slice(&u16::try_from(units.len()).expect("len fits").to_le_bytes());
        for unit in units {
            str_data.extend_from_slice(&unit.to_le_bytes());
        }
        str_data.extend_from_slice(&0_u16.to_le_bytes());
    }
    while !str_data.len().is_multiple_of(4) {
        str_data.push(0);
    }

    let pool_strings_start = 28_u32 + u32::try_from(offsets.len() * 4).expect("fit");
    let pool_size = pool_strings_start + u32::try_from(str_data.len()).expect("fit");
    let mut pool = Vec::new();
    pool.extend_from_slice(&0x0001_u16.to_le_bytes());
    pool.extend_from_slice(&28_u16.to_le_bytes());
    pool.extend_from_slice(&pool_size.to_le_bytes());
    pool.extend_from_slice(&u32::try_from(strings.len()).expect("fit").to_le_bytes());
    pool.extend_from_slice(&0_u32.to_le_bytes());
    pool.extend_from_slice(&0_u32.to_le_bytes());
    pool.extend_from_slice(&pool_strings_start.to_le_bytes());
    pool.extend_from_slice(&0_u32.to_le_bytes());
    for offset in offsets {
        pool.extend_from_slice(&offset.to_le_bytes());
    }
    pool.extend_from_slice(&str_data);

    let mut res_map = Vec::new();
    res_map.extend_from_slice(&0x0180_u16.to_le_bytes());
    res_map.extend_from_slice(&8_u16.to_le_bytes());
    res_map.extend_from_slice(&16_u32.to_le_bytes());
    res_map.extend_from_slice(&0x0101_021b_u32.to_le_bytes());
    res_map.extend_from_slice(&0x0101_021c_u32.to_le_bytes());

    let attrs: [(i32, i32, i32, u8, u32); 3] = [
        (2, 0, -1, 0x10, version_code),
        (2, 1, 6, 0x03, 6),
        (-1, 4, 5, 0x03, 5),
    ];
    let elem_size = 16_u32 + 20_u32 + u32::try_from(attrs.len() * 20).expect("fit");
    let mut elem = Vec::new();
    elem.extend_from_slice(&0x0102_u16.to_le_bytes());
    elem.extend_from_slice(&16_u16.to_le_bytes());
    elem.extend_from_slice(&elem_size.to_le_bytes());
    elem.extend_from_slice(&2_u32.to_le_bytes());
    elem.extend_from_slice(&(-1_i32).to_le_bytes());
    elem.extend_from_slice(&(-1_i32).to_le_bytes());
    elem.extend_from_slice(&3_i32.to_le_bytes());
    elem.extend_from_slice(&20_u16.to_le_bytes());
    elem.extend_from_slice(&20_u16.to_le_bytes());
    elem.extend_from_slice(&u16::try_from(attrs.len()).expect("fit").to_le_bytes());
    elem.extend_from_slice(&0_u16.to_le_bytes());
    elem.extend_from_slice(&0_u16.to_le_bytes());
    elem.extend_from_slice(&0_u16.to_le_bytes());
    for (ns, name, raw_val, data_type, data) in attrs {
        elem.extend_from_slice(&ns.to_le_bytes());
        elem.extend_from_slice(&name.to_le_bytes());
        elem.extend_from_slice(&raw_val.to_le_bytes());
        elem.extend_from_slice(&8_u16.to_le_bytes());
        elem.push(0);
        elem.push(data_type);
        elem.extend_from_slice(&data.to_le_bytes());
    }

    let doc_size = 8_u32 + u32::try_from(pool.len() + res_map.len() + elem.len()).expect("fit");
    let mut manifest = Vec::new();
    manifest.extend_from_slice(&0x0003_u16.to_le_bytes());
    manifest.extend_from_slice(&8_u16.to_le_bytes());
    manifest.extend_from_slice(&doc_size.to_le_bytes());
    manifest.extend_from_slice(&pool);
    manifest.extend_from_slice(&res_map);
    manifest.extend_from_slice(&elem);
    manifest
}

fn build_synthetic_apk(package_name: &str, version_name: &str, version_code: u32) -> Vec<u8> {
    let manifest = build_synthetic_axml(package_name, version_name, version_code);
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&manifest).expect("deflate write");
    let compressed = encoder.finish().expect("deflate finish");

    let entry_name = b"AndroidManifest.xml";
    let name_len = u16::try_from(entry_name.len()).expect("name len fits");
    let comp_len = u32::try_from(compressed.len()).expect("comp len fits");
    let uncomp_len = u32::try_from(manifest.len()).expect("uncomp len fits");

    let mut zip = Vec::new();
    zip.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&20_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&8_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u32.to_le_bytes());
    zip.extend_from_slice(&comp_len.to_le_bytes());
    zip.extend_from_slice(&uncomp_len.to_le_bytes());
    zip.extend_from_slice(&name_len.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(entry_name);
    zip.extend_from_slice(&compressed);

    let cd_offset = u32::try_from(zip.len()).expect("cd offset fits");
    let mut cd = Vec::new();
    cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    cd.extend_from_slice(&20_u16.to_le_bytes());
    cd.extend_from_slice(&20_u16.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&8_u16.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&0_u32.to_le_bytes());
    cd.extend_from_slice(&comp_len.to_le_bytes());
    cd.extend_from_slice(&uncomp_len.to_le_bytes());
    cd.extend_from_slice(&name_len.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&0_u16.to_le_bytes());
    cd.extend_from_slice(&0_u32.to_le_bytes());
    cd.extend_from_slice(&0_u32.to_le_bytes());
    cd.extend_from_slice(entry_name);

    let cd_size = u32::try_from(cd.len()).expect("cd size fits");
    zip.extend_from_slice(&cd);
    zip.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&1_u16.to_le_bytes());
    zip.extend_from_slice(&1_u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip
}

#[expect(
    clippy::too_many_lines,
    reason = "End-to-end HTTP APK listing test exercises extraction, graceful fallback on corrupt APKs, cache hit, and in-place rebuild invalidation"
)]
#[tokio::test]
async fn mobile_serve_list_extracts_apk_version_and_updates_when_modified() -> eyre::Result<()> {
    let tmp = TempDir::new()?;
    let inbox_dir = tmp.path().join("inbox");
    let share_dir = tmp.path().join("apks");
    std::fs::create_dir_all(&inbox_dir)?;
    std::fs::create_dir_all(&share_dir)?;

    let apk_path = share_dir.join("app-release.apk");
    let apk_v1 = build_synthetic_apk("app.teamy.mover", "0.3.2", 6);
    write_file_with_modified_ms(&apk_path, &apk_v1, 1_760_000_100_000)?;
    write_file_with_modified_ms(
        &share_dir.join("corrupt.apk"),
        b"definitely-not-a-valid-apk",
        1_760_000_050_000,
    )?;
    write_file_with_modified_ms(
        &share_dir.join("readme.txt"),
        b"plain text",
        1_760_000_020_000,
    )?;

    let mut token_bytes = [0_u8; 64];
    token_bytes.copy_from_slice(TEST_TOKEN.as_bytes());
    let config = MobileServerConfig::new_for_test(
        "APK Version Desktop".to_owned(),
        0,
        64 * 1024,
        token_bytes,
        vec![
            MobileShareRoot::open(
                "inbox".to_owned(),
                Some("Inbox".to_owned()),
                &inbox_dir,
                true,
            )?,
            MobileShareRoot::open(
                "share-1".to_owned(),
                Some("APKs".to_owned()),
                &share_dir,
                false,
            )?,
        ],
    )?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_task = tokio::spawn(async move {
        server_cancel
            .with_async_scope(|scope| async move {
                serve_on_listener(listener, Arc::new(config), &scope).await
            })
            .await
    });

    // 1. Initial list extracts apk_version for valid APK, degrades to None for corrupt APK & txt.
    let (status, bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let raw_json = std::str::from_utf8(&bytes)?;
    assert_eq!(
        raw_json.matches("\"apk_version\"").count(),
        1,
        "apk_version should be serialized only for the valid APK entry"
    );

    let listing: MobileListResponse = facet_json::from_slice(&bytes)?;
    assert_eq!(listing.entries.len(), 3);
    assert_eq!(listing.entries[0].name, "app-release.apk");
    assert_eq!(
        listing.entries[0].apk_version,
        Some(ApkVersionInfo {
            package_name: Some("app.teamy.mover".to_owned()),
            version_name: Some("0.3.2".to_owned()),
            version_code: Some(6),
        })
    );
    assert_eq!(listing.entries[1].name, "corrupt.apk");
    assert_eq!(listing.entries[1].apk_version, None);
    assert_eq!(listing.entries[2].name, "readme.txt");
    assert_eq!(listing.entries[2].apk_version, None);

    // 2. Repeated browse hits cache cleanly.
    let (status, cached_bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let cached_listing: MobileListResponse = facet_json::from_slice(&cached_bytes)?;
    assert_eq!(
        cached_listing.entries[0].apk_version,
        listing.entries[0].apk_version
    );

    // 3. Rebuilding app-release.apk in place immediately reflects updated versionName & versionCode.
    let apk_v2 = build_synthetic_apk("app.teamy.mover", "0.3.3", 7);
    write_file_with_modified_ms(&apk_path, &apk_v2, 1_760_000_200_000)?;
    let (status, updated_bytes) = send_request(
        addr,
        Method::GET,
        "/v1/list?root=share-1",
        Some(TEST_TOKEN),
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let updated_listing: MobileListResponse = facet_json::from_slice(&updated_bytes)?;
    assert_eq!(updated_listing.entries[0].name, "app-release.apk");
    assert_eq!(
        updated_listing.entries[0].apk_version,
        Some(ApkVersionInfo {
            package_name: Some("app.teamy.mover".to_owned()),
            version_name: Some("0.3.3".to_owned()),
            version_code: Some(7),
        })
    );

    cancel.request_cancel("test complete");
    server_task.await??;
    Ok(())
}
