use bytes::Bytes;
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
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use teamy_cancellation::CancellationToken;
use teamy_mover::mobile_serve::MobileInfoResponse;
use teamy_mover::mobile_serve::MobileListResponse;
use teamy_mover::mobile_serve::MobileServerConfig;
use teamy_mover::mobile_serve::MobileShareRoot;
use teamy_mover::mobile_serve::MobileUploadResponse;
use teamy_mover::mobile_serve::serve_on_listener;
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
