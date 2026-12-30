use super::ApkVersionCache;
use super::LiveMobileServerConfig;
use super::MobileBackupCheckRequest;
use super::MobileBackupCheckResponse;
use super::MobileBackupCheckResult;
use super::MobileClipboardListResponse;
use super::MobileCreateTombstoneRequest;
use super::MobileDeleteClipboardRequest;
use super::MobileDeleteClipboardResponse;
use super::MobileDirEntry;
use super::MobileInfoResponse;
use super::MobileListResponse;
use super::MobileResponseBody;
use super::MobileReviveRequest;
use super::MobileServerConfig;
use super::MobileShareClipboardRequest;
use super::MobileTombstoneListResponse;
use super::MobileUploadResponse;
use super::MobileUploadTombstonedResponse;
use super::mobile_share_root::is_symlink_or_reparse;
use super::mobile_share_root::validate_upload_filename;
use crate::backup::BackupCheckVerdict;
use crate::backup::FileHashBundle;
use crate::backup::FileStreamHasher;
use crate::backup::NtfsFileIdentity;
use crate::backup::normalize_sha256;
use crate::clipboard::MAX_SHARED_CLIPBOARD_TEXT_BYTES;
use crate::clipboard::SharedClipboardStore;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::Method;
use hyper::Request;
use hyper::Response;
use hyper::StatusCode;
use hyper::body::Incoming;
use hyper::header::AUTHORIZATION;
use hyper::header::CACHE_CONTROL;
use hyper::header::CONTENT_DISPOSITION;
use hyper::header::CONTENT_LENGTH;
use hyper::header::CONTENT_TYPE;
use hyper::header::X_CONTENT_TYPE_OPTIONS;
use std::fs;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use tokio::sync::mpsc;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_CHANNEL_DEPTH: usize = 4;
const MAX_LIST_ENTRIES: usize = 2048;
const MAX_BACKUP_CHECK_ITEMS: usize = 512;
const MAX_BACKUP_JSON_BYTES: usize = 1024 * 1024;
const MAX_CLIPBOARD_JSON_BYTES: usize = 512 * 1024;
const MAX_CONTROL_JSON_BYTES: usize = 64 * 1024;
const UPLOAD_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HEADER_CONTENT_SHA256: &str = "x-content-sha256";
const HEADER_MEDIA_PAYLOAD_SHA256: &str = "x-media-payload-sha256";
const HEADER_DEVICE_ID: &str = "x-device-id";

/// Request handler for the authenticated loopback mobile transfer, backup, and clipboard API (`v1`).
#[derive(Debug)]
pub struct MobileTransferService {
    live_config: LiveMobileServerConfig,
    clipboard: Arc<SharedClipboardStore>,
    apk_version_cache: Arc<ApkVersionCache>,
    staging_seq: AtomicU64,
}

impl MobileTransferService {
    /// Construct a new transfer service, opening and validating the configured backup ledger
    /// with a fresh in-memory shared clipboard store.
    ///
    /// # Errors
    /// Returns an error if the configured backup ledger cannot be opened or fails schema checks.
    pub fn open(config: Arc<MobileServerConfig>) -> eyre::Result<Self> {
        Self::open_with_clipboard(config, Arc::new(SharedClipboardStore::new()))
    }

    /// Construct a new transfer service sharing a live [`SharedClipboardStore`] with the desktop UI.
    ///
    /// # Errors
    /// Returns an error if the configured backup ledger cannot be opened or fails schema checks.
    pub fn open_with_clipboard(
        config: Arc<MobileServerConfig>,
        clipboard: Arc<SharedClipboardStore>,
    ) -> eyre::Result<Self> {
        let live_config = LiveMobileServerConfig::open(config)?;
        Ok(Self::open_with_live_state(live_config, clipboard))
    }

    /// Construct a transfer service backed by an externally shared [`LiveMobileServerConfig`] and
    /// [`SharedClipboardStore`] so configuration updates take effect live without restarting HTTP.
    #[must_use]
    pub fn open_with_live_state(
        live_config: LiveMobileServerConfig,
        clipboard: Arc<SharedClipboardStore>,
    ) -> Self {
        Self {
            live_config,
            clipboard,
            apk_version_cache: Arc::new(ApkVersionCache::new()),
            staging_seq: AtomicU64::new(1),
        }
    }

    /// Access the live hot-reloadable configuration handle.
    #[must_use]
    pub const fn live_config(&self) -> &LiveMobileServerConfig {
        &self.live_config
    }

    /// Atomically replace the active [`MobileServerConfig`] and reopen the backup ledger when its
    /// path changed.
    ///
    /// # Errors
    /// Returns an error if the new backup ledger cannot be opened or fails validation.
    pub fn reload_config(&self, new_config: MobileServerConfig) -> eyre::Result<()> {
        self.live_config.reload_config(new_config)
    }

    /// Access the live shared clipboard store backing `/v1/clipboard`.
    #[must_use]
    pub const fn clipboard(&self) -> &Arc<SharedClipboardStore> {
        &self.clipboard
    }

    /// Dispatch one HTTP/1.1 request.
    pub async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> Response<MobileResponseBody> {
        if !self.is_authorized(&request) {
            return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();

        match (method, path.as_str()) {
            (Method::GET, "/v1/info") => self.handle_info(),
            (Method::GET, "/v1/list") => self.handle_list(&query).await,
            (Method::GET, "/v1/download") => self.handle_download(&query).await,
            (Method::POST, "/v1/upload") => self.handle_upload(request, &query).await,
            (Method::POST, "/v1/backup/check") => self.handle_backup_check(request).await,
            (Method::GET, "/v1/backup/tombstones") => self.handle_list_tombstones(&query).await,
            (Method::POST, "/v1/backup/tombstones") => self.handle_create_tombstone(request).await,
            (Method::POST, "/v1/backup/revive") => self.handle_revive_tombstone(request).await,
            (Method::GET, "/v1/clipboard") => self.handle_list_clipboard(),
            (Method::POST, "/v1/clipboard") => self.handle_share_clipboard(request).await,
            (Method::DELETE, "/v1/clipboard") => self.handle_delete_clipboard_query(&query),
            (Method::POST, "/v1/clipboard/delete") => {
                self.handle_delete_clipboard_post(request).await
            }
            (Method::GET | Method::POST | Method::DELETE, _) => {
                error_response(StatusCode::NOT_FOUND, "not found")
            }
            _ => error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        }
    }

    fn is_authorized<B>(&self, request: &Request<B>) -> bool {
        let mut headers = request.headers().get_all(AUTHORIZATION).iter();
        let Some(token) = headers
            .next()
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        else {
            return false;
        };
        let config = self.live_config.snapshot_config();
        headers.next().is_none() && config.authorize_bearer(token)
    }

    fn handle_info(&self) -> Response<MobileResponseBody> {
        let config = self.live_config.snapshot_config();
        let payload = MobileInfoResponse {
            version: 1,
            title: config.title().to_owned(),
            max_upload_bytes: config.max_upload_bytes(),
            roots: config
                .roots()
                .iter()
                .map(super::MobileShareRoot::info)
                .collect(),
            backup_enabled: true,
            clipboard_enabled: true,
        };
        json_response(StatusCode::OK, &payload)
    }

    fn handle_list_clipboard(&self) -> Response<MobileResponseBody> {
        let payload = MobileClipboardListResponse {
            version: 1,
            items: self.clipboard.list(),
        };
        json_response(StatusCode::OK, &payload)
    }

    async fn handle_share_clipboard(
        &self,
        request: Request<Incoming>,
    ) -> Response<MobileResponseBody> {
        let body = match collect_json_body(request.into_body(), MAX_CLIPBOARD_JSON_BYTES).await {
            Ok(bytes) => bytes,
            Err((status, msg)) => return error_response(status, &msg),
        };
        let payload: MobileShareClipboardRequest = match facet_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid clipboard share payload: {err}"),
                );
            }
        };
        if payload.version != 1 {
            return error_response(
                StatusCode::BAD_REQUEST,
                "unsupported clipboard protocol version",
            );
        }
        if payload.text.len() > MAX_SHARED_CLIPBOARD_TEXT_BYTES {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "clipboard text exceeds maximum of 256 KiB",
            );
        }
        let source = payload.source.as_deref().unwrap_or("phone");
        match self
            .clipboard
            .share(payload.text, source, payload.label.as_deref())
        {
            Ok(entry) => {
                tracing::info!(
                    clipboard_id = %entry.id,
                    source = %entry.source,
                    bytes = entry.text.len(),
                    "Published intentionally shared clipboard entry"
                );
                json_response(StatusCode::CREATED, &entry)
            }
            Err(err) => error_response(StatusCode::BAD_REQUEST, &err.to_string()),
        }
    }

    fn handle_delete_clipboard_query(&self, query: &str) -> Response<MobileResponseBody> {
        let Ok(params) = parse_query(query) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid query encoding");
        };
        let Some(id) = query_param(&params, "id").map(str::trim) else {
            return error_response(StatusCode::BAD_REQUEST, "missing id parameter");
        };
        if id.is_empty() || id.len() > 128 {
            return error_response(StatusCode::BAD_REQUEST, "invalid clipboard id");
        }
        let removed = self.clipboard.remove(id);
        json_response(
            StatusCode::OK,
            &MobileDeleteClipboardResponse {
                version: 1,
                id: id.to_owned(),
                removed,
            },
        )
    }

    async fn handle_delete_clipboard_post(
        &self,
        request: Request<Incoming>,
    ) -> Response<MobileResponseBody> {
        let body = match collect_json_body(request.into_body(), MAX_CONTROL_JSON_BYTES).await {
            Ok(bytes) => bytes,
            Err((status, msg)) => return error_response(status, &msg),
        };
        let payload: MobileDeleteClipboardRequest = match facet_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid clipboard delete payload: {err}"),
                );
            }
        };
        if payload.version != 1 {
            return error_response(
                StatusCode::BAD_REQUEST,
                "unsupported clipboard protocol version",
            );
        }
        let id = payload.id.trim();
        if id.is_empty() || id.len() > 128 {
            return error_response(StatusCode::BAD_REQUEST, "invalid clipboard id");
        }
        let removed = self.clipboard.remove(id);
        json_response(
            StatusCode::OK,
            &MobileDeleteClipboardResponse {
                version: 1,
                id: id.to_owned(),
                removed,
            },
        )
    }

    async fn handle_list(&self, query: &str) -> Response<MobileResponseBody> {
        let Ok(params) = parse_query(query) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid query encoding");
        };
        let root_id = query_param(&params, "root").unwrap_or("inbox").to_owned();
        let rel_path = query_param(&params, "path").unwrap_or("").to_owned();
        let config = self.live_config.snapshot_config();
        let Some(root) = config.find_root(&root_id).cloned() else {
            return error_response(StatusCode::NOT_FOUND, "unknown share root");
        };

        let apk_cache = Arc::clone(&self.apk_version_cache);
        let result = spawn_blocking(move || list_directory(&root, &rel_path, &apk_cache)).await;
        match result {
            Ok(Ok(response)) => json_response(StatusCode::OK, &response),
            Ok(Err((status, msg))) => error_response(status, &msg),
            Err(_) => error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "directory listing failed",
            ),
        }
    }

    async fn handle_download(&self, query: &str) -> Response<MobileResponseBody> {
        let Ok(params) = parse_query(query) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid query encoding");
        };
        let root_id = query_param(&params, "root").unwrap_or("inbox").to_owned();
        let Some(rel_path) = query_param(&params, "path").map(str::to_owned) else {
            return error_response(StatusCode::BAD_REQUEST, "missing path parameter");
        };
        if rel_path.trim_matches('/').is_empty() {
            return error_response(StatusCode::BAD_REQUEST, "path must refer to a file");
        }
        let config = self.live_config.snapshot_config();
        let Some(root) = config.find_root(&root_id).cloned() else {
            return error_response(StatusCode::NOT_FOUND, "unknown share root");
        };

        let opened = spawn_blocking(move || open_file_for_download(&root, &rel_path)).await;
        let (mut file, file_len, filename) = match opened {
            Ok(Ok(tuple)) => tuple,
            Ok(Err((status, msg))) => return error_response(status, &msg),
            Err(_) => {
                return error_response(StatusCode::INTERNAL_SERVER_ERROR, "download open failed");
            }
        };

        let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(STREAM_CHANNEL_DEPTH);
        let _reader = spawn_blocking(move || {
            let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx
                            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = tx.blocking_send(Err(error));
                        break;
                    }
                }
            }
        });

        let safe_disp_name = sanitize_header_filename(&filename);
        let builder = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, file_len.to_string())
            .header(
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe_disp_name}\""),
            )
            .header(CACHE_CONTROL, "no-store")
            .header(X_CONTENT_TYPE_OPTIONS, "nosniff");
        let body = MobileResponseBody::stream(rx, Some(file_len));
        builder.body(body).unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Upload validation, pre-stream tombstone gate, streaming hash, post-stream gate, and publish belong in one sequential handler"
    )]
    async fn handle_upload(
        &self,
        request: Request<Incoming>,
        query: &str,
    ) -> Response<MobileResponseBody> {
        let Ok(params) = parse_query(query) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid query encoding");
        };
        let Some(raw_name) = query_param(&params, "name") else {
            return error_response(StatusCode::BAD_REQUEST, "missing name parameter");
        };
        let Ok(clean_name) = validate_upload_filename(raw_name) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid upload filename");
        };

        let expected_sha256 = match parse_sha256_header(request.headers(), HEADER_CONTENT_SHA256) {
            Ok(value) => value,
            Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
        };
        let expected_media_hash =
            match parse_sha256_header(request.headers(), HEADER_MEDIA_PAYLOAD_SHA256) {
                Ok(value) => value,
                Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
            };
        let device_id = parse_device_id(request.headers());
        let (config, active_ledger) = self.live_config.snapshot();

        let max_bytes = config.max_upload_bytes();
        if let Some(len_header) = request.headers().get(CONTENT_LENGTH) {
            let Ok(len_str) = len_header.to_str() else {
                return error_response(StatusCode::BAD_REQUEST, "invalid content-length header");
            };
            let Ok(declared_len) = len_str.trim().parse::<u64>() else {
                return error_response(StatusCode::BAD_REQUEST, "non-numeric content-length");
            };
            if declared_len > max_bytes {
                return error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "upload exceeds configured limit",
                );
            }
        }

        // Fast pre-stream tombstone refusal when the client sends content or media digests.
        if expected_sha256.is_some() || expected_media_hash.is_some() {
            let ledger = Arc::clone(&active_ledger);
            let pre_file = expected_sha256.clone();
            let pre_media = expected_media_hash.clone();
            let pre_tombstone = spawn_blocking(move || {
                let guard = ledger.lock().ok()?;
                guard
                    .active_tombstone_for(pre_file.as_deref(), pre_media.as_deref())
                    .cloned()
            })
            .await;
            if let Ok(Some(tombstone)) = pre_tombstone {
                return tombstoned_conflict_response(tombstone);
            }
        }

        let inbox_dir = config.inbox().path().to_path_buf();
        let seq = self.staging_seq.fetch_add(1, Ordering::Relaxed);
        let staging_path = inbox_dir.join(format!(
            ".teamy-mover-upload-{}-{seq}.part",
            std::process::id()
        ));

        let staging_for_open = staging_path.clone();
        let open_result = spawn_blocking(move || {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staging_for_open)
        })
        .await;
        let Ok(Ok(file)) = open_result else {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not create upload staging file",
            );
        };

        let bundle = match stream_upload_to_file(request.into_body(), file, max_bytes).await {
            Ok(bundle) => bundle,
            Err((status, msg)) => {
                let _ = fs::remove_file(&staging_path);
                return error_response(status, &msg);
            }
        };

        if let Some(expected) = expected_sha256
            && bundle.file_sha256 != expected
        {
            let _ = fs::remove_file(&staging_path);
            return error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "sha256 digest mismatch between client header and received stream",
            );
        }
        if let Some(expected_media) = expected_media_hash
            && bundle.media_payload_hash != expected_media
        {
            let _ = fs::remove_file(&staging_path);
            return error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "media payload digest mismatch between client header and received stream",
            );
        }

        // Authoritative post-stream tombstone check (catches uploads without digest headers).
        let ledger = Arc::clone(&active_ledger);
        let check_file_sha = bundle.file_sha256.clone();
        let check_media_sha = bundle.media_payload_hash.clone();
        let post_tombstone = spawn_blocking(move || {
            let guard = ledger.lock().ok()?;
            guard
                .active_tombstone_for(Some(&check_file_sha), Some(&check_media_sha))
                .cloned()
        })
        .await;
        if let Ok(Some(tombstone)) = post_tombstone {
            let _ = fs::remove_file(&staging_path);
            return tombstoned_conflict_response(tombstone);
        }

        let publish_staging = staging_path.clone();
        let ledger_for_record = active_ledger;
        let record_bundle = bundle.clone();
        let publish_result = spawn_blocking(move || -> Result<String, String> {
            let saved_name = publish_without_clobber(&inbox_dir, &publish_staging, &clean_name)?;
            let final_path = inbox_dir.join(&saved_name);
            let ntfs = NtfsFileIdentity::read_from_path(&final_path);
            let modified_ms = fs::metadata(&final_path)
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(system_time_to_unix_ms);
            if let Ok(mut guard) = ledger_for_record.lock()
                && let Err(err) = guard.record_present(
                    &record_bundle.file_sha256,
                    &record_bundle.media_payload_hash,
                    record_bundle.size_bytes,
                    &final_path.display().to_string(),
                    ntfs,
                    modified_ms,
                    &device_id,
                )
            {
                tracing::warn!(
                    saved_name = %saved_name,
                    %err,
                    "Published upload but failed recording Present event in backup ledger"
                );
            }
            Ok(saved_name)
        })
        .await;

        match publish_result {
            Ok(Ok(saved_name)) => {
                tracing::info!(
                    saved_name = %saved_name,
                    bytes = bundle.size_bytes,
                    sha256 = %bundle.file_sha256,
                    media_payload_hash = %bundle.media_payload_hash,
                    "Published mobile upload to desktop inbox"
                );
                json_response(
                    StatusCode::CREATED,
                    &MobileUploadResponse {
                        saved_name,
                        bytes: bundle.size_bytes,
                        sha256: bundle.file_sha256,
                        media_payload_hash: Some(bundle.media_payload_hash),
                    },
                )
            }
            Ok(Err(msg)) => {
                let _ = fs::remove_file(&staging_path);
                error_response(StatusCode::INTERNAL_SERVER_ERROR, &msg)
            }
            Err(_) => {
                let _ = fs::remove_file(&staging_path);
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "upload publish panicked")
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Batch check validation and verdict mapping are one self-contained endpoint procedure"
    )]
    async fn handle_backup_check(
        &self,
        request: Request<Incoming>,
    ) -> Response<MobileResponseBody> {
        let body = match collect_json_body(request.into_body(), MAX_BACKUP_JSON_BYTES).await {
            Ok(bytes) => bytes,
            Err((status, msg)) => return error_response(status, &msg),
        };
        let payload: MobileBackupCheckRequest = match facet_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid backup check payload: {err}"),
                );
            }
        };
        if payload.version != 1 {
            return error_response(
                StatusCode::BAD_REQUEST,
                "unsupported backup check protocol version",
            );
        }
        if payload.items.len() > MAX_BACKUP_CHECK_ITEMS {
            return error_response(
                StatusCode::BAD_REQUEST,
                "backup check batch exceeds maximum of 512 items",
            );
        }

        let mut normalized_items = Vec::with_capacity(payload.items.len());
        for item in payload.items {
            if item.client_id.trim().is_empty() || item.client_id.len() > 256 {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "each check item requires a non-empty client_id (<= 256 bytes)",
                );
            }
            let file_sha = match item.file_sha256.as_deref() {
                Some(raw) if !raw.trim().is_empty() => match normalize_sha256(raw, "file_sha256") {
                    Ok(valid) => Some(valid),
                    Err(err) => return error_response(StatusCode::BAD_REQUEST, &err.to_string()),
                },
                _ => None,
            };
            let media_sha = match item.media_payload_hash.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    match normalize_sha256(raw, "media_payload_hash") {
                        Ok(valid) => Some(valid),
                        Err(err) => {
                            return error_response(StatusCode::BAD_REQUEST, &err.to_string());
                        }
                    }
                }
                _ => None,
            };
            if file_sha.is_none() && media_sha.is_none() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "each check item requires file_sha256 or media_payload_hash",
                );
            }
            normalized_items.push((item.client_id, file_sha, media_sha));
        }

        let ledger = self.live_config.snapshot_ledger();
        let result = spawn_blocking(move || -> Result<MobileBackupCheckResponse, String> {
            let guard = ledger
                .lock()
                .map_err(|_poison| "backup ledger lock poisoned".to_owned())?;
            let mut results = Vec::with_capacity(normalized_items.len());
            for (client_id, file_sha, media_sha) in normalized_items {
                let verdict = guard.check_item(file_sha.as_deref(), media_sha.as_deref());
                let entry = match verdict {
                    BackupCheckVerdict::Present { existing_path } => MobileBackupCheckResult {
                        client_id,
                        status: "present".to_owned(),
                        existing_path: Some(existing_path),
                        vanished_unrecorded: false,
                        last_known_path: None,
                        tombstone_id: None,
                        tombstone_reason: None,
                        tombstone_by: None,
                        tombstone_at_ms: None,
                    },
                    BackupCheckVerdict::Tombstoned { tombstone } => MobileBackupCheckResult {
                        client_id,
                        status: "tombstoned".to_owned(),
                        existing_path: None,
                        vanished_unrecorded: false,
                        last_known_path: None,
                        tombstone_id: Some(tombstone.tombstone_id),
                        tombstone_reason: Some(tombstone.reason),
                        tombstone_by: Some(tombstone.initiated_by),
                        tombstone_at_ms: Some(tombstone.created_at_unix_ms),
                    },
                    BackupCheckVerdict::Missing {
                        vanished_unrecorded,
                        last_known_path,
                    } => MobileBackupCheckResult {
                        client_id,
                        status: "missing".to_owned(),
                        existing_path: None,
                        vanished_unrecorded,
                        last_known_path,
                        tombstone_id: None,
                        tombstone_reason: None,
                        tombstone_by: None,
                        tombstone_at_ms: None,
                    },
                };
                results.push(entry);
            }
            Ok(MobileBackupCheckResponse {
                version: 1,
                results,
            })
        })
        .await;

        match result {
            Ok(Ok(response)) => json_response(StatusCode::OK, &response),
            Ok(Err(msg)) => error_response(StatusCode::INTERNAL_SERVER_ERROR, &msg),
            Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "backup check panicked"),
        }
    }

    async fn handle_list_tombstones(&self, query: &str) -> Response<MobileResponseBody> {
        let Ok(params) = parse_query(query) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid query encoding");
        };
        let since_ms = match query_param(&params, "since") {
            Some(raw) if !raw.trim().is_empty() => match raw.trim().parse::<i64>() {
                Ok(parsed) => parsed,
                Err(_) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "since query parameter must be an integer Unix millisecond timestamp",
                    );
                }
            },
            _ => 0,
        };

        let ledger = self.live_config.snapshot_ledger();
        let result = spawn_blocking(move || -> Result<MobileTombstoneListResponse, String> {
            let guard = ledger
                .lock()
                .map_err(|_poison| "backup ledger lock poisoned".to_owned())?;
            let tombstones = guard.active_tombstones_since(since_ms);
            let cursor_ms = tombstones
                .last()
                .map_or(since_ms, |rec| rec.created_at_unix_ms);
            Ok(MobileTombstoneListResponse {
                version: 1,
                cursor_ms,
                tombstones,
            })
        })
        .await;

        match result {
            Ok(Ok(response)) => json_response(StatusCode::OK, &response),
            Ok(Err(msg)) => error_response(StatusCode::INTERNAL_SERVER_ERROR, &msg),
            Err(_) => error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tombstone listing panicked",
            ),
        }
    }

    async fn handle_create_tombstone(
        &self,
        request: Request<Incoming>,
    ) -> Response<MobileResponseBody> {
        let body = match collect_json_body(request.into_body(), MAX_CONTROL_JSON_BYTES).await {
            Ok(bytes) => bytes,
            Err((status, msg)) => return error_response(status, &msg),
        };
        let payload: MobileCreateTombstoneRequest = match facet_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid tombstone payload: {err}"),
                );
            }
        };
        if payload.version != 1 {
            return error_response(
                StatusCode::BAD_REQUEST,
                "unsupported tombstone protocol version",
            );
        }

        let ledger = self.live_config.snapshot_ledger();
        let result = spawn_blocking(move || {
            let mut guard = ledger.lock().map_err(|_poison| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ledger lock poisoned".to_owned(),
                )
            })?;
            guard
                .record_tombstone(
                    payload.file_sha256.as_deref(),
                    &payload.media_payload_hash,
                    &payload.initiated_by,
                    payload.scope,
                    &payload.reason,
                )
                .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))
        })
        .await;

        match result {
            Ok(Ok(record)) => json_response(StatusCode::CREATED, &record),
            Ok(Err((status, msg))) => error_response(status, &msg),
            Err(_) => error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tombstone creation panicked",
            ),
        }
    }

    async fn handle_revive_tombstone(
        &self,
        request: Request<Incoming>,
    ) -> Response<MobileResponseBody> {
        let body = match collect_json_body(request.into_body(), MAX_CONTROL_JSON_BYTES).await {
            Ok(bytes) => bytes,
            Err((status, msg)) => return error_response(status, &msg),
        };
        let payload: MobileReviveRequest = match facet_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid revive payload: {err}"),
                );
            }
        };
        if payload.version != 1 {
            return error_response(
                StatusCode::BAD_REQUEST,
                "unsupported revive protocol version",
            );
        }

        let ledger = self.live_config.snapshot_ledger();
        let result = spawn_blocking(move || {
            let mut guard = ledger.lock().map_err(|_poison| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ledger lock poisoned".to_owned(),
                )
            })?;
            guard
                .record_revive(
                    &payload.tombstone_id,
                    &payload.initiated_by,
                    &payload.reason,
                )
                .map_err(|err| {
                    let msg = err.to_string();
                    let status = if msg.contains("unknown tombstone_id") {
                        StatusCode::NOT_FOUND
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    (status, msg)
                })
        })
        .await;

        match result {
            Ok(Ok(record)) => json_response(StatusCode::OK, &record),
            Ok(Err((status, msg))) => error_response(status, &msg),
            Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "revive panicked"),
        }
    }
}

async fn collect_json_body(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let mut out = Vec::new();
    loop {
        let Ok(frame_opt) = timeout(UPLOAD_CHUNK_IDLE_TIMEOUT, body.frame()).await else {
            return Err((
                StatusCode::REQUEST_TIMEOUT,
                "request body timed out".to_owned(),
            ));
        };
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame = frame_res.map_err(|_err| {
            (
                StatusCode::BAD_REQUEST,
                "error reading request body".to_owned(),
            )
        })?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "JSON request body exceeds maximum size".to_owned(),
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(out)
}

async fn stream_upload_to_file(
    mut body: Incoming,
    mut file: fs::File,
    max_bytes: u64,
) -> Result<FileHashBundle, (StatusCode, String)> {
    let mut hasher = FileStreamHasher::new();
    let mut total: u64 = 0;

    loop {
        let Ok(frame_opt) = timeout(UPLOAD_CHUNK_IDLE_TIMEOUT, body.frame()).await else {
            return Err((
                StatusCode::REQUEST_TIMEOUT,
                "upload timed out waiting for body chunk".to_owned(),
            ));
        };
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame = frame_res.map_err(|_err| {
            (
                StatusCode::BAD_REQUEST,
                "error reading upload stream".to_owned(),
            )
        })?;
        if let Ok(chunk) = frame.into_data() {
            if chunk.is_empty() {
                continue;
            }
            let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            total = total.saturating_add(chunk_len);
            if total > max_bytes {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "upload exceeded configured maximum size".to_owned(),
                ));
            }
            hasher.update(&chunk);
            file = spawn_blocking(move || -> std::io::Result<fs::File> {
                file.write_all(&chunk)?;
                Ok(file)
            })
            .await
            .map_err(|_join_err| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upload writer panicked".to_owned(),
                )
            })?
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed writing upload staging file: {error}"),
                )
            })?;
        }
    }

    spawn_blocking(move || -> std::io::Result<()> {
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })
    .await
    .map_err(|_join_err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "upload sync panicked".to_owned(),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed syncing staged upload: {error}"),
        )
    })?;

    Ok(hasher.finish())
}

fn tombstoned_conflict_response(
    tombstone: crate::backup::BackupTombstoneRecord,
) -> Response<MobileResponseBody> {
    let message = format!(
        "file was intentionally deleted ({}) by {}; revive tombstone {} to re-upload",
        tombstone.reason, tombstone.initiated_by, tombstone.tombstone_id
    );
    json_response(
        StatusCode::CONFLICT,
        &MobileUploadTombstonedResponse {
            error: message,
            code: "tombstoned".to_owned(),
            tombstone,
        },
    )
}

fn publish_without_clobber(
    inbox_dir: &Path,
    staging_path: &Path,
    requested_name: &str,
) -> Result<String, String> {
    let (stem, ext) = split_filename(requested_name);
    for attempt in 1_u32..=9999 {
        let candidate_name = if attempt == 1 {
            requested_name.to_owned()
        } else if ext.is_empty() {
            format!("{stem} ({attempt})")
        } else {
            format!("{stem} ({attempt}).{ext}")
        };
        let candidate_path = inbox_dir.join(&candidate_name);
        match fs::hard_link(staging_path, &candidate_path) {
            Ok(()) => {
                let _ = fs::remove_file(staging_path);
                return Ok(candidate_name);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                if candidate_path.exists() {
                    continue;
                }
                fs::rename(staging_path, &candidate_path)
                    .map_err(|rename_err| format!("failed publishing upload: {rename_err}"))?;
                return Ok(candidate_name);
            }
            Err(error) => {
                return Err(format!("failed publishing upload: {error}"));
            }
        }
    }
    Err("could not allocate a unique filename in inbox".to_owned())
}

fn split_filename(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => (&name[..dot], &name[dot + 1..]),
        _ => (name, ""),
    }
}

fn list_directory(
    root: &super::MobileShareRoot,
    rel_path: &str,
    apk_cache: &ApkVersionCache,
) -> Result<MobileListResponse, (StatusCode, String)> {
    let (normalized, resolved) = root
        .resolve_relative(rel_path)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    let meta = fs::symlink_metadata(&resolved)
        .map_err(|_io_err| (StatusCode::NOT_FOUND, "directory not found".to_owned()))?;
    if !meta.is_dir() {
        return Err((
            StatusCode::BAD_REQUEST,
            "path is not a directory".to_owned(),
        ));
    }

    let read_dir = fs::read_dir(&resolved)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    let mut entries = Vec::new();
    for item in read_dir {
        let Ok(entry) = item else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".teamy-mover-upload-") || name.starts_with(".teamy-mover-backup-") {
            continue;
        }
        let entry_path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if is_symlink_or_reparse(&entry_meta) {
            continue;
        }
        let is_dir = entry_meta.is_dir();
        if !is_dir && !entry_meta.is_file() {
            continue;
        }
        let size = if is_dir { 0 } else { entry_meta.len() };
        let modified_unix_ms = entry_meta.modified().ok().and_then(system_time_to_unix_ms);
        let modified_unix = modified_unix_ms.map_or(0, |ms| ms / 1000);
        let created_unix_ms = entry_meta.created().ok().and_then(system_time_to_unix_ms);
        let apk_version = if !is_dir && is_apk_filename(&name) {
            apk_cache.get_or_extract(&entry_path, size, modified_unix_ms)
        } else {
            None
        };
        entries.push(MobileDirEntry {
            name,
            is_dir,
            size,
            modified_unix,
            modified_unix_ms,
            created_unix_ms,
            apk_version,
        });
        if entries.len() >= MAX_LIST_ENTRIES {
            break;
        }
    }

    entries.sort_by(MobileDirEntry::cmp_newest_first);

    Ok(MobileListResponse {
        root: root.id().to_owned(),
        path: normalized,
        entries,
    })
}

fn is_apk_filename(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("apk"))
}

fn system_time_to_unix_ms(ts: SystemTime) -> Option<i64> {
    ts.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
}

fn open_file_for_download(
    root: &super::MobileShareRoot,
    rel_path: &str,
) -> Result<(fs::File, u64, String), (StatusCode, String)> {
    let (_normalized, resolved) = root
        .resolve_relative(rel_path)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    let meta = fs::symlink_metadata(&resolved)
        .map_err(|_io_err| (StatusCode::NOT_FOUND, "file not found".to_owned()))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err((
            StatusCode::BAD_REQUEST,
            "path must be a regular file".to_owned(),
        ));
    }
    let filename = resolved.file_name().map_or_else(
        || "download.bin".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let file = fs::File::open(&resolved)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    Ok((file, meta.len(), filename))
}

fn parse_sha256_header(
    headers: &hyper::HeaderMap,
    header_name: &str,
) -> Result<Option<String>, &'static str> {
    let Some(value) = headers.get(header_name) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|_hdr_err| "invalid sha256 header encoding")?
        .trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("sha256 header must be 64 hex characters");
    }
    Ok(Some(text.to_ascii_lowercase()))
}

fn parse_device_id(headers: &hyper::HeaderMap) -> String {
    let Some(raw) = headers
        .get(HEADER_DEVICE_ID)
        .and_then(|val| val.to_str().ok())
    else {
        return "mobile-upload".to_owned();
    };
    let clean: String = raw
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
        .take(64)
        .collect();
    if clean.is_empty() {
        "mobile-upload".to_owned()
    } else {
        clean
    }
}

fn sanitize_header_filename(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii() && !ch.is_control() && *ch != '"' && *ch != '\\')
        .collect()
}

fn parse_query(query: &str) -> Result<Vec<(String, String)>, ()> {
    let mut pairs = Vec::new();
    if query.is_empty() {
        return Ok(pairs);
    }
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((percent_decode(k)?, percent_decode(v)?));
    }
    Ok(pairs)
}

fn query_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_utf8_err| ())
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn json_response<T: facet::Facet<'static>>(
    status: StatusCode,
    payload: &T,
) -> Response<MobileResponseBody> {
    match facet_json::to_vec(payload) {
        Ok(bytes) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .header(CONTENT_LENGTH, bytes.len().to_string())
            .header(CACHE_CONTROL, "no-store")
            .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
            .body(MobileResponseBody::full(Bytes::from(bytes)))
            .unwrap_or_else(|_| {
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
            }),
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "serialization error"),
    }
}

fn error_response(status: StatusCode, message: &str) -> Response<MobileResponseBody> {
    let body = Bytes::from(format!("{{\"error\":\"{}\"}}", escape_json(message)));
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header(CONTENT_LENGTH, body.len().to_string())
        .header(CACHE_CONTROL, "no-store")
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(MobileResponseBody::full(body))
        .unwrap_or_else(|_| Response::new(MobileResponseBody::empty()))
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
