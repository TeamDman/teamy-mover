use super::MobileDirEntry;
use super::MobileInfoResponse;
use super::MobileListResponse;
use super::MobileResponseBody;
use super::MobileServerConfig;
use super::MobileUploadResponse;
use super::mobile_share_root::is_symlink_or_reparse;
use super::mobile_share_root::validate_upload_filename;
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
use sha2::Digest;
use sha2::Sha256;
use std::fs;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::UNIX_EPOCH;
use tokio::sync::mpsc;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_CHANNEL_DEPTH: usize = 4;
const MAX_LIST_ENTRIES: usize = 2048;
const UPLOAD_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HEADER_CONTENT_SHA256: &str = "x-content-sha256";

/// Request handler for the authenticated loopback mobile transfer API (`v1`).
#[derive(Debug)]
pub struct MobileTransferService {
    config: Arc<MobileServerConfig>,
    staging_seq: AtomicU64,
}

impl MobileTransferService {
    /// Construct a new transfer service from validated server configuration.
    #[must_use]
    pub fn new(config: Arc<MobileServerConfig>) -> Self {
        Self {
            config,
            staging_seq: AtomicU64::new(1),
        }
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
            (Method::GET | Method::POST, _) => error_response(StatusCode::NOT_FOUND, "not found"),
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
        headers.next().is_none() && self.config.authorize_bearer(token)
    }

    fn handle_info(&self) -> Response<MobileResponseBody> {
        let payload = MobileInfoResponse {
            version: 1,
            title: self.config.title().to_owned(),
            max_upload_bytes: self.config.max_upload_bytes(),
            roots: self
                .config
                .roots()
                .iter()
                .map(super::MobileShareRoot::info)
                .collect(),
        };
        json_response(StatusCode::OK, &payload)
    }

    async fn handle_list(&self, query: &str) -> Response<MobileResponseBody> {
        let Ok(params) = parse_query(query) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid query encoding");
        };
        let root_id = query_param(&params, "root").unwrap_or("inbox").to_owned();
        let rel_path = query_param(&params, "path").unwrap_or("").to_owned();
        let Some(root) = self.config.find_root(&root_id).cloned() else {
            return error_response(StatusCode::NOT_FOUND, "unknown share root");
        };

        let result = spawn_blocking(move || list_directory(&root, &rel_path)).await;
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
        let Some(root) = self.config.find_root(&root_id).cloned() else {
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

        let expected_sha256 = match parse_expected_sha256(request.headers()) {
            Ok(value) => value,
            Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
        };
        let max_bytes = self.config.max_upload_bytes();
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

        let inbox_dir = self.config.inbox().path().to_path_buf();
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

        let stream_outcome = stream_upload_to_file(request.into_body(), file, max_bytes).await;
        let (written_bytes, actual_sha256) = match stream_outcome {
            Ok(pair) => pair,
            Err((status, msg)) => {
                let _ = fs::remove_file(&staging_path);
                return error_response(status, &msg);
            }
        };

        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            let _ = fs::remove_file(&staging_path);
            return error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "sha256 digest mismatch between client header and received stream",
            );
        }

        let publish_staging = staging_path.clone();
        let publish_result = spawn_blocking(move || {
            publish_without_clobber(&inbox_dir, &publish_staging, &clean_name)
        })
        .await;
        match publish_result {
            Ok(Ok(saved_name)) => {
                tracing::info!(
                    saved_name = %saved_name,
                    bytes = written_bytes,
                    sha256 = %actual_sha256,
                    "Published mobile upload to desktop inbox"
                );
                json_response(
                    StatusCode::CREATED,
                    &MobileUploadResponse {
                        saved_name,
                        bytes: written_bytes,
                        sha256: actual_sha256,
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
}

async fn stream_upload_to_file(
    mut body: Incoming,
    mut file: fs::File,
    max_bytes: u64,
) -> Result<(u64, String), (StatusCode, String)> {
    let mut hasher = Sha256::new();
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

    let digest = format!("{:x}", hasher.finalize());
    Ok((total, digest))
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
        if name.starts_with(".teamy-mover-upload-") {
            continue;
        }
        let Ok(entry_meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if is_symlink_or_reparse(&entry_meta) {
            continue;
        }
        let is_dir = entry_meta.is_dir();
        if !is_dir && !entry_meta.is_file() {
            continue;
        }
        let modified_unix = entry_meta
            .modified()
            .ok()
            .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
            .and_then(|dur| i64::try_from(dur.as_secs()).ok())
            .unwrap_or(0);
        entries.push(MobileDirEntry {
            name,
            is_dir,
            size: if is_dir { 0 } else { entry_meta.len() },
            modified_unix,
        });
        if entries.len() >= MAX_LIST_ENTRIES {
            break;
        }
    }

    entries.sort_by(|lhs, rhs| {
        rhs.is_dir
            .cmp(&lhs.is_dir)
            .then_with(|| lhs.name.to_lowercase().cmp(&rhs.name.to_lowercase()))
    });

    Ok(MobileListResponse {
        root: root.id().to_owned(),
        path: normalized,
        entries,
    })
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

fn parse_expected_sha256(headers: &hyper::HeaderMap) -> Result<Option<String>, &'static str> {
    let Some(value) = headers.get(HEADER_CONTENT_SHA256) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|_hdr_err| "invalid x-content-sha256 header")?
        .trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("x-content-sha256 must be 64 hex characters");
    }
    Ok(Some(text.to_ascii_lowercase()))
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
