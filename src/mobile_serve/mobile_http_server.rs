use super::LiveMobileServerConfig;
use super::MobileServerConfig;
use super::MobileTransferService;
use crate::clipboard::SharedClipboardStore;
use eyre::Context;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::rt::TokioTimer;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use teamy_cancellation::CancellationScope;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// Bind `127.0.0.1:<port>` and serve the authenticated mobile transfer HTTP/1.1 API until cancelled.
///
/// # Errors
/// Returns an error if binding the loopback port or accepting connections fails.
pub async fn run_mobile_http_server(
    config: MobileServerConfig,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    run_mobile_http_server_with_clipboard(
        config,
        Arc::new(SharedClipboardStore::new()),
        cancellation,
    )
    .await
}

/// Bind `127.0.0.1:<port>` and serve the authenticated mobile transfer & clipboard HTTP/1.1 API
/// sharing `clipboard` with an in-process desktop window until cancelled.
///
/// # Errors
/// Returns an error if binding the loopback port or accepting connections fails.
pub async fn run_mobile_http_server_with_clipboard(
    config: MobileServerConfig,
    clipboard: Arc<SharedClipboardStore>,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    let port = config.port();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .wrap_err_with(|| format!("could not bind loopback port 127.0.0.1:{port}"))?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        listen = %local_addr,
        inbox = %config.inbox().path().display(),
        roots = config.roots().len(),
        max_upload_bytes = config.max_upload_bytes(),
        "Teamy Mover mobile transfer server listening on loopback (expose privately via `tailscale serve`)"
    );
    serve_on_listener_with_clipboard(listener, Arc::new(config), clipboard, cancellation).await
}

/// Serve requests on an already-bound [`TcpListener`] (also used directly by integration tests).
///
/// # Errors
/// Returns an error if accepting a TCP connection fails.
pub async fn serve_on_listener(
    listener: TcpListener,
    config: Arc<MobileServerConfig>,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    serve_on_listener_with_clipboard(
        listener,
        config,
        Arc::new(SharedClipboardStore::new()),
        cancellation,
    )
    .await
}

/// Serve requests on an already-bound [`TcpListener`] backed by a shared [`SharedClipboardStore`].
///
/// # Errors
/// Returns an error if accepting a TCP connection fails.
pub async fn serve_on_listener_with_clipboard(
    listener: TcpListener,
    config: Arc<MobileServerConfig>,
    clipboard: Arc<SharedClipboardStore>,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    let live_config = LiveMobileServerConfig::open(config)?;
    serve_on_listener_with_live_state(listener, live_config, clipboard, cancellation).await
}

/// Serve requests on an already-bound [`TcpListener`] backed by a hot-reloadable
/// [`LiveMobileServerConfig`] and a shared [`SharedClipboardStore`].
///
/// # Errors
/// Returns an error if accepting a TCP connection fails.
pub async fn serve_on_listener_with_live_state(
    listener: TcpListener,
    live_config: LiveMobileServerConfig,
    clipboard: Arc<SharedClipboardStore>,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    let service = Arc::new(MobileTransferService::open_with_live_state(
        live_config,
        clipboard,
    ));
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    loop {
        let (socket, peer): (_, SocketAddr) = tokio::select! {
            () = cancellation.cancelled() => break,
            incoming = listener.accept() => incoming.wrap_err("loopback accept failed")?,
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let handler = Arc::clone(&service);
        let _task = tokio::spawn(async move {
            let svc = service_fn(move |request| {
                let handler = Arc::clone(&handler);
                async move { Ok::<_, Infallible>(handler.handle(request).await) }
            });
            let mut http = http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_headers(32)
                .keep_alive(false);
            match http
                .serve_connection(TokioIo::new(socket), svc)
                .without_shutdown()
                .await
            {
                Ok(parts) => {
                    let mut stream = parts.io.into_inner();
                    let _ = stream.shutdown().await;
                    let mut drain = [0_u8; 4096];
                    let _ = timeout(Duration::from_millis(200), async {
                        let mut drained = 0_usize;
                        while drained < 256 * 1024 {
                            match stream.read(&mut drain).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => drained += n,
                            }
                        }
                    })
                    .await;
                }
                Err(error) => {
                    tracing::debug!(%peer, %error, "Loopback mobile transfer connection ended");
                }
            }
            drop(permit);
        });
    }

    Ok(())
}
