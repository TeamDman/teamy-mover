use crate::cli::output::CliOutput;
use crate::mobile_serve::MobileServerConfig;
use crate::mobile_serve::run_mobile_http_server;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::Path;
use teamy_cancellation::CancellationScope;

/// Serve an authenticated loopback inbox and optional read-only folders for the Android client.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ServeArgs {
    /// Writable desktop inbox directory where uploaded files are published without clobbering.
    #[facet(args::named)]
    pub inbox_dir: String,
    /// Additional read-only desktop folders exposed for browsing and download (repeatable).
    #[facet(args::named, default)]
    pub read_dir: Vec<String>,
    /// File containing a random 64-hex-character bearer credential.
    #[facet(args::named)]
    pub token_file: String,
    /// TCP port on IPv4 loopback (`127.0.0.1`). Expose remotely only with `tailscale serve`.
    #[facet(args::named, default = 7356)]
    pub port: u16,
    /// Maximum single-file upload size in MiB (default 2048 MiB).
    #[facet(args::named, default = 2048)]
    pub max_upload_mib: u64,
    /// Optional desktop display label shown inside the Android client.
    #[facet(args::named)]
    pub title: Option<String>,
    /// Optional append-only NDJSON backup ledger file path (defaults inside `--inbox-dir`).
    #[facet(args::named)]
    pub ledger_file: Option<String>,
}

impl ServeArgs {
    /// Validate inputs and run the loopback mobile transfer server until cancelled.
    ///
    /// # Errors
    /// Returns an error if configuration, token, or directories are invalid, or if binding fails.
    pub async fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let config = MobileServerConfig::load(
            Path::new(&self.inbox_dir),
            &self.read_dir,
            Path::new(&self.token_file),
            self.port,
            self.max_upload_mib,
            self.title,
            self.ledger_file.as_deref().map(Path::new),
        )?;
        run_mobile_http_server(config, cancellation).await?;
        Ok(CliOutput::none(None))
    }
}
