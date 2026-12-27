use crate::cli::output::CliOutput;
use crate::clipboard::write_current_clipboard_text;
use crate::mobile_serve::ConnectionStringReport;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::probe_tailscale_serve_origin;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use std::time::Duration;

/// Output or copy the one-line Android connection string (`teamy-mover:v1 <origin> <token>`).
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigConnectionStringArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
    /// Optional Tailscale HTTPS origin override (`https://<host>.<tailnet>.ts.net[:port]`).
    #[facet(args::named)]
    pub tailscale_origin: Option<String>,
    /// Optional loopback TCP port override used when auto-detecting `tailscale serve` routes.
    #[facet(args::named)]
    pub port: Option<u16>,
    /// Optional bearer credential file override (auto-generated if missing).
    #[facet(args::named)]
    pub token_file: Option<String>,
    /// Copy the resolved connection string to the Windows clipboard.
    #[facet(args::named, default)]
    pub copy: bool,
    /// Suppress stdout output (useful together with `--copy`).
    #[facet(args::named, default)]
    pub quiet: bool,
}

impl ConfigConnectionStringArgs {
    /// Resolve the Tailscale origin and bearer credential, optionally copy the connection string
    /// to the clipboard, and emit it unless `--quiet` is set.
    ///
    /// # Errors
    /// Returns an error if config loading fails, overrides are invalid, no Tailscale HTTPS origin
    /// is configured or detected, or clipboard copying fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let profile = ServeProfileConfig::load_or_default(&config_path)?;
        let (origin, connection_string) = profile.resolve_connection_string_with_probe(
            self.tailscale_origin.as_deref(),
            self.port,
            self.token_file.as_deref(),
            probe_tailscale_serve_origin,
        )?;

        if self.copy {
            write_current_clipboard_text(&connection_string)?;
        }

        if self.quiet {
            return Ok(CliOutput::none(Some(Duration::from_secs(5))));
        }

        let report = ConnectionStringReport {
            origin,
            connection_string: connection_string.clone(),
            copied: self.copy,
        };
        Ok(CliOutput::facet_with_plain_text(
            report,
            connection_string,
            Some(Duration::from_secs(5)),
        ))
    }
}
