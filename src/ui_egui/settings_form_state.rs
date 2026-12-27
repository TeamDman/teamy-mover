use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::normalize_tailscale_https_origin;
use crate::paths::display_canonical_path;
use crate::paths::normalized_path_key;
use eyre::bail;
use eyre::ensure;
use std::path::Path;
use std::path::PathBuf;

/// Editable Settings-tab form state backing full `teamy-mover config` parity in the desktop UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SettingsFormState {
    pub(crate) title_input: String,
    pub(crate) tailscale_origin_input: String,
    pub(crate) origin_user_edited: bool,
    pub(crate) port_input: String,
    pub(crate) max_upload_mib_input: String,
    pub(crate) token_file_input: String,
    pub(crate) ledger_file_input: String,
    pub(crate) confirm_reset_pending: bool,
}

impl SettingsFormState {
    /// Populate editable form inputs from a saved [`ServeProfileConfig`] and any CLI Tailscale
    /// origin override active at startup.
    #[must_use]
    pub(crate) fn from_profile(
        profile: &ServeProfileConfig,
        configured_origin: Option<&str>,
    ) -> Self {
        let tailscale_origin_input = configured_origin
            .map(str::to_owned)
            .or_else(|| profile.tailscale_origin.clone())
            .unwrap_or_default();
        Self {
            title_input: profile.title.clone().unwrap_or_default(),
            tailscale_origin_input,
            origin_user_edited: false,
            port_input: profile.port.to_string(),
            max_upload_mib_input: profile.max_upload_mib.to_string(),
            token_file_input: profile.token_file.clone().unwrap_or_default(),
            ledger_file_input: profile.ledger_file.clone().unwrap_or_default(),
            confirm_reset_pending: false,
        }
    }

    /// Resolve the effective token file path currently represented by the Settings form (falling
    /// back to the profile default when the input is blank).
    #[must_use]
    pub(crate) fn effective_token_file(&self) -> PathBuf {
        let trimmed = self.token_file_input.trim();
        if trimmed.is_empty() {
            ServeProfileConfig::default().resolve_token_file()
        } else {
            PathBuf::from(trimmed)
        }
    }

    /// Resolve the effective backup ledger path currently represented by the Settings form.
    #[must_use]
    pub(crate) fn effective_ledger_file(&self) -> PathBuf {
        let trimmed = self.ledger_file_input.trim();
        if trimmed.is_empty() {
            ServeProfileConfig::default().resolve_ledger_file()
        } else {
            PathBuf::from(trimmed)
        }
    }

    /// Validate all edited Settings fields and produce an updated [`ServeProfileConfig`] preserving
    /// `base.inbox_dir` and `base.read_dirs`.
    ///
    /// # Errors
    /// Returns a clear user-facing validation error if port, upload size, title, or Tailscale
    /// origin violate [`ServeProfileConfig`] invariants.
    pub(crate) fn apply_to_profile(
        &self,
        base: &ServeProfileConfig,
    ) -> eyre::Result<ServeProfileConfig> {
        let port: u16 = self
            .port_input
            .trim()
            .parse()
            .map_err(|_parse_err| eyre::eyre!("Port must be an integer between 1 and 65535"))?;
        ensure!(port != 0, "Port must be between 1 and 65535");

        let max_upload_mib: u64 =
            self.max_upload_mib_input
                .trim()
                .parse()
                .map_err(|_parse_err| {
                    eyre::eyre!("Max upload size must be an integer between 1 and 16384 MiB")
                })?;
        ensure!(
            (1..=16_384).contains(&max_upload_mib),
            "Max upload size must be between 1 and 16384 MiB"
        );

        let title = {
            let trimmed = self.title_input.trim();
            if trimmed.is_empty() {
                None
            } else {
                ensure!(
                    trimmed.len() <= 128 && !trimmed.chars().any(char::is_control),
                    "Display title must be 1..=128 printable characters"
                );
                Some(trimmed.to_owned())
            }
        };

        let tailscale_origin = {
            let trimmed = self.tailscale_origin_input.trim();
            if trimmed.is_empty() {
                None
            } else {
                let Some(valid) = normalize_tailscale_https_origin(trimmed) else {
                    bail!(
                        "Invalid Tailscale HTTPS origin `{trimmed}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
                    );
                };
                Some(valid)
            }
        };

        let token_file = optional_trimmed_path(&self.token_file_input);
        let ledger_file = optional_trimmed_path(&self.ledger_file_input);

        let mut updated = base.clone();
        updated.port = port;
        updated.max_upload_mib = max_upload_mib;
        updated.title = title;
        updated.tailscale_origin = tailscale_origin;
        updated.token_file = token_file;
        updated.ledger_file = ledger_file;
        updated.normalize_and_validate()?;
        Ok(updated)
    }

    /// Whether the saved `profile.port` differs from the currently listening loopback port.
    #[must_use]
    pub(crate) const fn requires_port_restart(
        saved_profile: &ServeProfileConfig,
        bound_port: u16,
    ) -> bool {
        saved_profile.port != bound_port
    }

    /// Whether the saved effective token file differs from the active token file loaded at startup.
    #[must_use]
    pub(crate) fn requires_token_restart(
        saved_profile: &ServeProfileConfig,
        active_token_file: &Path,
    ) -> bool {
        let saved_key =
            normalized_path_key(&display_canonical_path(&saved_profile.resolve_token_file()));
        let active_key = normalized_path_key(&display_canonical_path(active_token_file));
        saved_key != active_key
    }
}

fn optional_trimmed_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_applies_settings_form_fields() -> eyre::Result<()> {
        let base = ServeProfileConfig {
            inbox_dir: Some(r"D:\Inbox".to_owned()),
            read_dirs: vec![r"D:\Photos".to_owned()],
            ..ServeProfileConfig::default()
        };
        let mut form = SettingsFormState::from_profile(&base, None);
        form.title_input = "  Desk Station  ".to_owned();
        form.tailscale_origin_input = "https://Desk.Tailnet.ts.net:8444/".to_owned();
        form.port_input = "7455".to_owned();
        form.max_upload_mib_input = "1024".to_owned();
        form.token_file_input = r"D:\Config\token.txt".to_owned();
        form.ledger_file_input = r"D:\Config\ledger.ndjson".to_owned();

        let updated = form.apply_to_profile(&base)?;
        assert_eq!(updated.inbox_dir, base.inbox_dir);
        assert_eq!(updated.read_dirs, base.read_dirs);
        assert_eq!(updated.title.as_deref(), Some("Desk Station"));
        assert_eq!(
            updated.tailscale_origin.as_deref(),
            Some("https://desk.tailnet.ts.net:8444")
        );
        assert_eq!(updated.port, 7455);
        assert_eq!(updated.max_upload_mib, 1024);
        assert_eq!(updated.token_file.as_deref(), Some(r"D:\Config\token.txt"));
        assert_eq!(
            updated.ledger_file.as_deref(),
            Some(r"D:\Config\ledger.ndjson")
        );
        assert!(SettingsFormState::requires_port_restart(&updated, 7356));
        assert!(!SettingsFormState::requires_port_restart(&updated, 7455));
        assert!(SettingsFormState::requires_token_restart(
            &updated,
            Path::new(r"D:\Other\token.txt")
        ));
        assert!(!SettingsFormState::requires_token_restart(
            &updated,
            Path::new(r"D:\Config\token.txt")
        ));

        // Clearing optional inputs resets them to None cleanly.
        form.title_input.clear();
        form.tailscale_origin_input.clear();
        form.token_file_input.clear();
        form.ledger_file_input.clear();
        let cleared = form.apply_to_profile(&base)?;
        assert_eq!(cleared.title, None);
        assert_eq!(cleared.tailscale_origin, None);
        assert_eq!(cleared.token_file, None);
        assert_eq!(cleared.ledger_file, None);
        Ok(())
    }

    #[test]
    fn rejects_invalid_port_upload_limit_and_origin() {
        let base = ServeProfileConfig::default();

        let mut bad_port = SettingsFormState::from_profile(&base, None);
        bad_port.port_input = "0".to_owned();
        let _ = bad_port.apply_to_profile(&base).unwrap_err();

        let mut non_numeric_port = SettingsFormState::from_profile(&base, None);
        non_numeric_port.port_input = "abc".to_owned();
        let _ = non_numeric_port.apply_to_profile(&base).unwrap_err();

        let mut bad_upload = SettingsFormState::from_profile(&base, None);
        bad_upload.max_upload_mib_input = "20000".to_owned();
        let _ = bad_upload.apply_to_profile(&base).unwrap_err();

        let mut bad_origin = SettingsFormState::from_profile(&base, None);
        bad_origin.tailscale_origin_input = "http://desk.tailnet.ts.net:8444".to_owned();
        let _ = bad_origin.apply_to_profile(&base).unwrap_err();
    }
}
