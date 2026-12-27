use super::normalize_tailscale_https_origin;
use std::process::Command;

/// Best-effort lookup of a live `tailscale serve` HTTPS route targeting `127.0.0.1:<port>`.
///
/// Invoke off any GUI render thread because spawning `tailscale` performs synchronous process I/O.
#[must_use]
pub fn probe_tailscale_serve_origin(port: u16) -> Option<String> {
    let mut cmd = Command::new("tailscale");
    cmd.args(["serve", "status", "--json"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    extract_tailscale_origin_for_port(&stdout, port)
}

/// Parse `tailscale serve status --json` output and find the `https://*.ts.net[:port]` endpoint
/// whose proxy target matches `127.0.0.1:<port>` or `localhost:<port>`.
#[must_use]
pub fn extract_tailscale_origin_for_port(json_text: &str, port: u16) -> Option<String> {
    let web_idx = json_text.find("\"Web\"")?;
    let after_web = &json_text[web_idx..];
    let targets = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
    ];

    let mut search_from = 0_usize;
    while let Some(rel_ts) = after_web[search_from..].find(".ts.net") {
        let ts_pos = search_from + rel_ts;
        let quote_start = after_web[..ts_pos].rfind('"')?;
        let quote_end = ts_pos + after_web[ts_pos..].find('"')?;
        let host_port = &after_web[quote_start + 1..quote_end];
        let after_key = &after_web[quote_end + 1..];

        // Inspect only up to the next `.ts.net` host entry inside `"Web"`.
        let block_end = after_key.find(".ts.net").unwrap_or(after_key.len());
        let host_block = &after_key[..block_end];
        if targets.iter().any(|target| {
            host_block.contains(&format!("\"{target}\""))
                || host_block.contains(&format!("\"{target}/\""))
        }) && let Some(origin) =
            normalize_tailscale_https_origin(&format!("https://{host_port}"))
        {
            return Some(origin);
        }

        search_from = quote_end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tailscale_origin_matching_loopback_port() {
        let sample = r#"{
            "TCP": { "8444": { "HTTPS": true } },
            "Web": {
                "other.example.ts.net:8443": {
                    "Handlers": { "/": { "Proxy": "http://127.0.0.1:9999" } }
                },
                "desktop.example.ts.net:8444": {
                    "Handlers": { "/": { "Proxy": "http://127.0.0.1:7356" } }
                }
            }
        }"#;
        assert_eq!(
            extract_tailscale_origin_for_port(sample, 7356).as_deref(),
            Some("https://desktop.example.ts.net:8444")
        );
        assert_eq!(extract_tailscale_origin_for_port(sample, 7777), None);
    }

    #[test]
    fn extracts_localhost_proxy_target_with_trailing_slash() {
        let sample = r#"{
            "Web": {
                "peer.example.ts.net:443": {
                    "Handlers": { "/": { "Proxy": "http://localhost:7356/" } }
                }
            }
        }"#;
        assert_eq!(
            extract_tailscale_origin_for_port(sample, 7356).as_deref(),
            Some("https://peer.example.ts.net:443")
        );
    }
}
