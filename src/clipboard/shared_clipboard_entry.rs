use eyre::ensure;
use facet::Facet;
use sha2::Digest;
use sha2::Sha256;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

/// Maximum UTF-8 byte length for an optional shared clipboard label.
const MAX_LABEL_BYTES: usize = 128;

/// An intentionally shared clipboard text entry exposed on `/v1/clipboard`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct SharedClipboardEntry {
    /// Stable URL-safe identifier derived from the content digest (`clip-<16-hex>`).
    pub id: String,
    /// Full UTF-8 text payload intentionally shared by the user.
    pub text: String,
    /// Lowercase hexadecimal SHA-256 digest of `text` bytes.
    pub sha256: String,
    /// Origin peer that published this entry (`"desktop"` or `"phone"`).
    pub source: String,
    /// Unix epoch timestamp in milliseconds when the entry was last shared.
    pub shared_at_unix_ms: u64,
    /// Optional human-readable label attached by the sender.
    #[facet(default)]
    pub label: Option<String>,
}

impl SharedClipboardEntry {
    /// Build a compact single-line preview suitable for list rows.
    #[must_use]
    pub fn preview(&self, max_chars: usize) -> String {
        make_clipboard_preview(&self.text, max_chars)
    }

    /// Derive the deterministic URL-safe entry ID from a lowercase 64-hex SHA-256 digest.
    #[must_use]
    pub fn id_from_sha256(sha256: &str) -> String {
        let prefix: String = sha256.chars().take(16).collect();
        format!("clip-{prefix}")
    }
}

/// Compute lowercase hexadecimal SHA-256 of UTF-8 clipboard text.
#[must_use]
pub fn compute_clipboard_sha256(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Collapse runs of whitespace/newlines into single spaces and truncate to `max_chars`.
#[must_use]
pub fn make_clipboard_preview(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut normalized = String::new();
    let mut prev_ws = true;
    let mut count = 0_usize;
    let mut truncated = false;

    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                if count >= max_chars {
                    truncated = true;
                    break;
                }
                normalized.push(' ');
                count += 1;
                prev_ws = true;
            }
        } else if !ch.is_control() {
            if count >= max_chars {
                truncated = true;
                break;
            }
            normalized.push(ch);
            count += 1;
            prev_ws = false;
        }
    }

    let trimmed = normalized.trim_end();
    if truncated {
        let mut out = trimmed.to_owned();
        if out.chars().count() >= max_chars {
            out.pop();
        }
        out.push('…');
        out
    } else {
        trimmed.to_owned()
    }
}

/// Validate and normalize a shared clipboard source identifier (`"desktop"` or `"phone"`).
///
/// # Errors
/// Returns an error if `source` is not `"desktop"` or `"phone"`.
pub fn normalize_clipboard_source(source: &str) -> eyre::Result<String> {
    let normalized = source.trim().to_ascii_lowercase();
    ensure!(
        normalized == "desktop" || normalized == "phone",
        "clipboard source must be \"desktop\" or \"phone\""
    );
    Ok(normalized)
}

/// Validate and normalize an optional short label attached to a shared clipboard entry.
///
/// # Errors
/// Returns an error if the trimmed label exceeds 128 bytes or contains control characters.
pub fn normalize_clipboard_label(label: Option<&str>) -> eyre::Result<Option<String>> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    ensure!(
        trimmed.len() <= MAX_LABEL_BYTES,
        "clipboard label must be at most {MAX_LABEL_BYTES} bytes"
    );
    ensure!(
        !trimmed.chars().any(char::is_control),
        "clipboard label must not contain control characters"
    );
    Ok(Some(trimmed.to_owned()))
}

/// Return the current system wall-clock time as Unix epoch milliseconds.
#[must_use]
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| u64::try_from(dur.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_collapses_whitespace_and_truncates_utf8_safely() {
        assert_eq!(
            make_clipboard_preview("  hello\r\n\tworld  \n again ", 64),
            "hello world again"
        );
        assert_eq!(make_clipboard_preview("abcdefghij", 5), "abcd…");
        assert_eq!(make_clipboard_preview("héllo🌍world", 6), "héllo…");
    }

    #[test]
    fn validates_source_and_label() {
        assert_eq!(normalize_clipboard_source("Desktop").unwrap(), "desktop");
        assert_eq!(normalize_clipboard_source("phone").unwrap(), "phone");
        let _err = normalize_clipboard_source("tablet").unwrap_err();

        assert_eq!(normalize_clipboard_label(Some("  ")).unwrap(), None);
        assert_eq!(
            normalize_clipboard_label(Some("  DB url  ")).unwrap(),
            Some("DB url".to_owned())
        );
        let _err = normalize_clipboard_label(Some("bad\nlabel")).unwrap_err();
    }
}
