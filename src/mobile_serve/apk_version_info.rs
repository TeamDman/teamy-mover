use facet::Facet;

/// Version and package metadata extracted from an Android `.apk` archive's binary
/// `AndroidManifest.xml`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct ApkVersionInfo {
    /// Android application package identifier (`manifest@package`), e.g. `app.teamy.mover`.
    #[facet(default, skip_serializing_if = Option::is_none)]
    pub package_name: Option<String>,
    /// Human-readable Android version string (`android:versionName`), e.g. `0.3.2`.
    #[facet(default, skip_serializing_if = Option::is_none)]
    pub version_name: Option<String>,
    /// Monotonic Android version code (`android:versionCode` combined with optional high 32-bit
    /// `android:versionCodeMajor`), e.g. `6`.
    #[facet(default, skip_serializing_if = Option::is_none)]
    pub version_code: Option<u64>,
}

impl ApkVersionInfo {
    /// Returns `true` when none of `package_name`, `version_name`, or `version_code` are present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.package_name.is_none() && self.version_name.is_none() && self.version_code.is_none()
    }

    /// Format a concise version badge suitable for browse rows, such as `"v0.30 (30)"` or
    /// `"v0.3.2 (6)"`.
    #[must_use]
    pub fn display_badge(&self) -> Option<String> {
        let normalized_name = self
            .version_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(normalize_version_name);

        match (normalized_name, self.version_code) {
            (Some(name), Some(code)) => Some(format!("{name} ({code})")),
            (Some(name), None) => Some(name),
            (None, Some(code)) => Some(format!("code {code}")),
            (None, None) => None,
        }
    }
}

fn normalize_version_name(raw: &str) -> String {
    let mut chars = raw.chars();
    match (chars.next(), chars.next()) {
        (Some('v' | 'V'), Some(next)) if next.is_ascii_digit() => {
            format!("v{}", &raw[1..])
        }
        _ => format!("v{raw}"),
    }
}

#[cfg(test)]
mod tests {
    use super::ApkVersionInfo;

    #[test]
    fn formats_display_badges_consistently() {
        let full = ApkVersionInfo {
            package_name: Some("app.teamy.mover".to_owned()),
            version_name: Some("0.3.2".to_owned()),
            version_code: Some(6),
        };
        assert_eq!(full.display_badge().as_deref(), Some("v0.3.2 (6)"));

        let prefixed = ApkVersionInfo {
            package_name: None,
            version_name: Some("v0.30".to_owned()),
            version_code: Some(30),
        };
        assert_eq!(prefixed.display_badge().as_deref(), Some("v0.30 (30)"));

        let uppercase_v = ApkVersionInfo {
            package_name: None,
            version_name: Some("V2.1.0".to_owned()),
            version_code: Some(21),
        };
        assert_eq!(uppercase_v.display_badge().as_deref(), Some("v2.1.0 (21)"));

        let name_only = ApkVersionInfo {
            package_name: None,
            version_name: Some("1.4-beta".to_owned()),
            version_code: None,
        };
        assert_eq!(name_only.display_badge().as_deref(), Some("v1.4-beta"));

        let code_only = ApkVersionInfo {
            package_name: Some("com.example.app".to_owned()),
            version_name: None,
            version_code: Some(42),
        };
        assert_eq!(code_only.display_badge().as_deref(), Some("code 42"));

        let package_only = ApkVersionInfo {
            package_name: Some("com.example.app".to_owned()),
            version_name: None,
            version_code: None,
        };
        assert_eq!(package_only.display_badge(), None);
    }

    #[test]
    fn json_omits_none_fields_and_round_trips() -> eyre::Result<()> {
        let partial = ApkVersionInfo {
            package_name: None,
            version_name: Some("0.30".to_owned()),
            version_code: Some(30),
        };
        let encoded = facet_json::to_string(&partial)?;
        assert!(!encoded.contains("package_name"));
        assert!(encoded.contains("\"version_name\":\"0.30\""));
        assert!(encoded.contains("\"version_code\":30"));

        let decoded: ApkVersionInfo = facet_json::from_str(&encoded)?;
        assert_eq!(decoded, partial);
        Ok(())
    }
}
