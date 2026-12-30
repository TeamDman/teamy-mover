use super::ApkVersionInfo;
use facet::Facet;
use std::cmp::Ordering;

/// One directory entry returned by `GET /v1/list`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileDirEntry {
    /// Entry filename (single path component).
    pub name: String,
    /// Whether this entry is a subdirectory.
    pub is_dir: bool,
    /// File length in bytes (`0` for directories).
    pub size: u64,
    /// Last-modified timestamp as whole Unix seconds (UTC), or `0` if unavailable.
    pub modified_unix: i64,
    /// Last-modified timestamp as whole Unix milliseconds (UTC), when available.
    #[facet(default)]
    pub modified_unix_ms: Option<i64>,
    /// Creation timestamp as whole Unix milliseconds (UTC), when available from the OS.
    #[facet(default)]
    pub created_unix_ms: Option<i64>,
    /// Extracted Android manifest version and package metadata for `.apk` entries, when readable.
    #[facet(default, skip_serializing_if = Option::is_none)]
    pub apk_version: Option<ApkVersionInfo>,
}

impl MobileDirEntry {
    /// Effective modification timestamp in Unix milliseconds, falling back to `modified_unix * 1000`
    /// when deserialized from an older peer that omitted `modified_unix_ms`.
    #[must_use]
    pub const fn effective_modified_unix_ms(&self) -> i64 {
        match self.modified_unix_ms {
            Some(ms) => ms,
            None => self.modified_unix.saturating_mul(1000),
        }
    }

    /// Compare entries for mobile browsing: subdirectories first, then newest-modified first,
    /// then case-insensitive filename ascending with exact filename tie-breaker.
    #[must_use]
    pub fn cmp_newest_first(&self, other: &Self) -> Ordering {
        other
            .is_dir
            .cmp(&self.is_dir)
            .then_with(|| {
                other
                    .effective_modified_unix_ms()
                    .cmp(&self.effective_modified_unix_ms())
            })
            .then_with(|| self.name.to_lowercase().cmp(&other.name.to_lowercase()))
            .then_with(|| self.name.cmp(&other.name))
    }
}

#[cfg(test)]
mod tests {
    use super::ApkVersionInfo;
    use super::MobileDirEntry;

    #[test]
    fn deserializes_legacy_entry_without_ms_or_created_timestamps() -> eyre::Result<()> {
        let raw = r#"{"name":"notes.txt","is_dir":false,"size":42,"modified_unix":1760000123}"#;
        let entry: MobileDirEntry = facet_json::from_str(raw)?;
        assert_eq!(entry.name, "notes.txt");
        assert!(!entry.is_dir);
        assert_eq!(entry.size, 42);
        assert_eq!(entry.modified_unix, 1_760_000_123);
        assert_eq!(entry.modified_unix_ms, None);
        assert_eq!(entry.created_unix_ms, None);
        assert_eq!(entry.apk_version, None);
        assert_eq!(entry.effective_modified_unix_ms(), 1_760_000_123_000);
        Ok(())
    }

    #[test]
    fn round_trips_millisecond_created_timestamps_and_optional_apk_version() -> eyre::Result<()> {
        let plain = MobileDirEntry {
            name: "notes.txt".to_owned(),
            is_dir: false,
            size: 42,
            modified_unix: 1_760_000_600,
            modified_unix_ms: Some(1_760_000_600_750),
            created_unix_ms: Some(1_760_000_599_120),
            apk_version: None,
        };
        let encoded_plain = facet_json::to_string(&plain)?;
        assert!(!encoded_plain.contains("apk_version"));

        let entry = MobileDirEntry {
            name: "teamy-mover-android-0.3.3.apk".to_owned(),
            is_dir: false,
            size: 128_512,
            modified_unix: 1_760_000_600,
            modified_unix_ms: Some(1_760_000_600_750),
            created_unix_ms: Some(1_760_000_599_120),
            apk_version: Some(ApkVersionInfo {
                package_name: Some("app.teamy.mover".to_owned()),
                version_name: Some("0.3.3".to_owned()),
                version_code: Some(7),
            }),
        };
        let encoded = facet_json::to_string(&entry)?;
        assert!(encoded.contains("\"modified_unix\":1760000600"));
        assert!(encoded.contains("\"modified_unix_ms\":1760000600750"));
        assert!(encoded.contains("\"created_unix_ms\":1760000599120"));
        assert!(encoded.contains("\"apk_version\""));
        assert!(encoded.contains("\"version_name\":\"0.3.3\""));
        assert!(encoded.contains("\"version_code\":7"));
        let decoded: MobileDirEntry = facet_json::from_str(&encoded)?;
        assert_eq!(decoded, entry);
        assert_eq!(decoded.effective_modified_unix_ms(), 1_760_000_600_750);
        Ok(())
    }

    #[test]
    fn sorts_directories_first_then_newest_modified_then_name() {
        let mut entries = [
            MobileDirEntry {
                name: "older.apk".to_owned(),
                is_dir: false,
                size: 100,
                modified_unix: 1_760_000_100,
                modified_unix_ms: Some(1_760_000_100_000),
                created_unix_ms: None,
                apk_version: None,
            },
            MobileDirEntry {
                name: "Beta.apk".to_owned(),
                is_dir: false,
                size: 100,
                modified_unix: 1_760_000_500,
                modified_unix_ms: Some(1_760_000_500_200),
                created_unix_ms: None,
                apk_version: None,
            },
            MobileDirEntry {
                name: "alpha.apk".to_owned(),
                is_dir: false,
                size: 100,
                modified_unix: 1_760_000_500,
                modified_unix_ms: Some(1_760_000_500_200),
                created_unix_ms: None,
                apk_version: None,
            },
            MobileDirEntry {
                name: "subsecond-newest.apk".to_owned(),
                is_dir: false,
                size: 100,
                modified_unix: 1_760_000_500,
                modified_unix_ms: Some(1_760_000_500_850),
                created_unix_ms: None,
                apk_version: None,
            },
            MobileDirEntry {
                name: "docs".to_owned(),
                is_dir: true,
                size: 0,
                modified_unix: 1_760_000_010,
                modified_unix_ms: Some(1_760_000_010_000),
                created_unix_ms: None,
                apk_version: None,
            },
        ];

        entries.sort_by(MobileDirEntry::cmp_newest_first);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "docs",
                "subsecond-newest.apk",
                "alpha.apk",
                "Beta.apk",
                "older.apk",
            ]
        );
    }
}
