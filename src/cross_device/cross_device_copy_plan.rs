use super::CrossDeviceCopyAction;
use eyre::Context;
use eyre::ensure;
use facet::Facet;
use jiff::Timestamp;
use std::collections::HashSet;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// Supported on-disk cross-device copy plan schema version.
pub const CROSS_DEVICE_PLAN_VERSION: u32 = 1;

/// Versioned, reviewable cross-device copy plan JSON document (`version = 1`).
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct CrossDeviceCopyPlan {
    /// Explicit schema version (currently `1`; unsupported versions fail closed).
    pub version: u32,
    /// Human-readable plan name.
    pub plan_name: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// Ordered copy actions with explicit endpoints and ADS policies.
    pub actions: Vec<CrossDeviceCopyAction>,
}

impl CrossDeviceCopyPlan {
    /// Construct a new version-1 cross-device copy plan stamped with the current UTC time.
    ///
    /// # Errors
    /// Returns an error if `plan_name` is empty or any action fails structural validation.
    pub fn new(plan_name: &str, actions: Vec<CrossDeviceCopyAction>) -> eyre::Result<Self> {
        let plan = Self {
            version: CROSS_DEVICE_PLAN_VERSION,
            plan_name: plan_name.trim().to_owned(),
            created_at: Timestamp::now().to_string(),
            actions,
        };
        plan.validate_structure()?;
        Ok(plan)
    }

    /// Read and validate a cross-device copy plan JSON file, failing closed on unsupported
    /// schema versions, unknown fields, or duplicate action IDs.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or validating `path` fails.
    pub fn load(path: &Path) -> eyre::Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read cross-device plan '{}'", path.display()))?;
        Self::parse_json(&raw)
    }

    /// Parse and validate a cross-device copy plan from JSON text.
    ///
    /// # Errors
    /// Returns an error if the JSON is malformed, contains unknown fields, uses an unsupported
    /// version, or fails structural validation.
    pub fn parse_json(raw: &str) -> eyre::Result<Self> {
        let plan: Self = facet_json::from_str(raw)
            .map_err(|err| eyre::eyre!("invalid cross-device copy plan JSON: {err}"))?;
        plan.validate_structure()?;
        Ok(plan)
    }

    /// Write this plan to a brand-new file (`create_new`, never clobbering an existing file).
    ///
    /// # Errors
    /// Returns an error if the destination file already exists or writing fails.
    pub fn save_new(&self, path: &Path) -> eyre::Result<()> {
        self.validate_structure()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory for '{}'", path.display()))?;
        }
        let json = facet_json::to_string_pretty(self)
            .wrap_err("failed serializing cross-device copy plan")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!(
                    "failed to create new cross-device plan '{}' (existing files are never overwritten)",
                    path.display()
                )
            })?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }

    /// Validate schema version, non-empty plan name, unique action IDs, and endpoint syntax.
    ///
    /// # Errors
    /// Returns an error if any structural invariant is violated.
    pub fn validate_structure(&self) -> eyre::Result<()> {
        ensure!(
            self.version == CROSS_DEVICE_PLAN_VERSION,
            "unsupported cross-device copy plan version {} (expected {})",
            self.version,
            CROSS_DEVICE_PLAN_VERSION
        );
        ensure!(
            !self.plan_name.trim().is_empty(),
            "cross-device plan_name must not be empty"
        );
        let mut seen_ids = HashSet::with_capacity(self.actions.len());
        for action in &self.actions {
            ensure!(action.id > 0, "action id must be greater than zero");
            ensure!(
                seen_ids.insert(action.id),
                "duplicate cross-device action id {}",
                action.id
            );
            ensure!(
                !action.reason.trim().is_empty(),
                "action {} requires a non-empty reason",
                action.id
            );
            ensure!(
                action.source != action.destination,
                "action {} source and destination endpoints must differ",
                action.id
            );
            action.source.validate()?;
            action.destination.validate()?;
        }
        Ok(())
    }
}
