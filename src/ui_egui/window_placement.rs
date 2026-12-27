use super::screen_rect::ScreenRect;
use super::window_placement_disk_state::WindowPlacementDiskState;
use eyre::Context;
use eyre::ensure;
use eyre::eyre;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

const PLACEMENT_FILE: &str = "window-placement.json";
const CURRENT_SCHEMA_VERSION: u32 = 1;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validated physical-pixel outer placement for the desktop root window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowPlacement {
    normal_rect: ScreenRect,
    maximized: bool,
}

impl WindowPlacement {
    /// Construct a validated placement, rejecting Win32 minimized sentinel positions.
    #[must_use]
    pub(crate) const fn new(normal_rect: ScreenRect, maximized: bool) -> Option<Self> {
        if normal_rect.is_iconic_sentinel() {
            None
        } else {
            Some(Self {
                normal_rect,
                maximized,
            })
        }
    }

    #[must_use]
    pub(crate) const fn normal_rect(self) -> ScreenRect {
        self.normal_rect
    }

    #[must_use]
    pub(crate) const fn maximized(self) -> bool {
        self.maximized
    }

    /// Read `<app_dir>/window-placement.json`, returning `Ok(None)` when absent.
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read or fails schema validation.
    pub(crate) fn load(app_dir: &Path) -> eyre::Result<Option<Self>> {
        let path = app_dir.join(PLACEMENT_FILE);
        match fs::read(&path) {
            Ok(bytes) => Self::decode(&bytes)
                .map(Some)
                .wrap_err_with(|| format!("invalid window placement at {}", path.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).wrap_err_with(|| format!("reading {}", path.display())),
        }
    }

    /// Atomically save this placement to `<app_dir>/window-placement.json`.
    ///
    /// # Errors
    /// Returns an error when the directory or file cannot be written.
    pub(crate) fn save(self, app_dir: &Path) -> eyre::Result<()> {
        let encoded = self.encode()?;
        fs::create_dir_all(app_dir).wrap_err_with(|| format!("creating {}", app_dir.display()))?;
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temporary = app_dir.join(format!(
            ".window-placement-{}-{seq}.tmp",
            std::process::id()
        ));
        let target = app_dir.join(PLACEMENT_FILE);
        let result: eyre::Result<()> = (|| {
            fs::write(&temporary, encoded)?;
            fs::rename(&temporary, &target)?;
            Ok(())
        })();
        if result.is_err() {
            let _cleanup = fs::remove_file(&temporary);
        }
        result.wrap_err("saving window placement")
    }

    fn decode(bytes: &[u8]) -> eyre::Result<Self> {
        let parsed: WindowPlacementDiskState = facet_json::from_slice(bytes)
            .map_err(|err| eyre!("malformed window placement JSON: {err}"))?;
        ensure!(
            parsed.schema_version == CURRENT_SCHEMA_VERSION,
            "unsupported window placement schema_version {}",
            parsed.schema_version
        );
        let rect = ScreenRect::new(parsed.left, parsed.top, parsed.right, parsed.bottom)
            .ok_or_else(|| eyre!("window placement rectangle must have positive size"))?;
        Self::new(rect, parsed.maximized)
            .ok_or_else(|| eyre!("window placement cannot store minimized sentinel coordinates"))
    }

    fn encode(self) -> eyre::Result<String> {
        facet_json::to_string_pretty(&WindowPlacementDiskState {
            schema_version: CURRENT_SCHEMA_VERSION,
            left: self.normal_rect.left(),
            top: self.normal_rect.top(),
            right: self.normal_rect.right(),
            bottom: self.normal_rect.bottom(),
            maximized: self.maximized,
        })
        .map_err(|err| eyre!("failed serializing window placement: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn round_trips_physical_window_placement_and_rejects_invalid_entries() -> eyre::Result<()> {
        let root = TempDir::new()?;
        assert_eq!(WindowPlacement::load(root.path())?, None);

        let rect = ScreenRect::new(400, 120, 1480, 840).unwrap();
        let expected = WindowPlacement::new(rect, true).unwrap();
        expected.save(root.path())?;
        assert_eq!(WindowPlacement::load(root.path())?, Some(expected));

        let sentinel_err = WindowPlacement::decode(
            br#"{"schema_version":1,"left":-32000,"top":-32000,"right":-31686,"bottom":-31950,"maximized":false}"#,
        )
        .unwrap_err();
        assert!(sentinel_err.to_string().contains("sentinel"));
        Ok(())
    }
}
