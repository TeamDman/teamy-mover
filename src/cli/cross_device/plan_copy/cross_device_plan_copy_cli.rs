use crate::cli::output::CliOutput;
use crate::cross_device::AdsPolicy;
use crate::cross_device::CrossDeviceCopyAction;
use crate::cross_device::CrossDeviceCopyPlan;
use crate::cross_device::DeviceEndpoint;
use arbitrary::Arbitrary;
use eyre::bail;
use facet::Facet;
use figue as args;
use std::path::Path;
use std::time::Duration;

/// Create a new versioned cross-device copy plan JSON with an explicit ADS policy.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct CrossDevicePlanCopyArgs {
    /// Output path for the new plan JSON (existing files are never overwritten).
    #[facet(args::named)]
    pub plan_file: String,
    /// Human-readable plan name.
    #[facet(args::named)]
    pub plan_name: String,
    /// Local Windows source file path.
    #[facet(args::named)]
    pub source_windows: String,
    /// Optional local Windows destination file path.
    #[facet(args::named)]
    pub dest_windows: Option<String>,
    /// Optional Android destination device identifier (requires `--dest-android-bucket` and `--dest-android-path`).
    #[facet(args::named)]
    pub dest_android_device: Option<String>,
    /// Optional Android destination bucket (for example `Downloads/TeamyMover`).
    #[facet(args::named)]
    pub dest_android_bucket: Option<String>,
    /// Optional Android destination relative path (forward slashes).
    #[facet(args::named)]
    pub dest_android_path: Option<String>,
    /// Optional Linux destination host (requires `--dest-linux-path`).
    #[facet(args::named)]
    pub dest_linux_host: Option<String>,
    /// Optional Linux destination path.
    #[facet(args::named)]
    pub dest_linux_path: Option<String>,
    /// Explicit NTFS Alternate Data Stream policy (`drop-ephemeral`, `preserve-all`, or `fail-on-any-ads`).
    #[facet(args::named, default)]
    pub ads_policy: AdsPolicy,
    /// Human-readable reason explaining why this copy is planned.
    #[facet(args::named)]
    pub reason: String,
}

impl CrossDevicePlanCopyArgs {
    /// Validate arguments, write the brand-new version-1 plan JSON, and emit the saved plan.
    ///
    /// # Errors
    /// Returns an error if destination flags are ambiguous or incomplete, validation fails, or
    /// `plan_file` already exists.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let mut destinations = Vec::new();
        if let Some(path) = self.dest_windows {
            destinations.push(DeviceEndpoint::LocalWindows { path });
        }
        if self.dest_android_device.is_some()
            || self.dest_android_bucket.is_some()
            || self.dest_android_path.is_some()
        {
            let (Some(device_id), Some(bucket), Some(relative_path)) = (
                self.dest_android_device,
                self.dest_android_bucket,
                self.dest_android_path,
            ) else {
                bail!(
                    "--dest-android-device, --dest-android-bucket, and --dest-android-path must all be provided together"
                );
            };
            destinations.push(DeviceEndpoint::RemoteAndroid {
                device_id,
                bucket,
                relative_path,
            });
        }
        if self.dest_linux_host.is_some() || self.dest_linux_path.is_some() {
            let (Some(host), Some(path)) = (self.dest_linux_host, self.dest_linux_path) else {
                bail!("--dest-linux-host and --dest-linux-path must be provided together");
            };
            destinations.push(DeviceEndpoint::RemoteLinux { host, path });
        }
        if destinations.len() != 1 {
            bail!(
                "specify exactly one destination endpoint (--dest-windows, --dest-android-*, or --dest-linux-*)"
            );
        }
        let destination = destinations.remove(0);

        let plan = CrossDeviceCopyPlan::new(
            &self.plan_name,
            vec![CrossDeviceCopyAction {
                id: 1,
                source: DeviceEndpoint::LocalWindows {
                    path: self.source_windows,
                },
                destination,
                ads_policy: self.ads_policy,
                reason: self.reason,
            }],
        )?;
        plan.save_new(Path::new(&self.plan_file))?;
        Ok(CliOutput::facet(plan, Some(Duration::from_secs(3))))
    }
}
