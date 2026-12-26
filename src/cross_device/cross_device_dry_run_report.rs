use super::AdsPolicy;
use super::CrossDeviceActionReport;
use super::CrossDeviceCopyAction;
use super::CrossDeviceCopyPlan;
use super::DeviceEndpoint;
use crate::mobile_serve::is_symlink_or_reparse;
use crate::reconcile::ReadOnlyPath;
use crate::reconcile::list_named_streams;
use facet::Facet;
use std::fs;
use std::path::Path;

/// Read-only dry-run report evaluating every action in a [`CrossDeviceCopyPlan`].
///
/// Leaves source files, destination files, and plan JSON completely unchanged.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct CrossDeviceDryRunReport {
    /// Schema version of the evaluated plan.
    pub version: u32,
    /// Plan name.
    pub plan_name: String,
    /// `true` only when every action passed all read-only checks.
    pub ready: bool,
    /// Per-action inspection results.
    pub actions: Vec<CrossDeviceActionReport>,
}

impl CrossDeviceDryRunReport {
    /// Evaluate `plan` using read-only filesystem metadata and NTFS ADS enumeration.
    ///
    /// # Errors
    /// Returns an error only if `plan` fails structural validation; per-action metadata or ADS
    /// policy conflicts are captured inside [`Self::actions`] with `ready = false`.
    pub fn evaluate(plan: &CrossDeviceCopyPlan) -> eyre::Result<Self> {
        plan.validate_structure()?;
        let actions: Vec<CrossDeviceActionReport> =
            plan.actions.iter().map(evaluate_action).collect();
        let ready = !actions.is_empty() && actions.iter().all(|report| report.valid);
        Ok(Self {
            version: plan.version,
            plan_name: plan.plan_name.clone(),
            ready,
            actions,
        })
    }
}

fn evaluate_action(action: &CrossDeviceCopyAction) -> CrossDeviceActionReport {
    let mut report = CrossDeviceActionReport {
        id: action.id,
        valid: true,
        ads_policy: action.ads_policy,
        source_size_bytes: None,
        detected_streams: Vec::new(),
        streams_to_preserve: Vec::new(),
        streams_to_drop: Vec::new(),
        blocking_streams: Vec::new(),
        issues: Vec::new(),
    };

    if let DeviceEndpoint::LocalWindows { path } = &action.source {
        inspect_local_windows_source(Path::new(path), action, &mut report);
    }

    if let DeviceEndpoint::LocalWindows { path } = &action.destination {
        let dest = Path::new(path);
        if dest.exists() {
            report.valid = false;
            report.issues.push(format!(
                "local destination already exists (no-clobber policy): '{}'",
                dest.display()
            ));
        }
    }

    report
}

fn inspect_local_windows_source(
    source_path: &Path,
    action: &CrossDeviceCopyAction,
    report: &mut CrossDeviceActionReport,
) {
    let meta = match fs::symlink_metadata(source_path) {
        Ok(meta) => meta,
        Err(err) => {
            report.valid = false;
            report.issues.push(format!(
                "source file could not be inspected '{}': {err}",
                source_path.display()
            ));
            return;
        }
    };
    if is_symlink_or_reparse(&meta) {
        report.valid = false;
        report.issues.push(format!(
            "source path is a symlink or reparse point and is not approved: '{}'",
            source_path.display()
        ));
        return;
    }
    if !meta.is_file() {
        report.valid = false;
        report.issues.push(format!(
            "source path must be a regular file: '{}'",
            source_path.display()
        ));
        return;
    }

    report.source_size_bytes = Some(meta.len());

    let streams = match list_named_streams(ReadOnlyPath::from_path(source_path)) {
        Ok(streams) => streams,
        Err(err) => {
            report.valid = false;
            report.issues.push(format!(
                "failed enumerating NTFS alternate data streams for '{}': {err}",
                source_path.display()
            ));
            return;
        }
    };

    report.detected_streams = streams
        .iter()
        .map(|stream| stream.as_str().to_owned())
        .collect();

    let dest_supports_ads = action.destination.supports_ntfs_ads();
    for stream_name in &report.detected_streams {
        match action.ads_policy {
            AdsPolicy::FailOnAnyAds => {
                report.blocking_streams.push(stream_name.clone());
            }
            AdsPolicy::PreserveAll => {
                if dest_supports_ads {
                    report.streams_to_preserve.push(stream_name.clone());
                } else {
                    report.blocking_streams.push(stream_name.clone());
                }
            }
            AdsPolicy::DropEphemeral => {
                if AdsPolicy::is_ephemeral_stream(stream_name) {
                    report.streams_to_drop.push(stream_name.clone());
                } else if dest_supports_ads {
                    report.streams_to_preserve.push(stream_name.clone());
                } else {
                    report.blocking_streams.push(stream_name.clone());
                }
            }
        }
    }

    if !report.blocking_streams.is_empty() {
        report.valid = false;
        let joined = report.blocking_streams.join(", ");
        let detail = match action.ads_policy {
            AdsPolicy::FailOnAnyAds => format!(
                "source carries named alternate data streams [{joined}] rejected by fail-on-any-ads policy"
            ),
            AdsPolicy::PreserveAll => format!(
                "destination endpoint does not support NTFS alternate data streams; cannot preserve [{joined}]"
            ),
            AdsPolicy::DropEphemeral => format!(
                "destination endpoint does not support NTFS alternate data streams and non-ephemeral streams [{joined}] cannot be dropped"
            ),
        };
        report.issues.push(detail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn android_dest(name: &str) -> DeviceEndpoint {
        DeviceEndpoint::RemoteAndroid {
            device_id: "phone-1".to_owned(),
            bucket: "Downloads/TeamyMover".to_owned(),
            relative_path: name.to_owned(),
        }
    }

    #[test]
    fn plan_rejects_unknown_version_and_unknown_fields() {
        let bad_version =
            r#"{"version":2,"plan_name":"p","created_at":"2026-01-01T00:00:00Z","actions":[]}"#;
        let _err = CrossDeviceCopyPlan::parse_json(bad_version).unwrap_err();

        let bad_field = r#"{"version":1,"plan_name":"p","created_at":"2026-01-01T00:00:00Z","extra":1,"actions":[]}"#;
        let _err = CrossDeviceCopyPlan::parse_json(bad_field).unwrap_err();
    }

    #[cfg(windows)]
    #[test]
    fn windows_ads_policies_enforce_preserve_drop_ephemeral_and_fail_closed() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let zone_file = tmp.path().join("downloaded.jpg");
        fs::write(&zone_file, b"image-bytes")?;
        fs::write(
            format!("{}:Zone.Identifier", zone_file.display()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )?;

        let custom_file = tmp.path().join("custom_ads.jpg");
        fs::write(&custom_file, b"image-bytes-2")?;
        fs::write(
            format!("{}:Zone.Identifier", custom_file.display()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )?;
        fs::write(
            format!("{}:CustomMetadata", custom_file.display()),
            b"important-side-stream",
        )?;

        let win_dest = DeviceEndpoint::LocalWindows {
            path: tmp.path().join("copy.jpg").display().to_string(),
        };

        // 1. FailOnAnyAds blocks Zone.Identifier
        let fail_plan = CrossDeviceCopyPlan::new(
            "fail-on-ads",
            vec![CrossDeviceCopyAction {
                id: 1,
                source: DeviceEndpoint::LocalWindows {
                    path: zone_file.display().to_string(),
                },
                destination: android_dest("downloaded.jpg"),
                ads_policy: AdsPolicy::FailOnAnyAds,
                reason: "strict check".to_owned(),
            }],
        )?;
        let fail_report = CrossDeviceDryRunReport::evaluate(&fail_plan)?;
        assert!(!fail_report.ready);
        assert_eq!(
            fail_report.actions[0].blocking_streams,
            vec!["Zone.Identifier"]
        );

        // 2. PreserveAll blocks Android target, allows LocalWindows NTFS target
        let preserve_android = CrossDeviceCopyPlan::new(
            "preserve-android",
            vec![CrossDeviceCopyAction {
                id: 1,
                source: DeviceEndpoint::LocalWindows {
                    path: zone_file.display().to_string(),
                },
                destination: android_dest("downloaded.jpg"),
                ads_policy: AdsPolicy::PreserveAll,
                reason: "preserve test".to_owned(),
            }],
        )?;
        let pa_report = CrossDeviceDryRunReport::evaluate(&preserve_android)?;
        assert!(!pa_report.ready);
        assert_eq!(
            pa_report.actions[0].blocking_streams,
            vec!["Zone.Identifier"]
        );

        let preserve_win = CrossDeviceCopyPlan::new(
            "preserve-win",
            vec![CrossDeviceCopyAction {
                id: 1,
                source: DeviceEndpoint::LocalWindows {
                    path: zone_file.display().to_string(),
                },
                destination: win_dest,
                ads_policy: AdsPolicy::PreserveAll,
                reason: "local ntfs copy".to_owned(),
            }],
        )?;
        let pw_report = CrossDeviceDryRunReport::evaluate(&preserve_win)?;
        assert!(pw_report.ready);
        assert_eq!(
            pw_report.actions[0].streams_to_preserve,
            vec!["Zone.Identifier"]
        );

        // 3. DropEphemeral allows Zone.Identifier-only copy to Android, blocks CustomMetadata
        let drop_ok = CrossDeviceCopyPlan::new(
            "drop-zone-only",
            vec![CrossDeviceCopyAction {
                id: 1,
                source: DeviceEndpoint::LocalWindows {
                    path: zone_file.display().to_string(),
                },
                destination: android_dest("downloaded.jpg"),
                ads_policy: AdsPolicy::DropEphemeral,
                reason: "push to phone".to_owned(),
            }],
        )?;
        let drop_ok_report = CrossDeviceDryRunReport::evaluate(&drop_ok)?;
        assert!(drop_ok_report.ready);
        assert_eq!(
            drop_ok_report.actions[0].streams_to_drop,
            vec!["Zone.Identifier"]
        );
        assert_eq!(drop_ok_report.actions[0].blocking_streams.len(), 0);

        let drop_blocked = CrossDeviceCopyPlan::new(
            "drop-custom-blocked",
            vec![CrossDeviceCopyAction {
                id: 1,
                source: DeviceEndpoint::LocalWindows {
                    path: custom_file.display().to_string(),
                },
                destination: android_dest("custom_ads.jpg"),
                ads_policy: AdsPolicy::DropEphemeral,
                reason: "push custom ads".to_owned(),
            }],
        )?;
        let drop_blocked_report = CrossDeviceDryRunReport::evaluate(&drop_blocked)?;
        assert!(!drop_blocked_report.ready);
        assert_eq!(
            drop_blocked_report.actions[0].streams_to_drop,
            vec!["Zone.Identifier"]
        );
        assert_eq!(
            drop_blocked_report.actions[0].blocking_streams,
            vec!["CustomMetadata"]
        );

        // Dry-run never mutates source or its Zone.Identifier stream
        assert_eq!(fs::read(&zone_file)?, b"image-bytes");
        assert!(
            fs::read_to_string(format!("{}:Zone.Identifier", zone_file.display()))?
                .contains("ZoneId=3")
        );
        Ok(())
    }
}
