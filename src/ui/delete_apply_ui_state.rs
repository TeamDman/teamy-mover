use crate::delete::DeleteApplyLiveProgress;
use crate::delete::DeleteApplyPhase;
use crate::delete::DeleteMode;
use ratatui::Frame;
use ratatui::layout::Constraint;
use ratatui::layout::Direction;
use ratatui::layout::Layout;
use ratatui::style::Color;
use ratatui::style::Modifier;
use ratatui::style::Style;
use ratatui::text::Line;
use ratatui::text::Span;
use ratatui::widgets::LineGauge;
use ratatui::widgets::Paragraph;
use std::fmt::Write;
use std::time::Duration;

/// Snapshot rendered into the fixed-height inline Ratatui progress panel for `delete apply`.
#[derive(Debug)]
pub struct DeleteApplyUiState<'a> {
    pub progress: &'a DeleteApplyLiveProgress,
    pub elapsed: Duration,
    pub dropped_logs: u64,
}

impl DeleteApplyUiState<'_> {
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "display progress ratio tolerates f64 mantissa rounding"
    )]
    pub fn progress_ratio(&self) -> f64 {
        let phase = self.progress.phase();
        if phase == DeleteApplyPhase::Completed {
            return 1.0;
        }
        let total_bytes = self.progress.total_bytes();
        let deleted_bytes = self.progress.bytes_deleted().min(total_bytes);
        if total_bytes > 0 {
            return ((deleted_bytes as f64) / (total_bytes as f64)).clamp(0.0, 1.0);
        }
        let total_files = self.progress.total_files();
        let deleted_files = self.progress.files_deleted().min(total_files);
        if total_files > 0 {
            return ((deleted_files as f64) / (total_files as f64)).clamp(0.0, 1.0);
        }
        let total_entries = self.progress.total_entries();
        if total_entries > 0 {
            let done = self
                .progress
                .completed_entries()
                .saturating_add(self.progress.failed_entries());
            return ((done as f64) / (total_entries as f64)).clamp(0.0, 1.0);
        }
        0.0
    }

    /// Render the compact inline progress panel using fixed-width numeric columns so live counters
    /// never shift adjacent text horizontally.
    #[expect(
        clippy::too_many_lines,
        reason = "renders the fixed-row inline progress dashboard procedurally in one readable pass"
    )]
    #[expect(
        clippy::cast_precision_loss,
        reason = "human-readable throughput and ETA calculations tolerate f64 rounding"
    )]
    pub fn render(&self, frame: &mut Frame<'_>) {
        let area = frame.area();
        if area.height == 0 || area.width == 0 {
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(u16::from(area.height >= 4)),
            ])
            .split(area);

        let phase = self.progress.phase();
        let elapsed_secs = self.elapsed.as_secs_f64();
        let total_files = self.progress.total_files();
        let deleted_files = self.progress.files_deleted().min(total_files);
        let verified_files = self.progress.files_verified().min(total_files);
        let total_bytes = self.progress.total_bytes();
        let deleted_bytes = self.progress.bytes_deleted().min(total_bytes);

        let throughput_label = if elapsed_secs >= 0.25 && deleted_bytes > 0 {
            let bps = (deleted_bytes as f64) / elapsed_secs;
            format!(" | {:>9}/s", format_bytes_f64(bps))
        } else {
            String::new()
        };

        let eta_label = if elapsed_secs >= 0.5 && deleted_bytes > 0 && deleted_bytes < total_bytes {
            let remaining = total_bytes.saturating_sub(deleted_bytes) as f64;
            let bps = (deleted_bytes as f64) / elapsed_secs;
            if bps > 1.0 {
                format!(" | ETA {:>5}", format_eta_secs(remaining / bps))
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        // Row 1: Phase + fixed-width elapsed / files / bytes / throughput / ETA.
        let mut header_spans = vec![
            Span::styled(
                format!("{:<12}", phase.label()),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" {elapsed_secs:>5.1}s | ")),
            Span::raw(format!(
                "{:>6}/{:<6} files | ",
                format_count(deleted_files),
                format_count(total_files)
            )),
            Span::styled(
                format!("{:>10}", format_bytes(deleted_bytes)),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" / {:<10}", format_bytes(total_bytes))),
        ];
        if !throughput_label.is_empty() {
            header_spans.push(Span::styled(
                throughput_label,
                Style::default().fg(Color::Yellow),
            ));
        }
        if !eta_label.is_empty() {
            header_spans.push(Span::styled(
                eta_label,
                Style::default().fg(Color::DarkGray),
            ));
        }
        frame.render_widget(Paragraph::new(Line::from(header_spans)), chunks[0]);

        // Row 2: Progress gauge + entries + mode + verified / failed summary.
        if chunks[1].height > 0 {
            let ratio = self.progress_ratio();
            let done_entries = self
                .progress
                .completed_entries()
                .saturating_add(self.progress.failed_entries());
            let total_entries = self.progress.total_entries();
            let failed = self.progress.failed_entries();
            let mode_str = match self.progress.mode() {
                Some(DeleteMode::Permanent) => "permanent",
                Some(DeleteMode::RecycleBin) => "recycle-bin",
                None => "...",
            };
            let mut gauge_label = format!(
                "{:>5.1}% | {:>3}/{:<3} entries | {mode_str}",
                ratio * 100.0,
                done_entries,
                total_entries
            );
            if verified_files > deleted_files && deleted_files == 0 && total_files > 0 {
                let _ = write!(
                    gauge_label,
                    " | verified {}/{}",
                    format_count(verified_files),
                    format_count(total_files)
                );
            }
            if failed > 0 {
                let _ = write!(gauge_label, " | {failed} failed");
            }
            gauge_label.push(' ');

            let gauge = LineGauge::default()
                .ratio(ratio)
                .label(gauge_label)
                .filled_style(Style::default().fg(if failed > 0 {
                    Color::Yellow
                } else {
                    Color::Cyan
                }))
                .unfilled_style(Style::default().fg(Color::DarkGray));
            frame.render_widget(gauge, chunks[1]);
        }

        // Middle rows: Per-root live progress sorted by planned bytes descending.
        let body_rows = usize::from(chunks[2].height);
        if body_rows > 0 {
            let roots = self.progress.roots();
            let mut lines: Vec<Line<'_>> = Vec::with_capacity(body_rows);
            for root in roots.iter().take(body_rows) {
                let done = root.completed_entries();
                let failed = root.failed_entries();
                let verified = root.files_verified().min(root.planned_files);
                let deleted = root.files_deleted().min(root.planned_files);
                let bytes = root.bytes_deleted().min(root.planned_bytes);

                let (status_text, status_color) = if failed > 0 {
                    (format!("{failed} failed"), Color::Red)
                } else if done >= root.planned_entries && root.planned_entries > 0 {
                    (
                        format!("done ({} files)", format_count(root.planned_files)),
                        Color::Green,
                    )
                } else if deleted > 0 {
                    (
                        format!(
                            "deleting {}/{} files",
                            format_count(deleted),
                            format_count(root.planned_files)
                        ),
                        Color::Cyan,
                    )
                } else if verified > 0 {
                    (
                        format!(
                            "verifying {}/{} files",
                            format_count(verified),
                            format_count(root.planned_files)
                        ),
                        Color::Yellow,
                    )
                } else {
                    ("queued".to_string(), Color::DarkGray)
                };

                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{:>10}", format_bytes(bytes)),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(
                        format!(" / {:<10} ", format_bytes(root.planned_bytes)),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("{:<26} ", truncate_chars(&root.label, 26)),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(status_text, Style::default().fg(status_color)),
                ]));
            }
            if lines.is_empty() {
                let active = self.progress.active_entries();
                if !active.is_empty() {
                    let preview: String = active.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
                    lines.push(Line::from(Span::styled(
                        format!("Working: {preview}"),
                        Style::default().fg(Color::DarkGray),
                    )));
                }
            }
            frame.render_widget(Paragraph::new(lines), chunks[2]);
        }

        // Footer row.
        if chunks[3].height > 0 {
            let mut footer = vec![Span::styled(
                "Ctrl+C: cancel (drains in-flight & saves checkpoint)",
                Style::default().fg(Color::DarkGray),
            )];
            let pruned = self.progress.empty_dirs_pruned();
            if pruned > 0 {
                footer.push(Span::styled(
                    format!("  |  {pruned} empty root(s) removed"),
                    Style::default().fg(Color::Green),
                ));
            }
            if self.dropped_logs > 0 {
                footer.push(Span::styled(
                    format!("  |  {} log(s) evicted", self.dropped_logs),
                    Style::default().fg(Color::Yellow),
                ));
            }
            frame.render_widget(Paragraph::new(Line::from(footer)), chunks[3]);
        }
    }
}

#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "human-readable IEC byte formatting rounds to 1-2 decimal places"
)]
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    format_bytes_f64(bytes as f64)
}

fn format_bytes_f64(value: f64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{value:.0} B")
    }
}

#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "human-readable compact count display rounds to 1 decimal place"
)]
pub fn format_count(count: u64) -> String {
    if count >= 1_000_000 {
        format!("{:.1}M", (count as f64) / 1_000_000.0)
    } else if count >= 10_000 {
        format!("{:.1}k", (count as f64) / 1_000.0)
    } else {
        count.to_string()
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped nonnegative ETA seconds fit safely in u64"
)]
fn format_eta_secs(secs: f64) -> String {
    let total = secs.clamp(0.0, 359_999.0).round() as u64;
    if total >= 3600 {
        format!("{}h{:02}m", total / 3600, (total % 3600) / 60)
    } else if total >= 60 {
        format!("{}m{:02}s", total / 60, total % 60)
    } else {
        format!("{total}s")
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delete::DeleteRootId;
    use crate::delete::DeleteRootLiveProgress;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::sync::Arc;

    #[test]
    fn renders_delete_apply_dashboard_cleanly_in_test_backend() {
        let live = DeleteApplyLiveProgress::new();
        let root = Arc::new(DeleteRootLiveProgress::new(
            Some(DeleteRootId::new(1)),
            "cloud_terrastodon".to_string(),
            3,
            1000,
            10 * 1024 * 1024 * 1024,
        ));
        live.configure_plan(
            DeleteMode::Permanent,
            3,
            1000,
            10 * 1024 * 1024 * 1024,
            vec![Arc::clone(&root)],
        );
        live.set_phase(DeleteApplyPhase::Applying);
        live.record_deleted_files(Some(&root), 500, 5 * 1024 * 1024 * 1024);

        let ui = DeleteApplyUiState {
            progress: &live,
            elapsed: Duration::from_secs(2),
            dropped_logs: 0,
        };

        let mut terminal = Terminal::new(TestBackend::new(100, 8)).unwrap();
        terminal.draw(|frame| ui.render(frame)).unwrap();

        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(rendered.contains("Deleting"));
        assert!(rendered.contains("cloud_terrastodon"));
        assert!(rendered.contains("5.00 GiB"));
        assert!(rendered.contains("permanent"));
    }
}
