use std::time::Duration;
use std::time::Instant;

const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_secs(2);

/// Tracks dual file-count and byte-count throughput and emits structured `tracing::info!`
/// progress events with both raw numeric fields and human-readable byte/duration fields.
#[derive(Debug)]
pub struct ReconcileProgressTracker {
    phase: &'static str,
    started_at: Instant,
    last_emit: Instant,
    files_total: u64,
    bytes_total: u64,
    files_processed: u64,
    bytes_processed: u64,
}

impl ReconcileProgressTracker {
    #[must_use]
    pub fn new(phase: &'static str, files_total: u64, bytes_total: u64) -> Self {
        let now = Instant::now();
        Self {
            phase,
            started_at: now,
            last_emit: now,
            files_total,
            bytes_total,
            files_processed: 0,
            bytes_processed: 0,
        }
    }

    pub fn record(&mut self, bytes: u64) {
        self.files_processed = self.files_processed.saturating_add(1);
        self.bytes_processed = self.bytes_processed.saturating_add(bytes);
        if self.last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            self.emit();
        }
    }

    pub fn emit(&mut self) {
        let elapsed = self.started_at.elapsed();
        let elapsed_secs = elapsed.as_secs_f64();
        let files_remaining = self.files_total.saturating_sub(self.files_processed);
        let bytes_remaining = self.bytes_total.saturating_sub(self.bytes_processed);

        let files_per_sec = if elapsed_secs > 0.0 {
            self.files_processed as f64 / elapsed_secs
        } else {
            0.0
        };
        let bytes_per_sec = if elapsed_secs > 0.0 {
            self.bytes_processed as f64 / elapsed_secs
        } else {
            0.0
        };
        let mib_per_sec = bytes_per_sec / (1024.0 * 1024.0);

        let eta_by_files_secs = if files_per_sec > 0.0 {
            Some((files_remaining as f64 / files_per_sec).round() as u64)
        } else {
            None
        };
        let eta_by_bytes_secs = if bytes_per_sec > 0.0 {
            Some((bytes_remaining as f64 / bytes_per_sec).round() as u64)
        } else {
            None
        };

        let bytes_processed_human = format_bytes_human(self.bytes_processed);
        let bytes_remaining_human = format_bytes_human(bytes_remaining);
        let bytes_total_human = format_bytes_human(self.bytes_total);
        let bytes_per_sec_human = format!("{}/s", format_bytes_human(bytes_per_sec.round() as u64));
        let elapsed_human = format_duration_human(elapsed.as_secs());
        let eta_by_files_human = eta_by_files_secs.map(format_duration_human);
        let eta_by_bytes_human = eta_by_bytes_secs.map(format_duration_human);

        tracing::info!(
            phase = self.phase,
            files_processed = self.files_processed,
            files_remaining,
            files_total = self.files_total,
            bytes_processed = self.bytes_processed,
            bytes_processed_human = %bytes_processed_human,
            bytes_remaining,
            bytes_remaining_human = %bytes_remaining_human,
            bytes_total = self.bytes_total,
            bytes_total_human = %bytes_total_human,
            elapsed_secs = format_args!("{elapsed_secs:.1}"),
            elapsed_human = %elapsed_human,
            files_per_sec = format_args!("{files_per_sec:.1}"),
            mib_per_sec = format_args!("{mib_per_sec:.2}"),
            bytes_per_sec_human = %bytes_per_sec_human,
            eta_by_files_secs,
            eta_by_files_human = eta_by_files_human.as_deref().unwrap_or("unknown"),
            eta_by_bytes_secs,
            eta_by_bytes_human = eta_by_bytes_human.as_deref().unwrap_or("unknown"),
            "reconcile progress"
        );
        self.last_emit = Instant::now();
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_duration_human(total_secs: u64) -> String {
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m {secs}s")
    } else if minutes > 0 {
        format!("{minutes}m {secs}s")
    } else {
        format!("{secs}s")
    }
}
