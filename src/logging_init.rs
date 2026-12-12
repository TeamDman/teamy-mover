use crate::cli::global_args::GlobalArgs;
use eyre::bail;
use std::collections::VecDeque;
use std::io::Write;
use std::io::{self};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use teamy_cancellation::CancellationToken;
use tracing::Metadata;
use tracing::debug;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Registry;
use tracing_subscriber::filter::FilterExt;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::util::SubscriberInitExt;

const MAX_BUFFERED_LOG_RECORDS: usize = 512;
const MAX_RECORD_BYTES: usize = 8 * 1024;

#[derive(Debug, Default)]
struct BufferedLogsInner {
    next_seq: usize,
    entries: VecDeque<(usize, String)>,
    dropped_count: u64,
}

/// Shared handle connecting human `stderr` tracing output to an active inline Ratatui viewport.
///
/// When inactive, tracing events write directly to `stderr`. While active, formatted ANSI records
/// queue into a bounded buffer so the inline terminal can print them into native terminal
/// scrollback above the viewport without corrupting the screen.
#[derive(Clone, Debug)]
pub struct TerminalLoggingHandle {
    inner: Arc<Mutex<BufferedLogsInner>>,
    active: Arc<AtomicBool>,
}

impl TerminalLoggingHandle {
    #[must_use]
    pub fn inactive() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BufferedLogsInner::default())),
            active: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Release);
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.dropped_count
    }

    /// Snapshot all formatted records with sequence greater than `*cursor`, advancing `*cursor` to
    /// the last returned sequence without acknowledging them yet.
    #[must_use]
    pub fn formatted_records_since(&self, cursor: &mut usize) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for (seq, text) in &guard.entries {
            if *seq > *cursor {
                out.push(text.clone());
                *cursor = *seq;
            }
        }
        out
    }

    /// Acknowledge records up through `cursor` after they have been printed cleanly.
    pub fn acknowledge_through(&self, cursor: usize) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard
            .entries
            .front()
            .is_some_and(|(seq, _)| *seq <= cursor)
        {
            guard.entries.pop_front();
        }
    }

    /// Flush any remaining unprinted records directly to `stderr` after the inline viewport closes.
    ///
    /// # Errors
    /// Returns an error if writing or flushing `stderr` fails.
    pub fn flush_remaining_to_stderr(&self, cursor: &mut usize) -> io::Result<()> {
        let mut through = *cursor;
        let pending = self.formatted_records_since(&mut through);
        if !pending.is_empty() {
            let mut stderr = io::stderr().lock();
            for record in &pending {
                writeln!(stderr, "{record}")?;
            }
            stderr.flush()?;
        }
        self.acknowledge_through(through);
        *cursor = through;
        Ok(())
    }

    fn push_record(&self, mut text: String) {
        while text.ends_with(['\n', '\r']) {
            text.pop();
        }
        if text.is_empty() {
            return;
        }
        if text.len() > MAX_RECORD_BYTES {
            let mut cut = MAX_RECORD_BYTES;
            while cut > 0 && !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
            text.push('…');
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        while guard.entries.len() >= MAX_BUFFERED_LOG_RECORDS {
            guard.entries.pop_front();
            guard.dropped_count = guard.dropped_count.saturating_add(1);
        }
        guard.entries.push_back((seq, text));
    }
}

#[derive(Debug)]
pub struct TerminalEventWriter {
    handle: TerminalLoggingHandle,
    buffer: Vec<u8>,
    captured: bool,
}

impl Write for TerminalEventWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.captured {
            self.buffer.extend_from_slice(buf);
            Ok(buf.len())
        } else {
            io::stderr().write(buf)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.captured {
            Ok(())
        } else {
            io::stderr().flush()
        }
    }
}

impl Drop for TerminalEventWriter {
    fn drop(&mut self) {
        if self.captured && !self.buffer.is_empty() {
            let text = String::from_utf8_lossy(&self.buffer).into_owned();
            self.handle.push_record(text);
        }
    }
}

impl<'a> MakeWriter<'a> for TerminalLoggingHandle {
    type Writer = TerminalEventWriter;

    fn make_writer(&'a self) -> Self::Writer {
        let captured = self.is_active();
        TerminalEventWriter {
            handle: self.clone(),
            buffer: Vec::new(),
            captured,
        }
    }
}

fn exclude_tracy_frame_mark(meta: &Metadata<'_>) -> bool {
    meta.fields().field("tracy.frame_mark").is_none()
}

fn default_log_filter(global_args: &GlobalArgs) -> eyre::Result<EnvFilter> {
    if let Some(filter) = global_args.log_filter.as_ref() {
        if global_args.debug {
            bail!("cannot specify log filter with --debug");
        }
        return EnvFilter::builder().parse(filter).map_err(Into::into);
    }

    let own_level = if global_args.debug { "debug" } else { "info" };
    EnvFilter::builder()
        .parse(format!("warn,teamy_mover={own_level}"))
        .map_err(Into::into)
}

#[cfg(any(feature = "tracy", test))]
fn tracy_log_filter_directives() -> [&'static str; 7] {
    [
        "trace",
        "cranelift_codegen=warn",
        "cranelift_frontend=warn",
        "cranelift_jit=warn",
        "cranelift_native=warn",
        "regalloc2=warn",
        "wasmtime=warn",
    ]
}

#[cfg(all(feature = "tracy", not(test)))]
fn tracy_log_filter() -> eyre::Result<EnvFilter> {
    EnvFilter::builder()
        .parse(tracy_log_filter_directives().join(","))
        .map_err(Into::into)
}

fn report_init_error(error: &dyn std::fmt::Display) {
    eprintln!(
        "Failed to initialize tracing subscriber - are you running `cargo test`? If so, multiple test entrypoints may be running from the same process. https://github.com/tokio-rs/console/issues/505 : {error}"
    );
}

/// Initialize logging based on the provided configuration and return the [`TerminalLoggingHandle`]
/// so inline Ratatui views can capture and scroll formatted tracing records above their viewport.
///
/// # Errors
///
/// This function will return an error if the tracing filter is invalid.
pub fn init_logging(
    global_args: &GlobalArgs,
    cancellation_token: CancellationToken,
) -> eyre::Result<TerminalLoggingHandle> {
    let handle = TerminalLoggingHandle::inactive();
    let subscriber = Registry::default();

    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_file(cfg!(debug_assertions))
        .with_line_number(cfg!(debug_assertions))
        .with_target(true)
        .with_writer(handle.clone())
        .pretty()
        .without_time()
        .with_filter(default_log_filter(global_args)?.and(filter_fn(exclude_tracy_frame_mark)));
    let subscriber = subscriber.with(stderr_layer);
    let subscriber = subscriber.with(tracing_error::ErrorLayer::default());
    let subscriber = subscriber.with(
        global_args
            .stop_after
            .stop_after_span_layer(cancellation_token),
    );

    #[cfg(all(feature = "tracy", not(test)))]
    let subscriber =
        subscriber.with(tracing_tracy::TracyLayer::default().with_filter(tracy_log_filter()?));

    if let Err(error) = subscriber.try_init() {
        report_init_error(&error);
        return Ok(handle);
    }

    #[cfg(all(feature = "tracy", not(test)))]
    tracing::info!(
        "Tracy profiling layer added, memory usage will increase until a client is connected"
    );

    debug!(debug = global_args.debug, "Tracing initialized");
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_log_filter_does_not_change_tracy_trace_filter() {
        let global_args = GlobalArgs {
            log_filter: Some(String::from("error")),
            ..GlobalArgs::default()
        };

        default_log_filter(&global_args).expect("human log filter should parse");
        assert_eq!(tracy_log_filter_directives()[0], "trace");
    }

    #[test]
    fn terminal_logging_handle_captures_and_acknowledges_when_active() {
        let handle = TerminalLoggingHandle::inactive();
        handle.set_active(true);
        {
            let mut writer = handle.make_writer();
            writer.write_all(b"first record\n").unwrap();
        }
        {
            let mut writer = handle.make_writer();
            writer.write_all(b"second record\n").unwrap();
        }
        let mut cursor = 0;
        let batch = handle.formatted_records_since(&mut cursor);
        assert_eq!(batch, vec!["first record", "second record"]);
        handle.acknowledge_through(cursor);
        assert_eq!(handle.formatted_records_since(&mut cursor), Vec::<String>::new());
    }
}
