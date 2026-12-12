use super::delete_apply_ui_state::DeleteApplyUiState;
use crate::delete::DeleteApplyLiveProgress;
use crate::delete::DeleteApplyReport;
use crate::delete::DeleteApplyRequest;
use crate::logging_init::TerminalLoggingHandle;
use crate::terminal::InlineTerminal;
use crossterm::event::Event;
use crossterm::event::KeyCode;
use crossterm::event::KeyEventKind;
use crossterm::event::KeyModifiers;
use crossterm::event::{self};
use eyre::Result;
use std::io::BufWriter;
use std::io::IsTerminal;
use std::io::{self};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use teamy_cancellation::CancellationScope;

const INLINE_VIEWPORT_HEIGHT: u16 = 8;
const UI_TICK_INTERVAL: Duration = Duration::from_millis(80);
const MAX_EVENTS_PER_TICK: usize = 32;

/// Determine whether the interactive inline Ratatui UI should activate for `delete apply`.
///
/// Activates only when both `stdin` and `stderr` are interactive terminals and `--no-ui` is unset;
/// `stdout` may be redirected (e.g., `--output-format json > report.json`) and remains free of
/// terminal escape sequences.
#[must_use]
pub fn should_use_inline_ui(no_ui: bool) -> bool {
    !no_ui && io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Execute `delete apply` with an inline Ratatui progress dashboard on `stderr` (when interactive)
/// while flushing formatted `tracing` records into native-wrapping terminal scrollback above it.
///
/// # Errors
/// Returns an error if executing the delete plan fails or cancellation aborts execution.
pub async fn run_delete_apply_with_inline_ui(
    request: DeleteApplyRequest,
    no_ui: bool,
    terminal_logging: &TerminalLoggingHandle,
    cancellation_scope: &CancellationScope,
) -> Result<DeleteApplyReport> {
    if !should_use_inline_ui(no_ui) {
        return request.execute_async(cancellation_scope).await;
    }

    let live_progress = Arc::new(DeleteApplyLiveProgress::new());
    let started = Instant::now();

    let rows = crossterm::terminal::size().map_or(INLINE_VIEWPORT_HEIGHT, |(_, rows)| rows);
    let height = rows.clamp(1, INLINE_VIEWPORT_HEIGHT);

    // Activate tracing capture BEFORE entering raw mode so no log writes straight to stderr while
    // the inline viewport owns the screen.
    terminal_logging.set_active(true);
    let mut terminal = match InlineTerminal::open(BufWriter::new(io::stderr()), height) {
        Ok(terminal) => terminal,
        Err(err) => {
            terminal_logging.set_active(false);
            let mut cursor = 0;
            let _ = terminal_logging.flush_remaining_to_stderr(&mut cursor);
            tracing::debug!(error = %err, "Inline terminal unavailable; falling back to plain stderr");
            return request.execute_async(cancellation_scope).await;
        }
    };

    let mut log_cursor: usize = 0;
    let worker_scope = cancellation_scope.clone();
    let worker_progress = Arc::clone(&live_progress);
    let mut worker_handle = tokio::spawn(async move {
        request
            .execute_async_with_progress(&worker_scope, Some(worker_progress))
            .await
    });

    let mut tick = tokio::time::interval(UI_TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let worker_result: Result<DeleteApplyReport> = loop {
        tokio::select! {
            joined = &mut worker_handle => {
                break joined.map_err(|err| eyre::eyre!("delete apply task panicked: {err}"))?;
            }
            _ = tick.tick() => {
                poll_crossterm_cancel_key(cancellation_scope);
                flush_logs_above(&mut terminal, terminal_logging, &mut log_cursor);
                let ui_state = DeleteApplyUiState {
                    progress: &live_progress,
                    elapsed: started.elapsed(),
                    dropped_logs: terminal_logging.dropped_count(),
                };
                if let Some(term) = terminal.terminal_mut() {
                    let _ = term.draw(|frame| ui_state.render(frame));
                }
            }
        }
    };

    // Always flush final buffered logs above the viewport, close & restore raw mode/cursor, and
    // replay any records emitted during teardown before stdout output or error reporting runs.
    flush_logs_above(&mut terminal, terminal_logging, &mut log_cursor);
    let _ = terminal.close();
    terminal_logging.set_active(false);
    let _ = terminal_logging.flush_remaining_to_stderr(&mut log_cursor);

    worker_result
}

fn flush_logs_above<W: io::Write>(
    terminal: &mut InlineTerminal<W>,
    terminal_logging: &TerminalLoggingHandle,
    cursor: &mut usize,
) {
    let mut next_cursor = *cursor;
    let pending = terminal_logging.formatted_records_since(&mut next_cursor);
    if pending.is_empty() {
        return;
    }
    if terminal.print_logs(&pending).is_ok() {
        terminal_logging.acknowledge_through(next_cursor);
        *cursor = next_cursor;
    }
}

/// Nonblocking bounded Crossterm poll so we never race inline viewport cursor queries with a
/// background `EventStream` reader.
fn poll_crossterm_cancel_key(cancellation_scope: &CancellationScope) {
    for _ in 0..MAX_EVENTS_PER_TICK {
        match event::poll(Duration::ZERO) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key))
                    if key.kind == KeyEventKind::Press
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c' | 'C')) =>
                {
                    cancellation_scope.request_cancel("Operation cancelled by Ctrl+C");
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            },
            Ok(false) | Err(_) => break,
        }
    }
}
