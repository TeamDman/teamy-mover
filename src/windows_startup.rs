use eyre::Context;
use std::process;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows::Win32::Globalization::GetACP;
use windows::Win32::System::Console::CONSOLE_MODE;
use windows::Win32::System::Console::ENABLE_VIRTUAL_TERMINAL_PROCESSING;
use windows::Win32::System::Console::FreeConsole;
use windows::Win32::System::Console::GetConsoleMode;
use windows::Win32::System::Console::GetConsoleProcessList;
use windows::Win32::System::Console::GetStdHandle;
use windows::Win32::System::Console::STD_ERROR_HANDLE;
use windows::Win32::System::Console::STD_INPUT_HANDLE;
use windows::Win32::System::Console::STD_OUTPUT_HANDLE;
use windows::Win32::System::Console::SetConsoleMode;
use windows::Win32::System::Console::SetStdHandle;
use windows::core::Owned;

const UTF8_CODEPAGE: u32 = 65_001;

pub fn enable_ansi_support() -> eyre::Result<()> {
    // SAFETY: GetStdHandle reads the process standard output handle and does not dereference app memory.
    let handle =
        unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }.wrap_err("failed to get stdout handle")?;
    if handle.is_invalid() {
        eyre::bail!("STD_OUTPUT_HANDLE is invalid");
    }

    let mut mode = CONSOLE_MODE::default();
    // SAFETY: `handle` was validated above, and `mode` is a valid out-parameter for the duration of the call.
    unsafe { GetConsoleMode(handle, &raw mut mode) }.wrap_err("failed to get console mode")?;
    // SAFETY: `handle` was validated above, and the new mode is the existing mode with one documented flag added.
    unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) }
        .wrap_err("failed to set console mode")?;

    Ok(())
}

fn is_system_utf8() -> bool {
    // SAFETY: GetACP reads process-global Windows codepage state and takes no pointers.
    unsafe { GetACP() == UTF8_CODEPAGE }
}

pub fn warn_if_utf8_not_enabled() {
    if !is_system_utf8() {
        tracing::warn!(
            "The current system codepage is not UTF-8. This may cause replacement-character problems."
        );
        tracing::warn!(
            "See https://github.com/Azure/azure-cli/issues/22616#issuecomment-1147061949"
        );
        tracing::warn!(
            "Control panel -> Clock and Region -> Region -> Administrative -> Change system locale -> Check Beta: Use Unicode UTF-8 for worldwide language support."
        );
    }
}

/// Detach an Explorer-created standalone console window while unbinding standard handles
/// first so child helper processes (such as `tailscale` or Explorer) never inherit stale
/// console handles (`ERROR_NOT_SUPPORTED`).
///
/// When launched from an existing terminal (`GetConsoleProcessList` count > 1), the shared
/// console is left attached untouched.
pub fn detach_standalone_console() {
    let mut processes = [0_u32; 2];
    // SAFETY: `processes` is a live writable slice for two process IDs.
    let count = unsafe { GetConsoleProcessList(&mut processes) };
    if count == 1 && processes[0] == process::id() {
        unbind_std_handles();
        // SAFETY: Detaches only a console window owned exclusively by this process.
        let _ = unsafe { FreeConsole() };
    }
}

fn unbind_std_handles() {
    // SAFETY: Queries current stdout handle before clearing.
    let out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }.unwrap_or_default();
    // SAFETY: Queries current stderr handle before clearing.
    let err = unsafe { GetStdHandle(STD_ERROR_HANDLE) }.unwrap_or_default();
    // SAFETY: Queries current stdin handle before clearing.
    let inp = unsafe { GetStdHandle(STD_INPUT_HANDLE) }.unwrap_or_default();

    // SAFETY: Clears stdout handle before detaching the standalone console.
    let _ = unsafe { SetStdHandle(STD_OUTPUT_HANDLE, HANDLE::default()) };
    // SAFETY: Clears stderr handle before detaching the standalone console.
    let _ = unsafe { SetStdHandle(STD_ERROR_HANDLE, HANDLE::default()) };
    // SAFETY: Clears stdin handle before detaching the standalone console.
    let _ = unsafe { SetStdHandle(STD_INPUT_HANDLE, HANDLE::default()) };

    close_if_valid(out);
    if err != out {
        close_if_valid(err);
    }
    if inp != out && inp != err {
        close_if_valid(inp);
    }
}

fn is_valid_handle(handle: HANDLE) -> bool {
    !handle.is_invalid() && handle != INVALID_HANDLE_VALUE && !handle.0.is_null()
}

fn close_if_valid(handle: HANDLE) {
    if is_valid_handle(handle) {
        // SAFETY: Transfers ownership of the detached standard handle to `Owned` for close.
        let _closed = unsafe { Owned::new(handle) };
    }
}
