//! Dedicated no-network Windows synthetic process fixture.
//!
//! This target intentionally does not call the application library entry or
//! initialize its runtime, logger, cancellation handler, or network stack.
//! It remains fail-closed until the resolved binary profile, native startup and
//! all process-creation sites have been independently qualified.

#[cfg(windows)]
#[path = "../transfer/windows_synthetic_child.rs"]
mod synthetic_child;
#[cfg(windows)]
#[path = "../transfer/windows_synthetic_driver_image.rs"]
mod synthetic_image;
#[cfg(windows)]
#[path = "../transfer/windows_synthetic_diagnostics.rs"]
mod synthetic_diagnostics;
#[cfg(windows)]
#[path = "../transfer/windows_synthetic_spawn.rs"]
mod synthetic_spawn;

/// Records an explicit test-operator attestation. It is not verification of
/// the binary profile, native startup, or other-principal noninterference.
#[cfg(windows)]
struct DriverIsolation(());

/// Two named synthetic events opened under the explicitly unverified fixture
/// assumptions. Their names do not authenticate an independently invoked child.
#[cfg(windows)]
struct ChildCapabilities {
    start: std::os::windows::io::OwnedHandle,
    acknowledgement: std::os::windows::io::OwnedHandle,
}

/// Fixed bounded child behavior. The reviewed synthetic fixture assumes only
/// the dedicated owner invokes it with the two intended event capabilities;
/// an independently forged environment is outside that test's trust boundary.
#[cfg(windows)]
fn synthetic_child_exchange(capabilities: &ChildCapabilities) -> Result<(), u32> {
    use std::os::windows::io::AsRawHandle;
    use synthetic_diagnostics::{encode_child, ChildDomain, ChildStage};
    use windows::Win32::Foundation::{GetLastError, HANDLE, WAIT_FAILED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{SetEvent, WaitForSingleObject};

    // SAFETY: Both opened handles remain owned, the wait is bounded, and the
    // trusted synthetic fixture assumes no interference with these events.
    unsafe {
        let wait = WaitForSingleObject(HANDLE(capabilities.start.as_raw_handle()), 15_000);
        if wait == WAIT_FAILED {
            // WAIT_FAILED specifies an immediately available Win32 last error.
            let error = GetLastError().0;
            return Err(encode_child(ChildStage::WaitStart, ChildDomain::Win32, Some(error)));
        }
        if wait != WAIT_OBJECT_0 {
            return Err(encode_child(ChildStage::WaitStart, ChildDomain::None, None));
        }
        SetEvent(HANDLE(capabilities.acknowledgement.as_raw_handle())).map_err(|error|
            encode_child(ChildStage::SignalAck, ChildDomain::Hresult, Some(error.code().0 as u32)))?;
    }
    Ok(())
}

/// Open both fixed-format names in the child's actual current Windows session.
/// Name possession is not authentication; binding to the retained parent's
/// objects depends on the reviewed no-interference and trusted-namespace
/// assumptions, not on the environment or this child entry alone.
#[cfg(windows)]
fn synthetic_child_entry() -> Result<(), u32> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use synthetic_diagnostics::{encode_child, ChildDomain, ChildStage};
    use windows::Win32::Foundation::{GetHandleInformation, GetLastError, HANDLE, HANDLE_FLAG_INHERIT};
    use windows::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows::Win32::System::Threading::{EVENT_MODIFY_STATE, OpenEventW, SYNCHRONIZATION_ACCESS_RIGHTS};
    use windows::core::PCWSTR;

    // The generated wrapper conflates a NULL standard handle with an error.
    // This local binding retains that distinction: only NULL is acceptable;
    // INVALID_HANDLE_VALUE and every non-null value fail closed. Platform
    // qualification must still establish startup behavior before execution.
    #[link(name = "kernel32")]
    unsafe extern "system" { fn GetStdHandle(index: u32) -> *mut core::ffi::c_void; }
    use windows::Win32::System::Console::{STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    for (index, invalid_stage, unexpected_stage) in [
        (STD_INPUT_HANDLE.0, ChildStage::StdinInvalid, ChildStage::StdinUnexpected),
        (STD_OUTPUT_HANDLE.0, ChildStage::StdoutInvalid, ChildStage::StdoutUnexpected),
        (STD_ERROR_HANDLE.0, ChildStage::StderrInvalid, ChildStage::StderrUnexpected),
    ] {
        // SAFETY: The fixed standard-handle selector has no pointer inputs.
        let handle = unsafe { GetStdHandle(index) };
        if !handle.is_null() {
            if handle as isize == -1 {
                // GetStdHandle specifies last error for INVALID_HANDLE_VALUE.
                let error = unsafe { GetLastError().0 };
                return Err(encode_child(invalid_stage, ChildDomain::Win32, Some(error)));
            }
            return Err(encode_child(unexpected_stage, ChildDomain::None, None));
        }
    }

    fn open(name: &str, access: SYNCHRONIZATION_ACCESS_RIGHTS, stage: ChildStage) -> Result<OwnedHandle, u32> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: The fixed-format name is terminated; FALSE creates a
        // non-inheritable handle with only the requested event access.
        let raw = unsafe { OpenEventW(access, false, PCWSTR(wide.as_ptr())) }
            .map_err(|error| encode_child(stage, ChildDomain::Hresult, Some(error.code().0 as u32)))?;
        // SAFETY: Successful OpenEventW returns one new owned handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw.0) };
        let mut flags = 0_u32;
        // SAFETY: The handle is owned and the flags output is writable.
        unsafe { GetHandleInformation(HANDLE(handle.as_raw_handle()), &raw mut flags) }
            .map_err(|error| encode_child(stage, ChildDomain::Hresult, Some(error.code().0 as u32)))?;
        if flags & HANDLE_FLAG_INHERIT.0 != 0 { return Err(encode_child(stage, ChildDomain::None, None)); }
        Ok(handle)
    }

    let invalid_entry = || encode_child(ChildStage::EntryEnvironment, ChildDomain::None, None);
    let mut args = std::env::args_os();
    if args.next().is_none() || args.next().as_deref() != Some(std::ffi::OsStr::new("--synthetic-child")) || args.next().is_some() {
        return Err(invalid_entry());
    }
    let mut start = None;
    let mut acknowledgement = None;
    let mut selector = false;
    let mut count = 0_u8;
    for (key, value) in std::env::vars_os() {
        count = count.checked_add(1).ok_or_else(invalid_entry)?;
        if count > 3 { return Err(invalid_entry()); }
        let text = value.to_str().ok_or_else(invalid_entry)?;
        if text.len() > 96 { return Err(invalid_entry()); }
        match key.to_str() {
            Some("TEAMY_SYNTHETIC_CHILD") if text == "1" && !selector => selector = true,
            Some("TEAMY_SYNTHETIC_START") if start.is_none() => start = Some(text.to_owned()),
            Some("TEAMY_SYNTHETIC_ACK") if acknowledgement.is_none() => acknowledgement = Some(text.to_owned()),
            _ => return Err(invalid_entry()),
        }
    }
    let start = start.ok_or_else(invalid_entry)?;
    let acknowledgement = acknowledgement.ok_or_else(invalid_entry)?;
    if count != 3 || !selector || !synthetic_spawn::valid_event_pair(&start, &acknowledgement) { return Err(invalid_entry()); }
    let session_error = |stage, error: eyre::Report| {
        let status = error.downcast_ref::<windows::core::Error>().map(|native| native.code().0 as u32);
        encode_child(stage, ChildDomain::Hresult, status)
    };
    let session = synthetic_spawn::current_session().map_err(|error| session_error(ChildStage::SessionInitial, error))?;
    let capabilities = ChildCapabilities {
        start: open(&start, SYNCHRONIZATION_ACCESS_RIGHTS(SYNCHRONIZE.0), ChildStage::OpenStart)?,
        acknowledgement: open(&acknowledgement, EVENT_MODIFY_STATE, ChildStage::OpenAck)?,
    };
    if synthetic_spawn::current_session().map_err(|error| session_error(ChildStage::SessionFinal, error))? != session {
        return Err(encode_child(ChildStage::SessionMismatch, ChildDomain::None, None));
    }
    synthetic_child_exchange(&capabilities)
}

/// Only a dedicated test operator may supply this explicit, non-secret
/// attestation after the exact binary profile and fixture assumptions have
/// been independently reviewed. A feature flag by itself is insufficient.
#[cfg(windows)]
fn operator_attestation() -> Option<DriverIsolation> {
    use synthetic_diagnostics::{record, Domain, Phase, Stage, Writer};
    record(Writer::Parent, Stage::Attestation, Phase::Begin, Domain::None, None, false);
    let result = (|| {
        if cfg!(feature = "tracy") { return None; }
        let mut args = std::env::args_os();
        args.next()?;
        if args.next()?.to_str()? != "--attest-synthetic-scope" || args.next().is_some() { return None; }
        if std::env::var_os("TEAMY_SYNTHETIC_OPERATOR_ATTESTATION")?.to_str()?
            != "reviewed-profile-and-synthetic-noninterference" { return None; }
        Some(DriverIsolation(()))
    })();
    record(Writer::Parent, Stage::Attestation,
        if result.is_some() { Phase::Success } else { Phase::Failure }, Domain::None, None, result.is_none());
    result
}

/// Render only fixed numeric/enum fields. This best-effort output runs on the
/// existing parent thread, outside owner locks and deadline-critical workers.
/// A blocked sink is not settlement evidence and must not release guards.
#[cfg(windows)]
fn emit_diagnostics() {
    use std::io::Write;
    let report = synthetic_diagnostics::render(&synthetic_diagnostics::snapshot());
    let mut output = std::io::stderr().lock();
    let _ = output.write_all(report.as_bytes());
    if report.truncated() {
        let _ = output.write_all(b"synthetic diagnostic output truncated\n");
    }
}

/// The controller observer's thread handle must not be dropped or detached
/// while its result is uncertain. The guard parks on unwinding, preserving the
/// exact JoinHandle and independently requesting STOP.
#[cfg(windows)]
struct ControllerObserver {
    handle: Option<std::thread::JoinHandle<()>>,
    owner: std::sync::Arc<synthetic_child::supervisor::Supervisor>,
}

/// Any observer exit, including unwinding before its start gate opens,
/// requests sticky STOP. This is not evidence of process exit or settlement.
#[cfg(windows)]
struct ControllerObserverExit(std::sync::Arc<synthetic_child::supervisor::Supervisor>);

#[cfg(windows)]
impl Drop for ControllerObserverExit {
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

#[cfg(windows)]
impl Drop for ControllerObserver {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.owner.request_stop();
            loop {
                std::hint::black_box(&self.handle);
                std::thread::park();
            }
        }
    }
}

/// Install, retain and check the observer before the setup worker can dispatch
/// any child. The worker is gated until the caller has stored its guard.
#[cfg(windows)]
fn install_controller_observer(
    owner: &std::sync::Arc<synthetic_child::supervisor::Supervisor>,
) -> eyre::Result<(ControllerObserver, std::sync::mpsc::Receiver<synthetic_child::supervisor::JoinedOutcome>, std::sync::Arc<std::sync::atomic::AtomicBool>)> {
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use synthetic_diagnostics::{record, Domain, Phase, Stage, Writer};
    use windows::Win32::Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let released = std::sync::Arc::new(AtomicBool::new(false));
    let worker_gate = std::sync::Arc::clone(&released);
    let observed_owner = std::sync::Arc::clone(owner);
    let guard_owner = std::sync::Arc::clone(owner);
    let exit_guard = ControllerObserverExit(std::sync::Arc::clone(owner));
    record(Writer::Parent, Stage::WorkerSpawn, Phase::Begin, Domain::None, None, false);
    let thread = std::thread::Builder::new().name("synthetic-controller-join".to_owned()).spawn(move || {
        let _exit_guard = exit_guard;
        while !worker_gate.load(Ordering::Acquire) {
            if observed_owner.should_stop() { return; }
            std::thread::park_timeout(Duration::from_millis(5));
        }
        let mut joining = false;
        loop {
            match observed_owner.stop_observation().0 {
                1 | 3 if !joining => {
                    if observed_owner.start_join().is_err() { break; }
                    joining = true;
                }
                2 => break,
                _ => {}
            }
            if joining {
                match observed_owner.join_completed() {
                    Ok(Some(result)) => { let _sent = tx.send(result); return; }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            std::thread::park_timeout(Duration::from_millis(20));
        }
    }).map_err(|error| {
        record(Writer::Parent, Stage::WorkerSpawn, Phase::Failure, Domain::Win32,
            error.raw_os_error().map(|value| value as u32), true);
        error
    })?;
    record(Writer::Parent, Stage::WorkerSpawn, Phase::Success, Domain::None, None, false);
    let guard = ControllerObserver { handle: Some(thread), owner: guard_owner };
    let mut flags = 0_u32;
    let handle = guard.handle.as_ref().ok_or_else(|| eyre::eyre!("synthetic observer unavailable"))?;
    // SAFETY: The exact JoinHandle remains owned by guard throughout this
    // point-in-time check. Any failure drops into its retained quarantine.
    record(Writer::Parent, Stage::WorkerNoninherit, Phase::Begin, Domain::None, None, false);
    unsafe { GetHandleInformation(HANDLE(handle.as_raw_handle()), &raw mut flags) }.map_err(|error| {
        record(Writer::Parent, Stage::WorkerNoninherit, Phase::Failure, Domain::Hresult,
            Some(error.code().0 as u32), true);
        error
    })?;
    if flags & HANDLE_FLAG_INHERIT.0 != 0 {
        record(Writer::Parent, Stage::WorkerNoninherit, Phase::Failure, Domain::Internal, Some(flags), true);
        eyre::bail!("synthetic observer handle is inheritable");
    }
    record(Writer::Parent, Stage::WorkerNoninherit, Phase::Success, Domain::None, None, false);
    Ok((guard, rx, released))
}

/// The external observer remains owned by this thread. Any uncertain native
/// result, failed join, or observer failure quarantines the process and guards
/// instead of allowing the parent to exit and detach a possible child.
#[cfg(windows)]
fn run_parent(isolation: DriverIsolation) -> i32 {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;
    use synthetic_child::supervisor::JoinedOutcome;
    use synthetic_diagnostics::{record, Domain, Phase, Stage, Writer};

    let mut observer = None;
    let mut receiver = None;
    let result = synthetic_spawn::start_synthetic_driver(isolation, |owner| {
        let (guard, rx, released) = install_controller_observer(owner)?;
        observer = Some(guard);
        receiver = Some(rx);
        released.store(true, Ordering::Release);
        Ok(())
    });
    let Ok(run) = result else {
        emit_diagnostics();
        return 1;
    };
    let Some(mut observer) = observer else { loop { std::thread::park(); } };
    let Some(receiver) = receiver else { loop { std::thread::park(); } };
    // A partial report after STOP is best effort only. A blocked output holds
    // this parent and its observer guard, but never blocks the watchdog.
    let mut partial_reported = false;
    let result = loop {
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(result) => break Ok(result),
            Err(RecvTimeoutError::Disconnected) => break Err(()),
            Err(RecvTimeoutError::Timeout) if !partial_reported && observer.owner.should_stop() => {
                record(Writer::Parent, Stage::Stop, Phase::Pending, Domain::None, None, false);
                emit_diagnostics();
                partial_reported = true;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    };
    if result.is_err() {
        observer.owner.request_stop();
    }
    let Some(handle) = observer.handle.take() else { loop { std::thread::park(); } };
    record(Writer::Parent, Stage::FinalJoin, Phase::Begin, Domain::None, None, false);
    if handle.join().is_err() {
        record(Writer::Parent, Stage::FinalJoin, Phase::Uncertain, Domain::None, None, true);
        emit_diagnostics();
        loop { std::thread::park(); }
    }
    record(Writer::Parent, Stage::FinalJoin, Phase::Success, Domain::None, None, false);
    let code = match result {
        Ok(JoinedOutcome::Exited(exit))
            if exit.code == 0
                && exit.observed_before_termination
                && exit.setup_succeeded
                && run.acknowledged.load(Ordering::Acquire) => {
                    record(Writer::Parent, Stage::Settled, Phase::Success, Domain::None, None, false);
                    0
                },
        Ok(JoinedOutcome::Exited(_)) => {
            record(Writer::Parent, Stage::Settled, Phase::Success, Domain::None, None, false);
            1
        },
        Ok(JoinedOutcome::NoChild) => {
            record(Writer::Parent, Stage::NoChildJoined, Phase::Success, Domain::None, None, false);
            record(Writer::Parent, Stage::Settled, Phase::Success, Domain::None, None, false);
            1
        },
        Err(_) => {
            record(Writer::Parent, Stage::Quarantine, Phase::Uncertain, Domain::None, None, true);
            emit_diagnostics();
            loop { std::thread::park(); }
        }
    };
    emit_diagnostics();
    code
}

fn main() {
    #[cfg(windows)]
    {
        if cfg!(feature = "tracy") {
            std::process::exit(1);
        }
        if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--synthetic-child")) {
            // This fixed entry is within the accepted, explicitly unverified
            // trusted synthetic-invocation assumption, not authentication.
            let code = synthetic_child_entry().err().unwrap_or(0);
            std::process::exit(i32::from_ne_bytes(code.to_ne_bytes()));
        }
        if let Some(isolation) = operator_attestation() {
            std::process::exit(run_parent(isolation));
        }
        emit_diagnostics();
    }
    std::process::exit(1);
}
