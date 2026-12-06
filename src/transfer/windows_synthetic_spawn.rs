//! Named-event synthetic driver only; no production transfer capability.
//!
//! The two events carry no data. Their attribution depends on the explicitly
//! unverified synthetic fixture and no-interference assumptions in the reviewed
//! named-event proposal; names and operator attestation are not authentication.
//! This candidate requires independent source/profile review and a separate
//! runtime test slot. It has not been compiled or qualified by this source.

#![cfg(all(windows, feature = "synthetic-child-fixture", not(test)))]

use eyre::{Result, ensure};
use crate::synthetic_diagnostics::{Domain, Phase, Stage, Writer, record};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};
use windows::core::PCWSTR;

/// Record fixed-domain observations only. No diagnostic formatting, I/O,
/// allocation, or paths/names are introduced on the setup worker.
fn trace<T>(stage: Stage, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    trace_as(Writer::Setup, stage, operation)
}

fn trace_as<T>(writer: Writer, stage: Stage, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    record(writer, stage, Phase::Begin, Domain::None, None, false);
    let result = operation();
    match &result {
        Ok(_) => record(writer, stage, Phase::Success, Domain::None, None, false),
        Err(error) => {
            if let Some(native) = error.downcast_ref::<windows::core::Error>() {
                record(writer, stage, Phase::Failure, Domain::Hresult,
                    Some(u32::from_ne_bytes(native.code().0.to_ne_bytes())), true);
            } else if let Some(code) = error.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error) {
                record(writer, stage, Phase::Failure, Domain::Win32,
                    Some(u32::from_ne_bytes(code.to_ne_bytes())), true);
            } else {
                record(writer, stage, Phase::Failure, Domain::Internal, None, true);
            }
        }
    }
    result
}

/// Preserve the wait result and, only for WAIT_FAILED, the same-thread native
/// Win32 error captured immediately after the wait. A timeout is never exit.
fn require_wait(stage: Stage, handle: HANDLE, millis: u32, expected: windows::Win32::Foundation::WAIT_EVENT) -> Result<()> {
    use windows::Win32::Foundation::{GetLastError, WAIT_FAILED};
    record(Writer::Setup, stage, Phase::Begin, Domain::None, None, false);
    // SAFETY: Callers retain the exact fixture event throughout this wait.
    let result = unsafe { WaitForSingleObject(handle, millis) };
    // SAFETY: WAIT_FAILED defines GetLastError. Capture it before diagnostics.
    let error = if result == WAIT_FAILED { Some(unsafe { GetLastError() }.0) } else { None };
    let good = result == expected;
    record(Writer::Setup, stage, if good { Phase::Success } else { Phase::Failure },
        Domain::Wait, Some(result.0), !good);
    if let Some(code) = error {
        record(Writer::Setup, stage, Phase::Failure, Domain::Win32, Some(code), true);
    }
    ensure!(good, "synthetic event wait did not reach the expected state");
    Ok(())
}

/// The caller retains its worker and buffers through any unexpected pending
/// synchronous native result. No real source, credential or listener is used.
pub(crate) fn current_session() -> Result<u32> {
    use windows::Win32::Foundation::ERROR_NO_TOKEN;
    use windows::Win32::Security::TOKEN_QUERY;
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThread, OpenThreadToken};
    let mut token = HANDLE::default();
    // SAFETY: Current thread pseudo-handle and writable output are valid.
    match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &raw mut token) } {
        Ok(()) => {
            // SAFETY: Successful OpenThreadToken returns a fresh owned handle.
            let _token = unsafe { OwnedHandle::from_raw_handle(token.0) };
            eyre::bail!("synthetic thread impersonation is not permitted");
        }
        Err(error) if error.code() == windows::core::HRESULT::from_win32(ERROR_NO_TOKEN.0) => {}
        Err(error) => return Err(error.into()),
    }
    let mut session = 0_u32;
    // SAFETY: Current process ID is local and session points to writable storage.
    let pid = unsafe { GetCurrentProcessId() };
    ensure!(pid != 0, "synthetic process session unavailable");
    // SAFETY: The current process exists and output storage is writable.
    unsafe { ProcessIdToSessionId(pid, &raw mut session)? };
    Ok(session)
}

fn ensure_not_inheritable(handle: &OwnedHandle) -> Result<()> {
    use windows::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};
    let mut flags = 0_u32;
    // SAFETY: Retained owned handle and writable flags remain valid.
    unsafe { GetHandleInformation(HANDLE(handle.as_raw_handle()), &raw mut flags)? };
    ensure!(flags & HANDLE_FLAG_INHERIT.0 == 0, "synthetic handle is inheritable");
    Ok(())
}

/// Fixed ASCII format; names are opaque identifiers, not secrets or identity.
pub(crate) fn valid_event_name(name: &str, role: &str) -> bool {
    let prefix = "Local\\TeamySynthetic-";
    let Some(rest) = name.strip_prefix(prefix) else { return false; };
    let Some(hex) = rest.strip_suffix(role) else { return false; };
    hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn valid_event_pair(start: &str, acknowledgement: &str) -> bool {
    const PREFIX_LEN: usize = "Local\\TeamySynthetic-".len();
    valid_event_name(start, "-start") && valid_event_name(acknowledgement, "-ack")
        && start.get(PREFIX_LEN..PREFIX_LEN + 32) != acknowledgement.get(PREFIX_LEN..PREFIX_LEN + 32)
}

fn make_name(random: &[u8; 16], role: &str) -> String {
    use std::fmt::Write;
    let mut result = String::from("Local\\TeamySynthetic-");
    for byte in random { let _written = write!(result, "{byte:02x}"); }
    result.push_str(role);
    result
}

struct NamedEvents {
    start: OwnedHandle,
    acknowledgement: OwnedHandle,
    start_name: String,
    acknowledgement_name: String,
    session: u32,
}

impl NamedEvents {
    fn create(owner: &crate::synthetic_child::supervisor::Supervisor) -> Result<Self> {
        use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, SetLastError, STATUS_PENDING};
        use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

        fn random(owner: &crate::synthetic_child::supervisor::Supervisor, stage: Stage) -> Result<[u8; 16]> {
            ensure!(!owner.should_stop(), "synthetic owner stopped");
            let mut bytes = [0_u8; 16];
            record(Writer::Setup, stage, Phase::Begin, Domain::None, None, false);
            // SAFETY: The 16-byte output remains live through the synchronous call.
            let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
            if status == STATUS_PENDING {
                record(Writer::Setup, stage, Phase::Pending, Domain::NtStatus,
                    Some(u32::from_ne_bytes(status.0.to_ne_bytes())), false);
                loop { std::hint::black_box(&raw const bytes); std::thread::park(); }
            }
            let ok = status.0 == 0;
            record(Writer::Setup, stage, if ok { Phase::Success } else { Phase::Failure },
                Domain::NtStatus, Some(u32::from_ne_bytes(status.0.to_ne_bytes())), !ok);
            ensure!(ok, "synthetic random source unavailable");
            ensure!(!owner.should_stop(), "synthetic owner stopped");
            Ok(bytes)
        }

        fn fresh(name: &str, create: Stage, collision: Stage, state: Stage) -> Result<OwnedHandle> {
            use windows::Win32::Foundation::WAIT_FAILED;
            let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
            record(Writer::Setup, create, Phase::Begin, Domain::None, None, false);
            // SAFETY: Name is terminated and fixed-format. Reset last error,
            // call once, and capture it immediately on this same thread before
            // any other API, conversion, formatting, or handle destruction.
            let (created, last) = unsafe {
                SetLastError(ERROR_SUCCESS);
                let created = CreateEventW(None, true, false, PCWSTR(wide.as_ptr()));
                let last = GetLastError();
                (created, last)
            };
            let raw = match created {
                Ok(raw) => raw,
                Err(error) => {
                    record(Writer::Setup, create, Phase::Failure, Domain::Hresult,
                        Some(u32::from_ne_bytes(error.code().0.to_ne_bytes())), true);
                    // The wrapper consumed GetLastError while constructing its
                    // HRESULT. The later raw value is not established as the
                    // original error and must not be reported as such.
                    record(Writer::Setup, create, Phase::Uncertain, Domain::Win32, None, false);
                    return Err(error.into());
                }
            };
            // SAFETY: Successful creation returns a fresh owned handle, even
            // when the name collided; retain it while rejecting that case.
            let event = unsafe { OwnedHandle::from_raw_handle(raw.0) };
            record(Writer::Setup, create, Phase::Success, Domain::None, None, false);
            let is_fresh = last != ERROR_ALREADY_EXISTS && last == ERROR_SUCCESS;
            record(Writer::Setup, collision, if is_fresh { Phase::Success } else { Phase::Failure },
                Domain::Win32, Some(last.0), !is_fresh);
            ensure!(last != ERROR_ALREADY_EXISTS && last == ERROR_SUCCESS, "synthetic event was not newly created");
            trace(state, || ensure_not_inheritable(&event))?;
            // SAFETY: The retained event is valid; zero timeout is nonblocking.
            let waited = unsafe { WaitForSingleObject(HANDLE(event.as_raw_handle()), 0) };
            // SAFETY: WAIT_FAILED defines GetLastError; capture it immediately.
            let wait_error = if waited == WAIT_FAILED { Some(unsafe { GetLastError() }.0) } else { None };
            record(Writer::Setup, state, if waited == WAIT_TIMEOUT { Phase::Success } else { Phase::Failure },
                Domain::Wait, Some(waited.0), waited != WAIT_TIMEOUT);
            if let Some(code) = wait_error {
                record(Writer::Setup, state, Phase::Failure, Domain::Win32, Some(code), true);
            }
            ensure!(waited == WAIT_TIMEOUT,
                "synthetic event was unexpectedly signaled");
            Ok(event)
        }

        let session = trace(Stage::Session, current_session)?;
        let first = random(owner, Stage::RandomStart)?;
        let second = random(owner, Stage::RandomAck)?;
        trace(Stage::EventCompare, || {
            ensure!(first != second, "synthetic random values collided");
            Ok(())
        })?;
        let start_name = make_name(&first, "-start");
        let acknowledgement_name = make_name(&second, "-ack");
        trace(Stage::EventCompare, || {
            ensure!(valid_event_pair(&start_name, &acknowledgement_name), "invalid synthetic names");
            Ok(())
        })?;
        trace(Stage::Session, || {
            ensure!(!owner.should_stop() && current_session()? == session, "synthetic session changed");
            Ok(())
        })?;
        let start = fresh(&start_name, Stage::EventCreateStart, Stage::EventCollisionStart, Stage::EventStateStart)?;
        trace(Stage::Session, || {
            ensure!(!owner.should_stop() && current_session()? == session, "synthetic session changed");
            Ok(())
        })?;
        let acknowledgement = fresh(&acknowledgement_name, Stage::EventCreateAck, Stage::EventCollisionAck, Stage::EventStateAck)?;
        trace(Stage::Session, || {
            ensure!(!owner.should_stop() && current_session()? == session, "synthetic session changed");
            Ok(())
        })?;
        // Separate freshly created names, each with ERROR_SUCCESS, and retained
        // handles establish distinct objects under the Windows namespace contract.
        Ok(Self { start, acknowledgement, start_name, acknowledgement_name, session })
    }
}

/// All process inputs are retained in the owner slot; the fixture mutex is held
/// while synchronous native creation can reference its buffers.
pub(crate) struct LaunchInputs {
    image: crate::synthetic_image::SyntheticImageGuard,
    events: NamedEvents,
    application: Vec<u16>,
    command: Vec<u16>,
    environment: Vec<u16>,
}

impl LaunchInputs {
    fn prepare(_isolation: &crate::DriverIsolation, owner: &crate::synthetic_child::supervisor::Supervisor) -> Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        ensure!(!cfg!(feature = "tracy") && !owner.should_stop(), "synthetic driver unavailable");
        let image = trace(Stage::ImageGuard, crate::synthetic_image::SyntheticImageGuard::open_assuming_trusted_synthetic_fixture)?;
        ensure!(!owner.should_stop(), "synthetic owner stopped");
        let application: Vec<u16> = image.image_path().as_os_str().encode_wide().chain([0]).collect();
        ensure!(application.len() > 1 && !application[..application.len() - 1].contains(&0)
            && !application[..application.len() - 1].contains(&u16::from(b'"')), "invalid synthetic image path");
        let mut command = vec![u16::from(b'"')];
        command.extend_from_slice(&application[..application.len() - 1]);
        command.extend("\" --synthetic-child".encode_utf16());
        command.push(0);
        let events = NamedEvents::create(owner)?;
        let mut environment = Vec::new();
        for entry in [
            format!("TEAMY_SYNTHETIC_ACK={}", events.acknowledgement_name),
            "TEAMY_SYNTHETIC_CHILD=1".to_owned(),
            format!("TEAMY_SYNTHETIC_START={}", events.start_name),
        ] {
            environment.extend(entry.encode_utf16());
            environment.push(0);
        }
        environment.push(0);
        Ok(Self { image, events, application, command, environment })
    }

    fn create_suspended(&mut self, owner: &std::sync::Arc<crate::synthetic_child::supervisor::Supervisor>, input: &std::sync::Arc<crate::synthetic_child::supervisor::InFlight>) -> Result<()> {
        use windows::Win32::System::Threading::{CreateProcessW, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, STARTUPINFOW};
        use windows::core::PWSTR;
        trace(Stage::ImageGuard, || self.image.revalidate())?;
        trace(Stage::Session, || {
            ensure!(current_session()? == self.events.session && !owner.should_stop(), "synthetic session changed or stopped");
            Ok(())
        })?;
        let mut startup = STARTUPINFOW::default();
        startup.cb = u32::try_from(size_of::<STARTUPINFOW>())?;
        ensure!(startup.dwFlags.0 == 0 && startup.hStdInput.0.is_null()
            && startup.hStdOutput.0.is_null() && startup.hStdError.0.is_null(),
            "synthetic standard-handle configuration invalid");
        let reservation = trace(Stage::CreationReserve, || owner.reserve_creation(input))?;
        let mut writer = trace(Stage::CreationReserve, || owner.begin_output(&reservation))?;
        record(Writer::Setup, Stage::CreateProcess, Phase::Begin, Domain::None, None, false);
        if owner.should_stop() {
            record(Writer::Setup, Stage::CreateProcess, Phase::Failure, Domain::Internal, None, true);
            eyre::bail!("synthetic owner stopped before creation");
        }
        // SAFETY: The fixed absolute image, command, environment and output
        // remain retained through this synchronous call. Inheritance is FALSE,
        // startup is zeroed with null std handles and no extended handle list.
        let result = unsafe {
            CreateProcessW(PCWSTR(self.application.as_ptr()), Some(PWSTR(self.command.as_mut_ptr())), None, None,
                false, CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                Some(self.environment.as_ptr().cast()), PCWSTR::null(), &raw const startup, writer.raw_output())
        };
        match result {
            // SAFETY: The successful synchronous native call has settled; the
            // unique preinstalled output is immediately release-published.
            Ok(()) => {
                unsafe { writer.publish_success() };
                // Observational only: the owner records a PID solely under an
                // exact published-process lease. Failure leaves it unavailable
                // and never changes transfer or cleanup authority.
                let _pid_recorded = input.record_published_pid();
                record(Writer::Setup, Stage::OutputPublish, Phase::Success, Domain::None, None, false);
                record(Writer::Setup, Stage::CreateProcess, Phase::Success, Domain::None, None, false);
            }
            Err(error) => {
                drop(writer);
                record(Writer::Setup, Stage::CreateProcess, Phase::Failure, Domain::Hresult,
                    Some(u32::from_ne_bytes(error.code().0.to_ne_bytes())), true);
                return Err(error.into());
            }
        }
        trace(Stage::ImageGuard, || self.image.revalidate())?;
        Ok(())
    }

    fn verify_child_session(&self, process: HANDLE) -> Result<()> {
        use windows::Win32::Foundation::GetLastError;
        use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        use windows::Win32::System::Threading::GetProcessId;
        ensure!(current_session()? == self.events.session, "synthetic parent session changed");
        // SAFETY: The exact child handle is retained by the native-use lease.
        let pid = unsafe { GetProcessId(process) };
        if pid == 0 {
            // SAFETY: GetProcessId defines GetLastError on zero; capture it
            // immediately without treating a PID as process authority.
            let status = unsafe { GetLastError() }.0;
            record(Writer::Setup, Stage::ChildSession, Phase::Failure, Domain::Win32, Some(status), true);
            eyre::bail!("synthetic child process unavailable");
        }
        let mut session = 0_u32;
        // SAFETY: The exact process remains held and session points to writable output.
        unsafe { ProcessIdToSessionId(pid, &raw mut session)? };
        ensure!(session == self.events.session, "synthetic child session mismatch");
        Ok(())
    }
}

fn create_synthetic_job() -> Result<std::sync::Arc<OwnedHandle>> {
    use windows::Win32::System::JobObjects::{CreateJobObjectW, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_PROCESS_TIME, JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject};
    record(Writer::Setup, Stage::JobCreate, Phase::Begin, Domain::None, None, false);
    // SAFETY: The null name creates one fresh owned job handle.
    let raw = match unsafe { CreateJobObjectW(None, PCWSTR::null()) } {
        Ok(raw) => raw,
        Err(error) => {
            record(Writer::Setup, Stage::JobCreate, Phase::Failure, Domain::Hresult,
                Some(u32::from_ne_bytes(error.code().0.to_ne_bytes())), true);
            return Err(error.into());
        }
    };
    // SAFETY: Successful CreateJobObjectW returns a unique owned handle.
    let job = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    record(Writer::Setup, Stage::JobCreate, Phase::Success, Domain::None, None, false);
    trace(Stage::JobCreate, || ensure_not_inheritable(&job))?;
    let size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())?;
    let flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_TIME;
    let mut desired = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    desired.BasicLimitInformation.LimitFlags = flags;
    desired.BasicLimitInformation.ActiveProcessLimit = 1;
    desired.BasicLimitInformation.PerProcessUserTimeLimit = 20_000_000;
    desired.ProcessMemoryLimit = 256 * 1024 * 1024;
    trace(Stage::JobConfigure, || {
        // SAFETY: The retained job and correctly sized input remain valid.
        unsafe { SetInformationJobObject(HANDLE(job.as_raw_handle()), JobObjectExtendedLimitInformation, (&raw const desired).cast(), size)?; }
        Ok(())
    })?;
    trace(Stage::JobReadback, || {
        let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: Retained job and correctly sized output remain valid.
        unsafe { QueryInformationJobObject(Some(HANDLE(job.as_raw_handle())), JobObjectExtendedLimitInformation, (&raw mut actual).cast(), size, None)?; }
        ensure!(actual.BasicLimitInformation.LimitFlags == flags && actual.BasicLimitInformation.ActiveProcessLimit == 1
            && actual.BasicLimitInformation.PerProcessUserTimeLimit == 20_000_000 && actual.ProcessMemoryLimit == 256 * 1024 * 1024,
            "synthetic job limits did not match");
        Ok(())
    })?;
    Ok(std::sync::Arc::new(job))
}

pub(crate) struct DriverRun {
    pub(crate) controller: crate::synthetic_child::supervisor::Controller,
    pub(crate) acknowledged: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub(crate) fn start_synthetic_driver(
    isolation: crate::DriverIsolation,
    before_dispatch: impl FnOnce(&std::sync::Arc<crate::synthetic_child::supervisor::Supervisor>) -> Result<()>,
) -> Result<DriverRun> {
    use crate::synthetic_child::supervisor::{InFlight, Supervisor};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::sync::atomic::{AtomicBool, Ordering};

    ensure!(!cfg!(feature = "tracy"), "synthetic driver excludes Tracy");
    let controller = trace_as(Writer::Parent, Stage::OwnerInstall, Supervisor::install)?;
    let owner = controller.supervisor();
    let fixture = Arc::new(Mutex::new(None::<LaunchInputs>));
    let job_slot = Arc::new(OnceLock::<Arc<OwnedHandle>>::new());
    let acknowledged = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&acknowledged);
    let input = InFlight::new(Box::new(Arc::clone(&fixture)), Arc::clone(&job_slot));
    trace_as(Writer::Parent, Stage::WorkerRegistration, || owner.register_in_flight(input))?;
    // The external controller observer must be retained and its thread handle
    // confirmed non-inheritable before any setup worker can create a child.
    trace_as(Writer::Parent, Stage::WorkerRegistration, || before_dispatch(&owner))?;
    record(Writer::Parent, Stage::WorkerRegistration, Phase::Pending, Domain::None, None, false);
    while !owner.workers_ready() {
        if owner.should_stop() {
            record(Writer::Parent, Stage::WorkerRegistration, Phase::Failure, Domain::Internal, None, true);
            eyre::bail!("synthetic owner stopped before workers were ready");
        }
        std::thread::park_timeout(std::time::Duration::from_millis(5));
    }
    if owner.should_stop() {
        record(Writer::Parent, Stage::WorkerRegistration, Phase::Failure, Domain::Internal, None, true);
        eyre::bail!("synthetic owner stopped before dispatch");
    }
    record(Writer::Parent, Stage::WorkerRegistration, Phase::Success, Domain::None, None, false);

    let setup = move |worker_owner: Arc<Supervisor>, worker_input: Arc<InFlight>| -> Result<()> {
        ensure!(!worker_owner.should_stop(), "synthetic owner stopped");
        let job = create_synthetic_job()?;
        ensure!(!worker_owner.should_stop(), "synthetic owner stopped");
        job_slot.set(job).map_err(|_| eyre::eyre!("synthetic job already installed"))?;
        let mut locked = fixture.lock().map_err(|_| eyre::eyre!("synthetic fixture unavailable"))?;
        ensure!(locked.is_none(), "synthetic fixture already prepared");
        *locked = Some(LaunchInputs::prepare(&isolation, &worker_owner)?);
        ensure!(!worker_owner.should_stop(), "synthetic owner stopped");
        locked.as_mut().ok_or_else(|| eyre::eyre!("synthetic fixture unavailable"))?.create_suspended(&worker_owner, &worker_input)?;
        drop(locked);

        let permit = trace(Stage::JobAssign, || worker_owner.assign_and_verify(&worker_input))?;
        ensure!(!worker_owner.should_stop(), "synthetic owner stopped");
        let locked = fixture.lock().map_err(|_| eyre::eyre!("synthetic fixture unavailable"))?;
        let prepared = locked.as_ref().ok_or_else(|| eyre::eyre!("synthetic fixture unavailable"))?;
        // SAFETY: The callback uses the exact process handle synchronously;
        // no operation or copy survives the lease.
        unsafe { worker_input.with_process(|process| trace(Stage::ChildSession, || prepared.verify_child_session(process))) }??;
        drop(locked);
        trace(Stage::Resume, || worker_owner.resume_checked(permit))?;
        ensure!(!worker_owner.should_stop(), "synthetic owner stopped");
        let locked = fixture.lock().map_err(|_| eyre::eyre!("synthetic fixture unavailable"))?;
        let prepared = locked.as_ref().ok_or_else(|| eyre::eyre!("synthetic fixture unavailable"))?;
        trace(Stage::Session, || {
            ensure!(current_session()? == prepared.events.session && !worker_owner.should_stop(), "synthetic session changed or stopped");
            Ok(())
        })?;
        // SAFETY: Both handles are the exact retained named fixture events;
        // a zero-time wait checks for an already signaled acknowledgement.
        require_wait(Stage::PrematureAck, HANDLE(prepared.events.acknowledgement.as_raw_handle()), 0, WAIT_TIMEOUT)?;
        let signal = || {
            trace(Stage::StartSignal, || {
                // SAFETY: Exact retained event remains alive throughout the call.
                unsafe { SetEvent(HANDLE(prepared.events.start.as_raw_handle()))? };
                Ok(())
            })
        };
        // SAFETY: The callback synchronously signals only this retained start
        // event. Owner reserves the action atomically against sticky STOP.
        trace(Stage::StartReserve, || unsafe { worker_owner.dispatch_start(signal) })?;
        // SAFETY: Exact retained event and bounded wait; watchdog remains independent.
        require_wait(Stage::AckWait, HANDLE(prepared.events.acknowledgement.as_raw_handle()), 15_000, WAIT_OBJECT_0)?;
        ensure!(!worker_owner.should_stop(), "synthetic owner stopped");
        observed.store(true, Ordering::Release);
        Ok(())
    };
    // SAFETY: Fixed dedicated image/mode, registered fixture, no inherited
    // handles, owner reservation/job/resume gates and stated fixture assumptions.
    trace_as(Writer::Parent, Stage::WorkerSpawn, || unsafe { owner.dispatch_synthetic(setup) })?;
    Ok(DriverRun { controller, acknowledged })
}
