//! Feature-gated synthetic Windows child ownership for a dedicated test driver.
//!
//! The separate fixture may invoke this owner for a fixed synthetic child; it
//! does not authorize production serving, transport or transfer. Native
//! containment, fixture assumptions, executable/profile and teardown remain
//! subject to independent qualification before any execution.

/// This feature-gated owner is not a production process or transfer permit.
#[cfg(any(test, feature = "synthetic-child-fixture"))]
pub(crate) mod supervisor {
    use crate::synthetic_diagnostics::{self as diagnostics, Domain, Phase, Stage, Writer};
    use eyre::Result;
    use eyre::ensure;
    use std::cell::UnsafeCell;
    use std::os::windows::io::OwnedHandle;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::io::FromRawHandle;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicU8;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::thread::JoinHandle;
    use std::time::Duration;
    use std::time::Instant;
    use windows::Win32::System::Threading::PROCESS_INFORMATION;
    use windows::Win32::Foundation::WAIT_OBJECT_0;
    use windows::Win32::Foundation::WAIT_TIMEOUT;
    use windows::Win32::Foundation::WAIT_FAILED;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::System::Threading::GetExitCodeProcess;
    use windows::Win32::System::Threading::TerminateProcess;
    use windows::Win32::System::Threading::WaitForSingleObject;
    use windows::Win32::System::Threading::ResumeThread;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Foundation::GetHandleInformation;
    use windows::Win32::Foundation::HANDLE_FLAG_INHERIT;
    use windows::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows::Win32::System::JobObjects::IsProcessInJob;
    use windows::Win32::System::JobObjects::TerminateJobObject;
    use windows::Win32::System::JobObjects::QueryInformationJobObject;
    use windows::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
    use windows::Win32::System::JobObjects::JobObjectExtendedLimitInformation;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_PROCESS_TIME;

    const STOP: u8 = 1;
    const RESUME_RESERVED: u8 = 2;
    const CREATION_RESERVED: u8 = 4;
    const NATURAL_EXIT_OBSERVED: u8 = 8;
    const START_RESERVED: u8 = 16;
    const RESUME_COMPLETED: u8 = 32;
    // A separate observation allowance after a stop request. It never
    // authorizes creation, assignment or resume beyond the wall deadline.
    const STOP_OBSERVATION_GRACE_MS: u32 = 3_000;
    const NATURAL_EXIT_GRACE_MS: u64 = 1_000;
    const NATURAL_EXIT_POLL_MS: u128 = 10;
    const LEASE_SEALED: usize = 1usize << (usize::BITS - 1);
    static OWNER: OnceLock<Arc<Supervisor>> = OnceLock::new();

    // Record only fixed tags and the actual HRESULT provided by the wrapper.
    // This is observational and must never participate in ownership decisions.
    fn native_result<T>(writer: Writer, stage: Stage, result: windows::core::Result<T>) -> windows::core::Result<T> {
        match result {
            Ok(value) => {
                diagnostics::record(writer, stage, Phase::Success, Domain::None, None, false);
                Ok(value)
            }
            Err(error) => {
                diagnostics::record(writer, stage, Phase::Failure, Domain::Hresult,
                    Some(u32::from_ne_bytes(error.code().0.to_ne_bytes())), true);
                Err(error)
            }
        }
    }

    // std::io::Error carries the direct OS code when the Windows thread-spawn
    // implementation provides one. Do not derive a code from a message or an
    // HRESULT; absence remains explicitly unavailable.
    fn record_spawn_failure(writer: Writer, stage: Stage, error: &std::io::Error) {
        let native = error.raw_os_error().map(|code| u32::from_ne_bytes(code.to_ne_bytes()));
        let domain = if native.is_some() { Domain::Win32 } else { Domain::None };
        diagnostics::record(writer, stage, Phase::Failure, domain, native, true);
    }

    // A reserved or completed dispatch means pre-termination ordering is no
    // longer established, even if the native call may not have happened.
    fn exit_precedes_termination(dispatch_state: u8) -> bool {
        dispatch_state == 0
    }

    fn reserve_named_start(gate: &AtomicU8) -> bool {
        let resumed = CREATION_RESERVED | RESUME_RESERVED | RESUME_COMPLETED;
        gate.compare_exchange(resumed, resumed | START_RESERVED,
            Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    fn record_natural_exit(gate: &AtomicU8) -> bool {
        let running = CREATION_RESERVED | RESUME_RESERVED | RESUME_COMPLETED | START_RESERVED;
        gate.compare_exchange(running, running | NATURAL_EXIT_OBSERVED,
            Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Point-in-time check; the fixture must retain these exact handles and
    /// never subsequently make them inheritable.
    fn require_noninheritable(handle: HANDLE, writer: Writer, stage: Stage) -> Result<()> {
        let mut flags = 0_u32;
        diagnostics::record(writer, stage, Phase::Begin, Domain::None, None, false);
        // SAFETY: The caller retains the exact live handle and flags is writable.
        native_result(writer, stage, unsafe { GetHandleInformation(handle, &raw mut flags) })?;
        if flags & HANDLE_FLAG_INHERIT.0 != 0 {
            diagnostics::record(writer, stage, Phase::Failure, Domain::Internal, None, true);
        }
        ensure!(flags & HANDLE_FLAG_INHERIT.0 == 0, "synthetic guard handle is inheritable");
        Ok(())
    }

    fn joined_workers_qualified(watchdog_ok: bool, setup_ok: bool, observer_ok: bool,
        setup_panicked: bool, cleanup_panicked: bool, cleanup_outcome: u8) -> bool {
        watchdog_ok && setup_ok && observer_ok && !setup_panicked && !cleanup_panicked
            && matches!(cleanup_outcome, 1 | 3)
    }

    /// Pinned-by-allocation output and fixture ownership, retained globally.
    /// Successful process and thread handles are uniquely adopted only after
    /// exact exit and all worker joins. Uncertain output stays quarantined.
    pub(crate) struct InFlight {
        output: UnsafeCell<PROCESS_INFORMATION>,
        writer_claimed: AtomicBool,
        outcome: AtomicU8,
        leases: AtomicUsize,
        _fixture: Box<dyn Send + Sync>,
        job: Arc<OnceLock<Arc<OwnedHandle>>>,
    }

    // SAFETY: Exactly one writer is admitted by writer_claimed. The output is
    // inspected only after its writer publishes an outcome with Release; a
    // caller of raw_output must ensure no native operation can still write on
    // writer drop. The allocation and fixture remain process-globally retained.
    unsafe impl Send for InFlight {}
    // SAFETY: See the single-writer and acquire/release discipline above.
    unsafe impl Sync for InFlight {}

    impl InFlight {
        pub(crate) fn new(fixture: Box<dyn Send + Sync>, job: Arc<OnceLock<Arc<OwnedHandle>>>) -> Arc<Self> {
            Arc::new(Self {
                output: UnsafeCell::new(PROCESS_INFORMATION::default()),
                writer_claimed: AtomicBool::new(false),
                outcome: AtomicU8::new(0),
                leases: AtomicUsize::new(0),
                _fixture: fixture,
                job,
            })
        }

        fn begin(&self) -> Result<OutputWriter<'_>> {
            ensure!(
                self.writer_claimed
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok(),
                "native output already claimed"
            );
            Ok(OutputWriter { slot: self, published: false })
        }

        /// 0 means not settled; 1 means native success; 2 means uncertain or
        /// failed; 3 means unique handle ownership was consumed by the reaper.
        /// Success is not process-exit or assignment evidence.
        pub(crate) fn outcome(&self) -> u8 {
            self.outcome.load(Ordering::Acquire)
        }

        /// Observe the exact PID only after successful output publication.
        /// The acquired lease prevents reaping throughout the observation.
        /// A PID is diagnostic correlation, never a process capability.
        pub(crate) fn record_published_pid(&self) -> bool {
            fn unavailable() -> bool {
                diagnostics::record(Writer::Setup, Stage::ProcessIdentity, Phase::Uncertain, Domain::None, None, false);
                false
            }
            if self.outcome.load(Ordering::Acquire) != 1 { return unavailable(); }
            let count = self.leases.load(Ordering::Acquire);
            if count & LEASE_SEALED != 0 || count == LEASE_SEALED - 1 { return unavailable(); }
            // Diagnostic-only: one CAS attempt, never a retry loop. A race
            // means this observational PID is unavailable, not a stop request.
            if self.leases.compare_exchange(count, count + 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
                return unavailable();
            }
            let lease = NativeLease { slot: self };
            if self.outcome.load(Ordering::Acquire) != 1 { return unavailable(); }
            let info = lease.info();
            if info.hProcess.is_invalid() || info.hThread.is_invalid()
                || info.hProcess == info.hThread || info.dwProcessId == 0 || info.dwThreadId == 0
            {
                return unavailable();
            }
            // SAFETY: The lease validates and retains the genuine successful
            // CreateProcessW output throughout this observation.
            unsafe { diagnostics::record_exact_pid(info.dwProcessId) };
            diagnostics::record(Writer::Setup, Stage::ProcessIdentity, Phase::Success, Domain::None, None, false);
            true
        }

        /// Acquire a native-use lease before reading handles. Sealing and
        /// acquisition are mutually exclusive; no lock spans native calls.
        fn lease(&self) -> Option<NativeLease<'_>> {
            if self.outcome.load(Ordering::Acquire) != 1 {
                return None;
            }
            self.leases.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                if value & LEASE_SEALED != 0 || value == LEASE_SEALED - 1 { None } else { Some(value + 1) }
            }).ok()?;
            let lease = NativeLease { slot: self };
            if self.outcome.load(Ordering::Acquire) != 1 { return None; }
            // SAFETY: The successful writer published with Release after the
            // synchronous native call had finished and promised no later write.
            let info = unsafe { *self.output.get() };
            if info.hProcess.is_invalid() || info.hThread.is_invalid()
                || info.hProcess == info.hThread || info.dwProcessId == 0 || info.dwThreadId == 0
            {
                return None;
            }
            Some(lease)
        }

        /// Execute one synchronous native process operation under a lease.
        ///
        /// # Safety
        /// The callback must not return, store, copy for later use, or send
        /// the borrowed handle to another thread, nor let any operation using
        /// it outlive the callback. Pending native operations must retain the
        /// callback and lease until their settlement is established. It must
        /// never close, consume, adopt, replace, or duplicate the handle with
        /// close-source semantics.
        pub(crate) unsafe fn with_process<T>(&self, operation: impl FnOnce(HANDLE) -> T) -> Result<T> {
            let lease = self.lease().ok_or_else(|| eyre::eyre!("native process output unavailable"))?;
            Ok(operation(lease.info().hProcess))
        }

        /// Uniquely adopt and close the exact process and initial thread
        /// handles. This is called only after process signal/status and actual
        /// joins of every worker able to access the raw output. Until then the
        /// slot owns the raw handles without an independent Rust destructor.
        fn reap_after_joins(&self) -> Result<()> {
            self.leases.compare_exchange(0, LEASE_SEALED, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| eyre::eyre!("native users outstanding; resources quarantined"))?;
            self.outcome.compare_exchange(1, 3, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| eyre::eyre!("native handles unavailable or already reaped"))?;
            // SAFETY: The successful writer has settled and all users have
            // been joined before the unique 1 -> 3 transition. Output is never
            // mutated after publication and no future reader accepts state 3.
            let info = unsafe { *self.output.get() };
            ensure!(
                !info.hProcess.is_invalid() && !info.hThread.is_invalid()
                    && info.hProcess != info.hThread,
                "invalid or aliased native handles; retained for inspection"
            );
            // SAFETY: The two different handles came from the one successful
            // CreateProcessW result and have not previously been adopted or
            // closed. The state transition makes this their unique adoption.
            let (process, thread) = unsafe {
                (
                    OwnedHandle::from_raw_handle(info.hProcess.0),
                    OwnedHandle::from_raw_handle(info.hThread.0),
                )
            };
            drop(thread);
            drop(process);
            Ok(())
        }
    }

    struct NativeLease<'a> { slot: &'a InFlight }
    impl NativeLease<'_> {
        fn info(&self) -> PROCESS_INFORMATION {
            // SAFETY: Acquired lease excludes reaping; the published output is immutable.
            unsafe { *self.slot.output.get() }
        }
    }
    impl Drop for NativeLease<'_> {
        fn drop(&mut self) { self.slot.leases.fetch_sub(1, Ordering::AcqRel); }
    }

    /// Exclusive native writer. Do not drop it while a native syscall can
    /// still write; cancellation of the outer caller does not stop that call.
    pub(crate) struct OutputWriter<'a> {
        slot: &'a InFlight,
        published: bool,
    }

    impl OutputWriter<'_> {
        /// # Safety
        /// Only this writer may pass this pointer to one synchronous call; the
        /// call must have fully returned before the writer can be dropped.
        pub(crate) unsafe fn raw_output(&mut self) -> *mut PROCESS_INFORMATION {
            self.slot.output.get()
        }

        /// Publish successful native return immediately, without allocating,
        /// validating or transferring handles. The owner validates afterward.
        ///
        /// # Safety
        /// No native call may still be able to write the output, and no
        /// operation may access its pointer after publication. The native call
        /// must have returned success from the actual fixed CreateProcessW
        /// call, producing its genuine exact process and thread handles. Never
        /// publish fabricated handles, including in synthetic tests.
        pub(crate) unsafe fn publish_success(mut self) {
            self.slot.outcome.store(1, Ordering::Release);
            self.published = true;
        }
    }

    impl Drop for OutputWriter<'_> {
        fn drop(&mut self) {
            if !self.published {
                // Includes panic in the return/publication interval; do not
                // infer that no process was created or inspect unknown output.
                self.slot.outcome.store(2, Ordering::Release);
            }
        }
    }

    /// The exact returned handles and the complete fixture/launch guard. This
    /// object cannot release resources yet: until a future reviewed reaper has
    /// observed the exact process exit and joined all workers, Drop leaks them
    /// for process-lifetime quarantine. It is not evidence of a safe launch.
    pub(crate) struct NativeChild {
        process: Arc<OwnedHandle>,
        thread: Arc<OwnedHandle>,
        job: Arc<OwnedHandle>,
        fixture: Option<Box<dyn Send>>,
    }

    // No constructor exists until the raw-result adoption path is reviewed.

    impl Drop for NativeChild {
        fn drop(&mut self) {
            // Retain the kernel objects even if a future caller accidentally
            // drops the outer owner. A successful termination request or job
            // close would not establish process exit or worker settlement.
            std::mem::forget(Arc::clone(&self.process));
            std::mem::forget(Arc::clone(&self.thread));
            std::mem::forget(Arc::clone(&self.job));
            if let Some(fixture) = self.fixture.take() {
                std::mem::forget(fixture);
            }
        }
    }

    struct Workers {
        watchdog: Option<JoinHandle<()>>,
        setup: Option<JoinHandle<()>>,
        cleanup: Option<JoinHandle<()>>,
        observer: Option<JoinHandle<()>>,
        joiner: Option<JoinHandle<()>>,
    }

    #[derive(Clone, Copy)]
    enum WorkerKind { Watchdog, Cleanup, Observer, Setup, Joiner }

    /// Persistent one-use owner. No mutex is held while executing the setup
    /// closure or waiting for a deadline; watchdog cancellation remains
    /// independent of any native call made by that closure.
    pub(crate) struct Supervisor {
        deadline: Instant,
        gate: AtomicU8,
        dispatched: AtomicBool,
        watchdog_registered: AtomicBool,
        cleanup_registered: AtomicBool,
        watchdog_ready: AtomicBool,
        cleanup_ready: AtomicBool,
        observer_registered: AtomicBool,
        observer_ready: AtomicBool,
        termination_state: AtomicU8,
        setup_registered: AtomicBool,
        joiner_registered: AtomicBool,
        setup_finished: AtomicBool,
        setup_succeeded: AtomicBool,
        setup_failed: AtomicBool,
        setup_panicked: AtomicBool,
        cleanup_panicked: AtomicBool,
        cleanup_outcome: AtomicU8,
        exit_code: AtomicU32,
        // 1 = exit observed before any termination reservation; 2 = such
        // ordering is not established. Neither proves exchange or cause.
        exit_class: AtomicU8,
        join_claimed: AtomicBool,
        join_outcome: AtomicU8,
        // 0 unassigned, 1 assigning/verification in flight, 2 confirmed,
        // 3 exact-process stop claimed, 4 retained-job stop claimed.
        job_state: AtomicU8,
        child: Mutex<Option<NativeChild>>,
        in_flight: Mutex<Option<Arc<InFlight>>>,
        workers: Mutex<Workers>,
    }

    // If registration unwinds, request STOP and retain any handle not yet
    // placed into the process-global owner. Such a leaked handle is not proof
    // of joining; the transaction stays quarantined.
    struct WorkerRegistration<'a> {
        owner: &'a Supervisor,
        pending: Option<JoinHandle<()>>,
        complete: bool,
    }
    impl Drop for WorkerRegistration<'_> {
        fn drop(&mut self) {
            if !self.complete {
                self.owner.request_stop();
                if let Some(handle) = self.pending.take() { std::mem::forget(handle); }
            }
        }
    }

    /// No constructor exists until the persistent child, job assignment,
    /// membership and all reviewed pre-resume checks are connected.
    pub(crate) struct ResumePermit {
        owner: Arc<Supervisor>,
        input: Arc<InFlight>,
    }

    /// One-use ordering reservation for the exact retained output slot. A
    /// stop that wins the atomic race prohibits creation; a stop that follows
    /// reservation means creation may be in flight and must be quarantined.
    pub(crate) struct CreationReservation {
        owner: Arc<Supervisor>,
        input: Arc<InFlight>,
    }

    pub(crate) struct Controller {
        supervisor: Arc<Supervisor>,
    }

    // Exit, including unwind, revokes permission to start a child. This does
    // not itself prove a child already in flight has been terminated.
    struct MonitorExitGuard(Arc<Supervisor>);
    impl Drop for MonitorExitGuard {
        fn drop(&mut self) { self.0.request_stop(); }
    }

    /// Exact exit and completed worker joins only; it does not certify the
    /// child performed its event exchange or that termination caused exit.
    #[derive(Debug)]
    pub(crate) struct JoinedExit {
        pub(crate) code: u32,
        /// False means ordering is unknown; it does not prove termination ran.
        pub(crate) observed_before_termination: bool,
        pub(crate) setup_succeeded: bool,
    }

    /// A joined no-child result is distinct from a joined exact process exit.
    #[derive(Debug)]
    pub(crate) enum JoinedOutcome {
        NoChild,
        Exited(JoinedExit),
    }

    impl Drop for Controller {
        fn drop(&mut self) {
            self.supervisor.request_stop();
        }
    }

    impl Controller {
        /// A clone cannot outlive the process-global owner. Dropping this
        /// controller sets the sticky stop regardless of other clones.
        pub(crate) fn supervisor(&self) -> Arc<Supervisor> {
            Arc::clone(&self.supervisor)
        }
    }

    impl Supervisor {
        /// Install the exact worker handle before querying it, and only open
        /// the worker's barrier after the query succeeds. No workers mutex is
        /// held during the native query. Other paths cannot take an unchecked
        /// slot: setup joins and observer takeover require its barrier.
        fn retain_checked_worker(&self, kind: WorkerKind, worker: JoinHandle<()>) -> Result<()> {
            let writer = if matches!(kind, WorkerKind::Joiner) { Writer::Controller } else { Writer::Parent };
            let stage = match kind {
                WorkerKind::Watchdog => Stage::RegisterWatchdog,
                WorkerKind::Cleanup => Stage::RegisterCleanup,
                WorkerKind::Observer => Stage::RegisterObserver,
                WorkerKind::Setup => Stage::RegisterSetup,
                WorkerKind::Joiner => Stage::RegisterJoiner,
            };
            diagnostics::record(writer, stage, Phase::Begin, Domain::None, None, false);
            let mut registration = WorkerRegistration { owner: self, pending: Some(worker), complete: false };
            let raw = registration.pending.as_ref().expect("worker present").as_raw_handle();
            {
                let mut workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let slot = match kind {
                    WorkerKind::Watchdog => &mut workers.watchdog,
                    WorkerKind::Cleanup => &mut workers.cleanup,
                    WorkerKind::Observer => &mut workers.observer,
                    WorkerKind::Setup => &mut workers.setup,
                    WorkerKind::Joiner => &mut workers.joiner,
                };
                ensure!(slot.is_none(), "synthetic worker slot already occupied");
                *slot = registration.pending.take();
            }
            if let Err(error) = require_noninheritable(HANDLE(raw), writer, Stage::WorkerNoninherit) {
                diagnostics::record(writer, stage, Phase::Failure, Domain::None, None, true);
                return Err(error);
            }
            let barrier = match kind {
                WorkerKind::Watchdog => &self.watchdog_registered,
                WorkerKind::Cleanup => &self.cleanup_registered,
                WorkerKind::Observer => &self.observer_registered,
                WorkerKind::Setup => &self.setup_registered,
                WorkerKind::Joiner => &self.joiner_registered,
            };
            barrier.store(true, Ordering::Release);
            registration.complete = true;
            diagnostics::record(writer, stage, Phase::Success, Domain::None, None, false);
            Ok(())
        }

        /// Inspect the persistent slot even if installation is still blocked
        /// while starting its watchdog. This cannot create another owner.
        pub(crate) fn current() -> Option<Arc<Self>> {
            OWNER.get().map(Arc::clone)
        }

        /// Install the process-lifetime slot and an independent watchdog
        /// before opening the fixture or dispatching a native worker. A failed
        /// installation consumes the one attempt and must not be retried.
        pub(crate) fn install() -> Result<Controller> {
            diagnostics::record(Writer::Parent, Stage::OwnerInstall, Phase::Begin, Domain::None, None, false);
            let deadline = Instant::now() + Duration::from_secs(15);
            let supervisor = Arc::new(Self {
                deadline,
                gate: AtomicU8::new(0),
                dispatched: AtomicBool::new(false),
                watchdog_registered: AtomicBool::new(false),
                cleanup_registered: AtomicBool::new(false),
                watchdog_ready: AtomicBool::new(false),
                cleanup_ready: AtomicBool::new(false),
                observer_registered: AtomicBool::new(false),
                observer_ready: AtomicBool::new(false),
                termination_state: AtomicU8::new(0),
                setup_registered: AtomicBool::new(false),
                joiner_registered: AtomicBool::new(false),
                setup_finished: AtomicBool::new(false),
                setup_succeeded: AtomicBool::new(false),
                setup_failed: AtomicBool::new(false),
                setup_panicked: AtomicBool::new(false),
                cleanup_panicked: AtomicBool::new(false),
                cleanup_outcome: AtomicU8::new(0),
                exit_code: AtomicU32::new(0),
                exit_class: AtomicU8::new(0),
                join_claimed: AtomicBool::new(false),
                join_outcome: AtomicU8::new(0),
                job_state: AtomicU8::new(0),
                child: Mutex::new(None),
                in_flight: Mutex::new(None),
                workers: Mutex::new(Workers {
                    watchdog: None,
                    setup: None,
                    cleanup: None,
                    observer: None,
                    joiner: None,
                }),
            });
            OWNER
                .set(Arc::clone(&supervisor))
                .map_err(|_| {
                    diagnostics::record(Writer::Parent, Stage::OwnerInstall, Phase::Failure, Domain::Internal, None, true);
                    eyre::eyre!("synthetic owner already installed")
                })?;
            let watched = Arc::clone(&supervisor);
            let mut watchdog_spawn = WorkerRegistration { owner: &supervisor, pending: None, complete: false };
            diagnostics::record(Writer::Parent, Stage::SpawnWatchdog, Phase::Begin, Domain::None, None, false);
            let watchdog = std::thread::Builder::new()
                .name("synthetic-child-watchdog".to_owned())
                .spawn(move || {
                    let _exit = MonitorExitGuard(Arc::clone(&watched));
                    while !watched.watchdog_registered.load(Ordering::Acquire) {
                        if watched.should_stop() { watched.request_stop(); return; }
                        std::thread::park_timeout(Duration::from_millis(10));
                    }
                    watched.watchdog_ready.store(true, Ordering::Release);
                    while !watched.should_stop() {
                        std::thread::park_timeout(Duration::from_millis(10));
                    }
                    diagnostics::record(Writer::Watchdog, Stage::Stop, Phase::Success, Domain::None, None, false);
                    watched.request_stop();
                    // Termination and exact exit observation are not yet
                    // connected. The global slot retains all owned resources.
                }).map_err(|error| {
                    record_spawn_failure(Writer::Parent, Stage::SpawnWatchdog, &error);
                    error
                })?;
            diagnostics::record(Writer::Parent, Stage::SpawnWatchdog, Phase::Success, Domain::None, None, false);
            supervisor.retain_checked_worker(WorkerKind::Watchdog, watchdog)?;
            watchdog_spawn.complete = true;
            let cleaner = Arc::clone(&supervisor);
            let mut cleanup_spawn = WorkerRegistration { owner: &supervisor, pending: None, complete: false };
            diagnostics::record(Writer::Parent, Stage::SpawnCleanup, Phase::Begin, Domain::None, None, false);
            let cleanup = match std::thread::Builder::new()
                .name("synthetic-child-cleanup".to_owned())
                .spawn(move || {
                    let _exit = MonitorExitGuard(Arc::clone(&cleaner));
                    while !cleaner.cleanup_registered.load(Ordering::Acquire) {
                        if cleaner.should_stop() { cleaner.request_stop(); return; }
                        std::thread::park_timeout(Duration::from_millis(10));
                    }
                    cleaner.cleanup_ready.store(true, Ordering::Release);
                    cleaner.cleanup_when_stopped(false);
                })
            {
                Ok(worker) => {
                    diagnostics::record(Writer::Parent, Stage::SpawnCleanup, Phase::Success, Domain::None, None, false);
                    worker
                },
                Err(error) => {
                    record_spawn_failure(Writer::Parent, Stage::SpawnCleanup, &error);
                    supervisor.request_stop();
                    return Err(error.into());
                }
            };
            supervisor.retain_checked_worker(WorkerKind::Cleanup, cleanup)?;
            cleanup_spawn.complete = true;
            let observing = Arc::clone(&supervisor);
            let mut observer_spawn = WorkerRegistration { owner: &supervisor, pending: None, complete: false };
            diagnostics::record(Writer::Parent, Stage::SpawnObserver, Phase::Begin, Domain::None, None, false);
            let observer = match std::thread::Builder::new().name("synthetic-cleanup-observer".to_owned()).spawn(move || {
                let _exit = MonitorExitGuard(Arc::clone(&observing));
                while !observing.observer_registered.load(Ordering::Acquire) {
                    std::thread::park_timeout(Duration::from_millis(10));
                }
                let cleanup = observing.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner).cleanup.take();
                let Some(cleanup) = cleanup else { observing.request_stop(); return; };
                observing.observer_ready.store(true, Ordering::Release);
                diagnostics::record(Writer::CleanupObserver, Stage::JoinCleanup, Phase::Begin, Domain::None, None, false);
                let cleanup_joined = cleanup.join().is_ok();
                diagnostics::record(Writer::CleanupObserver, Stage::JoinCleanup, if cleanup_joined { Phase::Success } else { Phase::Failure }, Domain::None, None, !cleanup_joined);
                if !cleanup_joined {
                    observing.cleanup_panicked.store(true, Ordering::Release);
                    observing.request_stop();
                    observing.cleanup_when_stopped(true);
                }
            }) {
                Ok(worker) => {
                    diagnostics::record(Writer::Parent, Stage::SpawnObserver, Phase::Success, Domain::None, None, false);
                    worker
                },
                Err(error) => {
                    record_spawn_failure(Writer::Parent, Stage::SpawnObserver, &error);
                    supervisor.request_stop(); return Err(error.into());
                }
            };
            supervisor.retain_checked_worker(WorkerKind::Observer, observer)?;
            observer_spawn.complete = true;
            diagnostics::record(Writer::Parent, Stage::OwnerInstall, Phase::Success, Domain::None, None, false);
            Ok(Controller { supervisor: Arc::clone(&supervisor) })
        }

        pub(crate) fn request_stop(&self) {
            self.gate.fetch_or(STOP, Ordering::AcqRel);
        }

        pub(crate) fn should_stop(&self) -> bool {
            self.gate.load(Ordering::Acquire) & STOP != 0 || Instant::now() >= self.deadline
        }

        /// Both registered independent workers have begun executing. This is
        /// not evidence of any child, job assignment, or native settlement.
        pub(crate) fn workers_ready(&self) -> bool {
            self.watchdog_ready.load(Ordering::Acquire)
                && self.cleanup_ready.load(Ordering::Acquire)
                && self.observer_ready.load(Ordering::Acquire)
                && !self.should_stop()
        }

        /// Retain preallocated native output and fixture before worker
        /// dispatch. The worker may clone the same Arc but no replacement is
        /// allowed. Registration is not permission to launch a process.
        pub(crate) fn register_in_flight(&self, input: Arc<InFlight>) -> Result<()> {
            ensure!(!self.should_stop(), "synthetic owner stopped");
            let mut slot = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(!self.dispatched.load(Ordering::Acquire), "setup already dispatched");
            ensure!(slot.is_none(), "native output already registered");
            *slot = Some(input);
            Ok(())
        }

        /// Admit a writer only for the exact globally retained allocation.
        /// Releasing the short mutex before returning ensures it is never held
        /// across the native syscall. This does not qualify a fixture or launch.
        pub(crate) fn begin_output<'a>(&self, reservation: &'a CreationReservation) -> Result<OutputWriter<'a>> {
            ensure!(std::ptr::eq(self, reservation.owner.as_ref()), "wrong synthetic owner");
            ensure!(!self.should_stop(), "synthetic owner stopped");
            let slot = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(slot.as_ref().is_some_and(|registered| Arc::ptr_eq(registered, &reservation.input)),
                "native output is not globally retained");
            drop(slot);
            reservation.input.begin()
        }

        /// Reserve the one creation attempt against sticky stop. The caller
        /// must recheck stop/deadline immediately before the native call. No
        /// claim is made that a later stop cancels an already-reserved call.
        pub(crate) fn reserve_creation(self: &Arc<Self>, input: &Arc<InFlight>) -> Result<CreationReservation> {
            diagnostics::record(Writer::Setup, Stage::CreationReserve, Phase::Begin, Domain::None, None, false);
            ensure!(!self.should_stop(), "synthetic owner stopped");
            let slot = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(slot.as_ref().is_some_and(|registered| Arc::ptr_eq(registered, input)),
                "native output is not globally retained");
            ensure!(self.dispatched.load(Ordering::Acquire), "setup not dispatched");
            self.gate.compare_exchange(0, CREATION_RESERVED, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| {
                    diagnostics::record(Writer::Setup, Stage::CreationReserve, Phase::Failure, Domain::Internal, None, true);
                    eyre::eyre!("creation stopped or already reserved")
                })?;
            drop(slot);
            if self.should_stop() {
                diagnostics::record(Writer::Setup, Stage::CreationReserve, Phase::Failure, Domain::Internal, None, true);
                self.request_stop();
                eyre::bail!("synthetic owner stopped after reservation");
            }
            diagnostics::record(Writer::Setup, Stage::CreationReserve, Phase::Success, Domain::None, None, false);
            Ok(CreationReservation { owner: Arc::clone(self), input: Arc::clone(input) })
        }

        /// Assign the exact published suspended process and verify the held
        /// job and membership. Must run on the retained setup worker: each
        /// native call may block and the independent cleaner never waits on it.
        /// A stop during assignment may terminate the exact process; once
        /// confirmation wins the atomic race, cleanup targets the retained job.
        pub(crate) fn assign_and_verify(self: &Arc<Self>, input: &Arc<InFlight>) -> Result<ResumePermit> {
            ensure!(!self.should_stop(), "synthetic owner stopped");
            let registered = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(registered.as_ref().is_some_and(|value| Arc::ptr_eq(value, input)), "native output not retained");
            drop(registered);
            let lease = input.lease().ok_or_else(|| eyre::eyre!("native process output unavailable"))?;
            let info = lease.info();
            // SAFETY: The acquired lease validates the exact genuine published
            // CreateProcessW output and keeps it alive during this observation.
            unsafe { diagnostics::record_exact_pid(info.dwProcessId) };
            let job = input.job.get().ok_or_else(|| eyre::eyre!("synthetic job unavailable"))?;
            require_noninheritable(HANDLE(job.as_raw_handle()), Writer::Setup, Stage::CheckJobNoninherit)?;
            require_noninheritable(info.hProcess, Writer::Setup, Stage::CheckProcessNoninherit)?;
            require_noninheritable(info.hThread, Writer::Setup, Stage::CheckThreadNoninherit)?;
            self.job_state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| eyre::eyre!("assignment already claimed"))?;
            if self.should_stop() {
                self.request_stop();
                eyre::bail!("synthetic owner stopped before assignment");
            }
            let result = (|| -> Result<()> {
                let handle = HANDLE(job.as_raw_handle());
                // SAFETY: Both handles are the retained exact job/process and
                // remain live in the global slot throughout this native call.
                diagnostics::record(Writer::Setup, Stage::JobAssign, Phase::Begin, Domain::None, None, false);
                // SAFETY: The exact job and process remain held by their owners.
                native_result(Writer::Setup, Stage::JobAssign, unsafe { AssignProcessToJobObject(handle, info.hProcess) })?;
                let size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())?;
                let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                // SAFETY: Job and output storage are retained and correctly sized.
                diagnostics::record(Writer::Setup, Stage::JobPostAssignReadback, Phase::Begin, Domain::None, None, false);
                // SAFETY: The job and writable output remain valid during the call.
                native_result(Writer::Setup, Stage::JobPostAssignReadback, unsafe { QueryInformationJobObject(Some(handle), JobObjectExtendedLimitInformation, (&raw mut actual).cast(), size, None) })?;
                let flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_TIME;
                let limits_match = actual.BasicLimitInformation.LimitFlags == flags
                    && actual.BasicLimitInformation.ActiveProcessLimit == 1
                    && actual.BasicLimitInformation.PerProcessUserTimeLimit == 20_000_000
                    && actual.ProcessMemoryLimit == 256 * 1024 * 1024;
                if !limits_match { diagnostics::record(Writer::Setup, Stage::JobPostAssignReadback, Phase::Failure, Domain::Internal, None, true); }
                ensure!(limits_match, "synthetic job limits mismatch");
                let mut member = windows::core::BOOL(0);
                // SAFETY: Retained exact process and job plus writable BOOL.
                diagnostics::record(Writer::Setup, Stage::JobMembership, Phase::Begin, Domain::None, None, false);
                // SAFETY: Both exact handles and the output remain live.
                native_result(Writer::Setup, Stage::JobMembership, unsafe { IsProcessInJob(info.hProcess, Some(handle), &raw mut member) })?;
                if !member.as_bool() { diagnostics::record(Writer::Setup, Stage::JobMembership, Phase::Failure, Domain::Internal, None, true); }
                ensure!(member.as_bool(), "synthetic process not in job");
                Ok(())
            })();
            if let Err(error) = result {
                self.request_stop();
                return Err(error);
            }
            if self.job_state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_err() {
                self.request_stop();
                eyre::bail!("assignment raced with cleanup; inspect");
            }
            ensure!(!self.should_stop(), "synthetic owner stopped after assignment");
            Ok(ResumePermit { owner: Arc::clone(self), input: Arc::clone(input) })
        }

        /// Reserve resume against sticky stop, then resume only the exact held
        /// thread. Unexpected count, timeout or stop is a failure requiring
        /// cleanup; a reservation is not evidence that the call completed.
        pub(crate) fn resume_checked(&self, permit: ResumePermit) -> Result<()> {
            diagnostics::record(Writer::Setup, Stage::ResumeReserve, Phase::Begin, Domain::None, None, false);
            ensure!(std::ptr::eq(self, permit.owner.as_ref()), "wrong synthetic owner");
            ensure!(self.job_state.load(Ordering::Acquire) == 2 && !self.should_stop(), "resume unavailable");
            self.gate.compare_exchange(CREATION_RESERVED, CREATION_RESERVED | RESUME_RESERVED, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| {
                    diagnostics::record(Writer::Setup, Stage::ResumeReserve, Phase::Failure, Domain::Internal, None, true);
                    eyre::eyre!("resume stopped or already reserved")
                })?;
            diagnostics::record(Writer::Setup, Stage::ResumeReserve, Phase::Success, Domain::None, None, false);
            if self.should_stop() {
                diagnostics::record(Writer::Setup, Stage::ResumeReserve, Phase::Failure, Domain::Internal, None, true);
                self.request_stop();
                eyre::bail!("synthetic owner stopped before resume");
            }
            let lease = permit.input.lease().ok_or_else(|| eyre::eyre!("native process output unavailable"))?;
            let info = lease.info();
            let job = permit.input.job.get().ok_or_else(|| eyre::eyre!("synthetic job unavailable"))?;
            require_noninheritable(HANDLE(job.as_raw_handle()), Writer::Setup, Stage::CheckJobNoninherit)?;
            require_noninheritable(info.hProcess, Writer::Setup, Stage::CheckProcessNoninherit)?;
            require_noninheritable(info.hThread, Writer::Setup, Stage::CheckThreadNoninherit)?;
            if self.should_stop() {
                self.request_stop();
                eyre::bail!("synthetic owner stopped before native resume");
            }
            diagnostics::record(Writer::Setup, Stage::Resume, Phase::Begin, Domain::None, None, false);
            // SAFETY: Exact returned thread remains retained by the global slot.
            let previous = unsafe { ResumeThread(info.hThread) };
            // ResumeThread defines last-error only for its failure sentinel;
            // capture it on this thread before recording or any other call.
            // SAFETY: GetLastError is called on this same thread only after
            // the documented failure sentinel from ResumeThread.
            let resume_error = if previous == u32::MAX { Some(unsafe { GetLastError() }.0) } else { None };
            if let Some(code) = resume_error {
                diagnostics::record(Writer::Setup, Stage::Resume, Phase::Failure, Domain::Win32, Some(code), true);
            } else {
                diagnostics::record(Writer::Setup, Stage::Resume, if previous == 1 { Phase::Success } else { Phase::Failure }, Domain::Internal, Some(previous), previous != 1);
            }
            if previous != 1 || self.should_stop() {
                self.request_stop();
                eyre::bail!("resume failed, had unexpected suspend count, or raced stop");
            }
            self.gate.compare_exchange(CREATION_RESERVED | RESUME_RESERVED,
                CREATION_RESERVED | RESUME_RESERVED | RESUME_COMPLETED,
                Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| eyre::eyre!("stop raced completed resume"))?;
            ensure!(!self.should_stop(), "synthetic owner stopped after resume");
            Ok(())
        }

        /// Reserve the one named-event signal against sticky stop. A signal
        /// already reserved when STOP arrives can still be in flight; neither
        /// the reservation nor callback completion proves child exit.
        ///
        /// # Safety
        /// Called only from the retained setup worker after successful checked
        /// resume and the reviewed premature-ACK check. The callback must make
        /// only the one synchronous SetEvent on the exact, retained, validated
        /// synthetic start event. It must not launch another operation or let
        /// native effects outlive its return. The fixture and event handles
        /// must remain retained through worker settlement or quarantine.
        pub(crate) unsafe fn dispatch_start(&self, signal: impl FnOnce() -> Result<()>) -> Result<()> {
            diagnostics::record(Writer::Setup, Stage::StartReserve, Phase::Begin, Domain::None, None, false);
            if self.should_stop() {
                diagnostics::record(Writer::Setup, Stage::StartReserve, Phase::Failure, Domain::Internal, None, true);
                eyre::bail!("synthetic owner stopped before start reservation");
            }
            if !reserve_named_start(&self.gate) {
                diagnostics::record(Writer::Setup, Stage::StartReserve, Phase::Failure, Domain::Internal, None, true);
                eyre::bail!("start stopped, already reserved, or resume incomplete");
            }
            diagnostics::record(Writer::Setup, Stage::StartReserve, Phase::Success, Domain::None, None, false);
            if self.should_stop() {
                diagnostics::record(Writer::Setup, Stage::StartReserve, Phase::Uncertain, Domain::Internal, None, true);
                self.request_stop();
                eyre::bail!("synthetic owner stopped before start dispatch");
            }
            let result = signal();
            if result.is_err() || self.should_stop() {
                self.request_stop();
                result?;
                eyre::bail!("synthetic start raced stop or deadline");
            }
            Ok(())
        }

        /// Adopt the exact result before checking stop, calling any native API,
        /// or attempting resume. A duplicate result remains quarantined.
        pub(crate) fn adopt(&self, child: NativeChild) -> Result<()> {
            let mut slot = self
                .child
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.is_some() {
                drop(child); // NativeChild::drop quarantines every handle.
                self.request_stop();
                eyre::bail!("synthetic child already adopted");
            }
            *slot = Some(child);
            drop(slot);
            if self.should_stop() {
                self.request_stop();
                eyre::bail!("late child retained for quarantine");
            }
            Ok(())
        }

        /// Dispatch one typed setup closure after the watchdog exists. The
        /// closure must itself preserve in-flight buffers and raw native output
        /// across panic/cancellation and return only a fully owned NativeChild.
        /// This API does not yet establish those obligations or call Win32.
        pub(crate) fn dispatch<F>(self: &Arc<Self>, setup: F) -> Result<()>
        where
            F: FnOnce() -> Result<NativeChild> + Send + 'static,
        {
            ensure!(!self.should_stop(), "synthetic owner stopped");
            ensure!(
                {
                    let workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    workers.watchdog.is_some() && workers.observer.is_some()
                        && self.watchdog_registered.load(Ordering::Acquire)
                        && self.cleanup_registered.load(Ordering::Acquire)
                        && self.workers_ready()
                },
                "independent watchdog or cleanup worker not installed"
            );
            let registered = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(registered.is_some(), "native output not registered");
            ensure!(
                self.dispatched
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok(),
                "synthetic setup already dispatched"
            );
            drop(registered);
            let worker_owner = Arc::clone(self);
            let mut setup_spawn = WorkerRegistration { owner: self, pending: None, complete: false };
            diagnostics::record(Writer::Parent, Stage::SpawnSetup, Phase::Begin, Domain::None, None, false);
            let worker = match std::thread::Builder::new()
                .name("synthetic-child-setup".to_owned())
                .spawn(move || {
                    while !worker_owner.setup_registered.load(Ordering::Acquire) {
                        if worker_owner.should_stop() {
                            worker_owner.request_stop();
                            worker_owner.setup_failed.store(true, Ordering::Release);
                            worker_owner.setup_finished.store(true, Ordering::Release);
                            return;
                        }
                        std::thread::park_timeout(Duration::from_millis(10));
                    }
                    if worker_owner.should_stop() {
                        worker_owner.setup_failed.store(true, Ordering::Release);
                        worker_owner.setup_finished.store(true, Ordering::Release);
                        return;
                    }
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(setup));
                    match result {
                        Ok(Ok(child)) => {
                            if worker_owner.adopt(child).is_err() {
                                worker_owner.setup_failed.store(true, Ordering::Release);
                            }
                        }
                        Ok(Err(_)) => {
                            worker_owner.setup_failed.store(true, Ordering::Release);
                            worker_owner.request_stop();
                        }
                        Err(_) => {
                            worker_owner.setup_failed.store(true, Ordering::Release);
                            worker_owner.setup_panicked.store(true, Ordering::Release);
                            worker_owner.request_stop();
                        }
                    }
                    worker_owner.setup_finished.store(true, Ordering::Release);
                }) {
                Ok(worker) => {
                    diagnostics::record(Writer::Parent, Stage::SpawnSetup, Phase::Success, Domain::None, None, false);
                    worker
                },
                Err(error) => {
                    record_spawn_failure(Writer::Parent, Stage::SpawnSetup, &error);
                    self.setup_failed.store(true, Ordering::Release);
                    self.request_stop();
                    return Err(error.into());
                }
            };
            if let Err(error) = self.retain_checked_worker(WorkerKind::Setup, worker) {
                self.setup_failed.store(true, Ordering::Release);
                return Err(error);
            }
            setup_spawn.complete = true;
            Ok(())
        }

        /// Start one fixed synthetic worker. The closure must use this owner's
        /// assignment and resume gates; the preinstalled independent cleanup
        /// worker owns stop handling. No joined-exit result is issued here.
        ///
        /// # Safety
        /// The closure must execute only the reviewed fixed synthetic test
        /// image and entry using the registered fixture. It must retain native
        /// buffers until the synchronous call settles and publish through this
        /// exact InFlight. It must obtain this owner's creation reservation and
        /// recheck sticky stop/deadline immediately before dispatching the one
        /// native creation call. It must never spawn an unowned background
        /// creator, and must not assign or resume except through this owner's
        /// checked methods. The runner must satisfy the documented synthetic
        /// ancestry and executable/profile conditions.
        ///
        /// For the earlier inherited-handle fixture, the closure must use its
        /// exact restricted handle list and the runner must satisfy that
        /// fixture's no-concurrent-inheritance condition. For the named-event
        /// fixture, creation must instead disable handle inheritance and
        /// standard-handle inheritance, retain only non-inheritable guards,
        /// and satisfy the accepted session, namespace, fixed-child and
        /// no-interference assumptions. This synthetic condition does not
        /// establish a production trust boundary.
        pub(crate) unsafe fn dispatch_synthetic<F>(self: &Arc<Self>, setup: F) -> Result<()>
        where
            F: FnOnce(Arc<Supervisor>, Arc<InFlight>) -> Result<()> + Send + 'static,
        {
            ensure!(!self.should_stop(), "synthetic owner stopped");
            ensure!(
                {
                    let workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    workers.watchdog.is_some() && workers.observer.is_some()
                        && self.watchdog_registered.load(Ordering::Acquire)
                        && self.cleanup_registered.load(Ordering::Acquire)
                        && self.workers_ready()
                },
                "independent watchdog or cleanup worker not installed"
            );
            let registered = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let input = Arc::clone(registered.as_ref().ok_or_else(|| eyre::eyre!("native output not registered"))?);
            ensure!(
                self.dispatched.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok(),
                "synthetic setup already dispatched"
            );
            drop(registered);
            let owner = Arc::clone(self);
            let mut setup_spawn = WorkerRegistration { owner: self, pending: None, complete: false };
            diagnostics::record(Writer::Parent, Stage::SpawnSetup, Phase::Begin, Domain::None, None, false);
            let worker = match std::thread::Builder::new()
                .name("synthetic-child-create".to_owned())
                .spawn(move || {
                    while !owner.setup_registered.load(Ordering::Acquire) {
                        if owner.should_stop() {
                            owner.request_stop();
                            owner.setup_failed.store(true, Ordering::Release);
                            owner.setup_finished.store(true, Ordering::Release);
                            return;
                        }
                        std::thread::park_timeout(Duration::from_millis(10));
                    }
                    if owner.should_stop() {
                        owner.setup_failed.store(true, Ordering::Release);
                        owner.setup_finished.store(true, Ordering::Release);
                        return;
                    }
                    let worker_input = Arc::clone(&input);
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        setup(Arc::clone(&owner), worker_input)
                    }));
                    match result {
                        Ok(Ok(())) => {
                            // Closure success includes the ACK but is not exit
                            // evidence. No STOP is generated by this path until
                            // the bounded natural-exit wait settles.
                            if owner.wait_for_natural_exit(&input) {
                                owner.setup_succeeded.store(true, Ordering::Release);
                            } else {
                                owner.setup_failed.store(true, Ordering::Release);
                            }
                        }
                        Ok(Err(_)) => { owner.setup_failed.store(true, Ordering::Release); }
                        Err(_) => {
                            owner.setup_failed.store(true, Ordering::Release);
                            owner.setup_panicked.store(true, Ordering::Release);
                        }
                    }
                    // Cleanup independently handles external STOP/deadline;
                    // this requests its final exact exit check after setup.
                    owner.request_stop();
                    owner.setup_finished.store(true, Ordering::Release);
                }) {
                Ok(worker) => {
                    diagnostics::record(Writer::Parent, Stage::SpawnSetup, Phase::Success, Domain::None, None, false);
                    worker
                },
                Err(error) => {
                    record_spawn_failure(Writer::Parent, Stage::SpawnSetup, &error);
                    self.setup_failed.store(true, Ordering::Release);
                    self.request_stop();
                    return Err(error.into());
                }
            };
            if let Err(error) = self.retain_checked_worker(WorkerKind::Setup, worker) {
                self.setup_failed.store(true, Ordering::Release);
                return Err(error);
            }
            setup_spawn.complete = true;
            Ok(())
        }

        /// Give an acknowledged child a bounded chance to exit normally.
        /// The process lease spans each native wait; cancellation remains
        /// independently actionable by the cleanup worker throughout.
        fn wait_for_natural_exit(&self, input: &InFlight) -> bool {
            let Some(lease) = input.lease() else { return false; };
            let info = lease.info();
            let until = self.deadline.min(Instant::now() + Duration::from_millis(NATURAL_EXIT_GRACE_MS));
            loop {
                if self.should_stop() { return false; }
                let remaining = until.saturating_duration_since(Instant::now());
                let millis = remaining.as_millis().min(NATURAL_EXIT_POLL_MS) as u32;
                if millis == 0 { return false; }
                // SAFETY: Exact process is held by the native-use lease. A
                // signal is exit evidence; timeout is not, and an error fails.
                diagnostics::record(Writer::Setup, Stage::NaturalExit, Phase::Begin, Domain::None, None, false);
                // SAFETY: The exact process remains held by the lease.
                let waited = unsafe { WaitForSingleObject(info.hProcess, millis) };
                // SAFETY: GetLastError is read on this thread only on WAIT_FAILED.
                let wait_error = if waited == WAIT_FAILED { Some(unsafe { GetLastError() }.0) } else { None };
                if let Some(code) = wait_error {
                    diagnostics::record(Writer::Setup, Stage::NaturalExit, Phase::Failure, Domain::Win32, Some(code), true);
                } else {
                    diagnostics::record(Writer::Setup, Stage::NaturalExit, if waited == WAIT_OBJECT_0 { Phase::Success } else if waited == WAIT_TIMEOUT { Phase::Pending } else { Phase::Failure }, Domain::Wait, Some(waited.0), waited != WAIT_OBJECT_0 && waited != WAIT_TIMEOUT);
                }
                match waited {
                    WAIT_OBJECT_0 => {
                        if self.should_stop() || Instant::now() >= until { return false; }
                        // Linearize observed completion against sticky STOP.
                        // If cancellation won, it cannot be reported as an
                        // acknowledged successful normal exit.
                        if !record_natural_exit(&self.gate) { return false; }
                        return !self.should_stop() && Instant::now() < until;
                    }
                    WAIT_TIMEOUT => {},
                    _ => return false,
                }
            }
        }

        fn cleanup_when_stopped(&self, takeover: bool) {
            let mut recorded_stop = false;
            loop {
                if self.should_stop() {
                    let writer = if takeover { Writer::CleanupObserver } else { Writer::Cleanup };
                    if !recorded_stop {
                        diagnostics::record(writer, Stage::Stop, Phase::Begin, Domain::None, None, false);
                        recorded_stop = true;
                    }
                    self.request_stop();
                    let input = match self.in_flight.try_lock() {
                        Ok(slot) => slot.as_ref().map(Arc::clone),
                        Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner().as_ref().map(Arc::clone),
                        Err(std::sync::TryLockError::WouldBlock) => None,
                    };
                    if let Some(input) = input {
                        match input.outcome() {
                            1 => { self.stop_exact(input, takeover); return; }
                            2 => {
                                diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                                self.cleanup_outcome.store(2, Ordering::Release); return;
                            }
                            _ => {
                                // STOP prevents the creation CAS from succeeding.
                                // Once setup has ended with no creation reservation,
                                // this owner can prove no native create was dispatched.
                                if self.setup_finished.load(Ordering::Acquire)
                                    && self.gate.load(Ordering::Acquire) & CREATION_RESERVED == 0 {
                                    self.cleanup_outcome.store(3, Ordering::Release);
                                    diagnostics::record(writer, Stage::NoChildObserved, Phase::Success, Domain::None, None, false);
                                    return;
                                }
                            }
                        }
                    }
                }
                std::thread::park_timeout(Duration::from_millis(10));
            }
        }

        /// Called by the cleanup worker or its observer after joining a
        /// panicked cleanup worker; never holds an owner lock across native calls.
        fn stop_exact(&self, input: Arc<InFlight>, takeover: bool) {
                    let writer = if takeover { Writer::CleanupObserver } else { Writer::Cleanup };
                    let Some(lease) = input.lease() else {
                        diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                        self.cleanup_outcome.store(2, Ordering::Release);
                        return;
                    };
                    let info = lease.info();
                    // SAFETY: This lease validates and retains the exact
                    // successfully published CreateProcessW output.
                    unsafe { diagnostics::record_exact_pid(info.dwProcessId) };
                    // SAFETY: Nonblocking query on the exact retained process.
                    // If it already exited, no termination need be requested.
                    diagnostics::record(writer, Stage::ExactWait, Phase::Begin, Domain::None, None, false);
                    // SAFETY: The exact process remains held by the lease.
                    let before = unsafe { WaitForSingleObject(info.hProcess, 0) };
                    // SAFETY: GetLastError is read on this thread only on WAIT_FAILED.
                    let wait_error = if before == WAIT_FAILED { Some(unsafe { GetLastError() }.0) } else { None };
                    if let Some(code) = wait_error {
                        diagnostics::record(writer, Stage::ExactWait, Phase::Failure, Domain::Win32, Some(code), true);
                    } else {
                        diagnostics::record(writer, Stage::ExactWait, if before == WAIT_OBJECT_0 { Phase::Success } else if before == WAIT_TIMEOUT { Phase::Pending } else { Phase::Failure }, Domain::Wait, Some(before.0), before != WAIT_OBJECT_0 && before != WAIT_TIMEOUT);
                    }
                    if before == WAIT_OBJECT_0 {
                        let prior = self.termination_state.load(Ordering::Acquire);
                        self.record_exact_exit(info.hProcess, exit_precedes_termination(prior), writer);
                        return;
                    }
                    if before != WAIT_TIMEOUT {
                        diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                        self.cleanup_outcome.store(2, Ordering::Release);
                        return;
                    }
                    // Atomically select the stop target. Claiming the exact
                    // process while assignment is in flight is permitted;
                    // if confirmed assignment wins, only the held job is used.
                    let target_job = loop {
                        let phase = self.job_state.load(Ordering::Acquire);
                        if takeover && matches!(phase, 3 | 4) { break phase == 4; }
                        let next = match phase { 0 | 1 => 3, 2 => 4, _ => {
                            diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                            self.cleanup_outcome.store(2, Ordering::Release);
                            return;
                        }};
                        if self.job_state.compare_exchange(phase, next, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                            break next == 4;
                        }
                    };
                    // SAFETY: The process and, when selected, job handles are
                    // retained in the global InFlight throughout the calls.
                    if self.termination_state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
                        // A prior dispatch may have occurred. Never reissue it.
                        // This observer has joined the previous worker; only
                        // exact process signal/status can establish settlement.
                        let waited = if takeover {
                            diagnostics::record(writer, Stage::ExactWait, Phase::Begin, Domain::None, None, false);
                            // SAFETY: The exact process remains held by the lease.
                            Some(unsafe { WaitForSingleObject(info.hProcess, STOP_OBSERVATION_GRACE_MS) })
                        } else { None };
                        // SAFETY: GetLastError is read on this thread only on WAIT_FAILED.
                        let wait_error = if waited == Some(WAIT_FAILED) { Some(unsafe { GetLastError() }.0) } else { None };
                        if let Some(code) = wait_error {
                            diagnostics::record(writer, Stage::ExactWait, Phase::Failure, Domain::Win32, Some(code), true);
                        } else if let Some(value) = waited {
                            diagnostics::record(writer, Stage::ExactWait, if value == WAIT_OBJECT_0 { Phase::Success } else if value == WAIT_TIMEOUT { Phase::Pending } else { Phase::Failure }, Domain::Wait, Some(value.0), value != WAIT_OBJECT_0 && value != WAIT_TIMEOUT);
                        }
                        if waited == Some(WAIT_OBJECT_0) {
                            self.record_exact_exit(info.hProcess, false, writer);
                        } else {
                            diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                            self.cleanup_outcome.store(2, Ordering::Release);
                        }
                        return;
                    }
                    // Fixed internal tag: 0 is exact process, 1 is retained job.
                    diagnostics::record(writer, Stage::TerminationTarget, Phase::Success, Domain::Internal, Some(if target_job { 1 } else { 0 }), false);
                    diagnostics::record(writer, Stage::Termination, Phase::Begin, Domain::None, None, false);
                    let termination = if target_job {
                        let Some(job) = input.job.get() else {
                            diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                            self.cleanup_outcome.store(2, Ordering::Release);
                            return;
                        };
                        // SAFETY: The exact preconfigured job handle is held
                        // by the registered in-flight slot for this transaction.
                        unsafe { TerminateJobObject(HANDLE(job.as_raw_handle()), 1) }
                    } else {
                        // SAFETY: This is the exact process handle published
                        // by the single registered CreateProcess output writer.
                        unsafe { TerminateProcess(info.hProcess, 1) }
                    };
                    self.termination_state.store(2, Ordering::Release);
                    let termination = native_result(writer, Stage::Termination, termination);
                    // SAFETY: Same exact retained process handle; a timeout or
                    // termination return alone never counts as exit evidence.
                    // The separate finite grace does not permit more work or
                    // resume after the original deadline.
                    diagnostics::record(writer, Stage::ExactWait, Phase::Begin, Domain::None, None, false);
                    // SAFETY: The exact process remains held by the lease.
                    let waited = unsafe { WaitForSingleObject(info.hProcess, STOP_OBSERVATION_GRACE_MS) };
                    // SAFETY: GetLastError is read on this thread only on WAIT_FAILED.
                    let wait_error = if waited == WAIT_FAILED { Some(unsafe { GetLastError() }.0) } else { None };
                    if let Some(code) = wait_error {
                        diagnostics::record(writer, Stage::ExactWait, Phase::Failure, Domain::Win32, Some(code), true);
                    } else {
                        diagnostics::record(writer, Stage::ExactWait, if waited == WAIT_OBJECT_0 { Phase::Success } else if waited == WAIT_TIMEOUT { Phase::Pending } else { Phase::Failure }, Domain::Wait, Some(waited.0), waited != WAIT_OBJECT_0 && waited != WAIT_TIMEOUT);
                    }
                    if waited != WAIT_OBJECT_0 {
                        let _ = termination;
                        diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                        self.cleanup_outcome.store(2, Ordering::Release);
                        return;
                    }
                    self.record_exact_exit(info.hProcess, false, writer);
        }

        fn record_exact_exit(&self, process: HANDLE, before_termination: bool, writer: Writer) {
            let mut code = 0_u32;
            // SAFETY: Caller observed this exact retained process signaled;
            // code points to writable storage for its exit status.
            diagnostics::record(writer, Stage::ExactExit, Phase::Begin, Domain::None, None, false);
            // SAFETY: The exact signaled process is retained and code is writable.
            if native_result(writer, Stage::ExactExit, unsafe { GetExitCodeProcess(process, &raw mut code) }).is_err() {
                diagnostics::record(writer, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                self.cleanup_outcome.store(2, Ordering::Release);
                return;
            }
            // SAFETY: The caller observed this exact retained process signaled,
            // and GetExitCodeProcess just successfully wrote the exact u32.
            unsafe { diagnostics::record_exact_exit(code) };
            self.exit_code.store(code, Ordering::Relaxed);
            self.exit_class.store(if before_termination { 1 } else { 2 }, Ordering::Relaxed);
            // Exact process signal/status only, not joined teardown or success.
            self.cleanup_outcome.store(1, Ordering::Release);
        }

        /// 0 = pending, 1 = exact process signal and status observed but
        /// workers not joined, 2 = uncertain, 3 = no creation reservation and
        /// setup returned. None is proof of joined teardown.
        pub(crate) fn stop_observation(&self) -> (u8, Option<u32>) {
            let state = self.cleanup_outcome.load(Ordering::Acquire);
            let code = (state == 1).then(|| self.exit_code.load(Ordering::Relaxed));
            (state, code)
        }

        /// After exact process signal/status observation, dispatch a retained
        /// worker to join the setup, watchdog and cleanup threads. A missing,
        /// stalled or panicked worker leaves the transaction quarantined. The
        /// returned result does not itself claim that joining has completed.
        pub(crate) fn start_join(self: &Arc<Self>) -> Result<()> {
            diagnostics::record(Writer::Controller, Stage::WorkerJoin, Phase::Begin, Domain::None, None, false);
            ensure!(matches!(self.cleanup_outcome.load(Ordering::Acquire), 1 | 3),
                "exact process exit or no-child outcome not observed");
            ensure!(self.watchdog_registered.load(Ordering::Acquire)
                && self.cleanup_registered.load(Ordering::Acquire)
                && self.observer_registered.load(Ordering::Acquire)
                && self.setup_registered.load(Ordering::Acquire),
                "worker registration incomplete; resources quarantined");
            {
                let workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                ensure!(workers.watchdog.is_some() && workers.setup.is_some() && workers.observer.is_some(),
                    "worker ownership incomplete");
            }
            ensure!(self.join_claimed.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok(),
                "join already dispatched");
            let owner = Arc::clone(self);
            let mut join_spawn = WorkerRegistration { owner: self, pending: None, complete: false };
            diagnostics::record(Writer::Controller, Stage::SpawnJoiner, Phase::Begin, Domain::None, None, false);
            let joiner = match std::thread::Builder::new().name("synthetic-child-join".to_owned()).spawn(move || {
                // Never take the other worker handles until this joining
                // worker itself is durably retained by the global owner.
                while !owner.joiner_registered.load(Ordering::Acquire) {
                    std::thread::park_timeout(Duration::from_millis(10));
                }
                let handles = {
                    let mut workers = owner.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    match (workers.watchdog.take(), workers.setup.take(), workers.observer.take()) {
                        (Some(watchdog), Some(setup), Some(observer)) => Some((watchdog, setup, observer)),
                        (watchdog, setup, observer) => {
                            // Preserve any unexpectedly missing/partial set;
                            // never detach handles while claiming completion.
                            if let Some(handle) = watchdog { std::mem::forget(handle); }
                            if let Some(handle) = setup { std::mem::forget(handle); }
                            if let Some(handle) = observer { std::mem::forget(handle); }
                            None
                        }
                    }
                };
                let Some((watchdog, setup, cleanup)) = handles else {
                    diagnostics::record(Writer::Joiner, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                    owner.join_outcome.store(2, Ordering::Release);
                    return;
                };
                diagnostics::record(Writer::Joiner, Stage::JoinWatchdog, Phase::Begin, Domain::None, None, false);
                let watchdog_ok = watchdog.join().is_ok();
                diagnostics::record(Writer::Joiner, Stage::JoinWatchdog, if watchdog_ok { Phase::Success } else { Phase::Failure }, Domain::None, None, !watchdog_ok);
                diagnostics::record(Writer::Joiner, Stage::JoinSetup, Phase::Begin, Domain::None, None, false);
                let setup_ok = setup.join().is_ok();
                diagnostics::record(Writer::Joiner, Stage::JoinSetup, if setup_ok { Phase::Success } else { Phase::Failure }, Domain::None, None, !setup_ok);
                diagnostics::record(Writer::Joiner, Stage::JoinCleanupObserver, Phase::Begin, Domain::None, None, false);
                let cleanup_ok = cleanup.join().is_ok();
                diagnostics::record(Writer::Joiner, Stage::JoinCleanupObserver, if cleanup_ok { Phase::Success } else { Phase::Failure }, Domain::None, None, !cleanup_ok);
                let complete = joined_workers_qualified(watchdog_ok, setup_ok, cleanup_ok,
                    owner.setup_panicked.load(Ordering::Acquire),
                    owner.cleanup_panicked.load(Ordering::Acquire),
                    owner.cleanup_outcome.load(Ordering::Acquire));
                diagnostics::record(Writer::Joiner, Stage::WorkerJoin, if complete { Phase::Success } else { Phase::Failure }, Domain::None, None, !complete);
                owner.join_outcome.store(if complete { 1 } else { 2 }, Ordering::Release);
            }) {
                Ok(worker) => {
                    diagnostics::record(Writer::Controller, Stage::SpawnJoiner, Phase::Success, Domain::None, None, false);
                    worker
                },
                Err(error) => {
                    record_spawn_failure(Writer::Controller, Stage::SpawnJoiner, &error);
                    diagnostics::record(Writer::Controller, Stage::WorkerJoin, Phase::Failure, Domain::None, None, true);
                    self.join_outcome.store(2, Ordering::Release);
                    return Err(error.into());
                }
            };
            if let Err(error) = self.retain_checked_worker(WorkerKind::Joiner, joiner) {
                diagnostics::record(Writer::Controller, Stage::WorkerJoin, Phase::Failure, Domain::None, None, true);
                self.join_outcome.store(2, Ordering::Release);
                return Err(error);
            }
            join_spawn.complete = true;
            Ok(())
        }

        /// Observe a complete exact-process exit only after all three workers
        /// and the independent joining worker have actually joined. Run this
        /// final join from an externally retained controller worker; no owner
        /// mutex is held during join. None means still pending; errors preserve
        /// all native resources in the process-global slot for inspection.
        pub(crate) fn join_completed(&self) -> Result<Option<JoinedOutcome>> {
            match self.join_outcome.load(Ordering::Acquire) {
                0 => return Ok(None),
                1 => {},
                _ => {
                    diagnostics::record(Writer::Controller, Stage::Quarantine, Phase::Uncertain, Domain::Internal, None, true);
                    eyre::bail!("worker join uncertain; resources quarantined")
                },
            }
            let handle = {
                let mut workers = self.workers.try_lock().map_err(|_| eyre::eyre!("worker state unavailable"))?;
                if !workers.joiner.as_ref().is_some_and(JoinHandle::is_finished) {
                    return Ok(None);
                }
                // Claim finalization before taking the only join handle. Any
                // error or panic from here leaves state 3 quarantined; a second
                // observer cannot race handle adoption or report completion.
                self.join_outcome.compare_exchange(1, 3, Ordering::AcqRel, Ordering::Acquire)
                    .map_err(|_| eyre::eyre!("worker finalization already claimed"))?;
                workers.joiner.take().ok_or_else(|| eyre::eyre!("joining worker unavailable"))?
            };
            diagnostics::record(Writer::Controller, Stage::FinalJoin, Phase::Begin, Domain::None, None, false);
            if handle.join().is_err() {
                diagnostics::record(Writer::Controller, Stage::FinalJoin, Phase::Failure, Domain::None, None, true);
                self.join_outcome.store(2, Ordering::Release);
                eyre::bail!("joining worker failed; resources quarantined");
            }
            diagnostics::record(Writer::Controller, Stage::FinalJoin, Phase::Success, Domain::None, None, false);
            if self.cleanup_outcome.load(Ordering::Acquire) == 3 {
                self.join_outcome.store(4, Ordering::Release);
                return Ok(Some(JoinedOutcome::NoChild));
            }
            ensure!(self.cleanup_outcome.load(Ordering::Acquire) == 1, "exact process exit not observed");
            let exit_class = self.exit_class.load(Ordering::Relaxed);
            ensure!(exit_class == 1 || exit_class == 2, "exit classification unavailable");
            let input = {
                let slot = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                Arc::clone(slot.as_ref().ok_or_else(|| eyre::eyre!("native output unavailable"))?)
            };
            input.reap_after_joins()?;
            self.join_outcome.store(4, Ordering::Release);
            Ok(Some(JoinedOutcome::Exited(JoinedExit {
                code: self.exit_code.load(Ordering::Relaxed),
                observed_before_termination: exit_class == 1,
                setup_succeeded: self.setup_succeeded.load(Ordering::Acquire)
                    && !self.setup_failed.load(Ordering::Acquire),
            })))
        }

        /// Nonblocking observation only. It never treats a termination request,
        /// thread completion, or an empty slot as child-exit evidence.
        pub(crate) fn setup_settled(&self) -> bool {
            self.setup_finished.load(Ordering::Acquire)
        }
    }

    #[cfg(test)]
    mod output_tests {
        use super::InFlight;
        use std::sync::Arc;
        use std::sync::OnceLock;

        #[test]
        fn termination_reservation_removes_before_dispatch_evidence() {
            assert!(super::exit_precedes_termination(0));
            assert!(!super::exit_precedes_termination(1));
            assert!(!super::exit_precedes_termination(2));
        }

        #[test]
        fn joined_faults_are_quarantined_even_after_exact_exit() {
            assert!(super::joined_workers_qualified(true, true, true, false, false, 1));
            // A cleanup panic remains fatal even when takeover observed exit.
            assert!(!super::joined_workers_qualified(true, true, true, false, true, 1));
            // Observer panic or failure cannot be confused with a successful join.
            assert!(!super::joined_workers_qualified(true, true, false, false, false, 1));
            assert!(!super::joined_workers_qualified(true, true, true, false, false, 2));
        }

        #[test]
        fn named_start_reserves_once_after_resume_against_stop() {
            let running = super::CREATION_RESERVED | super::RESUME_RESERVED | super::RESUME_COMPLETED;
            let stop_first = super::AtomicU8::new(running | super::STOP);
            assert!(!super::reserve_named_start(&stop_first));
            let incomplete = super::AtomicU8::new(super::CREATION_RESERVED | super::RESUME_RESERVED);
            assert!(!super::reserve_named_start(&incomplete));
            let start_first = super::AtomicU8::new(running);
            assert!(super::reserve_named_start(&start_first));
            start_first.fetch_or(super::STOP, super::Ordering::AcqRel);
            assert_eq!(start_first.load(super::Ordering::Acquire), running | super::START_RESERVED | super::STOP);
            assert!(!super::reserve_named_start(&start_first));
        }

        #[test]
        fn natural_exit_requires_start_and_loses_to_stop() {
            let running = super::CREATION_RESERVED | super::RESUME_RESERVED | super::RESUME_COMPLETED;
            let no_start = super::AtomicU8::new(running);
            assert!(!super::record_natural_exit(&no_start));
            let stopped = super::AtomicU8::new(running | super::START_RESERVED | super::STOP);
            assert!(!super::record_natural_exit(&stopped));
            let observed = super::AtomicU8::new(running | super::START_RESERVED);
            assert!(super::record_natural_exit(&observed));
            observed.fetch_or(super::STOP, super::Ordering::AcqRel);
            assert_eq!(observed.load(super::Ordering::Acquire), running | super::START_RESERVED
                | super::NATURAL_EXIT_OBSERVED | super::STOP);
        }

        #[test]
        fn native_output_has_one_writer_and_unpublished_drop_is_uncertain() {
            let input = InFlight::new(Box::new(()), Arc::new(OnceLock::new()));
            assert_eq!(input.outcome(), 0);
            let writer = input.begin().unwrap();
            assert!(input.begin().is_err());
            drop(writer);
            assert_eq!(input.outcome(), 2);
            assert!(input.begin().is_err());
        }

        #[test]
        fn outstanding_native_use_prevents_reaping() {
            let input = InFlight::new(Box::new(()), Arc::new(OnceLock::new()));
            // This isolated state exercises only admission arithmetic. It does
            // not publish, close, query or operate on any native handle.
            input.leases.store(1, super::Ordering::Release);
            assert!(input.reap_after_joins().is_err());
            assert_eq!(input.leases.load(super::Ordering::Acquire), 1);
        }

        #[test]
        fn sealing_prevents_later_native_use() {
            let input = InFlight::new(Box::new(()), Arc::new(OnceLock::new()));
            // No native success is fabricated; this checks sealing on the
            // otherwise uninitialized local test slot only.
            assert!(input.reap_after_joins().is_err());
            assert_eq!(input.leases.load(super::Ordering::Acquire), super::LEASE_SEALED);
            assert!(input.lease().is_none());
        }

    }
}

#[cfg(test)]
mod tests {
    use eyre::Result;
    use eyre::ensure;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::io::OwnedHandle;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicU8;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use std::time::Instant;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::CreateJobObjectW;
    use windows::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_PROCESS_TIME;
    use windows::Win32::System::JobObjects::JobObjectExtendedLimitInformation;
    use windows::Win32::System::JobObjects::QueryInformationJobObject;
    use windows::Win32::System::JobObjects::SetInformationJobObject;
    use windows::core::PCWSTR;

    const WALL: Duration = Duration::from_secs(15);
    const MEMORY: usize = 256 * 1024 * 1024;
    const USER_TIME_100NS: i64 = 20_000_000;
    const STOP: u8 = 1;
    const RESUME_RESERVED: u8 = 2;

    /// The job has no assignment or process-launch method. Job close alone
    /// must never be interpreted as proof that a process actually exited.
    struct EmptySyntheticJob(OwnedHandle);

    impl EmptySyntheticJob {
        fn create() -> Result<Self> {
            // SAFETY: No name or security attributes are supplied; successful
            // creation returns a fresh handle immediately transferred below.
            let handle = unsafe { CreateJobObjectW(None, PCWSTR::null())? };
            // SAFETY: The newly returned job handle has one owner here.
            let job = Self(unsafe { OwnedHandle::from_raw_handle(handle.0) });
            let size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())?;
            let flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_PROCESS_TIME;
            let mut desired = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            desired.BasicLimitInformation.LimitFlags = flags;
            desired.BasicLimitInformation.ActiveProcessLimit = 1;
            desired.BasicLimitInformation.PerProcessUserTimeLimit = USER_TIME_100NS;
            desired.ProcessMemoryLimit = MEMORY;
            // SAFETY: The job remains owned and the correctly sized input is
            // initialized for the requested information class.
            unsafe {
                SetInformationJobObject(
                    HANDLE(job.0.as_raw_handle()),
                    JobObjectExtendedLimitInformation,
                    (&raw const desired).cast(),
                    size,
                )?;
            }
            let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            // SAFETY: The output points to writable storage of the exact size;
            // the retained handle refers to the job created above.
            unsafe {
                QueryInformationJobObject(
                    Some(HANDLE(job.0.as_raw_handle())),
                    JobObjectExtendedLimitInformation,
                    (&raw mut actual).cast(),
                    size,
                    None,
                )?;
            }
            ensure!(
                actual.BasicLimitInformation.LimitFlags == flags
                    && actual.BasicLimitInformation.ActiveProcessLimit == 1
                    && actual.BasicLimitInformation.PerProcessUserTimeLimit == USER_TIME_100NS
                    && actual.ProcessMemoryLimit == MEMORY,
                "synthetic job limits did not match"
            );
            Ok(job)
        }
    }

    /// A model of pre-dispatch ownership only. The actual bootstrap worker,
    /// its native process/thread handles, and quarantine are not wired here.
    struct BootstrapModel {
        deadline: Instant,
        stop: AtomicBool,
        dispatched: AtomicBool,
        resume_gate: AtomicU8,
        status: Mutex<Phase>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Phase {
        PreDispatch,
        CreationPending,
        LateResultMustNotResume,
    }

    impl BootstrapModel {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                deadline: Instant::now() + WALL,
                stop: AtomicBool::new(false),
                dispatched: AtomicBool::new(false),
                resume_gate: AtomicU8::new(0),
                status: Mutex::new(Phase::PreDispatch),
            })
        }

        fn request_stop(&self) {
            // Stop and resume reservation linearize on the same atomic word.
            self.resume_gate.fetch_or(STOP, Ordering::AcqRel);
            self.stop.store(true, Ordering::Release);
        }

        fn should_stop(&self) -> bool {
            self.resume_gate.load(Ordering::Acquire) & STOP != 0
                || self.stop.load(Ordering::Acquire)
                || Instant::now() >= self.deadline
        }

        /// A reservation is not evidence that ResumeThread was dispatched or
        /// completed. If stop follows a reservation, the actual owner must
        /// retain and settle the call, then terminate/wait or quarantine.
        fn reserve_resume(&self) -> Result<()> {
            if self.should_stop() {
                self.request_stop();
                eyre::bail!("bootstrap stopped");
            }
            self.resume_gate
                .compare_exchange(0, RESUME_RESERVED, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| eyre::eyre!("resume stopped or reserved"))?;
            Ok(())
        }

        fn dispatch(&self) -> Result<()> {
            ensure!(!self.should_stop(), "bootstrap stopped");
            ensure!(
                self.dispatched
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok(),
                "bootstrap already dispatched"
            );
            let mut phase = self.status.lock().map_err(|_| eyre::eyre!("bootstrap poisoned"))?;
            ensure!(!self.should_stop(), "bootstrap stopped");
            *phase = Phase::CreationPending;
            Ok(())
        }

        fn record_late_result(&self) -> Result<()> {
            let mut phase = self.status.lock().map_err(|_| eyre::eyre!("bootstrap poisoned"))?;
            ensure!(*phase == Phase::CreationPending && self.should_stop(), "not a late result");
            *phase = Phase::LateResultMustNotResume;
            Ok(())
        }
    }

    #[test]
    fn empty_job_has_exact_reviewed_limits() {
        let _job = EmptySyntheticJob::create().unwrap();
    }

    #[test]
    fn stop_is_sticky_and_late_creation_is_not_resumable_in_model() {
        let owner = BootstrapModel::new();
        owner.dispatch().unwrap();
        let retained = Arc::clone(&owner);
        owner.request_stop();
        drop(owner);
        retained.record_late_result().unwrap();
        assert_eq!(*retained.status.lock().unwrap(), Phase::LateResultMustNotResume);
        assert!(retained.dispatch().is_err());
    }

    #[test]
    fn dispatch_is_single_use_and_stop_requires_no_coordination_lock() {
        let owner = BootstrapModel::new();
        let lock = owner.status.lock().unwrap();
        owner.request_stop();
        assert!(owner.should_stop());
        drop(lock);
        assert!(owner.dispatch().is_err());
    }

    #[test]
    fn stop_and_resume_reservation_have_one_atomic_order() {
        let stop_first = BootstrapModel::new();
        stop_first.request_stop();
        assert!(stop_first.reserve_resume().is_err());
        assert_eq!(stop_first.resume_gate.load(Ordering::Acquire), STOP);

        let reservation_first = BootstrapModel::new();
        reservation_first.reserve_resume().unwrap();
        reservation_first.request_stop();
        assert_eq!(
            reservation_first.resume_gate.load(Ordering::Acquire),
            STOP | RESUME_RESERVED
        );
        assert!(reservation_first.reserve_resume().is_err());
    }
}
