//! Experimental owned-runtime supervisor. This is not a production permit.
//!
//! A persistent supervisor retains transaction guards and an actual native
//! thread join obligation. A dropped ticket requests stop but does not detach
//! or discard that obligation. Runtime settlement is not a transfer receipt.

use eyre::{Result, ensure};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerExit {
    ControlClosed,
    Deadline,
    SourceVerifiedControlClosed,
    SourceVerifiedDeadline,
    Stopped,
    Failed,
    RuntimeUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerStatus {
    Running,
    /// Runtime destruction returned and the owner thread was actually joined.
    /// This says nothing about peer receipt, publication or task success.
    Joined(OwnerExit),
    /// An owner-thread panic or unavailable runtime prevents a settlement claim.
    Quarantined,
}

struct RunningOwner {
    stop: watch::Sender<bool>,
    revoker: super::reverse_server::SupervisorRevoker,
    thread: Option<JoinHandle<OwnerExit>>,
    // Strong ownership is intentionally outside the owned runtime.
    guard: Arc<dyn Send + Sync>,
}

enum Slot {
    Empty,
    Running(RunningOwner),
    Joined(OwnerExit),
    Quarantined(Arc<dyn Send + Sync>),
}

struct Supervisor {
    slot: Mutex<Slot>,
    claimed: AtomicBool,
}

impl Supervisor {
    fn new() -> Self {
        Self {
            slot: Mutex::new(Slot::Empty),
            claimed: AtomicBool::new(false),
        }
    }

    fn launch<F, Fut>(
        self: &Arc<Self>,
        guard: Arc<dyn Send + Sync>,
        revoker: super::reverse_server::SupervisorRevoker,
        operation: F,
    ) -> Result<OwnerTicket>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = OwnerExit> + 'static,
    {
        ensure!(
            !cfg!(feature = "tracy"),
            "owned runtime unavailable with Tracy"
        );
        revoker.ensure_active()?;
        ensure!(
            self.claimed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "owned runtime already used"
        );
        let mut slot = self
            .slot
            .lock()
            .map_err(|_error| eyre::eyre!("runtime supervisor unavailable"))?;
        ensure!(
            matches!(*slot, Slot::Empty),
            "runtime supervisor already occupied"
        );
        let (stop, mut stop_rx) = watch::channel(false);
        let (start, start_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let owner_revoker = revoker.clone();
        // `guard` is owned by this stack until it is installed into the slot;
        // this synchronous function cannot be cancelled at an await point.
        let thread = std::thread::Builder::new()
            .name("teamy-reverse-owner".to_owned())
            .spawn(move || {
                // The owner cannot create a runtime or touch the transaction
                // until its guard, revoker and join obligation are installed.
                if start_rx.recv().is_err() {
                    return OwnerExit::RuntimeUnavailable;
                }
                if owner_revoker.ensure_active().is_err() {
                    return OwnerExit::Stopped;
                }
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    // Bootstrap and source I/O are single-flight. A stuck
                    // operation must not create more transaction workers.
                    .max_blocking_threads(1)
                    .build()
                else {
                    return OwnerExit::RuntimeUnavailable;
                };
                let result = runtime.block_on(async move {
                    if owner_revoker.ensure_active().is_err() {
                        return OwnerExit::Stopped;
                    }
                    let operation = operation();
                    tokio::pin!(operation);
                    tokio::select! {
                        biased;
                        () = async {
                            if !*stop_rx.borrow() { let _ = stop_rx.changed().await; }
                        } => OwnerExit::Stopped,
                        result = &mut operation => result,
                    }
                });
                // This is a synchronous owner thread, outside an async context.
                // Ordinary drop waits indefinitely for started blocking work.
                drop(runtime);
                result
            })?;
        *slot = Slot::Running(RunningOwner {
            stop,
            revoker,
            thread: Some(thread),
            guard,
        });
        if start.send(()).is_err() {
            if let Slot::Running(active) = &*slot {
                active.revoker.revoke();
                let _previous = active.stop.send_replace(true);
            }
            // The persistent slot retains the guard and join obligation;
            // polling will quarantine a failed owner rather than release it.
            return Err(eyre::eyre!("runtime owner startup failed"));
        }
        Ok(OwnerTicket {
            owner: Arc::clone(self),
            stop_on_drop: true,
        })
    }

    fn request_stop(&self) {
        let slot = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Slot::Running(active) = &*slot {
            active.revoker.revoke();
            let _previous = active.stop.send_replace(true);
        }
    }

    /// `is_finished` is only a nonblocking hint. The state changes to Joined
    /// only after the actual native `join`; a panic retains the guard.
    fn poll(&self) -> Result<OwnerStatus> {
        let mut slot = self
            .slot
            .lock()
            .map_err(|_error| eyre::eyre!("runtime supervisor unavailable"))?;
        let Slot::Running(active) = &mut *slot else {
            return Ok(match &*slot {
                Slot::Joined(exit) => OwnerStatus::Joined(*exit),
                Slot::Empty | Slot::Quarantined(_) => OwnerStatus::Quarantined,
                Slot::Running(_) => unreachable!(),
            });
        };
        if !active.thread.as_ref().is_some_and(JoinHandle::is_finished) {
            return Ok(OwnerStatus::Running);
        }
        let thread = active
            .thread
            .take()
            .ok_or_else(|| eyre::eyre!("owner join missing"))?;
        match thread.join() {
            Ok(OwnerExit::RuntimeUnavailable) | Err(_) => {
                let guard = Arc::clone(&active.guard);
                *slot = Slot::Quarantined(guard);
                Ok(OwnerStatus::Quarantined)
            }
            Ok(exit) => {
                *slot = Slot::Joined(exit);
                Ok(OwnerStatus::Joined(exit))
            }
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // Normally the process-global supervisor remains live. If the final
        // owner is unexpectedly lost, retain any unresolved join and guard.
        let slot = self
            .slot
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match std::mem::replace(slot, Slot::Empty) {
            Slot::Running(active) => {
                active.revoker.revoke();
                let _previous = active.stop.send_replace(true);
                std::mem::forget(active);
            }
            Slot::Quarantined(guard) => std::mem::forget(guard),
            Slot::Empty | Slot::Joined(_) => {}
        }
    }
}

pub(crate) struct OwnerTicket {
    owner: Arc<Supervisor>,
    stop_on_drop: bool,
}

#[expect(dead_code, reason = "ticket operations await Windows CLI integration")]
impl OwnerTicket {
    pub(crate) fn request_stop(&self) {
        self.owner.request_stop();
    }
    pub(crate) fn poll(&self) -> Result<OwnerStatus> {
        self.owner.poll()
    }
}

impl Drop for OwnerTicket {
    fn drop(&mut self) {
        if self.stop_on_drop {
            self.owner.request_stop();
        }
    }
}

static OWNER: OnceLock<Arc<Supervisor>> = OnceLock::new();

fn cancellation_hook(
    owner: Arc<Supervisor>,
    revoker: super::reverse_server::SupervisorRevoker,
) -> impl Fn(&str, bool) + Send + Sync + 'static {
    move |_reason, _first| {
        // Revoke before taking the supervisor lock, including when the
        // signal arrives before the owner's slot has been installed.
        revoker.revoke();
        owner.request_stop();
    }
}

/// Start inspection, capture, source construction and serving on the same
/// owner runtime, with one cancellation control from before the first phase.
/// Qualification, trust and shared CLI integration remain unavailable.
pub(crate) fn launch_owned_transaction(
    spec: super::windows_source::BootstrapSpec,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    launcher: std::sync::Arc<super::windows_authorization::ProtectedLauncherApproval>,
    permit: super::reverse_server::ReverseTransportPermit,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<OwnerTicket> {
    let bootstrap = super::windows_source::BootstrapGuard::new(spec)?;
    let guard = bootstrap.supervisor_guard();
    let revoker = bootstrap.control.clone();
    let owner = Arc::clone(OWNER.get_or_init(|| Arc::new(Supervisor::new())));
    let handler = teamy_cancellation::CtrlCHandler {
        should_eprintln_on_ctrl_c: false,
        should_force_exit_on_repeated_ctrl_c: false,
        ..teamy_cancellation::CtrlCHandler::default()
    };
    let _cancellation = handler
        .install_with_on_cancel_request(cancellation_hook(Arc::clone(&owner), revoker.clone()))?;
    revoker.ensure_active()?;
    owner.launch(guard, revoker, move || async move {
        let Ok((input, approval, phase)) = bootstrap.open_owned(gate.clone(), budget).await else {
            return OwnerExit::Failed;
        };
        let Ok(trust) = bootstrap
            .authorize_owned(launcher, phase.clone(), gate.clone(), budget)
            .await
        else {
            return OwnerExit::Failed;
        };
        match Box::pin(super::windows_source::run_owned_transaction(
            input,
            approval,
            preflight,
            Arc::clone(&bootstrap),
            trust,
            permit,
            gate,
            budget,
            phase,
        ))
        .await
        {
            Ok(super::reverse_server::ReverseServerEnd::ControlLaneClosed) => {
                OwnerExit::ControlClosed
            }
            Ok(super::reverse_server::ReverseServerEnd::DeadlineExpired) => OwnerExit::Deadline,
            Ok(super::reverse_server::ReverseServerEnd::SourceVerifiedControlClosed) => {
                OwnerExit::SourceVerifiedControlClosed
            }
            Ok(super::reverse_server::ReverseServerEnd::SourceVerifiedDeadline) => {
                OwnerExit::SourceVerifiedDeadline
            }
            Err(_) => OwnerExit::Failed,
        }
    })
}

/// The fixed server path remains behind the nonconstructible source and
/// transport permits. The resolved executable feature graph, platform I/O and
/// external trust requirements remain unqualified. Existing transport
/// quarantine intentionally still retains sources until process exit.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "production runtime qualification remains closed")
)]
pub(crate) fn launch_bound_server(
    bound: super::windows_source::BoundReverseServer<super::windows_source::RetainedSourceEvidence>,
    permit: super::reverse_server::ReverseTransportPermit,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<OwnerTicket> {
    let (guard, revoker) = bound.supervisor_resources();
    OWNER
        .get_or_init(|| Arc::new(Supervisor::new()))
        .launch(guard, revoker, move || async move {
            match bound.serve_once(permit, gate, budget).await {
                Ok(super::reverse_server::ReverseServerEnd::ControlLaneClosed) => {
                    OwnerExit::ControlClosed
                }
                Ok(super::reverse_server::ReverseServerEnd::DeadlineExpired) => OwnerExit::Deadline,
                Ok(super::reverse_server::ReverseServerEnd::SourceVerifiedControlClosed) => {
                    OwnerExit::SourceVerifiedControlClosed
                }
                Ok(super::reverse_server::ReverseServerEnd::SourceVerifiedDeadline) => {
                    OwnerExit::SourceVerifiedDeadline
                }
                Err(_error) => OwnerExit::Failed,
            }
        })
}

/// Inspect the process-global obligation after an outer ticket was dropped.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "production runtime qualification remains closed")
)]
pub(crate) fn poll_supervisor() -> Result<OwnerStatus> {
    OWNER
        .get()
        .ok_or_else(|| eyre::eyre!("runtime supervisor not started"))?
        .poll()
}

#[cfg(all(test, not(feature = "tracy")))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn test_revoker() -> super::super::reverse_server::SupervisorRevoker {
        super::super::reverse_server::SupervisorRevoker::synthetic(Arc::new(
            std::sync::atomic::AtomicU8::new(0),
        ))
    }

    struct DropGuard(Arc<AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn wait_until(
        owner: &Supervisor,
        predicate: impl Fn(OwnerStatus) -> bool,
    ) -> OwnerStatus {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let status = owner.poll().unwrap();
                if predicate(status) {
                    break status;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn operation_starts_only_after_guard_and_join_are_installed() {
        let owner = Arc::new(Supervisor::new());
        let probe = Arc::clone(&owner);
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        let (sent, received) = tokio::sync::oneshot::channel();
        let _ticket = owner
            .launch(guard, test_revoker(), move || async move {
                let installed = matches!(*probe.slot.lock().unwrap(), Slot::Running(_));
                let _sent = sent.send(installed);
                OwnerExit::ControlClosed
            })
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), received)
                .await
                .unwrap()
                .unwrap()
        );
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::ControlClosed)
        );
    }

    #[tokio::test]
    async fn control_close_requires_real_owner_join_before_guard_release() {
        let owner = Arc::new(Supervisor::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let guard: Arc<dyn Send + Sync> = Arc::new(DropGuard(Arc::clone(&dropped)));
        let ticket = owner
            .launch(guard, test_revoker(), || async { OwnerExit::ControlClosed })
            .unwrap();
        let status = wait_until(&owner, |s| s != OwnerStatus::Running).await;
        assert_eq!(status, OwnerStatus::Joined(OwnerExit::ControlClosed));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        drop(ticket);
        assert_eq!(owner.poll().unwrap(), status);
    }

    #[test]
    fn cancellation_before_launch_stays_revoked_without_starting_owner() {
        let owner = Arc::new(Supervisor::new());
        let revoker = test_revoker();
        let token = teamy_cancellation::CancellationToken::new_with_on_cancel_request(
            cancellation_hook(Arc::clone(&owner), revoker.clone()),
        );
        token.request_cancel("synthetic");
        token.request_cancel("synthetic repeated");
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        assert!(
            owner
                .launch(guard, revoker, || async { OwnerExit::ControlClosed })
                .is_err()
        );
        assert!(!owner.claimed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn cancellation_hook_retains_guard_until_blocking_worker_joins() {
        let owner = Arc::new(Supervisor::new());
        let revoker = test_revoker();
        let token = teamy_cancellation::CancellationToken::new_with_on_cancel_request(
            cancellation_hook(Arc::clone(&owner), revoker.clone()),
        );
        let dropped = Arc::new(AtomicUsize::new(0));
        let guard: Arc<dyn Send + Sync> = Arc::new(DropGuard(Arc::clone(&dropped)));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let _ticket = owner
            .launch(guard, revoker, move || async move {
                let work = tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = waiting.recv();
                });
                let _ = work.await;
                OwnerExit::ControlClosed
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        token.request_cancel("synthetic");
        token.request_cancel("synthetic repeated");
        assert_eq!(owner.poll().unwrap(), OwnerStatus::Running);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        release.send(()).unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Stopped)
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn owner_runtime_limits_blocking_workers_to_one() {
        let owner = Arc::new(Supervisor::new());
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        let (first_started, first_observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let (second_started, mut second_observed) = tokio::sync::oneshot::channel();
        let _ticket = owner
            .launch(guard, test_revoker(), move || async move {
                let first = tokio::task::spawn_blocking(move || {
                    let _ = first_started.send(());
                    let _ = waiting.recv();
                });
                let second = tokio::task::spawn_blocking(move || {
                    let _ = second_started.send(());
                });
                let _ = first.await;
                let _ = second.await;
                OwnerExit::ControlClosed
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), first_observed)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second_observed)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), second_observed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::ControlClosed)
        );
    }

    #[tokio::test]
    async fn cancellation_with_blocking_work_queued_keeps_guard_until_running_worker_finishes() {
        let owner = Arc::new(Supervisor::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let guard: Arc<dyn Send + Sync> = Arc::new(DropGuard(Arc::clone(&dropped)));
        let (first_started, first_observed) = tokio::sync::oneshot::channel();
        let (queued, queue_observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let ticket = owner
            .launch(guard, test_revoker(), move || async move {
                let first = tokio::task::spawn_blocking(move || {
                    let _ = first_started.send(());
                    let _ = waiting.recv();
                });
                let second = tokio::task::spawn_blocking(|| {});
                let _ = queued.send(());
                let _ = first.await;
                let _ = second.await;
                OwnerExit::ControlClosed
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), first_observed)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), queue_observed)
            .await
            .unwrap()
            .unwrap();
        drop(ticket);
        assert_eq!(owner.poll().unwrap(), OwnerStatus::Running);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        release.send(()).unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Stopped)
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_queued_gate_worker_cannot_pass_its_entry_check() {
        fn checked_effect(
            gate: &super::super::blocking_io::BlockingIoGate,
            effects: &AtomicUsize,
        ) -> Result<()> {
            gate.ensure_active()?;
            let _ = effects.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        let owner = Arc::new(Supervisor::new());
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let task_gate = gate.clone();
        let effects = Arc::new(AtomicUsize::new(0));
        let task_effects = Arc::clone(&effects);
        let attempts = Arc::new(AtomicUsize::new(0));
        let task_attempts = Arc::clone(&attempts);
        let (first_started, first_observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let ticket = owner
            .launch(guard, test_revoker(), move || async move {
                let first = tokio::task::spawn_blocking(move || {
                    let _ = first_started.send(());
                    let _ = waiting.recv();
                });
                let worker_gate = task_gate.clone();
                let queued = tokio::spawn(async move {
                    let _ = task_gate
                        .run(Duration::from_secs(10), move || {
                            let _ = task_attempts.fetch_add(1, Ordering::SeqCst);
                            checked_effect(&worker_gate, &task_effects)
                        })
                        .await;
                });
                let _ = first.await;
                let _ = queued.await;
                OwnerExit::ControlClosed
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), first_observed)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while gate.ensure_active().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(ticket);
        tokio::time::timeout(Duration::from_secs(3), async {
            while gate.ensure_active().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(owner.poll().unwrap(), OwnerStatus::Running);
        release.send(()).unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Stopped)
        );
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        assert!(attempts.load(Ordering::SeqCst) <= 1);
        // Tokio may discard a queued closure during shutdown. Independently
        // execute the same guard after poisoning to check its rejection.
        assert!(checked_effect(&gate, &effects).is_err());
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn stream_error_is_not_reported_as_transfer_success() {
        use tokio::io::AsyncWriteExt;
        let owner = Arc::new(Supervisor::new());
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        let _ticket = owner
            .launch(guard, test_revoker(), || async {
                let (mut writer, reader) = tokio::io::duplex(16);
                drop(reader);
                if writer.write_all(b"synthetic").await.is_err() {
                    OwnerExit::Failed
                } else {
                    OwnerExit::ControlClosed
                }
            })
            .unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Failed)
        );
    }

    #[tokio::test]
    async fn observed_runtime_task_panic_is_not_success() {
        let owner = Arc::new(Supervisor::new());
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        let _ticket = owner
            .launch(guard, test_revoker(), || async {
                let task = tokio::spawn(async {
                    assert!(!std::hint::black_box(true), "synthetic spawned task panic");
                });
                if task.await.is_err() {
                    OwnerExit::Failed
                } else {
                    OwnerExit::ControlClosed
                }
            })
            .unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Failed)
        );
    }

    #[tokio::test]
    async fn owner_thread_panic_quarantines_the_guard() {
        let owner = Arc::new(Supervisor::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let guard: Arc<dyn Send + Sync> = Arc::new(DropGuard(Arc::clone(&dropped)));
        let _ticket = owner
            .launch(guard, test_revoker(), || async {
                assert!(!std::hint::black_box(true), "synthetic owner panic");
                OwnerExit::Failed
            })
            .unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Quarantined
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn dropped_ticket_keeps_guard_and_join_until_blocking_work_exits() {
        let owner = Arc::new(Supervisor::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let guard: Arc<dyn Send + Sync> = Arc::new(DropGuard(Arc::clone(&dropped)));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let ticket = owner
            .launch(guard, test_revoker(), move || async move {
                let work = tokio::task::spawn_blocking(move || {
                    let _sent = started.send(());
                    let _received = waiting.recv();
                });
                let _result = work.await;
                OwnerExit::ControlClosed
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        drop(ticket);
        assert_eq!(owner.poll().unwrap(), OwnerStatus::Running);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        release.send(()).unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Stopped)
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_outer_future_keeps_supervisor_and_guard_until_join() {
        let owner = Arc::new(Supervisor::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let guard: Arc<dyn Send + Sync> = Arc::new(DropGuard(Arc::clone(&dropped)));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let outer_owner = Arc::clone(&owner);
        let task = tokio::spawn(async move {
            let _ticket = outer_owner
                .launch(guard, test_revoker(), move || async move {
                    let worker = tokio::task::spawn_blocking(move || {
                        let _sent = started.send(());
                        let _received = waiting.recv();
                    });
                    let _result = worker.await;
                    OwnerExit::ControlClosed
                })
                .unwrap();
            std::future::pending::<()>().await;
        });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(task.await.is_err());
        assert_eq!(owner.poll().unwrap(), OwnerStatus::Running);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        release.send(()).unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Stopped)
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    struct TestSource;
    impl super::super::reverse_server::sealed::Sealed for TestSource {}
    impl super::super::reverse_server::QualifiedReverseSource for TestSource {
        fn id(&self) -> &str {
            "one"
        }
        async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        async fn post_check(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn dropped_ticket_revokes_admission_even_if_owner_cannot_poll_stop() {
        use sha2::{Digest, Sha256};
        let transaction = "0123456789abcdef0123456789abcdef";
        let hash = format!("{:x}", Sha256::digest(b""));
        let manifest = format!(
            r#"{{"aggregate_bytes":0,"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{hash}","size":0}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(manifest.as_bytes()));
        let server = super::super::reverse_server::ReverseServer::new_qualified(
            manifest.as_bytes(),
            &digest,
            transaction,
            super::super::reverse_session::REVERSE_PROTOCOL,
            vec![TestSource],
            [0; 32],
            [0; 32],
        )
        .unwrap();
        let (guard, revoker) = server.supervisor_resources();
        let owner = Arc::new(Supervisor::new());
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let ticket = owner
            .launch(guard, revoker, move || {
                let _sent = started.send(());
                let _received = waiting.recv();
                async { std::future::pending::<OwnerExit>().await }
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        drop(ticket);
        assert!(!server.synthetic_try_admit());
        assert_eq!(owner.poll().unwrap(), OwnerStatus::Running);
        release.send(()).unwrap();
        assert_eq!(
            wait_until(&owner, |s| s != OwnerStatus::Running).await,
            OwnerStatus::Joined(OwnerExit::Stopped)
        );
    }
}

#[cfg(all(test, feature = "tracy"))]
mod tracy_tests {
    use super::*;

    #[test]
    fn tracy_profile_refuses_owner_before_starting_thread() {
        let owner = Arc::new(Supervisor::new());
        let guard: Arc<dyn Send + Sync> = Arc::new(());
        let revoker = super::super::reverse_server::SupervisorRevoker::synthetic(Arc::new(
            std::sync::atomic::AtomicU8::new(0),
        ));
        assert!(
            owner
                .launch(guard, revoker, || async { OwnerExit::ControlClosed })
                .is_err()
        );
        assert!(!owner.claimed.load(Ordering::Acquire));
    }
}
