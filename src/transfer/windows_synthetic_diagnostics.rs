//! Fixed, synthetic-only diagnostic hints; never an ownership or success gate.
//! Writers perform bounded atomics only. Rendering is an in-memory parent-side
//! operation; this module performs no I/O, creates no resources, and never
//! records names, paths, environment values, or raw handle numbers.

#[cfg(not(target_has_atomic = "64"))]
compile_error!("synthetic diagnostics require native 64-bit atomic support");

use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Writer { Parent, Setup, Watchdog, Cleanup, CleanupObserver, Joiner, Controller }

const WRITERS: [Writer; 7] = [Writer::Parent, Writer::Setup, Writer::Watchdog,
    Writer::Cleanup, Writer::CleanupObserver, Writer::Joiner, Writer::Controller];

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Stage {
    Attestation, OwnerInstall, WorkerSpawn, WorkerRegistration, WorkerNoninherit,
    ImageGuard, Session, JobCreate, JobConfigure, JobReadback, Random,
    RandomStart, RandomAck, EventCreate, EventCreateStart, EventCreateAck,
    EventCollision, EventCollisionStart, EventCollisionAck, EventState,
    EventStateStart, EventStateAck, EventCompare, CreationReserve, CreateProcess,
    OutputPublish, ChildSession, ChildHandles, JobAssign, JobMembership, Resume,
    PrematureAck, StartReserve, StartSignal, AckWait, NaturalExit, Stop,
    Termination, ExactWait, ExactExit, WorkerJoin, FinalJoin, Quarantine, Settled,
    RegisterWatchdog, RegisterCleanup, RegisterObserver, RegisterSetup, RegisterJoiner,
    JoinWatchdog, JoinSetup, JoinCleanupObserver, JoinCleanup,
    ResumeReserve, TerminationTarget,
    ProcessIdentity, JobPreCreateReadback, JobPostAssignReadback,
    CheckJobNoninherit, CheckProcessNoninherit, CheckThreadNoninherit,
    SpawnWatchdog, SpawnCleanup, SpawnObserver, SpawnSetup, SpawnJoiner,
    NoChildObserved, NoChildJoined,
}

const STAGES: [Stage; 68] = [
    Stage::Attestation, Stage::OwnerInstall, Stage::WorkerSpawn, Stage::WorkerRegistration,
    Stage::WorkerNoninherit, Stage::ImageGuard, Stage::Session, Stage::JobCreate,
    Stage::JobConfigure, Stage::JobReadback, Stage::Random, Stage::RandomStart,
    Stage::RandomAck, Stage::EventCreate, Stage::EventCreateStart, Stage::EventCreateAck,
    Stage::EventCollision, Stage::EventCollisionStart, Stage::EventCollisionAck,
    Stage::EventState, Stage::EventStateStart, Stage::EventStateAck, Stage::EventCompare,
    Stage::CreationReserve, Stage::CreateProcess, Stage::OutputPublish, Stage::ChildSession,
    Stage::ChildHandles, Stage::JobAssign, Stage::JobMembership, Stage::Resume,
    Stage::PrematureAck, Stage::StartReserve, Stage::StartSignal, Stage::AckWait,
    Stage::NaturalExit, Stage::Stop, Stage::Termination, Stage::ExactWait, Stage::ExactExit,
    Stage::WorkerJoin, Stage::FinalJoin, Stage::Quarantine, Stage::Settled,
    Stage::RegisterWatchdog, Stage::RegisterCleanup, Stage::RegisterObserver,
    Stage::RegisterSetup, Stage::RegisterJoiner, Stage::JoinWatchdog, Stage::JoinSetup,
    Stage::JoinCleanupObserver, Stage::JoinCleanup,
    Stage::ResumeReserve, Stage::TerminationTarget,
    Stage::ProcessIdentity, Stage::JobPreCreateReadback, Stage::JobPostAssignReadback,
    Stage::CheckJobNoninherit, Stage::CheckProcessNoninherit, Stage::CheckThreadNoninherit,
    Stage::SpawnWatchdog, Stage::SpawnCleanup, Stage::SpawnObserver, Stage::SpawnSetup,
    Stage::SpawnJoiner, Stage::NoChildObserved, Stage::NoChildJoined,
];

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Phase { Begin = 1, Success, Failure, Pending, Uncertain }

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Domain { None, Win32, NtStatus, Hresult, Wait, Internal }

const VALID: u64 = 1 << 63;
const STATUS_VALID: u64 = 1 << 62;
const FAILED: u64 = 1 << 61;

fn pack(phase: Phase, domain: Domain, status: Option<u32>, failed: bool) -> u64 {
    let present = status.is_some() && !matches!(domain, Domain::None);
    VALID | ((phase as u64) << 32) | ((domain as u64) << 40)
        | (if present { STATUS_VALID | u64::from(status.unwrap_or(0)) } else { 0 })
        | (if failed { FAILED } else { 0 })
}

struct Slot { latest: AtomicU64, first_failure: AtomicU64, history_lost: AtomicBool }
impl Slot {
    const fn new() -> Self {
        Self { latest: AtomicU64::new(0), first_failure: AtomicU64::new(0), history_lost: AtomicBool::new(false) }
    }

    fn record(&self, phase: Phase, domain: Domain, status: Option<u32>, failed: bool) {
        let encoded = pack(phase, domain, status, failed);
        if self.latest.swap(encoded, Ordering::AcqRel) != 0 {
            self.history_lost.store(true, Ordering::Release);
        }
        if failed {
            let _ = self.first_failure.compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    fn snapshot(&self) -> SlotSnapshot {
        SlotSnapshot { latest: self.latest.load(Ordering::Acquire),
            first_failure: self.first_failure.load(Ordering::Acquire),
            history_lost: self.history_lost.load(Ordering::Acquire) }
    }
}

struct Overall { latest: AtomicU64, first_failure: AtomicU64 }
impl Overall {
    const fn new() -> Self { Self { latest: AtomicU64::new(0), first_failure: AtomicU64::new(0) } }
    fn record(&self, stage: Stage, phase: Phase, domain: Domain, status: Option<u32>, failed: bool) {
        let encoded = pack(phase, domain, status, failed) | ((stage as u64) << 48);
        if failed {
            let _ = self.first_failure.compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Acquire);
        }
        self.latest.store(encoded, Ordering::Release);
    }
}

static SLOTS: [[Slot; STAGES.len()]; WRITERS.len()] =
    [const { [const { Slot::new() }; STAGES.len()] }; WRITERS.len()];
static OVERALL: [Overall; WRITERS.len()] = [const { Overall::new() }; WRITERS.len()];
static EXACT_PID: AtomicU64 = AtomicU64::new(0);
static EXACT_EXIT: AtomicU64 = AtomicU64::new(0);
static IDENTITY_CONFLICT: AtomicBool = AtomicBool::new(false);

/// Atomic-only diagnostic hint. No caller-supplied strings or handle values.
/// Use distinct Writer tags for concurrent owners. Per writer and per stage,
/// retain the first failure and latest event. Snapshots may be partial.
pub(crate) fn record(writer: Writer, stage: Stage, phase: Phase, domain: Domain,
    status: Option<u32>, failed: bool) {
    OVERALL[writer as usize].record(stage, phase, domain, status, failed);
    SLOTS[writer as usize][stage as usize].record(phase, domain, status, failed);
}

fn record_exact(slot: &AtomicU64, value: u32) {
    let encoded = VALID | u64::from(value);
    match slot.compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {},
        Err(previous) if previous == encoded => {},
        Err(_) => IDENTITY_CONFLICT.store(true, Ordering::Release),
    }
}

/// # Safety
/// `pid` must be the nonzero process ID in the genuine, successfully published
/// CreateProcessW output held by the current exact in-flight process lease.
pub(crate) unsafe fn record_exact_pid(pid: u32) {
    if pid == 0 { IDENTITY_CONFLICT.store(true, Ordering::Release); return; }
    record_exact(&EXACT_PID, pid);
}

/// # Safety
/// `status` must come from successful GetExitCodeProcess on the exact retained
/// process after its signal has been observed. It is not an authenticated
/// statement of child stage or an ownership/success decision.
pub(crate) unsafe fn record_exact_exit(status: u32) { record_exact(&EXACT_EXIT, status); }

#[derive(Clone, Copy)]
pub(crate) struct SlotSnapshot { latest: u64, first_failure: u64, history_lost: bool }
const EMPTY: SlotSnapshot = SlotSnapshot { latest: 0, first_failure: 0, history_lost: false };

pub(crate) struct Snapshot {
    slots: [[SlotSnapshot; STAGES.len()]; WRITERS.len()],
    overall: [(u64, u64); WRITERS.len()],
    pid: Option<u32>,
    exit: Option<u32>,
    identity_conflict: bool,
}

fn decode_exact(raw: u64) -> Option<u32> { (raw & VALID != 0).then_some(raw as u32) }

/// One bounded pass, not a globally ordered or necessarily complete history.
pub(crate) fn snapshot() -> Snapshot {
    let mut slots = [[EMPTY; STAGES.len()]; WRITERS.len()];
    let mut overall = [(0, 0); WRITERS.len()];
    for (index, item) in overall.iter_mut().enumerate() {
        *item = (OVERALL[index].latest.load(Ordering::Acquire),
            OVERALL[index].first_failure.load(Ordering::Acquire));
    }
    for (writer_index, row) in slots.iter_mut().enumerate() {
        for (stage_index, slot) in row.iter_mut().enumerate() {
            *slot = SLOTS[writer_index][stage_index].snapshot();
        }
    }
    Snapshot { slots, overall, pid: decode_exact(EXACT_PID.load(Ordering::Acquire)),
        exit: decode_exact(EXACT_EXIT.load(Ordering::Acquire)),
        identity_conflict: IDENTITY_CONFLICT.load(Ordering::Acquire) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ChildStage {
    EntryEnvironment = 1,
    StandardHandlesSession = 2,
    OpenStart = 3,
    OpenAck = 4,
    WaitStart = 5,
    SignalAck = 6,
    Other = 7,
    StdinInvalid = 8,
    StdinUnexpected = 9,
    StdoutInvalid = 10,
    StdoutUnexpected = 11,
    StderrInvalid = 12,
    StderrUnexpected = 13,
    SessionInitial = 14,
    SessionFinal = 15,
    SessionMismatch = 16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ChildDomain { None = 0, Win32 = 1, Hresult = 2 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChildReport { pub(crate) stage: ChildStage, pub(crate) domain: ChildDomain,
    pub(crate) native: Option<u32> }

const CHILD_MAGIC: u32 = 0xd000_0000;
const CHILD_VALUE_VALID: u32 = 1 << 17;

/// Encodes only directly captured values in their actual domain. Out-of-range
/// values and unsupported domains are explicitly unavailable, never truncated.
/// This reported category is an unauthenticated hint, not evidence of origin.
pub(crate) fn encode_child(stage: ChildStage, domain: ChildDomain, native: Option<u32>) -> u32 {
    let encoded = match (domain, native) {
        (ChildDomain::Win32, Some(value)) if value <= 0xffff => Some((1_u32, value)),
        (ChildDomain::Hresult, Some(value)) if value & 0xffff_0000 == 0x8007_0000 => Some((2_u32, value & 0xffff)),
        _ => None,
    };
    let mut result = CHILD_MAGIC | ((stage as u32) << 20);
    if let Some((tag, value)) = encoded { result |= tag << 18 | CHILD_VALUE_VALID | value; }
    result
}

/// Decode only the fixed versioned shape; unknown or malformed exit values are
/// not interpreted. Caller must preserve and display the original exit u32.
pub(crate) fn decode_child(raw: u32) -> Option<ChildReport> {
    if raw & 0xf000_0000 != CHILD_MAGIC || raw & (1 << 16) != 0 { return None; }
    let stage = match (raw >> 20) & 0xff {
        1 => ChildStage::EntryEnvironment, 2 => ChildStage::StandardHandlesSession,
        3 => ChildStage::OpenStart, 4 => ChildStage::OpenAck, 5 => ChildStage::WaitStart,
        6 => ChildStage::SignalAck, 7 => ChildStage::Other,
        8 => ChildStage::StdinInvalid, 9 => ChildStage::StdinUnexpected,
        10 => ChildStage::StdoutInvalid, 11 => ChildStage::StdoutUnexpected,
        12 => ChildStage::StderrInvalid, 13 => ChildStage::StderrUnexpected,
        14 => ChildStage::SessionInitial, 15 => ChildStage::SessionFinal,
        16 => ChildStage::SessionMismatch, _ => return None,
    };
    let tag = (raw >> 18) & 3;
    let value = raw & 0xffff;
    let present = raw & CHILD_VALUE_VALID != 0;
    let (domain, native) = match (tag, present) {
        (0, false) if value == 0 => (ChildDomain::None, None),
        (1, true) => (ChildDomain::Win32, Some(value)),
        (2, true) => (ChildDomain::Hresult, Some(0x8007_0000 | value)),
        _ => return None,
    };
    Some(ChildReport { stage, domain, native })
}

const REPORT_CAPACITY: usize = 16 * 1024;
pub(crate) struct ReportBuffer { bytes: [u8; REPORT_CAPACITY], len: usize, truncated: bool }
impl ReportBuffer {
    pub(crate) fn as_bytes(&self) -> &[u8] { &self.bytes[..self.len] }
    pub(crate) fn truncated(&self) -> bool { self.truncated }
}
impl fmt::Write for ReportBuffer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        // Only fixed ASCII labels/numbers are permitted, including for calls
        // through fmt::Write. This also makes partial writes UTF-8 safe.
        if !text.is_ascii() { self.truncated = true; return Err(fmt::Error); }
        let remaining = REPORT_CAPACITY - self.len;
        let count = remaining.min(text.len());
        self.bytes[self.len..self.len + count].copy_from_slice(&text.as_bytes()[..count]);
        self.len += count;
        if count != text.len() { self.truncated = true; }
        Ok(())
    }
}

fn phase_name(value: u64) -> &'static str {
    match value { 1 => "begin", 2 => "success", 3 => "failure", 4 => "pending",
        5 => "uncertain", _ => "unknown" }
}

fn domain_name(value: u64) -> &'static str {
    match value { 0 => "none", 1 => "win32", 2 => "ntstatus", 3 => "hresult",
        4 => "wait", 5 => "internal", _ => "unknown" }
}

fn render_record(out: &mut ReportBuffer, writer: Writer, stage: Stage, label: &str, encoded: u64) {
    if encoded & VALID == 0 { return; }
    let phase = (encoded >> 32) & 0xff;
    let domain = (encoded >> 40) & 0xff;
    let _ = write!(out, "{writer:?} {stage:?} {label} phase={} domain={}", phase_name(phase), domain_name(domain));
    if encoded & STATUS_VALID != 0 { let _ = write!(out, " status=0x{:08x}", encoded as u32); }
    else { let _ = write!(out, " status=unavailable"); }
    let _ = writeln!(out, " failed={}", encoded & FAILED != 0);
}

/// Render into a fixed-capacity memory buffer only. The caller is responsible
/// for best-effort output outside critical workers, retaining all guards even
/// if output blocks. If truncated(), the caller must best-effort output a
/// separate fixed ASCII truncation footer after these bytes.
pub(crate) fn render(snapshot: &Snapshot) -> ReportBuffer {
    let mut out = ReportBuffer { bytes: [0; REPORT_CAPACITY], len: 0, truncated: false };
    let _ = writeln!(out, "synthetic diagnostic snapshot (partial; not authority)");
    if snapshot.identity_conflict {
        let _ = writeln!(out, "exact-identity=conflict; pid and exit unavailable");
    } else {
        match snapshot.pid { Some(pid) => { let _ = writeln!(out, "exact-pid={pid}"); },
            None => { let _ = writeln!(out, "exact-pid=unavailable"); } }
        match snapshot.exit { Some(exit) => {
            let _ = writeln!(out, "exact-exit=0x{exit:08x}");
            if let Some(child) = decode_child(exit) {
                let _ = writeln!(out, "reported-child-stage={:?} domain={:?} native={:?} (untrusted)",
                    child.stage, child.domain, child.native);
            }
        }, None => { let _ = writeln!(out, "exact-exit=unavailable"); } }
    }
    let _ = writeln!(out, "identity-conflict={}", snapshot.identity_conflict);
    for (i, writer) in WRITERS.iter().copied().enumerate() {
        let (latest, first_failure) = snapshot.overall[i];
        for (label, encoded) in [("writer-first-failure", first_failure), ("writer-latest", latest)] {
            if encoded & VALID == 0 { continue; }
            let stage_index = ((encoded >> 48) & 0xff) as usize;
            if let Some(stage) = STAGES.get(stage_index).copied() {
                render_record(&mut out, writer, stage, label, encoded);
            } else {
                let _ = writeln!(out, "{writer:?} {label} stage=unknown");
            }
        }
    }
    // Render failures first so a bounded report preserves the most useful
    // evidence when many ordinary stage records exceed its fixed capacity.
    for (i, writer) in WRITERS.iter().copied().enumerate() {
        for (j, stage) in STAGES.iter().copied().enumerate() {
            render_record(&mut out, writer, stage, "first-failure", snapshot.slots[i][j].first_failure);
        }
    }
    for (i, writer) in WRITERS.iter().copied().enumerate() {
        for (j, stage) in STAGES.iter().copied().enumerate() {
            let slot = snapshot.slots[i][j];
            if slot.first_failure != slot.latest { render_record(&mut out, writer, stage, "latest", slot.latest); }
            if slot.history_lost { let _ = writeln!(out, "{writer:?} {stage:?} history=truncated"); }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_failure_survives_later_updates() {
        let slot = Slot::new();
        slot.record(Phase::Failure, Domain::Win32, Some(5), true);
        slot.record(Phase::Success, Domain::None, None, false);
        let snap = slot.snapshot();
        assert_eq!(snap.first_failure as u32, 5);
        assert_ne!(snap.latest, snap.first_failure);
        assert!(snap.history_lost);
    }

    #[test]
    fn records_full_status_and_missing_status_separately() {
        let slot = Slot::new();
        slot.record(Phase::Failure, Domain::NtStatus, Some(u32::MAX), true);
        let first = slot.snapshot().first_failure;
        assert_eq!(first as u32, u32::MAX);
        assert_ne!(first & STATUS_VALID, 0);
        assert_eq!((first >> 40) & 0xff, Domain::NtStatus as u64);
        slot.record(Phase::Uncertain, Domain::Hresult, None, false);
        assert_eq!(slot.snapshot().latest & STATUS_VALID, 0);
    }

    #[test]
    fn writer_first_failure_and_latest_keep_stage() {
        let overall = Overall::new();
        overall.record(Stage::JobAssign, Phase::Failure, Domain::Hresult, Some(0x8007_0005), true);
        overall.record(Stage::Stop, Phase::Success, Domain::None, None, false);
        let first = overall.first_failure.load(Ordering::Acquire);
        let latest = overall.latest.load(Ordering::Acquire);
        assert_eq!((first >> 48) & 0xff, Stage::JobAssign as u64);
        assert_eq!(first as u32, 0x8007_0005);
        assert_eq!((latest >> 48) & 0xff, Stage::Stop as u64);
    }

    #[test]
    fn identity_conflict_suppresses_values_and_child_decode() {
        let snap = Snapshot { slots: [[EMPTY; STAGES.len()]; WRITERS.len()],
            overall: [(0, 0); WRITERS.len()], pid: Some(123),
            exit: Some(encode_child(ChildStage::OpenAck, ChildDomain::Win32, Some(5))),
            identity_conflict: true };
        let out = render(&snap);
        let text = std::str::from_utf8(out.as_bytes()).unwrap();
        assert!(text.contains("exact-identity=conflict"));
        assert!(!text.contains("exact-pid=123"));
        assert!(!text.contains("reported-child-stage"));
    }

    #[test]
    fn child_status_is_only_losslessly_encoded() {
        for (domain, value) in [(ChildDomain::Win32, 0xffff), (ChildDomain::Hresult, 0x8007_1234)] {
            let code = encode_child(ChildStage::OpenStart, domain, Some(value));
            assert_ne!(code, 0);
            assert_ne!(code, 259);
            assert_eq!(decode_child(code).unwrap().native, Some(value));
        }
        for (domain, value) in [(ChildDomain::Win32, 0x1_0000), (ChildDomain::Hresult, 0x8000_1234)] {
            let decoded = decode_child(encode_child(ChildStage::OpenAck, domain, Some(value))).unwrap();
            assert_eq!(decoded.domain, ChildDomain::None);
            assert_eq!(decoded.native, None);
        }
        assert!(decode_child(0).is_none());
        assert!(decode_child(259).is_none());
        assert!(decode_child(CHILD_MAGIC | (1 << 16)).is_none());
        assert!(decode_child(CHILD_MAGIC | (1 << 20) | (3 << 18) | CHILD_VALUE_VALID).is_none());
        assert!(decode_child(CHILD_MAGIC | (1 << 20) | 4).is_none());
    }

    #[test]
    fn child_stage_values_remain_backward_compatible_and_distinct() {
        let cases = [
            (0xd010_0000, ChildStage::EntryEnvironment),
            (0xd020_0000, ChildStage::StandardHandlesSession),
            (0xd030_0000, ChildStage::OpenStart),
            (0xd040_0000, ChildStage::OpenAck),
            (0xd050_0000, ChildStage::WaitStart),
            (0xd060_0000, ChildStage::SignalAck),
            (0xd070_0000, ChildStage::Other),
            (0xd080_0000, ChildStage::StdinInvalid),
            (0xd090_0000, ChildStage::StdinUnexpected),
            (0xd0a0_0000, ChildStage::StdoutInvalid),
            (0xd0b0_0000, ChildStage::StdoutUnexpected),
            (0xd0c0_0000, ChildStage::StderrInvalid),
            (0xd0d0_0000, ChildStage::StderrUnexpected),
            (0xd0e0_0000, ChildStage::SessionInitial),
            (0xd0f0_0000, ChildStage::SessionFinal),
            (0xd100_0000, ChildStage::SessionMismatch),
        ];
        for (raw, stage) in cases {
            assert_eq!(encode_child(stage, ChildDomain::None, None), raw);
            let decoded = decode_child(raw).unwrap();
            assert_eq!(decoded.stage, stage);
            assert_eq!(decoded.native, None);
        }
        assert!(decode_child(0xd110_0000).is_none());
    }

    #[test]
    fn refined_stage_errors_preserve_only_representable_native_values() {
        for stage in [ChildStage::StdinInvalid, ChildStage::StdoutInvalid, ChildStage::StderrInvalid] {
            for error in [0, 0xffff] {
                let report = decode_child(encode_child(stage, ChildDomain::Win32, Some(error))).unwrap();
                assert_eq!((report.stage, report.domain, report.native), (stage, ChildDomain::Win32, Some(error)));
            }
            let unavailable = decode_child(encode_child(stage, ChildDomain::Win32, Some(0x1_0000))).unwrap();
            assert_eq!((unavailable.stage, unavailable.domain, unavailable.native), (stage, ChildDomain::None, None));
        }
        for stage in [ChildStage::SessionInitial, ChildStage::SessionFinal] {
            let encoded = encode_child(stage, ChildDomain::Hresult, Some(0x8007_0005));
            let report = decode_child(encoded).unwrap();
            assert_eq!((report.stage, report.domain, report.native), (stage, ChildDomain::Hresult, Some(0x8007_0005)));
            let unavailable = decode_child(encode_child(stage, ChildDomain::Hresult, Some(0x8000_1234))).unwrap();
            assert_eq!((unavailable.stage, unavailable.domain, unavailable.native), (stage, ChildDomain::None, None));
        }
    }

    #[test]
    fn bounded_buffer_reports_overflow() {
        let mut out = ReportBuffer { bytes: [0; REPORT_CAPACITY], len: 0, truncated: false };
        let text = "x".repeat(REPORT_CAPACITY + 1);
        out.write_str(&text).unwrap();
        assert_eq!(out.as_bytes().len(), REPORT_CAPACITY);
        assert!(out.truncated());
    }
}
