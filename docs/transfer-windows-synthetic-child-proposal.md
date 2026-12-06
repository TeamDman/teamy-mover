# Proposed Windows synthetic child owner — NOT ACCEPTED

This proposal is for independent review before implementing a synthetic,
no-network process-ownership primitive. It is a candidate slice of the
aggregate-containment approach, not a replacement of the accepted reverse
transfer design or a qualification of that approach. It creates no production
permit, authorizes no listener, source file, credential, upload or transfer,
and must leave the existing `require_transport_qualification` failure in place.
No helper parses TLS, Vox, Phon, a peer frame, actual approvals or source data in
this slice. The existing Linux candidate and its descriptor handoff are separate
work: reconcile later by exact reviewed interfaces, not by copying or recreating
the blocked source handoff.

## Synthetic identity and admission

Only a test-only fixed entry in the exact current test executable may run as the
child. The parent obtains that absolute executable path itself, supplies a fixed
test-entry argument vector without a shell or executable search, and retains an
opened read-only executable handle with Windows write/delete sharing excluded.
Record and recheck the opened file's volume/file identity and path around child
creation; reject reparse ambiguity, identity change, open/share conflicts and
untrusted fixture inputs rather than looking up another executable. The path,
arguments and test-only selector are not taken from the network. No original
working files, secrets or production capabilities are passed to the child.

The exact process and initial thread are the handles returned by one successful
`CreateProcessW`, not a PID found later. `CREATE_SUSPENDED` prevents the child
thread from running until the owner has configured the process job, assigned
that exact process, queried the job limits and verified membership. Parent job
or nested-job incompatibility fails closed; do not request breakaway or weaken
any existing job. Since the current `ReversePreRuntimeProof` assigns the parent
to a one-process job, this synthetic test does not claim to integrate with that
production entry. A future combined owner/child topology must preserve both
endpoints' accepted pre-runtime 256 MiB ceiling and independently review parent
and child jobs before integration.

The identity checks above are requirements for the synthetic fixture, not proof
of a production executable supply chain. File-ID/path rechecks alone do not
exclude a writable mapping that predates opening the image, a substituted
ancestor or DLL/loader interference. Synthetic execution uses only an owned test
binary/fixture under the test environment's existing trust; qualifying a
production binary, loaded modules and ancestry, as well as any separately
granted same-account protection, is explicitly outside this slice. Do not use
the synthetic result as authority to open a production transport gate.

## Restricted handles and bounded signal exchange

Construct two unnamed synthetic event objects, unique to this invocation: one
for the parent to release a test start gate and one for the child to acknowledge
it. Duplicate only those handles as inheritable for the child, supply precisely
that list with `STARTUPINFOEXW` and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, set
`bInheritHandles=true`, use the correct extended startup structure size, and
retain the initialized attribute list and backing handle array through
`CreateProcessW`. Clear/close those temporary inheritable duplicates once their
use settles. No ambient handles,
standard streams, job/process/thread handles, token, socket, file, credential,
source map or snapshot handle may be inherited. Use `CREATE_NO_WINDOW`, fixed
arguments and a bounded explicit environment containing only the synthetic
selector and those handle values; do not inherit the parent's environment.
The child treats the inherited unnamed event capabilities as a one-invocation
signal channel and touches only those objects. The parent retains its own
references. Event signals carry no paths, dynamic payload or peer data; no PID,
named object or caller-supplied handle is used as an identity or authority.
The test executable must have no uncontrolled concurrent broad-inheritance
process launch while these duplicates are inheritable. Serialize every launch
under the harness's lock and verify the synthetic test process has no other
launching component; that lock alone cannot control unknown code in the same
process. This is a synthetic-process precondition, not a same-account grant or
a claim about unrelated desktop applications.

This two-event test proves at most the exact launch and a bounded per-instance
signal exchange. It is not a byte IPC protocol, an authenticated transport, or
protection against same-account process/handle tampering. Future source/data
IPC requires separately reviewed fixed framing, instance binding, limits,
admission and trust; the present helper cannot read or send files. Tests must
not signal an unrelated object even if a raw numeric handle is reused.

## Limits and ownership

The parent creates a dedicated, unnamed job and reads its settings back. The
job requests a 256 MiB per-process committed-memory ceiling, active-process
limit one, kill-on-close, and `JOB_OBJECT_LIMIT_PROCESS_TIME` with a two-second
per-process user-time limit (20,000,000 units of 100 ns) for the synthetic child.
A parent-side 15-second monotonic wall deadline, independent of the child's
executor, is mandatory even with a job CPU limit. A CPU-rate cap is a throttle
and cannot by itself serve as total CPU or wall-time limit. These are test
constants, not production policy; prove their units, requested/observed job
flags and actual termination semantics on the target Windows platform, and do
not count a wall-time kill as proof of CPU-limit enforcement. Job assignment,
query and membership all complete before `ResumeThread`; an unexpected suspend count,
resume result or deadline expiry is a failure.

Establish the single monotonic deadline and persistent bootstrap/supervisor
guard **before the first potentially blocking operation**, including image and
ancestry opening, event/job/attribute setup, and `CreateProcessW`. Each
potentially blocking worker retains its inputs, kernel-visible buffers and
ownership obligations. The external controller can set a sticky stop flag and
inspect the worker without synchronously waiting on that worker. A deadline or
cancelled outer caller requests stop; it does not prove an uninterruptible
Windows call settled. Never launch a second child while a creation or cleanup
outcome is unresolved.

If `CreateProcessW` returns after stop/deadline, the worker must first transfer
the exact returned process and thread handles atomically into persistent
ownership, then observe the sticky stop and terminate/wait or quarantine; it
must never resume that late child. If return/handle registration remains
uncertain, retain the bootstrap and worker through settlement or quarantine.
Handle partial success, exceptions, panic and a poisoned coordination lock
without dropping or detaching a possibly live child. The same rule applies to
pending job assignment, termination and wait calls: a monitor must remain
responsive while their worker owns all handles/buffers and retains guards.

The parent owns the exact process, primary-thread, job and event handles, plus
the fixture/guard state and external deadline. These enter a persistent owner
slot before the child is resumed. No raw handle is exposed to an unrelated
process. All handles are transferred into owned RAII wrappers exactly once;
prevent a dropped caller, timeout, panic or failed startup from detaching a
running process or releasing fixture protection. The parent can close its
primary-thread handle only after resume and associated checks have settled; its
process/job handles remain until the exact process is observed exited or the
state is quarantined. The scope does not depend on another runtime thread
polling a future that peer-controlled work can monopolize.

Once the process is assigned, stop requests target only the retained job; prior
to assignment, they target only the retained exact suspended-process handle.
If creation succeeds and a later assignment, verification, resume or startup
step fails, request termination and wait on that exact process handle. A
successful `TerminateJobObject`/`TerminateProcess`, a closed IPC channel or a
timeout is not exit evidence. Only a signaled exact process handle followed by
successful exit-status observation yields `Exited`; classify failure vs normal
completion separately. Parent observes and records actual termination; no
kill-by-name, PID lookup, signal of unrelated processes or automatic retry.
If termination, wait or status is uncertain, keep the process/job/IPC handles,
fixture guards and one-shot ownership in a persistent quarantine through
confirmed settlement or process exit. If safe retention cannot be installed,
do not resume the child. A job or process signal does not by itself establish
that external I/O or all kernel completion effects have settled.

The job's active-process limit is not an OS limit on threads, handle count,
sockets or kernel resources; memory commit does not count all kernel memory.
This synthetic entry must itself have a fixed bounded worker/handle behavior,
and its test must not imply a general adversarial helper is contained. The
production executable's resolved dependency profile must exclude Tracy before
process startup, including pre-main native threads. No Tracy-enabled run is part
of this slice. Actual thread/socket/descriptor and other external-resource
limits, helper executable/DLL and identity control, noninterference, IPC data
protocol, native I/O settlement and live network routing remain unqualified.

## Synthetic test plan and stop conditions

Tests use only the test executable, unnamed event handles and owned temporary
fixtures. No listener, socket, persistent credential, real transfer input or
new workspace is allowed. Tests require an independent wall watchdog and
bounded job settings. If the host denies creation, job assignment, handle
inheritance or wait, stop that case and report the exact outcome; do not retry
with weaker settings or change host security policy.

* Exact test executable/entry and both event handles: child cannot reach its
  acknowledgement before job assignment, verified limits, owner-slot install
  and parent release. Prove no broad handle inheritance and reject altered
  executable identity, selector or invalid events before child admission.
* Synthetic successful exchange and exit: retain guard until the exact process
  becomes signaled and status is read. Duplicate launch, wrong child or stale
  signal cannot satisfy a new owner's state. Process creation and resume errors
  must never count as test success.
* Synthetic deadline and finite CPU-bound fixture: separately observe a burn
  crossing the configured job user-time threshold and distinguish its exit from
  normal completion and the independent wall-time termination. Stop the exact
  process/job, observe actual exit and preserve guard until then. Do not assume
  a CPU rate throttle is a timeout, or that submitting termination completed
  teardown.
* Inject assignment, verification, IPC, resume, wait and termination failures;
  before assignment clean up the exact suspended process, and after assignment
  retain or quarantine every guard until confirmed settlement. Test dropped
  owner/outer futures and panic, including uncertain wait outcomes and a
  stalled child; no retry or replacement child while ownership is unresolved.
  Include deadline/cancellation while image open, creation, assignment,
  termination or wait is pending, a late successful `CreateProcessW`, and
  verify the late child is retained, never resumed and terminated or
  quarantined even if the requesting future was dropped.
* Exercise the one-active-process job using only a child created by the test;
  expected host/nested-job failures remain failures, not a reason to enable
  breakaway. Test pre-main/profile assumptions independently before any
  production use. These tests are not an assertion that job settings bound
  all threads, handles, network, pending I/O or same-account interference.

The initial implementation should be isolated in Windows-owned modules and
test-only entry wiring; it must not alter upload wire behavior or enable the
reverse transport permit. Complete independent review of the exact source and
tests, then request a bounded desktop test slot before running Cargo. Existing
Vox changes and its Tracey requirement remain untouched. Linux helper, live
socket handoff and actual source-serving integration require later coordinated
review and authorization.
