# Proposed dedicated Windows synthetic driver — NOT ACCEPTED

This amendment is for independent review before source implementation. It
extends the reviewed synthetic child proposal and its fixture clarification; it
does not authorize production serving or claim actual containment. The real
transport gate remains closed. This driver carries no snapshot, TLS, file data,
credentials or live network authority and does not alter the wire protocol.

## Exact executable and launch isolation

Add one explicitly gated Windows-only Cargo binary target in this existing
package, not a new repository or workspace. It is a dedicated synthetic test
executable with a fixed parent mode and a fixed child mode; no shell, arbitrary
command, path search, production CLI or configurable program is permitted.
Parent obtains its own absolute executable name and retains the image and direct
directory guard described in the separately reviewed synthetic fixture
clarification. Its post-start image identity and ancestry depend on that
document's explicitly unverified synthetic environment assumptions, not a
production provenance or same-account trust grant. It must reject mismatch,
ambiguous paths, reparse or sharing failure. The explicit stricter constructor
requiring a separately provisioned identity remains available.

The test executable must not reference the application's normal library entry,
Tokio runtime, logging, cancellation callback, networking, profiler, or
third-party process launcher. Its exact linked and resolved feature/dependency
profile, startup path and Windows native initialization must be inspected
before running it; a Cargo feature request or an old graph is not attestation
of the resulting executable. Explicitly exclude Tracy. A dedicated binary is
not by itself proof of the absence of native initializers or background
launchers. Prior to creating inheritable event duplicates, establish that all
possible process creation in this parent process is known and serialized by
this one-shot driver, including any native startup work. If that cannot be
established, do not create the duplicates or launch. This assumption concerns
the driver process only, not unrelated applications. The intended two unnamed
events, restricted child rights, explicit two-entry handle list and minimal
environment remain those in the reviewed child proposal. The inherited handles
are kept through creation and closed only after the call settles; they are not
exposed as production capabilities.

## Ownership, stop, and admission

Before any potentially blocking setup, install a process-lifetime owner with
preallocated native output storage, image/handle/job guards and a monotonic
15-second absolute deadline. One independently running watcher may request
stop without taking a lock held over a native call. Creation reservation and
sticky stop share an atomic state; recheck the deadline immediately before the
reservation. A stop that wins prohibits dispatch; one that follows a
reservation treats creation as potentially in flight and retains its storage.
No mutex, poisoned lock, stalled setup or dropped caller may prevent the watcher
from recording stop or handling a published child.

Exactly one writer passes the retained output storage to CreateProcessW. On
native success it must publish both returned handles immediately, with no
fallible or panicking operation between return and release publication; the
ownership protocol must retain raw handles exactly once across panic and
uncertain output, without premature close, alias adoption or handle reuse.
If output is uncertain, preserve it and all inputs in quarantine; never assume
that no child exists. A watcher that sees both STOP and a published exact
process handle may atomically claim one cleanup dispatch without waiting for
the setup worker. A late result after cancellation triggers the same path. No
cleanup actor closes handles or infers exit while another native call might be
using them. Retain all guards for pending creation, assignment, resume,
termination, wait and worker join; failure to prove settlement quarantines.

The launcher configures and reads back the reviewed unnamed Job before
creation: 256 MiB per-process commit, active process limit one, kill-on-close
and two seconds per-process user time. It creates the exact image suspended,
adopts the returned process and initial-thread handles, assigns that process to
the job and verifies membership and limits before any resume. A failed or
unsupported nested-job assignment fails closed; no breakaway or relaxed job.
Coordinate stop, job assignment and cleanup without holding a mutex across
native calls. Cancellation during assignment may target the exact process;
once membership is confirmed, stopping the retained job is permissible, but
must not be inferred while assignment is still uncertain. Any competing
termination/assignment action must preserve exact-handle authority and make no
false claim about which call settled.

Resume reservation and sticky stop share an atomic order. A reservation is not
proof of a call or successful resume; if cancellation follows the reservation,
the call may already be in flight, so stop and wait or quarantine. Only a
successful ResumeThread with the expected prior suspend count and subsequent
controlled event exchange can support the success case. The child only waits
on its explicitly inherited start event, signals its acknowledgement and
exits; bounded failure variants can omit acknowledgement or consume bounded
CPU. Parent timeout or a successful termination request is never proof of exit.
Require an actual signal on the exact returned process handle, successful exit
status read, and actual join of every owner/setup/cleanup worker before release.
The process-global owner survives caller drop; uncertainty retains all guards.

Process creation followed by assignment has a parent-death window: a suspended
child could exist before assignment to the kill-on-close job. This slice must
not claim crash-proof containment. A creation-time job-list attribute is not
established here and requires separate review and host qualification.

## Qualification and scope

Before any Cargo build or test, independently review the exact driver and owner
source. Report the exact focused single-job offline commands, fixture behavior,
dependency/profile evidence and failure-injection scope to the coordinator and
obtain a fresh slot. Tests use no sockets, real payloads or persistent secrets.
Cover stop before/after creation reservation; late process publication while
setup is stalled; assignment failure and cancellation races; expected and
unexpected suspend counts; exact event rights; success and dropped owner;
termination/wait failure and quarantine; and exact exit plus worker join. A
finite CPU fixture and job accounting are needed to claim CPU enforcement;
wall-time termination is separate evidence. If a native action is denied, stop
that action and report it; do not change security policy or retry via another
route.

The job limits do not establish general bounds on thread count, handles,
sockets, kernel memory, ambient privileges or native I/O completion. The fixed
synthetic child's behavior is narrow and is not a hostile-peer qualification.
Actual build/profile, operating-system behavior, same-account noninterference,
production IPC, trusted configuration, source ownership, Linux integration,
and network permissions remain independently gated.
