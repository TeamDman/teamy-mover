# Proposed named-event synthetic child — NOT ACCEPTED

This amendment preserves the two-signal synthetic ownership fixture while
removing its temporary inheritable event handles. It applies only to the fixed
no-data Windows test executable. It does not qualify production source
handling, transfer, the Linux receiver or same-account trust for real files.
The previously compiled inherited-handle candidate and its evidence remain
unchanged. The no-IPC proposal is a separately reviewed narrower alternative.

## Isolation boundary and limitations

Today another component in the **same parent process** could launch a child
with broad handle inheritance while the fixture's two restricted duplicates
are inheritable. That child could retain a start-wait capability or signal an
early synthetic acknowledgement. Those event handles carry no real file,
network connection, credential, source bytes or production approval. The
issue is event capability exposure and test attribution, not evidence that
such an unrelated launch occurred. The no-concurrent-launch condition is a
fixture design assumption, not a requested Windows permission.

The proposed fixture uses `bInheritHandles=FALSE`, no inherited handle list,
no `STARTF_USESTDHANDLES`, and null explicit standard-handle fields. Every
fixture-owned image, directory, job, process, thread, event and other guard
handle is created or duplicated non-inheritable, checked and never later made
inheritable. Verify the actual supported Windows version, process-creation and
standard-handle behavior and fail closed when unintended inherited authority
cannot be excluded. Child runtime-created handles are distinct from inherited
handles. This removes the fixture's two-event inheritance window; it does not
prove that unrelated components cannot access other parent state or launch
other processes, and it is not a same-token sandbox.

The test result is explicitly **conditional** on trusted Windows/kernel,
administrator and loader behavior, the fixed local executable, and no active
or accidental interference with these two events by *any other principal*
during this bounded test, including same-account processes. The assumptions
are not verified by an idle desktop, an operator's attestation, random names,
or the default DACL. They are a narrow synthetic test interpretation, not a
user-granted production trust boundary. The objects contain no payload, but
interference can forge a start/ACK, cause a timeout, or falsify attribution.
This candidate does not change an ACL, system setting, persistent permission or
identity. A read-only DACL inspection may add context, but checking one token
does not establish universal effective access for all principals. Do not claim
an authenticated signaler or exclusion of other principals.

## Fresh event names and exact child

In the persistent, deadline-bounded setup worker, obtain at least 128 bits of
OS cryptographic randomness **for each** event using a supported Windows
system RNG. Fail closed on any RNG error; no predictable fallback, retry using
another source, name supplied by a caller, or installation is permitted. The
candidate can use the existing Windows platform API `BCryptGenRandom` with the
system-preferred RNG, subject to reviewing the exact binding/feature and new
binary import profile. Do not add or download a third-party dependency. Two
distinct, strictly bounded, ASCII `Local\` names encode the two random
values and fixed synthetic-only role suffixes; they are opaque identifiers,
not secrets or authenticators. The parent and child must use the same intended
Windows session and namespace, and reject impersonation or unknown session
binding before relying on event identity. Do not log event names or reuse a
name after any failure.

Create two manual-reset, initially nonsignaled events with non-inheritable
handles. Manual reset preserves an early parent start signal until the child
opens and waits, and preserves an ACK until observed. Retain both exact parent
handles through exact child settlement or quarantine, preventing rebinding of
their names under the trusted OS namespace contract. Immediately capture
`GetLastError` on successful `CreateEventW` before any intervening call;
reject `ERROR_ALREADY_EXISTS`, any wrong-type collision, equality of the
names/objects, unexpected flags, or any creation/query failure. Confirm both
are initially nonsignaled and distinct using supported checks; never interpret
an ambiguous failed comparison as evidence of difference. Fail rather than
opening an existing object or choosing an alternate namespace. One-shot
cleanup closes the retained objects only after all relevant work has settled;
an uncertain operation keeps them quarantined.

The parent retains and rechecks the previously reviewed image guard, creates
the same fixed executable suspended with no inherited capabilities, then
assigns the exact returned process to the preconfigured job and verifies the
256 MiB process memory, one-process limit, two-second user-time limit,
kill-on-close and membership **before** checked resume. Preserve the sticky
stop/creation/resume ordering, external 15-second deadline, exact native-handle
leases, worker joins and unresolved-effect quarantine. Parent/nested-job
failure does not authorize breakaway or weaker limits. The parent-crash gap
between creation and assignment remains; creation-time job assignment is a
separately reviewed future option, not a prerequisite for removing inheritance.

The child entry accepts only the fixed selector and a bounded explicit
environment holding these exact two names and the synthetic marker. It rejects
duplicates, invalid encoding, unexpected fields, aliases, embedded NUL or
unbounded names. Once resumed, the trusted fixed child opens the retained start
object with `SYNCHRONIZE` only and ACK object with `EVENT_MODIFY_STATE` only,
both non-inheritable. It opens both before waiting, waits on start with a
bounded timeout, sets ACK once and exits with the designated status. Open,
type, session or access failures fail closed. The parent checks ACK was not
already signaled before releasing start, then releases start only after job
verification and checked resume, and requires observed ACK, exact process
signal and successful status, and all required worker joins. A preliminary
unsignaled check detects some early interference but is not authentication.

Because the parent does not receive the child's newly opened numeric handles,
it cannot perform the old pre-resume `CompareObjectHandles` check on them.
The binding of names to the held events and the child's minimum open rights
therefore depends on the stated trusted namespace, fixed-child and
no-interference assumptions plus actual platform qualification. A bare name,
PID, nonce or selector is never proof of caller identity; arbitrary independent
child-mode invocation is outside this synthetic fixture, and no real source or
credential is supplied. Object security, identity and behavior of third-party
principals are not upgraded to production guarantees.

## Qualification gates

Independent design review must accept these exact bytes before any code
change. Review exact resulting source, especially creation-success last-error
capture, wrong-type and collision behavior, non-inherit flags, RNG return,
session/name handling, cancellation and pending-native-call ownership. Run no
event, process, listener or test during this design step. A separately
coordinated offline compile-only batch and inspection of the **new** exact
executable, imports, feature graph, TLS/CRT startup and dependencies precede
any separately coordinated synthetic runtime test. Compile success or the
earlier inherited-handle binary does not qualify the new driver.

Future tests must cover random/name generation failure; existing/wrong-type
collisions; bad session, rights and environment; early start and premature ACK;
stop/deadline at every creation/open/signal/wait boundary; exact job-before-
resume and exact signal/status; and settlement/worker joins or quarantine.
Use synthetic events only and never signal another object's handle. Conditional
success is evidence for this bounded handshake, not a production IPC or
resource-isolation proof. Observer failure may leave a child alive and
quarantined; do not claim a universal deadline guarantee. Any actual denied
operation must be reported rather than bypassed with broader permissions or
changed security settings.
