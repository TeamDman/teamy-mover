# Independent review: named-event synthetic child

Two independent reviewers accepted
`transfer-windows-synthetic-named-events-proposal.md` for implementation at
SHA-256 `014a449f9cdbc306d9afae4091db641c2e22aee3d94e1294e50de9d9c966b1e2`.
Acceptance is limited to the explicitly conditional, no-data synthetic test.
It is not evidence of Windows behavior, no interference by other principals,
authenticated IPC, runtime authorization or production transfer safety.

The source review must check the exact system-RNG binding and status handling;
immediate last-error capture on successful `CreateEventW`; non-inheritable
handles, collision and wrong-type rejection; parent/child namespace and
session; minimum child rights; and ownership during pending native calls.
In particular, coordinate start-signal dispatch with sticky stop and deadline:
if a signal was already dispatched when stop won, record the uncertainty and
do not report success after cancellation. A check followed by an unsynchronized
signal is insufficient.

The parent retains the named objects but cannot use its former pre-resume
comparison of the child's newly opened handles. Attribution is conditional on
the trusted namespace, fixed child and no interference by any other principal.
The prior inherited-handle executable and link map are not qualification of a
new named-event binary. Independent source review, a coordinated offline
compile-only batch, actual new-binary startup inspection and a separately
coordinated synthetic runtime test remain required.
