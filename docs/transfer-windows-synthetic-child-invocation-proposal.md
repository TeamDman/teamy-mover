# Proposed synthetic child invocation clarification — NOT ACCEPTED

This clarifies only the dedicated no-network test driver. The real transfer
gate and all existing approvals remain unchanged. The binary is a test fixture,
not an adversarial public helper: the test environment must ensure that its
fixed child entry is invoked only by the reviewed owner with the two intended
unnamed event capabilities, and that no untrusted component tampers with the
child's handles or memory. This is an explicit, unverified synthetic fixture
assumption, not evidence of a production same-account grant. Do not run the
fixture if this assumption cannot be established for the bounded test. An
independently invoked child with arbitrary handle numbers is outside the
synthetic test and must not be represented as safe against a hostile launcher.

Within the one owned execution, parent-side checks establish that the handles
the suspended child actually inherited are the intended two fixture objects.
Before resume, use the exact retained child process handle to duplicate each
expected child handle back into the owner with no additional access; compare
each duplicate to the corresponding retained parent event by object identity
using a supported Windows object-comparison API. Require two distinct event
objects and the already-reviewed start-wait and acknowledgement-signal rights;
reject unexpected rights or any query/duplicate/compare failure. Keep all
original, child, and verification handles retained so numerical reuse cannot
change what the fixed child waits on or signals. The child is still suspended
through these checks, and its fixed entry must not close, replace or export
those two handles before exit. Failures stop the exact owned child and retain
all objects until exit and workers settle or quarantine.

Environment variables, arguments, selector values, random nonces, process IDs,
event type alone and claimed parent identity do not authenticate arbitrary
independent child invocations. No such item substitutes for the owned-child
identity comparisons or the stated synthetic invocation assumption. If the
target platform cannot support the exact comparisons and access checks, stop
the test; do not weaken them. This check demonstrates only the owned fixture's
event identity and least authority, not complete containment, hostile-process
isolation or general IPC security. Source implementation, review, compile-only
qualification and separately coordinated runtime tests remain required.
