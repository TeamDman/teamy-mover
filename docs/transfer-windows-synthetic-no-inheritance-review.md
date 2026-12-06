# Independent review: no-inheritance synthetic launch

Two independent reviewers accepted
`transfer-windows-synthetic-no-inheritance-proposal.md` for implementation at
SHA-256 `648dc885bbf44363f273f26501e2fa34bac0906301c10604ba5d15087dc4c283`.
Acceptance covers only the stated fixed-child process-ownership observation;
it does not qualify event IPC, runtime behavior, hostile-process isolation or
production transfer.

Both reviews require implementation to establish that fixture-created handles
are non-inheritable, use `bInheritHandles=FALSE`, and verify standard-handle
and supported-Windows behavior before executing the child. A child-side
standard-handle check alone cannot prove every handle's provenance, and native
startup happens before the check. Actual startup and platform qualification
remain separate. The distinctive exit status is evidence under the explicit
synthetic no-tampering assumption, not authentication against an adversary.

Observer failure or ambiguous native effects can remain quarantined without
establishing termination. This review does not approve execution or remove the
need for independent source review, a coordinated compile-only slot and a
separately coordinated runtime test.
