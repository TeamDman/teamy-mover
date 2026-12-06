# Independent review: synthetic diagnostics

Two independent reviewers accepted the scoped diagnostics proposal at SHA-256
`a5e90aa9e62e4570cdb1325c511f2d6ef504528879bb0dd04d886f9d2a284418`.
The proposal adds no mapping, other named object, thread, process or IPC
channel. Review acceptance does not authorize another runtime attempt or
recover data discarded by the previous attempt.

Source review must verify bounded atomic publication, exact preservation of
the available native error domain, immediate event last-error capture,
infallible creation-output publication, PID observation only under the exact
retained handle, and no blocking output in deadline-critical code. A child
exit category is an unauthenticated hint; unrepresentable native errors must
be labeled unavailable instead of truncated or reconstructed as full values.
An output sink or quarantined process may prevent any report from being shown.
The exact process signal/status, worker joins and existing safety gates remain
authoritative independently of diagnostics.

## Implementation source review

Independent integration review found no new blocking source issue in:

* `src/lib.rs`: `c01f2bf2bbc8ed7461065498980f4fee4fef689b899a1828c0b8e97f3b7f4695`
* `src/bin/teamy-synthetic-driver.rs`: `afb5ca1112830b47b28f65ca891d88d81e9720e7bda89b93580f828b29372709`
* `src/transfer/windows_synthetic_diagnostics.rs`: `8ca9800c6a4b2e7d8ed430818bab4af83eee339019f228e43ea5747f10063aec`
* `src/transfer/windows_synthetic_child.rs`: `d310ad414a4e1b910c91e2f57568ae2b3f0edc3bd695cf18781649b3e940ae12`
* `src/transfer/windows_synthetic_spawn.rs`: `cb79fdf3fba5ae1c5091f01d5d24775ac560171b2bf72ad404ce7e6b803aaedb`
* `src/transfer/windows_synthetic_driver_image.rs`: `8b1a7da5e11b7e7cc79f11ff12478787e9bf5e4ed40c1170f8f8055e8becd186`

The owner records the PID only from a successfully published exact process
output under a bounded lease attempt; contention leaves it unavailable. Exact
exit follows a signal and `GetExitCodeProcess`. Proven no-child observation is
separate from fully joined settlement, and the parent records final settlement
only after joining its controller observer. Error records are observational;
they do not replace stop, cleanup or quarantine decisions. No tests or build
were run. Reports can be incomplete or blocked, and the child-stage encoding
is an unauthenticated hint with explicitly unavailable unrepresentable values.

## Subsequent compile-only artifact review

The exact reviewed implementation was subsequently compiled offline and
locked, with one job, the explicit `x86_64-pc-windows-msvc` target, dev
profile, no default features and `synthetic-child-fixture`. The executable
SHA-256 is `fb563501c5d634cb331b6e35e3c6e5686118b9171ec3656287dd01b5f16f3218`;
its linker map SHA-256 is
`8d28c2240383583fdfac742de55dfcfa1809ad8f54a485c66f816d678796056f`.
The feature graph SHA-256 is
`a780ff417218f2b5b76933dd0e04925dfffe6a26484bb3c004c9731b6a3c2485`.
An independent static artifact review found the expected event, RNG, session,
process, job and diagnostic functions and no Tracy text match in the graph or
map. The executable was not run; this evidence does not establish runtime
behavior, namespace isolation, delivery of diagnostics, or deadline handling.
The earlier exit-1 result belongs to a different binary and remains unlocalized.
