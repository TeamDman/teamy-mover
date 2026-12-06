# Named-event synthetic implementation: source review

Independent source review found no remaining blocking source defect for a
separately coordinated compile-only milestone in this exact snapshot:

* `Cargo.toml`: `64c9642559b84bffd0dda3296fe4dabcb818f7462bf6a5840dd92965bea6f61c`
* `src/transfer/windows_synthetic_spawn.rs`: `96c6a434e4f99bb8e78c52ada519b55cdef90c01f940f1b937042ddd7b13177a`
* `src/bin/teamy-synthetic-driver.rs`: `1a4bff346bbc7403ab53d54c91738e87240baee09393cbe638d3ffbfb6ae0ecf`
* `src/transfer/windows_synthetic_child.rs`: `55f1d7eca44baba1a8dde3962306c55eff8fc29771114fa79afa169267a564a0`
* `src/transfer/windows_synthetic_driver_image.rs`: `159c8441d4ac2c96814f136bb4c32a91c99896e03e3a0d18983b73c34ad7f808`

The review examined named-event creation and immediate last-error capture,
non-inheritance, job and session checks, start versus sticky stop, retained
worker-handle checks, the controller observer's stop-on-exit, and the prior
native-output and teardown obligations. Reviews are source inspections, not
tests or verification of Windows behavior. Results are conditional on the
accepted synthetic-only trusted namespace, fixed-child and no-interference
assumptions, which are unverified and do not establish authenticated IPC or
grant trust for real source files.

This snapshot was not built or run. Actual standard-handle and other
inheritance behavior, event collision and signal semantics, resolved feature
graph and new executable imports/startup, job limits, fault injection, deadline
enforcement and the parent-death window remain separate qualification gates.
Observer failure or an ambiguous native effect can remain quarantined without
proving that a child terminated. No production permit is enabled.

The first compile-only attempt subsequently found Rust error E0505 in the
owner's return expression: it moved an `Arc` still borrowed by registration
guards. An independent reviewer approved the one-line `Arc::clone` correction;
the resulting `windows_synthetic_child.rs` SHA-256 is
`5f9123170bc22e3b65dd726666e29eb314603942b5d0025275e54c0aad325354`.
The original reviewed snapshot above is retained for provenance. The corrected
source compiled in a later offline, locked, single-job dev build; it was not
executed, and that compilation does not resolve the runtime qualifications.
