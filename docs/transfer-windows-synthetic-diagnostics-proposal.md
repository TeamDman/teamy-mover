# Proposed synthetic driver diagnostics — NOT ACCEPTED

This is a proposed amendment for the dedicated, no-payload Windows synthetic
driver. It adds no mapping, named object, handle, thread, process, IPC channel,
network access, permission or environment field. It does not qualify or alter
production transfer, the named-event trust assumptions, or existing ownership,
stop, cleanup and review gates. Diagnostic observations are never authority to
resume, release a handle, report success, or claim that a child has exited.

## Fixed parent records

Before potentially blocking setup, put fixed-size diagnostic records in the
existing retained owner. Give each existing writer, including setup, watchdog,
cleanup, cleanup observer, joiner and controller observer, an independent
preallocated set. Recording performs bounded atomic operations only: no mutex,
allocation, formatting, file or console I/O, waiting, or user-controlled data
on critical workers. Preserve first failure and latest relevant stage in
separate fixed slots; mark overflow, missing, pending, failure, uncertainty and
completion distinctly. One record packs fixed stage and phase, API/error
domain, full 32-bit native status and validity into an atomic word, or uses an
independently reviewed publication protocol with equivalent no-tearing
guarantees. Establish lock-free width and alignment on the exact target. A
bounded snapshot may omit an in-flight record; it must never reconstruct
missing information or impose an invented total order across workers. Existing
owner state, rather than diagnostics, remains the settlement authority.

The fixed stage table covers at least: attestation/profile and owner setup;
worker creation, registration and noninheritance; image/root and session
checks; job creation, configuration and pre-create readback; OS RNG; each
event creation and collision result, initial-state and comparison checks;
creation reservation, dispatch, native return and exact output publication;
child session and handle checks; job assignment, limits readback and
membership; resume reservation/return; premature-ACK check; start
reservation/dispatch/return; ACK wait; exact process signal and status;
deadline/stop, termination target/dispatch, exact wait and status; each
required worker/observer/final join; and quarantine versus fully settled.
Records use fixed numeric identifiers, not captured error strings.

At each native boundary preserve the error as provided by that API, recording
the domain and the full 32-bit value when actually available. Capture a
Win32 last-error immediately on the same thread only when that API defines it;
keep NTSTATUS, HRESULT, wait results and Win32 errors distinct. Never infer a
raw Win32 value from an HRESULT unless a separately reviewed conversion is
known to be lossless; mark unavailable instead of inventing a code. In
particular, preserve the existing adjacent `CreateEventW` return and
`GetLastError` collision check with no diagnostic or other intervening call.
Successful `CreateProcessW` output must still be release-published infallibly
before fallible work; failed or ambiguous output remains quarantined under the
existing ownership protocol. Where a wrapper does not expose a raw return,
capture the actual available domain or explicitly report the missing value.

## Child stage and identity

Retain the existing exact child process handle and use its existing lease for
all process operations. Do not reopen a PID. A report can include the PID
published with the exact successful `CreateProcessW` output and, if queried
from that same held process without blocking a deadline-critical worker, its
creation time. Each is independently marked unavailable if not established.
PID and creation time are observational correlation only, never a substitute
for the retained handle or evidence authorizing an action. Do not output raw
handle values, paths, event names, command line, environment, tokens, payloads,
keys or free-form OS error text.

Use a reviewed fixed child exit-category table, preserving `0` as the
designated success and assigning distinct bounded stage identifiers for
entry/environment, standard handles/session, start-event open/check,
ACK-event open/check, start wait, ACK signal and other fixed synthetic child
failures. A fixed, versioned nonzero 32-bit encoding also has a domain, a
validity marker and a 16-bit payload. Parent always records the exact u32
returned by `GetExitCodeProcess` from the retained signaled process; unknown
values remain unknown. Decode only as a reported child exit value, not as proof
of the operation, writer identity or an authenticated event. Termination,
loader failure or interference can produce an identical number. Existing
exact process signal, exit status, ACK, stop ordering and required joins remain
the only success criteria under the named-event assumptions.

A 32-bit exit code cannot in general losslessly encode both an independent
child stage and every possible full 32-bit native error. Only when captured
directly in its actual domain may it carry either a Win32 DWORD at most
`0xffff`, or an HRESULT in the exact `0x8007xxxx` family; the latter is
reconstructed only by restoring that verified fixed prefix. For all other
values or domains, preserve the stage with the native-status-unavailable
marker; never truncate and describe the result as full. The exact observed
process exit u32 is always retained separately. An unexpected termination or
failure before the child entry may leave even the category unknown. This
proposal adds no alternative side channel.

## Best-effort reporting

Use only the existing parent/controller execution path to take fixed, bounded
snapshots and render fixed labels and numeric codes; do not create a reporter
thread. No I/O or formatting occurs in an owner mutex or a deadline-critical
worker. Parent-side observation and output must not delay the independently
running STOP/watchdog, cleanup, exact wait or joining mechanisms, and must not
drop their retained guards. Snapshot reads retry only a fixed bounded number
of times, marking incomplete records unavailable. A failed or blocked output
may leave the process alive and quarantined with the owner and its handles
retained. No synchronous output is treated as a precondition for cleanup or
termination, and no external visibility is guaranteed while output or the
controller is blocked. A report describes a point-in-time snapshot and must
not assert that an outstanding native operation has settled.

## Review and qualification gates

An independent reviewer must accept the exact bytes before implementation.
Review the actual changes for bounded atomic publication, error-domain and
last-error timing, output redaction, category/exit-status ambiguity, exact
handle lifetime, cancel/deadline races, and preserved worker and quarantine
semantics. Synthetic no-process unit tests should cover record packing and
domain/validity, first-failure retention, overflow and incomplete snapshots,
child exit categories and unknown status. Separately qualify failure paths,
including blocked output, timeout and cancellation during native calls, and
verify that the reporter cannot strand cleanup or drop an unsettled owner.
After independent implementation review, run a separately coordinated
compile-only batch and inspect the exact new binary, profile, imports and
startup before any separately coordinated synthetic runtime test. No network,
real files, production credentials or policy changes are authorized here.
