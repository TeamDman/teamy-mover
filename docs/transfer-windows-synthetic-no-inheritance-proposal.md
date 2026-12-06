# Proposed no-inheritance synthetic launch slice — NOT ACCEPTED

This is a narrowly scoped amendment for the first Windows synthetic
process-ownership milestone. It does not qualify or change the real server,
reverse-transfer wire contract, source handling, production trust or Linux
publication. The separately reviewed two-event fixture and the existing built
candidate remain preserved, but are not run for this slice.

## Why change the fixture

In the two-event candidate the parent temporarily holds two inheritable event
duplicates. A concurrent component in the same process that uses a broad
`CreateProcess` inheritance request could pass those duplicates into an
unrelated child; the explicit handle list limits only the fixture's own
launch. The duplicated rights allow waiting on the synthetic start event and
signaling the synthetic acknowledgement. An unrelated child could retain
these capabilities or forge an early acknowledgement; no real file, socket,
credential or transfer data is carried by them. This is a test attribution and
capability-exposure concern, not evidence that such a launch actually occurred.
The unproved absence of that launcher is an accepted fixture design assumption,
not an operating-system permission or a user approval requirement.

The first ownership test needs no event exchange. Transfer no synthetic events,
named objects, pipes, file handles, sockets or IPC capabilities to the child.
The parent still retains the reviewed executable-image file guard. Create the
fixed exact test executable with `CREATE_SUSPENDED`, `CREATE_NO_WINDOW` and
`bInheritHandles=FALSE`; do not supply an inheritable handle list or request
standard-handle inheritance. Clear `STARTF_USESTDHANDLES` and set standard
handle fields to null. All fixture-owned image, directory, job, process,
thread and other guard handles must be created or duplicated non-inheritable;
check their flags, retain the handles and never enable inheritance later.
Qualify the actual supported Windows and startup behavior, including
version-specific standard-handle exceptions, before execution. Check for
unintended standard handles in the fixed child before its test action, and fail
closed if the absence of unintended inherited capabilities cannot be
established. Do not conflate independently created runtime handles with
inherited handles. This creates no fixture-owned inheritable
handle window and therefore does not rely on proving that every trusted loaded
component can never start a broad-inheritance child. It does not establish that
an unrelated component cannot affect the driver's other pre-existing handles.
No-inheritance is not a sandbox: the same-token child could independently open
resources; the fixed entry and stated trust boundary support the no-I/O scope.

## Fixed child and evidence

The child is the same independently guarded, exact synthetic executable and a
fixed child-only selector. Its bounded fixed entry performs no event, named
object, source-file, credential, network or other IPC access. It exits with one
distinctive constant status. Arguments and explicit minimal environment are
fixed and bounded; no arbitrary command, executable search, shell or
caller-selected output is accepted. An independently invoked child must not
become an authority for another process or receive capabilities from this
fixture. No parent PID or claimed command-line selector authenticates an
adversarial independently invoked process. The existing synthetic fixture's
image, loader, no-tampering and trusted Windows/runtime assumptions remain
explicitly unverified; they are not a same-account trust grant for real data.

Before child execution, install persistent owner slots and watchdog, retain and
recheck the reviewed image guard, configure/read back the existing dedicated
job (256 MiB per-process commit, one active process, two seconds user CPU,
kill-on-close), create the exact child suspended, immediately publish the
returned output, assign the exact process and verify job membership and limits.
Parent/nested-job failure is a hard failure without breakaway or weaker limits.
Only the reviewed atomic stop-versus-resume gate permits `ResumeThread`; the
owner must retain every live or uncertain handle and pending native call.

The exact process object and status replace the event acknowledgement for
this slice: a passing result requires successful creation and verified
assignment before a single checked resume, a signal on that retained process
handle, the distinctive child exit status, and actual joins of all relevant
owner workers. A requested stop, elapsed deadline, successful termination
request or closed handle is not exit evidence. After successful resume the
natural-exit wait is bounded by the original deadline, and stop/cancel is
ordered against completion as in the reviewed owner. An uncertain operation,
panic, observer failure, or uncertainty about process signal, status or worker
join retains the one-shot state and guards in quarantine; do not release or reuse a potentially
live process handle. In particular, observer failure can leave a child alive:
quarantine does not prove the independent wall-deadline request occurred.
No general recovery guarantee is asserted and no runtime test may be described
as qualifying that failure case without separate evidence and review.

Create-then-assign still has a parent-death window before job assignment. Job
limits do not bound all thread counts, handles, sockets, kernel resources or
external effects. This deliberately simple child does not parse hostile input.

## What the slice proves and does not prove

After actual platform qualification, a successful run can demonstrate only
the observed fixed-child creation, suspended job admission, checked resume,
exact exit/status and joined ownership path. It does **not** test a separate
post-resume start/ack exchange, event identity or rights, inherited-handle-list
behavior, a payload or authenticated IPC protocol, adversarial peer resource
limits, or production transfer. A separate reviewed design and tests are
needed if those properties are required.

Named synthetic events could preserve a signal exchange while disabling
inheritance, but require namespace/session choice, collision rejection,
precreation and name-disclosure analysis, restrictive object security, token
and impersonation checks, object-identity and exact-rights verification, and
explicit handling of same-account interference. Naming alone authenticates
neither a child nor an event. Duplicating parent handles from child code avoids
inheritance but grants broad parent process duplication authority. Parent
handle values could be supplied at creation, but authenticating the parent and
verifying the child's new handles would require a carefully bound handshake.
Neither added mechanism is necessary for this first no-IPC milestone.

Independent design review must accept this amendment before code changes.
Source review, a separately coordinated compile-only batch, actual executable
profile/startup inspection and a separately authorized bounded runtime batch
remain separate gates. The prior built executable and evidence are not evidence
about a newly built no-inheritance version. No system setting or global
security change, new account, special privilege, external installation, new
workspace or user trust decision is required by this source design. A real
runtime denial, if encountered later, must be reported and must not be worked
around by relaxing the job or access settings.
