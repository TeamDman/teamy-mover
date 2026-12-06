# Windows synthetic child: fixture trust clarification

This clarification applies only to the independently reviewed synthetic-child
design at SHA-256
`8ceb7473a2b71df37bf93510753b561be85d46d3a5d2d0de0b50109bd9415b3f`.
It does not change that accepted document or grant production trust, an actual
source, transport permit, listener, credentials or transfer.

For an exact-filter synthetic test, the existing trusted-fixture precondition
includes the OS loader starting the parent test process from its reported named
test executable and that image, its ancestry, loader and any pre-existing
write-capable mappings being noninterfered with from before the parent loads
until the child and its effects settle. The test process must also have no
uncontrolled concurrent broad-inheritance process launch while the listed
synthetic handles are inheritable. These are **unverified test-environment
assumptions**, not OS checks or a same-account noninterference grant for a real
transaction.

Under those conditions only, the test parent may open the current named image
and trusted synthetic anchor, record the selected file's identity, deny new
write/delete sharing, and retain/recheck the named edges through child creation
and settlement. Its exact-current-test-image claim is conditional on the
pre-start fixture assumption. `current_exe()` and a file ID learned after
startup do not independently prove what the loader mapped before that check.
The existing source guard's stronger externally provisioned identity input must
remain enforced unless its interface and caller are separately reviewed and
reconciled with this clarification.

An independent reviewer assessed this as consistent with the synthetic
proposal's existing trusted-test-environment boundary, provided this precise
scope and its lack of proof are recorded. No actual process launch, source
change, test execution or platform qualification is authorized merely by this
clarification. The source, containment, explicit inherited-handle, job,
deadline, exact exit and quarantine requirements remain unchanged.
