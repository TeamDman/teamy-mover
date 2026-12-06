# Independent review: dedicated Windows synthetic driver

The independent reviewer accepted `transfer-windows-synthetic-driver-proposal.md`
for implementation at SHA-256
`9078da79bad5cccb4828bd364d8941cfa47001ec76645a4b096bf2cec6fb5232`.
Acceptance covers only the stated synthetic, no-network scope. It does not
establish actual startup isolation, child launch, job enforcement, safe
teardown, production trust or transfer qualification.

Implementation clarifications supplied in review:

* Install persistent preallocated ownership **slots** and bootstrap state
  before potentially blocking setup; transfer each subsequently created guard
  into those slots before it can be dropped.
* Recheck sticky stop and the monotonic deadline after creation reservation,
  immediately before dispatching the native call. A cancellation racing actual
  dispatch is potentially in flight and must be retained and settled. Test a
  delayed worker between reservation and dispatch.

Exact source review, target-specific dependency/startup evidence and a newly
coordinated focused test slot remain necessary before executing the driver.
