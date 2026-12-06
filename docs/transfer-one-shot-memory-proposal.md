# Proposed one-shot transfer memory amendment — NOT APPROVED

This is a review proposal, not an authorization to listen, publish, or remove
the 256 MiB operating-system process-limit gate in the accepted transfer design.
The current design remains controlling until an amendment is independently
accepted. In particular, application-level quotas and measurements are not
equivalent to an OS-enforced whole-process limit.

## Scope and existing evidence

The proposed exception would cover only the existing three approved source
files, totaling 80,264,299 bytes, streamed over one CONNECT tunnel, mutually
authenticated TLS, and one direct Vox Driver lane to one qualified Windows
destination. There would be one accepted socket including its handshake, no
child processes, no parallel transaction, no automatic reconnect or replacement
while an earlier connection or blocking operation may still be active, and no
source deletion. Preserve the exact manifest, source identity and digest,
certificate and destination approvals, deadlines, filesystem qualification,
journal, no-replace publication, and uncertain-outcome rules. A 503 ends the
attempt; this proposal does not authorize another route.

The file total is a disk and transfer quota, not an 80 MB in-memory buffer:
the sender reads and emits up to 16 KiB per chunk; the receiver verifies the
chunk before copying it into its blocking write worker. This does not account
for transport, decoding, allocator or OS buffers. A synthetic Windows in-memory
three-file test using only 11 bytes of data sampled approximately 21.4 MiB
working set and 3.0 MiB private memory at 5 ms intervals. Those numbers are
neither an actual peak nor a requirement measurement and do not characterize
the full-size transfer or hostile inputs.

## Allocation inventory and open questions

* CONNECT (`src/transfer/proxy.rs`): Hyper's configured HTTP/1 response buffer
  is 8,192 bytes, with at most 32 headers and a 10-second deadline. Upgraded
  buffered bytes, sockets, tasks, and parser overhead are additional.
* TLS (`src/transfer/tls.rs`): a 10-second handshake, ordinary certificate
  validation and exact peer pin, with early data disabled, precede Vox. The
  locked rustls 0.23.45 source limits an individual handshake message to
  0xffff bytes and a wire record payload to 16,384 + 2,048 bytes. These are
  individual protocol limits, not total handshake, certificate-validation,
  crypto, TLS buffering, or process allocation limits. Verify applicable
  paths, compressed-certificate behavior and simultaneous retained buffers.
* Incoming Vox (`src/transfer/vox_transport.rs`, pinned Vox revision
  `c5b99b276d12a0ee48078ef1307e0a4f36ca9768`): frames are rejected above
  64 KiB before frame-body allocation. The stream receive queue has capacity
  one; its reader can hold an additional frame, for at most 128 KiB of queued
  and read-ahead *payload*, excluding the current consumer, decoding and
  application data. The endpoint configures one lane, one concurrent request,
  channel capacity/initial credit one, at most 64 calls and 32 channel IDs per
  lane lifetime, 64 schemas and 512 KiB of received schema bytes, and 30-second
  message processing. Verify that every peer-controlled path, including
  malformed decoding and large declared collection lengths, respects these
  before allocation and that no other live lane/connection can be created.
* Outbound Vox: the pinned stream has a 128-entry send queue and the connection
  has a 256-entry outbound batch queue; its lane receive queue has 64 entries.
  The stream sender checks representability in a 32-bit length prefix, not the
  reviewed 64 KiB outgoing-frame limit. The queue entry limit is not a byte
  limit, and an outbound batch can contain multiple frames. A lane failure
  notification channel is unbounded. Audit and explicitly bound all reachable
  payloads, batch multiplicity, failure notifications and retained state, or
  demonstrate a finite lifetime bound from actual call sites and quotas. Do not
  estimate these queues as 128 or 256 times 64 KiB without that proof.
* Manifest and state (`manifest.rs`, `receiver.rs`): approved canonical input is
  limited to 64 KiB and 16 files, with individual files at most 64 MiB and an
  aggregate of 128 MiB. Parsing, reserialization, manifest/state copies and
  metadata add allocations; validation after decoding is not by itself a
  pre-allocation bound for attacker-controlled collection lengths. The one-shot
  manifest and source mapping are locally approved, not accepted from a peer.
* Journal and filesystem: journal input is limited to 1 MiB and individual
  records to 256 KiB; parsing, repeated records, file verification, directory
  enumeration, Windows security descriptors and their copies need an aggregate
  accounting. Staged file data is bounded on disk, but filesystem cache and
  kernel networking allocations are outside a user-process allocation budget.
* Runtime: Tokio tasks, one blocking worker, rustls/ring, Facet/Phon parsing,
  tracing/error paths, stacks, heap fragmentation and transient clones are
  additional. Check which peer messages can create tasks, notify unbounded
  queues, retain handles or drive repeated allocation. A timeout does not itself
  reclaim a stalled worker or establish that a transport has stopped.

## Candidate amendment and qualification

For this single transaction only, replace the hard 256 MiB prerequisite with
explicitly bounded peer-controlled allocations and concurrency, plus the
following preflight evidence. Keep a suitable OS-enforced limit if it is
available and validated; removing the prerequisite would accept the residual
risk that runtime, allocator, dependency bugs or unaccounted allocations can
exceed the observed or estimated memory and affect the desktop. Out-of-memory
may terminate the process. Neither memory measurements nor byte quotas provide
a hard process ceiling.

1. Complete the inventory above against the exact pinned dependency sources;
   enforce size limits before allocation where applicable, bound the outbound
   frame and batch paths and failure/control queues, and bound the number of
   tasks, connections, handshakes, workers, schemas, requests and channels over
   the whole attempt. Document numerical maxima and all multiplicative copies;
   fail closed for an unknown or unsupported path. Keep the existing deadlines
   and single-owner/quarantine semantics.
2. Run isolated production-path tests on both Linux sender and Windows receiver
   with synthetic files matching all three actual sizes, plus adversarial
   oversized prefixes, declared collection lengths, malformed schemas, repeated
   calls and credits, TLS handshake/certificate limits, slow peers, a full
   outbound queue, disconnects, and a stalled writer. Check both byte and
   lifetime quotas, and that failures preserve sources and do not publish.
3. Record OS high-water working/resident and private/committed memory for each
   endpoint, not just sampled memory or a combined in-memory test. Retain test
   parameters, build revisions and environment. Measurement is a regression
   signal, not a substitute for the allocation inventory or a guarantee.
4. Independently review the exact code and amended threat model, and obtain any
   necessary approval of the residual resource risk before enabling a permit.
   The endpoint, destination, certificate, ACL, publication, connection and
   actual CONNECT-route gates remain separate and unchanged.

The operational sender and receiver commands and the qualified publication
permit are not yet connected. Neither this proposal nor the existing in-memory
tests qualify the desktop root, establish real cloud-to-desktop connectivity, or
prove crash/power-loss durability.
