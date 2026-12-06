# Proposed reverse-direction transfer — NOT ACCEPTED

This is a design proposal for independent review, not authorization to run a
listener, create credentials, transfer files, change firewall or network policy,
or publish data. The reviewed cloud-to-Windows upload design and its gates remain
in force. This extension does not modify the planner or permit source deletion.
No operational reverse-transfer code may be added until this exact design, or a
revised version, has been independently reviewed and accepted as required by
`AGENTS.md`. Acceptance of the design is not qualification of an implementation
or approval to execute a transfer.

## Scope and approval

One bounded transaction copies a finite, explicitly approved set of regular
files from a Windows desktop to one new directory in a Linux cloud environment.
The desktop is the TLS server and the Linux receiver is the connecting client.
This is a new direction, not an arbitrary static file server: clients never send
paths, enumerate directories, choose sources, change output names, or run code.
There is no deletion, general-purpose file browser, recursive transfer, partial
range service, automatic route fallback, or overwrite. Keep the existing upload
service, CLI behavior, wire contract and security gates unchanged.

Both endpoints obtain the same canonical version-one manifest through an
independently authorized local provisioning process. They each verify its exact
bytes, SHA-256, transaction ID and absolute expiry against their own protected
local approvals, not values introduced by the peer. Both approvals also bind a
fixed reverse-service protocol and direction discriminator. The manifest carries
ordered opaque file IDs, unique portable output components, exact sizes and
SHA-256 digests.
The desktop privately maps each ID to one explicitly selected local source;
the map is not sent to the cloud. The cloud approval separately binds an existing
destination parent identity, a single absent final component, and the approved
same-filesystem private staging location. Both approvals bind the exact
endpoint, port, proxy where applicable, peer certificate pins and trust roots.
Protect local configuration against untrusted replacement. A digest, manifest,
certificate, successful validation or human-readable policy field does not
itself constitute authorization. Treat file maps, real paths, credentials and
operational manifests as private and keep them out of the repository and logs.

Retain the version-one ceilings: 64 KiB manifest, 1–16 files, 64 MiB per file
and 128 MiB aggregate. Both parties enforce them independently. Since output
names are flat and case-insensitively unique, approvals for same-named files
must assign distinct safe components or use separate transactions. Names and
IDs are manifest data only; never use an ID or remotely supplied string as a
filesystem path. The cloud operator confirms how its separate names map to the
intended uses before admission; content hashes are independently verified.

## Desktop source qualification

Before listening, strictly validate the complete map against the manifest:
exactly one entry for each approved ID, with no duplicates or unknown IDs.
Use absolute local paths solely as locally approved lookup inputs. Open every
component with platform-specific handle-relative no-follow operations, verify
each directory edge and volume/file identity, reject reparse points, unsafe
components, unsupported filesystems, non-regular files, multiple hard links,
ambiguous or unenumerable named streams, and identity changes. Retain necessary
ancestor and file handles throughout the transaction; do not resolve the path
again for serving. Qualification must establish that other local users cannot
replace or mutate the selected objects or relevant ancestry during serving.

Open source handles with sharing restrictions that exclude concurrent writes
and deletion, including incompatible already-open handles; fail closed if the
required exclusion cannot be proved or acquired. Test actual granted access,
sharing, pre-existing writable memory mappings, alternate streams, reparse and
attribute mutation rather than assuming flags are sufficient. Share exclusion
alone does not prove that pre-existing writable mappings cannot mutate contents.
If the platform cannot establish immutable contents for
the entire serving period, require an independently qualified immutable
snapshot; do not claim that hashing or metadata checks alone creates one. The
trusted OS, kernel and administrator are outside the hostile-local-user threat
model. Do not silently extend any previous same-account non-interference
assumption to these working-tree sources; if required, document its exact scope
and obtain separate acceptance before use.

Bind each retained handle to its approved ID, identity, length and digest. Read
and hash the complete unnamed content before binding the listener; reject any
mismatch. Stream only from the retained approved handle. Recheck identity,
length and relevant metadata before and after each stream and hash the exact
bytes sent; any change or mismatch fails the session. Deny a second request for
the same file within this first one-shot protocol. Never include private source
paths, keys or file contents in diagnostics. Windows source qualification is a
new required component; the existing `Source::from_file` by itself is not such
qualification.

## Channel, wire and resource bounds

The cloud connects only through the locally approved supported HTTP CONNECT
proxy to the exact approved desktop tailnet IPv4 address and port. A proxy
denial or route failure ends the attempt: no direct-connect retry, alternate
service or network-policy bypass. The desktop binds only the approved address
and port, with no firewall changes implied by this design. Proxy status and
socket source address do not authenticate either peer.

Inside the tunnel require TLS 1.2 or newer, full standard chain, time, name and
usage validation, plus exact pinned server and client leaf certificates; no
early data. Keys are generated and retained on their respective endpoints under
appropriate local access controls, never in arguments, logs or source control.
One client certificate and local approval authorize only this transaction and
manifest; tailnet membership alone grants no access. Bind expiry, manifest
digest, transaction ID, reverse-service protocol and direction discriminator,
and both peer pins into both endpoints' local state.

Add a distinct, versioned reverse Vox service, leaving `TransferWire` and its
`begin/upload/status/receipt/commit` behavior untouched. After authenticated
handshake, `begin` supplies the transaction ID and digest; the server compares
them with its local approval and returns only a fixed result. `download` accepts
only that binding plus one approved opaque ID and streams bounded chunks from
the retained handle. No manifest, filename, source path, offset or destination
is accepted from the peer as authority. Unknown IDs, wrong bindings, repeated
IDs, overlapping streams, malformed frames and requests outside the state
machine fail closed. For each download, the server sends an authenticated
terminal success only after streaming finishes and all source identity, metadata,
length and sent-byte hash post-checks succeed. The receiver requires both exact
validated stream completion and that terminal success before marking a file
complete. EOF, channel closure, exact byte count or an early RPC result alone is
not success; a missing, lost, premature or error terminal result prevents
publication. Terminal messages are transaction-, manifest- and file-bound.
A bounded `complete` message may carry the receiver's
published outcome and receipt digest, but is merely a peer claim; it never
authorizes cleanup or represents independently verified publication at the
desktop. Do not serve a receipt on the desktop as proof of Linux publication.

Limit each endpoint to one transaction, one accepted socket including its TLS
handshake, one lane, one request and one file stream at a time, with finite
total request and schema lifetimes. Chunks are at most 16 KiB and serialized
frames at most 64 KiB including overhead; enforce both before allocation where
possible and bound queues, credits, schema bytes, declared collection lengths,
worker count and retained buffers against a malicious peer. Apply the reviewed
256 MiB OS-enforced per-process memory ceiling on both endpoints before runtime
startup, or fail closed; application quotas or observed memory alone do not
replace it. Audit the pinned Vox revision for local enforcement against
peer-provided lane/credit settings. Keep 10-second CONNECT and TLS deadlines,
30-second read/write idle deadlines, 15-minute absolute lifetime and expiry;
use the earliest applicable deadline throughout validation, streaming and
reconciliation. A tighter local bound is allowed. No receipt replay window is
implicitly enabled by this proposal.

## Linux staging and publication

Before connecting, qualify the explicitly approved existing destination parent
and a private staging parent on the same filesystem. Walk from a trusted anchor
using directory handles and no-follow resolution; retain and verify directory
identities and ancestry, ownership, permissions, filesystem support and the
absence of untrusted mutation authority. Owner-only permissions do not exclude a
hostile process running under the same Linux UID. Qualification must establish
isolation from such processes throughout staging and publication, or explicitly
identify and separately accept a same-UID non-interference trust assumption;
without one of those, fail closed. Do not silently inherit a Windows trust
assumption for Linux.

Before creating any transaction stage, acquire one stable OS-backed exclusive
ownership lock keyed to the locally approved transaction ID, under a qualified
protected parent. Its name and identity are deterministic for that transaction,
not randomly selected per invocation; use handle-relative no-follow operations
and do not replace or remove the lock while any owner might hold it. Initialize
the lock safely under concurrent startup and verify its identity after locking.
While holding that lock, exclusively create the one protected ownership record
and its bound journal and uniquely named stage, with restrictive permissions at
creation. Existing, conflicting, malformed or uncertain ownership records block
fresh execution: do not choose another lock, record or stage to evade them.
Recovery acquires the same stable lock and inspects the existing record; it
cannot race execution into a second owner. Retain the lock across all transaction
work and uncertain pending operations. Never create the approved destination
parent implicitly.
An attacker-controlled symlink, mount substitution, hard link, renamed parent,
permission change, unexpected existing object or unprovable protection fails
closed. No path derived from a remote request is used for creation.

For each manifest entry, create its locally approved output component
exclusively and without symlink following, then write only bounded chunks while
counting bytes and hashing. Reject short, excess, corrupt or repeated bodies,
disk-full and quota errors; retain source files. Flush as required, re-read and
hash each staged file, check regular-file identity and single link, and verify
the stage contains exactly the approved set and no unexpected entries. Recheck
the held stage and destination-parent identities and absence of final name
before publishing. Flush staged data as required, then persist and synchronize
the verified state and its identity bindings before writing commit intent. If
verification, data flush or verified-state persistence fails, do not initiate
rename and preserve the stage and evidence. Persist and synchronize a separate
identity-bound commit intent before publication; if its write or synchronization
fails, do not initiate rename, preserve the objects and treat any uncertain I/O
as unresolved. Successful synchronization calls are not by themselves proof of
crash durability.

Publish the complete stage via a tested same-filesystem, handle-relative atomic
no-replace operation, such as `renameat2(RENAME_NOREPLACE)` where supported;
do not replace, merge, fall back to per-file copies or use plain `rename` as a
portable no-overwrite guarantee. Retain lock and directory handles until the
operation and any in-flight journal work have definitely completed. After a
confirmed rename, compare final directory identity to the staged identity and
reverify the exact contents. Persist the resulting state and deterministic
receipt. Report `published-durability-unconfirmed` unless required file,
journal and directory sync ordering and filesystem guarantees have been
independently demonstrated; a successful rename alone is not durable proof.

## Failure, cancellation, receipt and recovery

Persist bounded journal records binding transaction and digest, both pins,
approved expiry, destination-parent and stage identities, output names, file
identities, state and sequence; protect against replacement and cap metadata at
1 MiB. Bind the approved final directory component and reverse-service protocol
and direction discriminator as well as the transaction, parent, stage and file
identities. Use a strict versioned schema that rejects unknown fields, invalid
versions, oversized or malformed records, duplicate or non-monotonic sequences,
and corruption. Persist each transition with a tested atomic, checksummed
protocol and synchronized ordering; incomplete, torn, missing or invalid
records are not silently repaired. State transitions are approved, receiving,
verified, commit-intent, published and receipt-recorded. Journal and output
files never contain keys. Partial transfers do not publish. Cancellation or
expiry prevents initiating publication; if rename was already dispatched it may
still finish and must be reported as published or uncertain after its outcome
is established. Preserve incomplete
stages and journals for local inspection; do not automatically recursively
delete paths. Cancellation, timeout or dropped futures do not prove that a
blocking filesystem or network operation stopped: retain or quarantine the
worker, lock and involved handles until it completes or the process terminates;
do not start another owner or retry during uncertainty.

First version permits one connection and no automatic retry, resume, replay or
new listener after process exit. If the connection fails, locally inspect the
locked journal and identity-bound stage; a fresh attempt requires a newly
approved transaction unless a separately reviewed recovery protocol permits
otherwise. If rename might have happened, do not assert failure or success:
preserve the stage, final object and journal, reacquire ownership after the old
worker has stopped, compare final identity to recorded commit-intent, and
revalidate the complete approved set and hashes. A missing, torn or invalid
commit intent can never be reconstructed into success merely because a
destination exists. A collision, mismatch or
inconclusive inspection stays uncertain and has no success receipt. A confirmed
publication is never removed on cancellation. Restart does not automatically
reopen network access.

The Linux receiver records a deterministic canonical receipt binding protocol
version, reverse-service protocol and direction discriminator, transaction ID,
manifest digest, ordered file IDs, sizes and hashes, and observed publication
outcome. It contains no secret or local source path.
An ambiguous outcome has no success receipt; an unconfirmed publication is not
called durable. The receipt is evidence of the receiver's observed state, not
permission to delete a source or evidence of backup. If a `complete` message is
lost, the desktop reports the peer outcome as unknown; the cloud's local
receipt and journal are inspected through an independently authorized channel.
No unauthenticated receipt endpoint or automatic replay exists.

## Qualification and release gates

1. Obtain an independent review of the exact proposal and any revisions,
   including threat model, Windows handle qualification, Linux publication,
   limits, semantics and compatibility. Record the accepted document hash and
   review reference. Review acceptance permits implementation only, not use.
2. Implement behind separate explicit commands and fail-closed gates. Use only
   synthetic fixtures and loopback or in-memory transport for automated tests.
   Preserve upload commands and run their existing regression suite.
3. Test Windows path and handle substitution, parent/final reparse points,
   hard links, streams, pre-existing write/delete handles and writable memory
   mappings, sharing conflicts, attempted mutation during reads, differing local
   principals and any claimed immutable snapshot. Verify source preservation
   and exact approved-ID scope.
4. Test cloud staging with symlinks, hard links, mount/identity replacement,
   permissions, unexpected entries, quotas, corrupt/short/excess streams,
   duplicate IDs, disk-full, collisions and hostile same-UID processes under the
   stated trust boundary. Exercise simultaneous startup and recovery racing
   execution and prove both contend on the same lock. Demonstrate no-replace
   atomicity on the intended filesystem, and inject interrupted, corrupted,
   torn, missing and out-of-order journal records, failed synchronization,
   cancellation and delayed I/O at each verified-state, intent and rename
   boundary. Confirm recovery preserves ambiguous evidence and never invents a
   receipt from destination existence alone.
5. Test pinned mTLS chain/name/EKU/time failures and wrong peer pins, CONNECT
   denial without fallback, expiry during every phase, one-connection limits,
   malformed or oversized frames/declared lengths, floods, backpressure and
   both endpoints' OS-enforced memory limits with peak measurement. Verify
   valid bytes followed by a failed server source post-check, a lost terminal
   success and premature RPC completion all prevent publication. Verify no
   path, key or content leaks in error or progress output. Test receipt loss
   and confirm no automatic replay or source deletion.
6. Independently review the actual implementation, qualification evidence and
   any residual trust assumptions. Confirm the intended cloud filesystem and
   CONNECT route, endpoint identity, valid approvals, file sizes and full hashes
   immediately before use. Generate only endpoint-local protected credentials
   and start a bounded listener or transfer only when separately authorized in
   the operating context. A failed or unproven required gate blocks execution.
