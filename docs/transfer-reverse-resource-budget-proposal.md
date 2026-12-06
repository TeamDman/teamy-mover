# Proposed reverse-transfer resource budget — NOT ACCEPTED

Status: design for independent review. No dependency implementation, new wire
format, production permit, operator trust grant, listener, payload transfer or
qualification follows from this document. The existing accepted reverse and
snapshot designs, their one-shot ownership and publication rules, and the
cloud-to-desktop upload behavior remain in force. This proposal does not modify
the two pre-existing Mover proposal documents. Any implementation requires
independent review of the exact accepted design and the repository workflow.

## Problem and boundaries

The Windows reverse service admits one pinned-mTLS peer and a finite approved
file set. Its current frame cap prevents a large raw body allocation, but the
pinned Vox revision `c5b99b276d12a0ee48078ef1307e0a4f36ca9768` can parse a
peer-provided schema, construct a compatibility plan, allocate a decoded value,
and encode a response before Mover sees the resulting object or encoded frame.
The per-lane `ConnectionResourceLimits` checks do not bound those operations.
A 256 MiB Windows process-commit limit is an outer safety ceiling, not a
replacement for deterministic pre-allocation and work limits, and excludes
kernel resources. The Linux consumer needs a separately enforced profile too.

The proposed fix is an **opt-in connection-owned resource profile**, applied to
the reverse service and receiver before handshake; it does not add a second
protocol, replace Vox parsing with an independent raw-frame parser, expose
desktop paths, or broaden the peer's authority. Existing Vox calls that do not
opt in retain existing default wire behavior, limits and upload behavior. Both
reverse endpoints retain the existing messages and encodings; limits are local
admission policy, not peer-negotiated authority. Any peer setting or advertised
credit can lower availability but cannot raise locally selected bounds.

## Mandatory existing reverse ceilings

The approved manifest is at most 64 KiB, 1–16 files, at most 64 MiB per file
and 128 MiB aggregate. Each data chunk is nonempty and at most 16 KiB. Per
plaintext Vox stream frame, the Windows reverse candidate accepts at most
65,532 body bytes plus the four-byte stream length prefix, a total of 65,536;
the six-byte link prologue and TLS/CONNECT/TCP overhead are counted separately.
Linux must apply the same reverse frame rule before both peers are qualified.
One one-shot transaction owns at most one accepted socket including its
handshake, one service lane, one in-flight application request and one file
stream. Apply the reviewed 256 MiB OS-enforced per-process memory ceiling on
**both** Windows and Linux endpoints before runtime startup, or fail closed;
independent platform qualification must verify each actual mechanism. The
existing 10-second CONNECT and TLS deadlines, 15-minute transaction deadline,
30-second idle limit and one-flight source I/O remain distinct gates; enforce
the earliest applicable expiry or deadline. The reverse sender's file count,
bytes, and terminal verification remain bound to the approved manifest; local
transport closure alone is not success.

The current Windows wrapper enforces the plaintext reverse frame body cap on
receive before body allocation and on send after encoding. Its one-worker
Tokio blocking pool limits executing workers, not the queue. These observations
do not establish the budget below, total working set, platform isolation, or
Linux publication.

## Budget contract

The dependency API must accept a locally supplied, validated, immutable
`ReverseResourcePolicy` or equivalent. Names and exact Rust types are proposed,
not currently implemented. The profile is attached at the link/connection
builder before any handshake parsing, then carried through the handshake,
connection, lane, service, schema tracker, codec, channel and output workers.
It must not be possible to accidentally fall back to an unrestricted decoder,
encoder, generated stub, alternate executor or queue after opting in. Both
acceptor and initiator paths must cover this; a peer cannot supply or enlarge it.
One connection belongs to one approved reverse transaction, and a lost,
cancelled, or partially constructed connection consumes that transaction's
admission. No restart, resume, or cross-crash anti-rollback guarantee is added.

The policy requires explicit finite limits for each of the following, checked
with overflow-safe arithmetic. Zero or missing mandatory fields, unsupported
profiles, and incompatible settings fail before the relevant operation. The
exact numbers below the existing ceilings are **not yet established**. They
must be derived from the complete fixed reverse protocol, legitimate maximum
fixtures, supported peer versions and a whole-process accounting review; until
then production construction remains disabled. A new arbitrary value or a
passing tiny fixture does not qualify the profile.

* Raw frames: plaintext prefix-inclusive size and number/rate of admitted
  handshake and connection messages, plus bounded TLS and transport buffering.
* Schemas: per-bundle and per-transaction encoded bytes, bundle entries,
  auxiliary roots, role/name bytes, total decoded owned bytes, nodes/edges,
  nesting and retained copies. Count replacements and retries as work, not as
  fresh budgets. Bound graph resolution, cycles and caches.
* Planning: cumulative and per-plan node visits, graph traversal/recursion,
  clone/registry/compatibility-program allocations, generated operations and
  retained program/cache count and bytes, including repeated equivalent or
  invalid schemas. Limit work before descending or cloning; a timeout polled
  only after synchronous planning is not a work limit.
* Decoding: per-message and per-transaction declared collection elements,
  nesting, steps and owned/temporary allocation bytes. Charge checked
  `count * stride`, capacity growth and allocation before sequence, byte,
  string, set and map creation, including zero-wire elements. Audit dynamic
  `read_value`, writer-only skip, opaque thunks and proxy/result/pointer scratch
  and either account for them or reject them before execution. Preserve borrowed
  backing until all references are gone and count it once in live memory.
* Encoding: cap each outgoing plaintext frame **before** unbounded allocation
  or copying, including schemas, handshake/control messages, data, terminal and
  errors. Bound total generated output and work and use a bounded sink or a
  proven fixed-size encoding route. Reserve room for all framing and message
  overhead; an output check after `to_vec` is insufficient.
* Queues and workers: cap each queue's item count **and** total owned/reserved
  bytes, pending producers, channel IDs, credits, response/control messages,
  blocking-task queue and active workers. Include unbounded control/failure
  channels or prove and enforce finite producers under the opted-in profile;
  pinned Vox has a 128-frame StreamLink writer, 256-batch outbound queue,
  64-message lane receive queue, and unbounded per-lane failure and connection
  control queues. Outbound send prepares a batch before awaiting queue capacity,
  so account for every concurrently pending producer's already-owned batch.
  Do not infer a byte bound from the number of active requests. Count TLS,
  read/write buffer, task stacks, source snapshots and runtime allocations in a
  conservative live-memory envelope below the platform ceiling, with explicit
  headroom; separately account for socket/kernel/AFD resources.

Use two complementary accounting classes: monotonically consumed lifetime
work/bytes/calls, never refunded on errors or retries; and live resource
reservations that are acquired before allocation or enqueue, held while any
owner or pending worker retains the resource, and released exactly once after
actual settlement. A count of successful requests alone is not sufficient.
Sharing, cloning, ownership transfer, cache hits, cancellation, failed sends,
partial writes, panics and timeout paths must not double-refund or skip charges.
Reservations must survive dropped outer futures and quarantined work. Any
cross-thread accounting must be race-safe and avoid waiting while holding a
lock required by a completing worker. Account for pre-encoded/partially encoded
objects and error responses, not only bytes delivered to the transport. An
overwritten schema-cache entry or partially created nested object still retains
its live reservation until all owners release it, independently of lifetime
work counters, which are never refunded.

Define deterministic counters for schema nodes, planner/decoder/encoder steps,
depth and bytes before input-driven loops or recursion; wall-clock deadlines
remain additional checks, not the sole defense. Reject cycles or complexity the
profile cannot bound. Platform allocator exhaustion or process termination is
not a successful bounded rejection: use fallible reserve/allocation where
supported, require an explicit error path otherwise, and report residual OS or
allocator uncertainty. The 256 MiB job may terminate or refuse allocation and
does not establish a clean rejection or bound kernel memory.

## Required dependency ingress points

The following are the minimum known sites in the pinned dependency. The
implementation review must enumerate every reachable path and alternate feature
before treating this list as exhaustive.

1. `vox-core::handshake::recv_handshake` calls
   `vox_phon::from_self_describing::<HandshakeMessage>` on the first raw peer
   frame. Apply the budget before its embedded handshake schema length, schema
   bundle, compatibility plan and owned value are decoded. Independently apply
   it to the nested `Hello.message_payload_schema` at
   `validate_message_writer_schema`, on both connection directions.
2. `vox_phon::parse_schema_bytes` currently invokes
   `phon_schema::schema_from_bytes(..., DecodeLimits::DEFAULT)` per schema and
   discards its owned-byte count. Bound bundle/role counts and subtract a shared
   remaining budget before each decode, reservation and clone.
   `SchemaBundleLimits` applies to a different `PHONSCM1` format; it is not a
   substitute for protecting this active Vox schema format.
3. `vox_phon::build_decode_program` clones/merges schemas and calls
   `phon_engine::typed::lower_decode`. Charge registry, intermediate, clone and
   final program work and memory, including recursive writer-only skips, before
   constructing them. `BareConduitRx::ensure_program` and `recv` must use the
   same policy for the peer envelope and its decoded values.
4. Carry the policy to `vox::schema_deser::resolve_program`, generated method
   argument/response paths, `vox_types::schema::writer_auxiliary_schema_bundle_from_bytes`,
   `vox_types::channel::decode_channel_payload`, and any schema caches and
   alternate deserializers. Otherwise later method or channel bindings bypass
   handshake limits. `phon_schema::Reader::read_len` currently bounds nonzero
   wire elements by remaining bytes but allows a `1 << 24` zero-wire count;
   that fixed ceiling is not the proposed transaction budget.
5. `BareConduitTx::prepare_send` calls `vox_phon::to_vec` before Mover's link
   limit; `vox_phon::to_self_describing` separately constructs handshake schema,
   value and combined buffers. Bound pre-encoding and intermediate allocations,
   response/control queues and producer behavior before `BoundedLinkTx::send`.
6. Windows/Linux currently use the typed interpreter for the reviewed
   compatibility path. Shared optional budget APIs must either enforce the
   same profile in the macOS/aarch64 native-JIT and any other reachable backend,
   or explicitly reject the opted-in path before using an unbudgeted backend.
   Unrestricted existing upload callers must not silently change behavior.

The exact API shape, counter semantics, error variants, and implementation
boundaries need independent dependency design and spec review; no code in this
proposal asserts that Vox already exposes these hooks. At a limit breach,
malformed input, overflow, unsupported feature, failed reservation or missing
budget, reject/abort the current reverse transaction, stop new admission, and
retain transaction/source/transport protections until actual settlement or
quarantine through process exit. No success terminal, Linux publication or
receipt may follow from an incomplete/error stream. Externally visible errors
must avoid sensitive paths, credentials and peer input echo. Do not initiate
publication after resource failure or cancellation. An already-dispatched Linux
rename can finish despite cancellation and must be reported published or
uncertain under the accepted reconciliation protocol; do not infer that it
did not occur.

## Qualification and compatibility tests

All fixtures are synthetic and run without a real listener, credential or
payload unless a separate action is authorized. The dependency change needs
focused no-network tests for both directions and both normal and adversarial
paths, with instrumented counters and allocation/queue evidence where feasible:

* Valid pinned-peer handshake, nested message and every reverse method/channel
  schema, maximum 16 files, maximum-size chunks and boundary frame; no drift in
  the external message bytes or semantics. Confirm separate Linux and Windows
  reverse settings and full source post-check/terminal behavior.
* Exact limit and one-over tests for every policy field; absent/zero/overflow,
  oversized length prefix before allocation, many small schemas, role/count
  floods, deep/nested/cyclic or repeated schema graphs, expensive compatibility
  plans, writer-only skips, dynamic/opaque/proxy/pointer paths, zero-wire
  collections and counts whose multiplication overflows.
* Budget exhaustion before and during handshake, envelope/method/channel
  decode, encode, cache retention, partial stream and error response; assert no
  success terminal or publication. Verify counters on cancellation, panic,
  concurrent producer races, dropped futures, queued work, stalled consumers,
  saturation and eventual settlement or retained quarantine. Never rely on
  timeout alone to interrupt a non-yielding decoder or pending native I/O.
* Encoder and all queues: prefix-inclusive exact boundaries, worst-case
  intermediate buffers, control/error response pressure, excessive peer credit,
  bounded pending producers, no post-cancel effects without a fresh gate check,
  and strict pre-reservation failure. Verify successful live reservations are
  released once and cumulative work cannot be reset by replacing a schema.
  Under full queue/reservation exhaustion, verify stop and teardown can progress
  without acquiring a budget held indefinitely by a stalled worker. Test
  cancellation after a dispatched rename with published/uncertain reporting.
* Default/non-opt-in regression tests for existing cloud-to-desktop uploads,
  compatibility with already supported peers and unchanged wire golden
  vectors. Reject any default behavior change unless separately authorized.
  Exercise applicable interpreter/JIT or explicitly rejected backends.
* Tracey spec links/validation and independent review in the dependency repo;
  focused tests/lints on its existing authorized checkout; both-peer integration
  on already authorized platforms; whole-process/TLS/kernel accounting and
  candidate build-feature verification. Record exact revisions, commands and
  evidence. Linux publication/receipt, route, actual user trust and live
  credentials/listener approvals remain separate from these tests.

## Workflow gate and next step

Vox's `AGENTS.md` says: “All the code you write must be in service of the spec.
Use your tracey skill and the tracey MCP to ensure that the spec and code stay
in-sync.” The Tracey skill exists in the existing Tracey source checkout, but
the current executor does not expose its MCP; native Codex registration and
tool startup are outside the current authorization. The smallest compliant
route is to make the required MCP available in an already authorized supported
session and follow the skill and Vox spec workflow, preserving the existing
unrelated Vox edits. Alternatively, the user may explicitly authorize a scoped
exception to the repository instruction; this proposal does not infer one.
Do not edit dependency sources, modify its cache, register/configure tools,
change pins, create a new repository/worktree/workspace or publish anything as a
consequence of this proposal. The actual independently reviewed resource-budget
implementation, both-peer qualification and transfer remain pending.
