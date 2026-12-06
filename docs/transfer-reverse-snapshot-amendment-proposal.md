# Proposed reverse snapshot clarification — NOT ACCEPTED

This proposal clarifies the source-immutability and retained-handle language in
`transfer-reverse-design-proposal.md`. It is not a change to that reviewed file,
an approval of its implementation, a trust decision, or authorization to run a
listener or transfer. Independent review and acceptance are required before this
clarification is relied upon. All other design gates remain in force.

## Serving source and capture

Under the independently qualified snapshot alternative only, the serving
source is a new, privately created and retained snapshot, not the original
working-tree file. The local approval still binds each opaque ID to the selected
original object and a separately supplied approved size and SHA-256. Resolve
the selected object using the approved root and no-follow handle-relative
ancestry checks, reject unsafe type, links, streams and access, and retain and
recheck the original handle and relevant named ancestry throughout capture.
The captured snapshot must be a complete regular file of the approved size and
digest, independently re-read and verified, with the required identity, stream,
access-control and isolation checks. Before capture returns, finish and resolve
all original-read I/O and recheck the original and relevant ancestry; preserve
uncertainty as failure. An original change detected during capture fails it.

After successful capture and completion of those checks, release of the
original and its retained source ancestry is permitted if no other operation
needs them. Later changes to the original do not affect the bytes served from
the qualified snapshot and need not fail the transfer. All subsequent source
identity, immutability, byte-hash and post-stream checks apply to the *same
retained snapshot handle* and its qualified ancestry, not a reopened original
path. Expiry, cancellation, pending-I/O ownership and the accepted resource
limits remain applicable throughout.

The approved digest authenticates the snapshot bytes to that protected digest,
assuming the relevant SHA-256 security properties. It does not prove that a
source changing during capture represented one point in time, establish source
provenance, authorize the selected ID-to-source mapping, or protect source or
snapshot confidentiality. If a point-in-time provenance guarantee is required,
obtain a separately qualified source snapshot or another independently reviewed
mechanism; a digest match alone is insufficient. Any same-user process that can
alter the approval or the transfer process is outside the protection supplied
by that digest unless separately isolated or trusted not to interfere.

## Residual protection boundary

The proposed narrowly scoped non-interference alternative would concern only
the following for their stated lifetimes. It would include accidental as well as
malicious interference, and must be explicitly accepted if isolation cannot be
proved. This paragraph does not itself grant that acceptance.

* From provisioning through completion of serving or quarantine: the approved
  manifest, source-ID binding, endpoint configuration and pins, private keys,
  snapshot files and their retained handles and ancestry, and the desktop
  transfer process, memory, workers and IPC. Preserve source authorization and
  confidentiality during capture. The original need not remain frozen after
  successful capture under the clarification above.
* From cloud provisioning until the published outcome, journal and receipt are
  safely recorded or an uncertain operation is reconciled: the approved
  destination and its ancestry, private staging files and retained handles,
  stable ownership lock, journal and independently protected head, configuration
  and keys, and the cloud receiver process, memory, workers and IPC. A published
  directory can be changed after those handles are released; this design does not
  promise continuing immutability.

Ordinary unrelated applications need not be stopped. A read or open that
conflicts with required Windows sharing or Linux ownership can cause a safe
failure; this is not evidence that every application is compatible. Owner-only
permissions and advisory locks alone do not exclude another process with the
same account/UID. Protected identity/hash checks can detect some file, entry or
content changes at the times checked, but cannot prevent an attacker with
process/configuration access from disclosing secrets, spoofing checks or
modifying data between checks. Trusted kernel and administrator behavior remain
outside the hostile-local-user model; the same-account/UID process is not
automatically trusted.

An alternative to accepting non-interference is an independently qualified
separate security principal or isolated VM/process domain on each relevant
endpoint. It must protect process and handle access, identity transitions,
credentials and approval provisioning, IPC, all retained ancestry and mounts,
the stage, lock, journal/head and publication namespace. Tests must cover
effective tokens/capabilities, pre-existing handles or mappings, privileged
service processes, namespace and mount substitution, and communication across
the isolation boundary. Merely changing the file's mode, running in a container
with the same underlying UID and shared mounts, or applying a content-only
immutability primitive does not qualify the whole transaction.
