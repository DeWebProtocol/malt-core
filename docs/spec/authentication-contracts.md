# Typed authentication query contract

The sole current query profile is `malt.authentication/5`. The schemas in
`protocol/schemas/authentication-request.schema.json`,
`authentication-result.schema.json`, and `authentication-verification.schema.json`
are transport neutral. Core owns no HTTP routes.

## Request

| Field | Meaning |
| --- | --- |
| `profile` | Exactly `malt.authentication/5` |
| `root` | Caller-selected complete self-describing V0 Root CID |
| `steps` | At most 256 nonempty application labels, evaluated in order |
| `operation` | `resolve`, `binding`, or `range` |
| `label` | A nonempty label required only for `binding` |
| `start`, `end` | Decimal-string element indices; start required for `range`, end optional |

`resolve` permits no primitive input/range fields. `binding` permits only its
label. `range` permits start and optional end, with end no smaller than start.
Typed input grammar and layout restrictions are fixed by
[authentication inputs](authentication-inputs.md). Each reached Root supplies
its own derivation profile and exact VC profile. Empty traversal still validates the
initial Root and installed rules/profiles.

There is no string path parser, longest-prefix grouping, inferred backend, or
implicit terminal selector. Applications choose every step. A full flat path
can be one AA=2 label; a rooted path supplies separate selectors. The label `@payload` has no special Core meaning.

Applications currently assume a single valid resolution chain. The explicit
step verifier authenticates the selected chain, not that construction
assumption. Longest-match may guide an outer traversal search, but these
proofs do not assert longest-match selection or uniqueness and do not require
absence proofs for unselected longer labels.

## Result and verification

A result has the same profile, `resolved`, and ordered `traversal` evidence.
A successful `resolve` has neither `binding` nor `range`. `binding` contains
one `engine.Result`; `range` contains an `engine.RangeResult`. The caller's
selected operation determines the only permitted result shape.

Generation success is not authentication. Prepared proof generation does not
self-verify openings; responses and any retained computational state remain
untrusted until receiver verification succeeds. Corrupt materialization can
produce a response that is rejected there, even if generation returns no error.
Structural/I/O failures remain errors rather than authenticated absence.

`authentication.Verify(engine, request, result)` verifies the complete Root,
steps, ordered continuity, target, and final primitive evidence. It performs no
I/O. A server-authored request is not a trust anchor: the client must construct
or independently match the request to its intended Root and query.

If a traversal binding is missing, `absent_step` is its zero-based decimal
index. `resolved` is empty, there is no primitive result, and traversal contains
exactly the successful prefix followed by the missing-binding proof. The
verifier authenticates this termination, not the remaining suffix. Unsupported
inputs, cancellation, corrupt materialization, and recovery/I/O errors are not
absence.

Map absence ends at a proved empty slot or a routed terminal label with a
different full coordinate. Membership compares exact authenticated label bytes;
different labels at the same full coordinate return `ErrCoordinateCollision`
instead of membership or absence. Map leaves use Root layout 1.
List opens root count metadata for every query. An index outside
`[0,count)` needs only that opening. An unbound index within the extent
also needs the authenticated empty leaf or child slot on its route.
Both layouts use `malt.binding/1` node evidence. A binding's `present` and
target are checked against this evidence, never accepted as assertions.

A List range authenticates root count, optional payload CID, bounds, and
one presence or absence result for every position in the index interval. Applications
decode their own CID-bound metadata and verify content bytes when assembling
byte ranges. The optional payload consumes no element index.
Authentication alone does not prove availability, freshness, or byte integrity
of an arbitrary HTTP response.

## Resource limits

Both dense and sparse List pages cover at most 65,536 positions. With an
omitted end, the remaining interval must fit one page. The List count itself
can exceed this limit. See the [ProofList budget](prooflist.md).

For List queries, callers can also negotiate [hybrid range evidence](hybrid-range.md)
to share parent openings or reconstruct complete vectors locally.

JSON preflight checks array bounds before typed decoding. A 96 MiB logical
budget covers decoded binary fields and array storage. Charge 24 bytes per
array slot, 48 for a candidate node and 128 for a binding result or proof
node. Proof nodes are also capped at 131,073 per document. Bounds include
1,048,576 state entries or changes, 4,096 cells per vector and 256 traversal
results or steps. A complete candidate includes at least one node. Each
vector must match its Root profile width. Empty cells still consume array storage. The aggregate
budget limits one serialized materialization independently of the number
of vectors in the underlying List. Host candidate exports check this budget
and the separate 96 MiB wire limit.

Tree reads charge 24 bytes per vector slot and the full length of each
returned Cell against a 96 MiB logical budget per traversal. Repeated slots
count even when their backing storage is shared. Snapshots and edits charge each
logical visit to a shared page, including cache hits. List candidate imports also
check expanded target lengths against the declared state before copying.
Core checks framing before copying or preparing a vector, including when
detaching Cells from identity CID carriers. Storage adapters must bound their own reads
before constructing the vector. None of these limits change List coordinates.

The authentication byte host also budgets 256 MiB of logical input and work
per candidate, state, delta, batch or receipt operation. This includes twice
the combined input lengths for wire and decoder staging, plus estimates for
decoded state, conversion and detached copies. It can reject documents that
individually fit the JSON limits. These charges do not predict peak heap use.

A build or edit charges all generated vectors against a separate 96 MiB
write budget, including temporary vectors produced by a sequence of edits
in one workspace. Session builds, edits and imports reserve a handle while
working outside the session lock. Imports reserve retained bytes before
copying vectors. Builds and edits reserve binding and root storage, then
increase the reservation before commitments as the output shape becomes
known. Shared children count per logical occurrence. The final retained
charge excludes temporary nodes. Defaults are 64 handles and 64 MiB in total.
Clearing a session invalidates pending work. Discarding a base invalidates
pending edits of that handle. Reservations are released on exit.

List edits reserve permanent single-child pages as they are built. Only the
leftmost path can lose intermediate pages during a reduction in height.

The byte host checks batch structure and dependency order once per operation.
It compares dependency CIDs directly and verifies each candidate materialization
before returning a batch digest. Receipt checks only bind the acknowledgement
to the batch. Batch digests stream normalized JSON in field order, including
the original null and empty field distinctions. No validation result is cached
across calls.

## Encoding

Decoders reject duplicate keys, non-exact field names, unknown fields, trailing
JSON, missing required fields, null values where the schema disallows them,
noncanonical base64, retired tagged inputs, and retired query profiles. Required arrays must be
present as arrays even when empty; optional defaults and nullable fields follow
the published schemas. Documents are bounded at 96 MiB with nesting depth at
most 256. Unsigned 64-bit numbers use canonical decimal strings. Byte fields
use standard base64 strings rather than JSON numeric arrays. CID-valued primitive fields
use IPLD links; request/root summary fields use CID strings as their schemas
specify. Error text is diagnostic, not a conformance identifier.

See [commitment and proof encoding](commitment-proof-encoding.md) and the
[current conformance corpus](conformance-corpora.md).
