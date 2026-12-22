# Hybrid List range verification

Use `application/vnd.malt.hybrid-range.v1` for a separately negotiated
response to a `malt.authentication/5` range request. The selected Root,
traversal steps and half-open interval come from the client. This preserves
the [ProofList](prooflist.md) encoding and all existing Root and commitment
formats. Select the decoder explicitly. Never retry failed verification
with a different format.

## API and disclosure

The host calls `protocol.ProveHybridRange` with its authorized
`tree.RangePolicy`. The client calls `protocol.VerifyHybridRange` with its
own policy, the selected request and an io.Reader framed to one response.
Use an independently selected profile registry. See the
[Go example](../../examples/range/main.go).

- Zero policy permits only point openings with a shared parent path.
- Set `CanCommit` when the client can recompute commitments using the
  selected List profile. A verifier-only profile can check point proofs.
  A complete nonempty List query with this capability uses whole mode by
  default. For a subrange, the producer decides separately for each leaf.
- `MaxExtraPositions` defaults to zero and bounds the cumulative positions
  outside the interval, including holes. Full pages can disclose additional
  CIDs and occupancy on the wire. The host must enforce its own access
  policy and intersect it with client capabilities. Use zero whenever
  those additional positions are private. Only requested CIDs appear in
  the result. The wire contains no application payload bytes.
- Set `WholeList` explicitly on both sides to permit and require a complete
  List for a partial request. This still requires `CanCommit`, enough extra
  positions and a count within the page limit.
- For a subsequent nonempty query within one authenticated leaf, both sides
  may select `ReusePage`. The client must supply the local `PageAnchor`
  from a successful paged or anchored response. Match its `Start()` to the
  leaf. The verifier checks the resolved List Root and page offset, derives
  geometry from authenticated metadata, and uses the saved leaf commitment.
  The server needs no anchor. Anchors have no wire representation. Whole
  and anchored modes are mutually exclusive.

Check the error and then `AbsentStep` before using the answer. Missing slots
are undefined CIDs. The client receives ordered targets and local anchors
only after exact EOF. The caller controls read deadlines and cancellation
of blocking I/O. Verification checks cancellation between traversal steps
and individual openings. Verify application payloads separately against the CIDs.

## Leaf selection

Compare the bytes of all off-interval slots against the bytes saved by
omitting the requested witnesses. Each present slot costs the binary CID
length and each hole costs one byte. Parent openings, the leaf tag and
requested targets are common to both representations. Choose the full
vector on a tie if authorized. For a dense, full non-root leaf with
36-byte CIDs, the first full-vector choices are as follows.

| Profile | Positions per leaf | Witness bytes | Requested positions |
| --- | ---: | ---: | ---: |
| KZG | 4096 | 48 | 1756 |
| IPA | 256 | 544 | 16 |

These counts change with occupancy, CID size and the final leaf length.
A positive `CommitAt` lets the producer choose the vector earlier when
the number of requested positions in that leaf reaches the configured
threshold. It never lifts the disclosure limit. Only the two partial
boundary leaves can compete for extra positions. If each fits separately
but their combined cost exceeds the allowance, compare both before
generating proofs. Prefer the larger byte saving by default. With a
positive threshold, first maximize the number of avoided point openings
on leaves meeting the threshold, then compare byte savings. Prefer the
first leaf on an exact tie. Missing subtrees need no extra positions.

Measure generation plus
encoding and client verification on the intended hosts, and include
transport cost when choosing a latency policy. A client checks capabilities
and bounds independently of this producer optimization.

## Wire order

Use the minimal integers, blobs, CIDs, raw commitments and witnesses of
[ProofList](prooflist.md). Each target is either a single zero byte for
absence or a complete binary CID. Width, height, child intervals, padding
and leaf boundaries follow the [List layout](commitment-proof-encoding.md).

1. Write the four bytes `4d 48 52 01` and the ProofList resolve outcome
   and visited bindings. An absent traversal step ends the message.
2. Write one integer mode. Paged (0) carries the metadata cell as a blob
   and the slot-zero witness. Whole (1) carries only the metadata blob
   followed by every logical target in index order. Anchored (2) omits the
   metadata and starts directly at the selected leaf representation.
3. For paged mode visit intersecting child slots in ascending depth-first
   order. For each, write presence (0 or 1), a raw child commitment if
   present, and the parent slot witness. A missing subtree proves holes
   throughout the intersection. Descend only into present children. An
   empty interval requires no child or leaf records.
4. Each visited leaf starts with a representation integer. For openings
   (0), write a target and slot witness for each requested position.
   For a vector (1), write every logical target in the leaf, in order.
   Derive padding locally. Rebuild the vector and compare its commitment
   with the authenticated reference. A root leaf includes metadata.
5. Whole mode rebuilds vectors bottom-up, including root metadata. Omit
   all-empty non-tail descendants, enforce the last occupied position for
   nonempty Lists, and compare the reconstructed root commitment with
   the independently resolved List Root.

Reject unknown tags, invalid paths, malformed fields, policy violations,
truncation and trailing bytes. The 65,536-position query bound and the
ProofList wire and expanded budgets apply across traversal and range.
Charge each requested output slot 24 bytes, each opening or reconstructed
vector one proof node, each reconstructed vector slot 24 bytes, and
transferred metadata, target cells, opened child cells and expanded proofs
by length. Shared openings are charged once. These limits bound one
operation and leave the List index space unchanged.
