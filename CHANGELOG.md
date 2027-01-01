# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

- Require nonempty labels for bindings, updates and traversal steps. Empty
  ArcSets, zero-step traversal and nonempty binary labels remain valid.
  Rebuild any state that used a zero-length label and its dependent parents.

- Assign coordinate derivation IDs 1 (Direct) and 2 (SHA256). Root V remains
  0. Rebuild affected Roots and their parents from retained inputs.

### Changed

- Raise the minimum Go version for the Core module from 1.26.8 to 1.27.5
  to support `github.com/consensys/gnark-crypto` v0.23.0.

- Compute CPU KZG openings at every occupancy using a sparse quotient
  and fixed public unit-polynomial openings. This preserves exact proof bytes,
  checked primitive Prove and receiver verification.
  Generate and verify the additional writer-only table from the pinned setup;
  no query-time precomputation, new setup ceremony or profile change is needed.

- Name the two authentication layouts Map and List. Rename Go layout constants
  to `maltcid.Map` / `maltcid.List` and leaf tags to `MapLeafCell` /
  `ListLeafCell`; update Core callers, examples and current specifications.
  The old `Prefix` / `Positional` source names have no compatibility aliases.
- Authenticate empty List positions and unoccupied intervals as zero scalars.
  Insert or clear a binding without shifting its successors. The highest bound
  index determines the extent after a deletion or truncation. Existing dense
  Roots and proof encodings are preserved. Corpus `/5` adds leaf, subtree and
  range evidence for sparse Lists in both commitment profiles.
- Assign the current VC-tree layouts Map `L=1` and List `L=2`. Advance complete
  candidates to `malt.authentication/6`, batches and receipts to `/3`, and the
  authentication conformance corpus to `/4`.

- Split VC-tree Map construction/routing and updates into `map.go` /
  `map_update.go`; name List geometry and updates consistently.
- Preserve Root descriptor/multicommitment framing and internal `MN` references.
  Historical experimental data adds no fields or discriminators to the format.

### Removed

- Remove `auth/observation` and phase timers from Core. Gateway and Evaluation
  own timing wrappers around injected VC/node capabilities.

### Compatibility

- Preserve cell tags 1/3 and Root V=0. Layout IDs 4/3, their Roots, internal node
  references, CIDs, candidates and conformance bytes are superseded. Rebuild
  pre-beta state under Map/List IDs 1/2; changing a Root prefix is not migration.
  Published release pins and integration pins are unchanged by this Core change.

## [0.0.11-rc.2] - 2026-10-17

### Added

- Expose immutable retained-writer `Lookup`, `Nodes`, `Len` and `StateCharge`
  capabilities for local reads and conservative state accounting without
  exporting the complete state. These reads are not portable evidence.

### Changed

- Size KZG commitment and opening MSM tasks from the current `GOMAXPROCS`
  budget, capped at gnark's supported limit of 1024. This enables multicore
  work without using the host-CPU-based automatic task count.
- Upgrade `golang.org/x/sync` to v0.24.0 and `golang.org/x/sys` to v0.49.0.

### Compatibility

- Relative to v0.0.11-rc.1, existing SDK APIs, Root V=0, Prefix layout 4,
  Positional layout 3, proof encodings, schemas and conformance data are unchanged.
  Parallelism is a local execution choice, not part of cryptographic identity.

See [v0.0.11-rc.2 release notes](docs/releases/v0.0.11-rc.2.md).

## [0.0.11-rc.1] - 2026-10-10

### Changed

- Replace coordinate-only Prefix layout 1 with original-label layout 4. Leaves
  authenticate canonical label bytes and target CIDs; coordinates select slots.
  Reject distinct-label coordinate collisions in construction, proofs, updates,
  recovery and retained writers with `ErrCoordinateCollision`. Root V remains 0.

## [0.0.10] - 2026-10-10

### Changed

- Replace Positional layout 2 with layout 3: only the root reserves slot zero
  for count and an optional opaque payload CID; descendants use all 256/4096
  positions. Derive height and routing with power-of-two radix digits.
- Preserve application metadata through growth/truncation, support explicit
  payload replacement/clearing, and authenticate element-index ranges. Byte
  geometry belongs to CID-bound application documents.
- Advance candidates to authentication/4, queries to authentication/5,
  binding evidence to binding/1, delta/batch/receipt to /2, and conformance to /3.
  Old experimental Positional roots and wire profiles are rejected.

## [0.0.10-rc.4] - 2026-10-07

### Changed

- Align the security policy with the current application-neutral Core boundary,
  fail-closed verification, exact commitment profiles and external persistence.
- Enforce evaluator ownership of comparison-only authentication baselines with
  an architecture guard against restoring `auth/experimental/hashtrie`.

### Removed

- Move the comparison-only `auth/experimental/hashtrie` algorithm, independent
  experimental formats, tests and documentation to `malt-evaluation` under
  `internal/baselines/hashtrie`. Its consumers must use the evaluator-owned
  baseline; Core does not retain a forwarding package. Native authentication
  APIs, Root V=0, ProofLists, schemas and conformance remain unchanged.

### Compatibility

- Relative to `v0.0.10-rc.3`, native Go APIs, authentication algorithms, Root
  encoding, proof/schema profiles and portable conformance data are unchanged.
  The experimental hash trie appeared only on intervening development commits;
  consumers of that package must use the evaluator-owned implementation.
- Root V remains 0. This source prerelease does not declare production readiness.

See [v0.0.10-rc.4 release notes](docs/releases/v0.0.10-rc.4.md).

## [0.0.10-rc.3] - 2026-09-25

### Added

- Add `sdk/object` with a common Object interface, raw-byte Immutable leaves,
  Prefix Maps, Positional Lists, and tagged custom structs. Recursive Commit
  processes children first and supports either installed IPA or KZG profiles.
- Retain exact committed graph snapshots and collect ArcSet changes, new local
  content blocks, and external CID dependencies with `Delta(ctx)`. Shared
  content is deduplicated and ArcSets are ordered children before parents.
- Reuse retained writers for unchanged configurations and confirm all managed
  snapshots only after the enclosing Commit succeeds. Failed or canceled
  commits preserve the prior snapshots for retry; dirty tracking is deferred.
- Expose `authentication.Writer.State(ctx)` to copy labels, targets and
  configuration without exporting authentication vectors.

### Changed

- Teach Commit, Prove, Update and Verify with Object-based code in the README
  and a complete basic example. Add a composed Map/List example and move the
  serialized query walkthrough from `examples/binding` to `examples/query`.

### Compatibility

- This is an additive Go SDK release relative to `v0.0.10-rc.2`. Existing
  authentication APIs, Root encoding, proof/schema profiles and the portable
  conformance corpus are unchanged. Root V remains 0.
- Object deltas are local write candidates, not portable transition proofs,
  storage transactions or content-deletion instructions. Lists currently have
  no independent payload. Downstreams can retain rc.2 until adopting new APIs.

See [v0.0.10-rc.3 release notes](docs/releases/v0.0.10-rc.3.md).

## [0.0.10-rc.2] - 2026-09-24

### Fixed

- Recognize current Positional/Direct codecs in `CodecName` and use coordinate
  derivation terminology in diagnostic names.

### Changed

- Distinguish authentication layout from application ArcSet organization and
  document the single-path assumption without adding longest-match or
  uniqueness proof requirements.
- Move `wire/maltcid` to the top-level `maltcid` package. Consumers must update
  imports; the former path has no forwarding package.
- Move portable vector generation to `conformance/internal/generate` and its
  command to `conformance/cmd/generate`.

### Compatibility

- This is a source package-path break relative to `v0.0.10-rc.1`; replace
  imports of `github.com/dewebprotocol/malt-core/wire/maltcid` with
  `github.com/dewebprotocol/malt-core/maltcid`.
- Root encoding, proof/schema profiles, and the portable conformance corpus
  are unchanged from `v0.0.10-rc.1`. Root V remains 0.

## [0.0.10-rc.1] - 2026-09-23

- Move label derivation outside authentication into `derivation`, and move
  label-aware composition from `auth/engine` to `engine`.
- Replace typed input unions with opaque labels; expose `coordinate.Coordinate`
  and canonical 32-byte key / eight-byte big-endian index encoding helpers.
- Add immutable Direct (3) and SHA256 (4) profiles; remove mutable derivation
  registration and Core-owned UnixFS/system-payload interpretation.
- Publish candidate `/2`, query `/3`, delta/batch/receipt `/1`, and conformance
  `/2` contracts. Root V remains 0; retired inputs and profiles are rejected.
- Retain original label–target bindings for reconstruction; authentication
  consumes coordinates and verifies against the caller-selected complete Root.

## [0.0.9] - 2026-09-23

### Changed

- Require Go 1.26.0 or later, up from Go 1.25.7 in `v0.0.8`.

- Make typed authentication the sole current API: coordinate-only
  Prefix/Positional trees, explicit input interpretation and traversal,
  immutable writers, and bounded native/WASM host sessions.
- Use `malt.authentication/1` queries with authenticated early traversal
  absence; keep the distinct `malt.authentication/0` complete candidate profile.
- Add ordered `malt.authentication-batch/0` submission and exact
  `malt.authentication-receipt/0` binding without claiming portable transitions,
  publication, or trusted roots.
- Replace CID-valued commitment and combined/index backend APIs with
  `commitment.Value` and independent `Committer`/`Prover`/`Verifier` capabilities.
  Proof generation and opening preparation require an existing commitment.
- Separate lookup/update/snapshot capabilities and opt-in built-in verification
  profiles. Core remains independent of persistent storage and service policy.
- Reuse request-local verified node/opening work for queries and complete
  snapshots, and batch positional append work by affected subtree.
- Move WASM entrypoints, builds, browser conformance runners, and release assets
  to `malt-ts`, which binds an exact published Core release.

### Fixed

- Give exported candidates owned input buffers; preserve candidate lineage for
  no-op updates and reject invalid shared-node metadata at every occurrence.
- Close ArcSet iterators on success and error, and reject required-field,
  nullability, and byte/array-shape violations in authentication JSON.

### Removed

- Semantic Map/List adapters and Root constructors, string resolution, legacy
  ProofList/Resolve/Read and verification APIs, execution/mutation, old Writer
  and Verifier SDKs, the module-root facade, and aggregate Store compatibility.
- Retired schemas, conformance loaders, browser exports, unused pre-beta
  helpers, and the reference store's unused reachability GC/reverse index.
- Historical V2/V3 Root decoding and implicit format migration.

### Compatibility

- This is a pre-beta source and wire break relative to `v0.0.8`. Current Roots
  remain self-describing `V=0`; old Roots and callers require explicit migration.
- Relative to `v0.0.9-rc.7`, the candidate fixes preserve current profile/schema
  identifiers and valid wire encodings. Complete exports no longer alias input
  state, and batch append/snapshot work avoids redundant cryptographic work.
- A non-prerelease package tag does not declare production readiness or change
  the Root version policy. Historical releases remain immutable.

See [v0.0.9 release notes](docs/releases/v0.0.9.md) and
[migration details](docs/changes/typed-authentication-only.md).

## [0.0.7] - 2026-08-17

This release moves the application-neutral MALT SDK from
`DeWebProtocol/malt` to `DeWebProtocol/malt-core` and publishes it under the
new Go module path `github.com/dewebprotocol/malt-core`.

### Added

- Freeze the language-neutral Map-proof v1 corpus for KZG and IPA membership,
  non-membership, and adversarial rejection behavior.
- Freeze the language-neutral client-root v1 corpus for exact candidate,
  materialization, next-view, and receipt outputs plus fail-closed inputs.
- Make the native Go and browser/WASM gates consume the same checked-in corpus
  bytes.

### Changed

- Rename the Core repository to `DeWebProtocol/malt-core`.
- Change every current Go import from `github.com/dewebprotocol/malt` to
  `github.com/dewebprotocol/malt-core`.
- Rebind release scripts, CI badges, documentation, and WASM provenance to the
  new repository and module namespace.

### Compatibility

- The Go module namespace change is an intentional pre-v1 source break;
  dependants must update their imports and pin `malt-core@v0.0.7`.
- Relative to `v0.0.7-rc.5`, this release does not alter roots, CIDs,
  commitment parameters, commitments, proofs, transcripts, ProofLists,
  mutations, receipts, existing protocol schemas, existing Resolve/Read
  corpus vectors, or wire encodings. It adds only new conformance corpus
  envelopes, schemas, and vectors.
- The `v0.0.7` line remains wire-incompatible with the flat root codecs
  emitted by `v0.0.6`, as documented in the release notes.
- All previous Core tags, releases, commits, and assets remain immutable in
  `DeWebProtocol/malt-core`; none were deleted, retracted, moved, or retagged.

## [0.0.7-rc.5] - 2026-08-16

This release-candidate delta lets trusted clients persist and authenticate
verified Writer session state without changing protocol or wire semantics.

### Added

- Add deterministic export and strict restore validation for the in-memory
  ArcSet materializer.
- Add authenticated Writer session checkpoints that bind the normalized update
  view, working roots, and caller-supplied materialization digest with a
  caller-owned 32-byte key.
- Restore a valid checkpoint without recomputing every complete vector, while
  requiring cache misses, corrupt state, and unavailable keys to fall back to
  normal session loading.

### Compatibility

- Checkpoints are a local SDK execution cache, not portable transition,
  publication, freshness, or trust proofs.
- The client owns checkpoint persistence, key protection, and verification that
  restored materializer bytes match the digest authenticated by the checkpoint.
- These changes do not alter MALT roots, CIDs, commitment parameters,
  commitments, proofs, transcripts, ProofLists, receipts, schemas, or wire
  encodings.

## [0.0.7-rc.4] - 2026-08-13

This release-candidate delta reduces Writer latency for transactions that
change multiple Map arcs, without changing roots or wire semantics.

### Changed

- Apply all canonical Map changes in one semantic `BatchUpdate` instead of
  committing the top-level Map after every changed arc.
- Open and validate the existing root once, update affected subtrees in
  batch-local state, and compute and persist one final top-level commitment.
- Preserve ordered updates within the same root slot and exact final-root
  parity with sequential updates.

### Compatibility

- These changes do not alter MALT roots, CIDs, commitment parameters,
  commitments, proofs, transcripts, ProofLists, receipts, schemas, or wire
  encodings.
- The final root is byte-for-byte identical to applying the same canonical
  changes sequentially.

## [0.0.7-rc.3] - 2026-08-13

This release-candidate delta removes the remaining KZG setup bottleneck and
optimizes internal KZG commitment, opening, and verification execution without
changing externally observable commitment or wire semantics.

### Added

- Add a verification-only KZG constructor that loads only the canonical G1
  generator and the two G2 opening-key points.
- Add reproducibly generated, committed verifier and Writer setup assets
  derived from the exact `go-kzg-4844 v1.1.0` trusted setup.
- Add a generation test that revalidates all 4096 retained G1 points and both
  retained G2 points, then byte-compares the derived assets with the committed
  copies.

### Changed

- Replace runtime JSON parsing and decompression of all 4096 KZG Lagrange G1
  points with build-time validated canonical coordinates for Writer startup.
- Replace the internal KZG commitment, opening, and verification execution path
  with equivalent gnark public operations over the validated setup assets.
- Use the verification-only KZG scheme in the default portable and SDK
  verifier registries.

### Compatibility

- These changes do not alter MALT roots, CIDs, KZG parameters, commitments,
  proofs, transcripts, ProofLists, receipts, schemas, or wire encodings.
- KZG commitments and openings remain byte-for-byte interoperable with the
  pinned `go-kzg-4844 v1.1.0` implementation.

## [0.0.7-rc.2] - 2026-08-10

This release-candidate delta completes the browser Verifier/Writer separation
introduced in v0.0.7-rc.1.

### Added

- Add explicit IPA `direct`, `compact`, and `fast` committer profiles while
  preserving one parameter set, typed roots, commitments, and proof encoding.
- Add verifier-only IPA initialization without committer fixed-base tables.
- Export the canonical IPA parameter-set identifier and digest for release
  provenance.
- Add `malt.web-writer.provenance/v3` for split Writer artifacts and the Core
  invariants of one runtime per controller and exact backend/profile targeting.
- Add reproducible, content-addressed Verifier and Writer WASM release bundles
  whose filenames bind the full asset-set and archive digests and whose served
  paths include the full asset-set manifest digest.

### Changed

- Split the browser writer into one KZG module and three IPA profile modules.
- Replace the multi-backend writer controller with one immutable
  backend/profile Worker controller and make initialization cancellation and
  idle fatal failures observable.
- Pin the audited `go-ipa` source snapshot inside MALT so verifier and committer
  profiles are built from one reviewable implementation.
- Canonicalize and validate gzip/ustar release archives, provenance, checksums,
  member metadata, padding, and end blocks before publication.

### Compatibility

- These changes do not alter MALT roots, CIDs, transcripts, parameter sets,
  ProofLists, receipts, or proof encodings.
- Browser integrations built against v0.0.7-rc.1 must adopt the split writer
  filenames and `createMaltWriterWorker` controller API.
- Writer asset consumers must validate `malt.web-writer.provenance/v3`; device
  selection and profile retry order remain host policy.
- Unversioned WASM URLs are not immutable release identities. Consumers should
  load one complete digest-addressed asset set and reload when the application
  entrypoint selects a new digest.

## [0.0.7-rc.1] - 2026-07-31

This experimental release candidate centers on three protocol changes:
structured typed-root codecs, backend-sized semantic geometry, and verifiable
Map non-membership.

### Highlights

#### Structured typed roots: `0x30VSBB`

- Define typed MALT root codecs in the private-use `0x30VSBB` layout, where
  `V` is the wire-format version, `S` is the semantic kind, and `BB` is the
  commitment-backend suite.
- New constructors emit `MALTVersionID=3` roots:
  - Map/KZG: `0x303101`
  - List/KZG: `0x303201`
  - Map/IPA: `0x303102`
  - List/IPA: `0x303202`
- Fail closed on unknown versions, semantics, backend suites, combinations,
  identity-hash sizes, and mixed-profile children.
- Retain structured version-2 roots for read, proof, and exact complete-view
  replay compatibility. Default constructors do not emit them.

#### 4096-slot KZG semantic geometry

- Use all 4096 KZG commitment positions in semantic Map and List nodes.
- Consume SHA-256 Map keys as 12-bit radix digits under KZG.
- Reserve List position zero for authenticated metadata and use the remaining
  4095 KZG positions for content.
- Keep IPA at 256 positions, with 8-bit Map radix digits and 255 List content
  positions.
- Share backend-sized geometry between semantic producers, materialization,
  and portable verifiers.

#### Verifiable Map non-membership

- Add root-bound Map membership and non-membership proofs for KZG and IPA.
- Authenticate an absent keyed relation through a proved empty radix slot, a
  conflicting terminal leaf, or a complete fixed-domain collision bucket.
- Add fixed-domain collision buckets under `MALTVersionID=3`, including
  authenticated empty tail positions, so collision-bucket non-membership can
  be verified.
- Add `MapProofRequest`, `MapProofResult`, `MapProver`,
  `VerifyMapProof`, the transport-neutral `malt.map-proof/v0alpha1` profile
  and schemas, and the terminal ProofList step kind `map_absence`.
- Expose the same Map-proof verification boundary through the Go SDK and
  browser/WASM verifier.

### Added

- Add deterministic Resolve/Read conformance corpora; v2 is the current corpus
  for version-3 roots, while v1 is retained as the frozen
  structured-version-2 corpus.
- Add complete-view client-root contracts, `sdk/writer`, exact candidate-root
  bundles, root-bound Map materialization witnesses, and receipt-gated writer
  sessions.
- Add a unified browser writer WASM with isolated KZG and IPA workers.
- Add request-scoped read and writer phase observations for diagnostics.

### Changed

- Align the default Make target and CI build gate with the SDK-only package
  tree.
- Narrow materializer and graph-writer dependencies to the capabilities each
  algorithm consumes.
- Require stable freshness identities where Go value identity cannot safely
  identify a materializer.
- Rebuild a verified structured-version-2 complete view as version 3 before
  applying client-side changes.
- Require exact materialization receipts before a stateful writer session
  advances its retained working view.

### Fixed

- Reject missing authenticated List leaves instead of treating incomplete
  materialization as semantic absence.
- Preserve underlying materializer failures instead of collapsing them into
  not-found results.
- Reject noncanonical Map-proof targets and materialization coordinates.
- Preserve collision-bucket and working-root state across writer preparation,
  receipt recovery, and reachability reclamation.
- Reject target relabeling, invalid UTF-8, stale intents, mismatched receipts,
  and mixed backend/version materialization.

### Removed

- Remove `radix.ProveTimings` and `(*radix.Map).ProveWithTimings`.
- Remove the obsolete process-global `logger` package.
- Remove the former HTTP-oriented `graph/querypath` helper and stale daemon
  configuration example.
- Remove unused `zap` and `multierr` dependencies.

### Compatibility

This is an intentional pre-v1 source- and wire-breaking release candidate.

- v0.0.6 flat root codecs `0x300001` through `0x300004` are not accepted by
  the structured typed-root decoder. No migration layer is provided; recreate
  experimental roots and materialized proof-serving state with this release.
- Structured version-2 roots were introduced on `main` after v0.0.6. They
  remain readable and verifiable, but new constructors emit version 3.
  Collision-bucket non-membership requires the version-3 fixed-domain bucket
  profile.
- Removed Go APIs do not have forwarding compatibility shims.
- Client-root `/v1` suffixes version experimental serialized profiles; they do
  not declare the project or Go APIs stable at v1.
- Client-root bundles and materialization receipts are not portable
  state-transition, publication, freshness, or trust proofs.

## [0.0.6] - 2026-07-14

### Changed

- Recast this module as an SDK-only core: canonical contracts, commitment and
  semantic algorithms, ProofList verification, portable mutation values, and
  untrusted execution composition remain in-tree.
- Move map/list reference implementations to `auth/semantic` and compose graph
  execution under `graph/runtime` over a caller-injected ArcSet materializer.
- Define `auth/arcset/materializer.Store` as an implementation-neutral
  capability; persistent ArcTable/KV implementations now belong to gateways.

### Removed

- CLI/client daemon, HTTP server, CAS/KV backends, concrete ArcTable modes,
  UnixFS, reference executor, and evaluation application packages.
- Core documentation for product HTTP routes and evaluator commands.

These are intentional pre-v1 source breaks. Use `DeWebProtocol/malt-client`
for the trusted CLI/daemon and UnixFS application, and
`DeWebProtocol/gateway` for ArcTable/KV/CAS-backed execution.

## [0.0.5] - 2026-07-13

### Added

- Operation-specific `malt.resolve/v0alpha1` and `malt.read/v0alpha1`
  request, result, verification, JSON Schema, and reference HTTP contracts.
- Portable `mutation` value contracts and a separate untrusted
  `execution.Executor` facade implementing resolve, primitive read, and apply.
- Client-local `sdk/verifier` plus a reproducible browser/WASM verifier build.
- Explicit UnixFS `model/unixfs`, `sdk/unixfs`, and `runtime/unixfs` boundaries.

### Changed

- The module-root `malt` package no longer imports graph writer/execution code;
  it owns query/result/mutation projections and verification bindings only.
- Commitment verification-only interfaces are separated from prover/updater
  capabilities for light-client and WASM consumers.
- The old local daemon bootstrap is identified as a reference executor, and
  remote verify routes are diagnostic/conformance surfaces only.
- `malt verify` performs portable verification locally, binds an explicit
  trusted root and caller-selected canonical query, and exits non-zero on
  rejection.
- The local Go/WASM verifier request binds caller-selected root, operation,
  query, and optional expected target inside the verifier boundary.

### Fixed

- `malt.artifact/v0alpha2` decoders preserve compatibility with v0.0.4
  zero-segment identity queries that omitted `segments`, while canonical output
  emits `segments: []`.
- `malt verify --query ""` accepts a valid zero-step root-identity artifact and
  still binds its root and implied target locally.
- Reference diagnostic verification reuses one lazily initialized portable
  verifier per server and rejects oversized request bodies before initializing
  the KZG/IPA registry.
- UnixFS compatibility helpers return a diagnostic error for a nil CAS reader
  instead of panicking.
- Reference-executor CORS exposes `X-Malt-Verification-Role` so browser clients
  can distinguish diagnostic verification responses.

## [0.0.4] - 2026-07-12

### Added

- Canonical immutable `SegmentPath` values and slash textual projection for
  application-neutral multi-arc resolution.
- Unversioned `artifact` package with the explicit
  `malt.artifact/v0alpha2` resolve/prove/verify contract.
- Embedded JSON Schemas, root-identity conformance fixtures, and stable
  `/v1/artifacts/{resolve,prove,verify}` reference endpoints.
- MIP-1012 and reference specifications for segment-path composition and
  existential resolution.

### Changed

- New integrations carry canonical segment arrays instead of pre-discovering
  how the current graph groups a long path into arcs.
- Reference resolution may prefer the longest prefix, while verification proves
  only the complete returned derivation and makes no longest/unique claim.
- MIP-1004 is finalized with profiled artifacts and machine-readable schemas.

## [0.0.3] - 2026-07-12

### Added

- Module-root `malt` facade with typed `Query`, `ReadRequest`, `ReadResult`,
  `Engine.Read`, `Engine.Apply`, and `Engine.VerifyRead` contracts.
- Portable `auth/verifier` support for runtime-generated KZG and IPA map,
  list-index, and measured-range ProofList evidence without runtime, ArcTable,
  CAS, layout, server, daemon, or network dependencies.
- Separate UnixFS Reader and Writer facades with explicit CAS capabilities.
- MIP-1011 and the experimental `v0alpha1` typed read/result and ProofList
  binding profile.
- Resumable full write-trace replay and expanded read/evaluation workloads.

### Changed

- Generic maps may omit or delete the reserved `@payload` coordinate; UnixFS
  continues to require it as a layout invariant.
- `graph/verifier` is now a thin reference-runtime adapter over the portable
  authentication kernel.
- Graph resolver/writer code consumes narrow ArcTable interfaces, and
  `runtimegraph.NewGraph` no longer accepts an unused CAS argument.
- Upgraded Badger from 4.9.2 to 4.9.4, `go-ipld-format` from 0.6.3
  to 0.6.4, and `golang.org/x/sync` from 0.21.0 to 0.22.0.

### Fixed

- Portable verification now preserves all generic canonical map coordinates
  and maps semantic absence to the public `ErrQueryNotFound` facade error.
- Typed MALT roots reject backend-invalid commitment lengths instead of
  truncating extra digest bytes during verification.
- KZG verification rejects out-of-range proof indices and non-canonical proof
  lengths instead of allowing malformed input to panic or reuse a commitment.

[Unreleased]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.10-rc.4...HEAD
[0.0.10-rc.4]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.10-rc.3...v0.0.10-rc.4
[0.0.10-rc.3]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.10-rc.2...v0.0.10-rc.3
[0.0.10-rc.2]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.10-rc.1...v0.0.10-rc.2
[0.0.10-rc.1]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.9...v0.0.10-rc.1
[0.0.9]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.8...v0.0.9
[0.0.7]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.7-rc.5...v0.0.7
[0.0.7-rc.5]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.7-rc.4...v0.0.7-rc.5
[0.0.7-rc.4]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.7-rc.3...v0.0.7-rc.4
[0.0.7-rc.3]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.7-rc.2...v0.0.7-rc.3
[0.0.7-rc.2]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.7-rc.1...v0.0.7-rc.2
[0.0.7-rc.1]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.6...v0.0.7-rc.1
[0.0.6]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/DeWebProtocol/malt-core/compare/v0.0.2...v0.0.3
