# AGENTS.md

## Scope

This repository is the application-neutral MALT SDK and the technical source
of truth for current protocol, proof, wire-format, CID, compatibility, MIP, and
core conformance behavior. Follow the local workspace guide when present.

## Core Boundary

- Keep application labels, coordinates, Map/List authentication layouts,
  commitments, explicit traversal, authentication query/candidate/batch/receipt
  contracts, portable verification, and transport-neutral schemas here.
- Core algorithms may consume narrow capabilities under
  `auth/arcset/materializer`, but must not define durable ArcTable, KV, CAS,
  cache, HTTP, daemon, filesystem, UnixFS, Merkle DAG application, tenant,
  publication, or trusted-root policy.
- Treat every resolver, materializer, cache, and gateway as untrusted execution
  state. Verification is relative to a caller-selected root and query.
- Authentication materialization receipts bind operational
  outcomes; they are not portable transition, publication, freshness, or trust
  proofs and must not be documented as authenticated updates.

## Pre-beta Refactoring

- MALT has no historical source-compatibility requirement before beta. Migrate
  active callers to the current typed authentication contracts and remove
  superseded APIs, adapters, fallback branches, schemas, fixtures and tests.
- Do not preserve obsolete entry points through forwarding packages, aliases,
  optional-interface detection, or old-version decoding. Historical contracts
  remain available in Git history with their original identifiers.
- Preserve current capabilities when migrating callers, including exact
  candidate materialization and receipt binding. Release pins and deployment
  are separate from source migration; do not silently upgrade either.

## Root Version Policy

Follow [docs/policy/root-versioning.md](docs/policy/root-versioning.md): the
Root format must use `V=0` throughout pre-production; only an explicit
maintainer production-ready/go-live declaration permits `V=1`. Do not
automatically increment this field for experimental format changes or source
releases. Current constructors and readers accept only self-describing `V=0`
Roots. Historical `V=2/3` formats and fixtures retain their original meanings
in Git history; do not relabel them or change CIDv1's container version.

## Package Ownership

- `derivation` maps opaque label bytes to coordinates; `auth/coordinate` defines
  `Coordinate` and its canonical key/index encodings. Authentication packages
  must not import derivation or application label/payload/UnixFS policy.
- `auth/tree` owns original-label authentication, coordinate routing, immutable
  nodes and updates. It consumes a pure injected coordinate derivation capability;
  Map leaves bind exact label bytes and targets and reject coordinate collisions.
- `engine` binds derivation profiles, layouts and exact VC profiles to full Roots.
- `auth/commitment` owns independent Committer, Prover, and Verifier capabilities;
  proof generation uses an explicit existing commitment. Timing and observation
  belong to consuming Gateway/Evaluation adapters, not Core algorithms.
- `traversal` composes explicit typed steps across Roots.
- `sdk/authentication` owns local queries, immutable writers, bounded sessions
  and exact candidate batches; its `host` shares native/WASM serialization.
- `sdk/authentication/builtin` optionally installs built-in verification
  profiles. Backend-specific writers inject their own implementation.
- `maltcid` owns Root descriptors, exact VC profile identities and CID/node
  encoding without importing authentication, derivation or SDK packages.
- `protocol` owns current strict JSON schemas, runtime decoding and contract
  validation.
  Incompatible serialized changes require distinct profile identifiers.
- `conformance/internal/generate` owns deterministic portable vector generation;
  `conformance/cmd/generate` is its regeneration command.
- Module-root `malt` is package documentation, not a forwarding facade.
- Keep the Go SDK and target-independent conformance corpus here.
  `DeWebProtocol/malt-core-rust` owns its Rust SDK and host bindings.
  `DeWebProtocol/malt-ts` owns browser builds, Workers, conformance runners
  and distribution archives.
- Retired semantic Map/List, resolver, execution/mutation, artifact, old SDK,
  and aggregate Store packages/interfaces must not be restored as adapters.

## Cross-Repository Routing

- `DeWebProtocol/malt` owns shared node services, ArcTable, KV, CAS, local
  trust policy, CLI/daemon lifecycle, UnixFS, payload binding, transport
  and Merkle DAG import. Its Go module is `github.com/dewebprotocol/malt-client`.
- `DeWebProtocol/gateway` owns managed service policy, provider adapters,
  deployment and product E2E. Its Go and Rust services select dependencies
  independently.
- Keep executable benchmarks, comparison-only implementations and formats,
  plans and result schemas in `DeWebProtocol/malt-evaluation`.
- Keep public tutorials, the website and Studio in `DeWebProtocol/malt-web`.
  Route research context to the documents repository and manuscripts and
  publication assets to the paper repository.

## Validation And Delivery

- For Go changes, run `gofmt`, `git diff --check`,
  `GOWORK=off go test ./...`, `GOWORK=off go vet ./...`, and
  `GOWORK=off go build -buildvcs=false ./...` when practical. Apply the shared
  host's resource limits to full-module checks. Documentation-only changes
  require relevant content checks and `git diff --check`, not a full Go suite.
- Check `go env GOWORK` and `go list -m -f '{{.Path}} {{.Dir}}'` when testing
  local sources. An ancestor workspace may select another worktree.
- Only for explicit cross-repository checks, run the selected evaluator's
  `scripts/verify-current-boundaries.sh` with `MALT_INTEGRATION_REQUIRED=1`
  and absolute `MALT_CORE_REPO`, `MALT_RUNTIME_REPO` and `GATEWAY_REPO` paths
  for this checkout, the runtime and the Go Gateway. Record each HEAD and
  dirty state. Validate standalone builds and releases independently.
- Keep architecture/import-boundary tests passing whenever packages move.
- Use a topic branch/worktree, commit verified changes, push the branch, and
  open a draft pull request to `main`; do not edit `main` directly unless the
  maintainer explicitly requests it.
- Keep consumer dependency and release updates in the respective repositories.
