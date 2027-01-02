---
mip: 1015
title: Bounded inline raw Map terminals
description: A portable self-contained raw target for ordinary Map bindings.
author: MALT maintainers
status: Draft
type: Standards Track
category: Interface
created: 2027-01-01
requires: 1014
replaces: none
---

## Abstract

An application can bind up to 64 opaque bytes in an ordinary Map leaf. The
existing CIDv1 raw identity representation carries the entire value. A reader
can recover these bytes from a verified binding without fetching a block.

## Motivation

A small record should be recoverable with its authenticated label. A separate
availability dependency and storage object add overhead for this case.

## Specification

For an eligible Map terminal use the existing target encoding
`01 55 00 N <N bytes>`. The first three unsigned varints denote CIDv1, raw
and identity. N is a canonical one-byte varint in [0, 64]. There are exactly
N remaining bytes. For example, empty is `01550000`, ASCII abc is
`01550003616263`, and the largest test value is `01550040` followed by 64
octets of `ff`. Empty still binds the label. Removal uses the existing delete
operation. A reference for identical bytes produces a different binding.

Check the selected Root and the original request before interpreting any
bytes. Only the application knows whether this is an eligible terminal.
A reference or Root retains its original semantics. Reject an oversized
identity at a boundary requiring a bounded inline value. The generic CID
parser and unrelated metadata remain unchanged. Preserve the encoded target
in candidate, proof, materialization and traversal responses. Do not follow
it as a child Root. Charge the full target length against the enclosing
request and response budgets, including repeated openings.

## Rationale

The existing target type provides a disjoint encoding and a length. The
64-byte limit fits the smallest general-purpose multihash container used by
participating services. It is an interoperability bound. It makes no
performance claim.

## Backwards Compatibility

No new Root descriptor, profile, proof field or host ABI is needed.
Existing `V=0` verifiers authenticate these exact bytes already. Applications
must negotiate support before writing and must preserve earlier bindings
on unrelated edits. Replacing a reference cannot authorize deleting it.

## Security Considerations

Adjacent cells can be disclosed in a non-membership proof. Enable this only
when readers may learn the entire relation. Exclude secrets and encrypted
records. A CID, proof trace or diagnostic may contain the plaintext. Avoid
logging targets. The terminal carries no claims about ownership or freshness.

## Implementation Plan

This interface remains a draft. Reference implementations and round-trip tests
are available on the topic branches for interoperability review.

## History

- 2027-01-01: Drafted the bounded raw identity convention.
