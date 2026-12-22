package tree

import (
	"bytes"
	"context"
	"errors"
	"math"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

// MaxRangeSegments limits work per page, independently of List capacity.
const MaxRangeSegments = 1 << 16

type RangeResult struct {
	Metadata         Metadata `json:"metadata"`
	MetadataEvidence Result   `json:"metadata_evidence"`
	Segments         []Result `json:"segments"`
}

func indexSelector(index uint64) Selector {
	return Selector{Coordinate: coordinate.At(index), Label: coordinate.EncodeIndex(index)}
}

// ReadMetadata uses the always-out-of-range uint64 maximum index to obtain a
// verified root metadata opening. Metadata stays structural: there is no system arc.
func (e *Engine) ReadMetadata(ctx context.Context, root cid.Cid, source materializer.NodeLookup) (Metadata, Result, error) {
	meta, result, err := e.readMetadata(ctx, root, newProofWork(source))
	if err != nil {
		return Metadata{}, Result{}, err
	}
	valid, err := e.Verify(root, indexSelector(math.MaxUint64), result)
	if err != nil {
		return Metadata{}, Result{}, err
	}
	if !valid {
		return Metadata{}, Result{}, materializer.ErrIncomplete
	}
	return meta, result, nil
}

func (e *Engine) readMetadata(ctx context.Context, root cid.Cid, work *proofWork) (Metadata, Result, error) {
	d, _, err := maltcid.ParseRoot(root)
	if err != nil {
		return Metadata{}, Result{}, err
	}
	if d.Layout != maltcid.List {
		return Metadata{}, Result{}, errors.New("metadata requires List")
	}
	result, err := e.prove(ctx, root, indexSelector(math.MaxUint64), work)
	if err != nil {
		return Metadata{}, Result{}, err
	}
	meta, err := parseMetadata(result.Proof.Nodes[0].Metadata)
	return meta, result, err
}
func rangeBounds(meta Metadata, start uint64, end *uint64) (uint64, uint64, error) {
	stop := meta.Count
	if end != nil {
		stop = *end
	}
	if start > stop || stop > meta.Count {
		return 0, 0, errors.New("index range is outside authenticated count")
	}
	if stop-start > MaxRangeSegments {
		return 0, 0, errors.New("List range exceeds page limit")
	}
	if start == stop {
		return 0, 0, nil
	}
	return start, stop - start, nil
}

func chargeResult(b *proofwire.Budget, r Result) error {
	if err := b.Reserve(len(r.Proof.Nodes), 128); err != nil {
		return err
	}
	for _, n := range r.Proof.Nodes {
		for _, field := range [][]byte{n.Cell, n.Proof, n.Metadata, n.MetadataProof} {
			if err := b.Reserve(0, len(field)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProveRange generates untrusted evidence for the ordered bindings in the
// half-open index interval [start,end). A nil end selects the claimed Count.
// Callers must VerifyRange before accepting metadata or bindings.
func (e *Engine) ProveRange(ctx context.Context, root cid.Cid, start uint64, end *uint64, source materializer.NodeLookup) (RangeResult, error) {
	work := newProofWork(source)
	meta, evidence, err := e.readMetadata(ctx, root, work)
	if err != nil {
		return RangeResult{}, err
	}
	first, count, err := rangeBounds(meta, start, end)
	if err != nil {
		return RangeResult{}, err
	}
	var budget proofwire.Budget
	if err := chargeResult(&budget, evidence); err != nil {
		return RangeResult{}, err
	}
	result := RangeResult{Metadata: meta, MetadataEvidence: evidence, Segments: []Result{}}
	for offset := uint64(0); offset < count; offset++ {
		segment, err := e.prove(ctx, root, indexSelector(first+offset), work)
		if err != nil {
			return RangeResult{}, err
		}
		if err := chargeResult(&budget, segment); err != nil {
			return RangeResult{}, err
		}
		result.Segments = append(result.Segments, segment)
	}
	return result, nil
}

// RangeVerifier checks individual List bindings under a single verified
// metadata opening. The caller still checks interval coverage and framing.
type RangeVerifier struct {
	engine *Engine
	root   cid.Cid
	meta   Metadata
	proof  []byte
}

// VerifyRangeMetadata authenticates the bounds proof before any segment.
// An invalid proof produces no verifier.
func (e *Engine) VerifyRangeMetadata(root cid.Cid, evidence Result) (*RangeVerifier, bool, error) {
	d, _, err := maltcid.ParseRoot(root)
	if err != nil {
		return nil, false, err
	}
	if d.Layout != maltcid.List {
		return nil, false, errors.New("range requires List")
	}
	valid, err := e.Verify(root, indexSelector(math.MaxUint64), evidence)
	if err != nil || !valid {
		return nil, false, err
	}
	meta, err := evidence.Proof.RootMetadata()
	if err != nil {
		return nil, false, err
	}
	return &RangeVerifier{engine: e, root: root, meta: meta, proof: bytes.Clone(evidence.Proof.Nodes[0].MetadataProof)}, true, nil
}

// VerifySegment authenticates one in-bounds index against the selected Root.
func (v *RangeVerifier) VerifySegment(index uint64, segment Result) (bool, error) {
	if v == nil || v.engine == nil || index >= v.meta.Count {
		return false, errors.New("invalid range verifier or index")
	}
	return v.engine.verify(context.Background(), v.root, indexSelector(index), segment, v)
}

func (e *Engine) VerifyRange(root cid.Cid, start uint64, end *uint64, result RangeResult) (bool, error) {
	if len(result.Segments) > MaxRangeSegments {
		return false, errors.New("List range exceeds page limit")
	}
	var budget proofwire.Budget
	if err := chargeResult(&budget, result.MetadataEvidence); err != nil {
		return false, err
	}
	verifier, valid, err := e.VerifyRangeMetadata(root, result.MetadataEvidence)
	if err != nil || !valid {
		return valid, err
	}
	meta := verifier.meta
	if result.Metadata != meta {
		return false, nil
	}
	first, count, err := rangeBounds(meta, start, end)
	if err != nil {
		return false, err
	}
	if uint64(len(result.Segments)) != count {
		return false, nil
	}
	for _, segment := range result.Segments {
		if err := chargeResult(&budget, segment); err != nil {
			return false, err
		}
	}
	for offset, segment := range result.Segments {
		valid, err := verifier.VerifySegment(first+uint64(offset), segment)
		if err != nil || !valid {
			return valid, err
		}
	}
	return true, nil
}
