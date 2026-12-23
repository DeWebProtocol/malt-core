package tree

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

// RangePolicy is chosen independently by the serving host and the receiver.
// The zero value permits only openings. Extra positions require explicit
// authorization on the server, even when the client advertises a larger limit.
type RangePolicy struct {
	CanCommit bool
	// MaxExtraPositions bounds the total number of positions outside the query.
	MaxExtraPositions uint64
	// CommitAt permits trading bytes for computation at this many requested
	// positions per leaf. Zero chooses a full vector only if it saves wire bytes.
	CommitAt uint64
	// WholeList requests reconstruction of a bounded List instead of leaf proofs.
	WholeList bool
	// ReusePage omits metadata and parent openings for a single leaf. Only
	// the verifier supplies Anchor, obtained from an earlier verified response.
	ReusePage bool
	Anchor    *PageAnchor
}

// PageAnchor binds a leaf to one complete List Root and its authenticated
// geometry. Its zero value grants no authority. It has no wire representation.
type PageAnchor struct {
	root cid.Cid
	meta Metadata
	base uint64
	leaf maltcid.NodeRef
}

func (a PageAnchor) Start() uint64 { return a.base }

// HybridResult contains only the requested interval. Anchors can be reused
// locally after the entire response has been verified.
type HybridResult struct {
	Metadata        Metadata
	Segments        []cid.Cid
	Anchors         []PageAnchor
	CommittedPages  int
	OpenedPositions int
	WholeList       bool
}

const (
	pagedRange = iota
	wholeRange
	anchoredRange
)

type hybridRange struct {
	reads              materializer.NodeBudget
	ctx                context.Context
	wire               *proofwire.Stream
	root               cid.Cid
	source             materializer.NodeLookup
	scheme             Profile
	profile            maltcid.VCProfile
	policy             RangePolicy
	first, stop, extra uint64
	result             HybridResult
	// Only competing boundary paths need lookahead. Reuse their materialization
	// during emission, even when the source is backed by a remote lookup.
	edges      *proofWork
	preferLast bool
}

var errRangePolicy = errors.New("hybrid range exceeds negotiated policy")

// TransferHybridRange shares the exact tree walk between producer and verifier.
// The protocol layer handles traversal, framing and the final EOF check.
func (e *Engine) TransferHybridRange(ctx context.Context, wire *proofwire.Stream, root cid.Cid, start uint64, end *uint64, source materializer.NodeLookup, policy RangePolicy) (HybridResult, error) {
	if wire == nil {
		return HybridResult{}, errors.New("missing hybrid stream")
	}
	ref, d, err := maltcid.RootNode(root)
	if err != nil {
		return HybridResult{}, err
	}
	if d.Layout != maltcid.List {
		return HybridResult{}, errors.New("hybrid range requires List")
	}
	s, p, err := e.config(d)
	if err != nil {
		return HybridResult{}, err
	}
	h := hybridRange{ctx: ctx, wire: wire, root: root, source: source, scheme: s, profile: p, policy: policy}
	if err := h.transfer(ref, start, end); err != nil {
		return HybridResult{}, err
	}
	if wire.Err != nil {
		return HybridResult{}, wire.Err
	}
	if err := ctx.Err(); err != nil {
		return HybridResult{}, err
	}
	if wire.Reading && uint64(len(h.result.Segments)) != h.stop-h.first {
		return HybridResult{}, errors.New("incomplete hybrid range")
	}
	return h.result, nil
}

// Ordinary pages live only for the active path. When both ends compete
// for the allowance, planEdges separately caches the two boundary paths.
func (h *hybridRange) load(ref maltcid.NodeRef) (*proofNode, error) {
	if h.wire.Reading {
		return nil, nil
	}
	if h.source == nil {
		return nil, errors.New("missing hybrid range source")
	}
	work := newProofWork(h.source)
	work.budget = &h.reads
	return work.load(h.ctx, ref, h.profile.Slots)
}

func (h *hybridRange) transfer(ref maltcid.NodeRef, start uint64, end *uint64) error {
	s := h.wire
	if err := h.ctx.Err(); err != nil {
		return err
	}
	if h.policy.WholeList && h.policy.ReusePage {
		return errRangePolicy
	}
	node, err := h.load(ref)
	if err != nil {
		return err
	}
	var meta Metadata
	var raw []byte
	if !s.Reading {
		raw = node.cells[0]
		meta, err = parseMetadata(raw)
		if err != nil {
			return err
		}
	}
	mode := uint64(pagedRange)
	if h.policy.ReusePage {
		mode = anchoredRange
	} else if h.policy.WholeList || (!s.Reading && h.policy.CanCommit && start == 0 && (end == nil || *end == meta.Count) && meta.Count > 0) {
		mode = wholeRange
	}
	mode = s.Uint(mode)
	if s.Err != nil {
		return s.Err
	}
	if mode > anchoredRange || (mode == anchoredRange) != h.policy.ReusePage || (h.policy.WholeList && mode != wholeRange) || (mode == wholeRange && !h.policy.CanCommit) {
		return errRangePolicy
	}
	if mode == wholeRange && s.Reading {
		if _, ok := h.scheme.(commitment.Committer); !ok {
			return errors.New("hybrid range needs a committer")
		}
	}
	if mode == anchoredRange && s.Reading {
		a := h.policy.Anchor
		if a == nil || !a.root.Equals(h.root) {
			return errors.New("missing or unrelated page anchor")
		}
		meta = a.meta
	} else if mode != anchoredRange {
		raw = s.Blob(raw)
		if s.Err != nil {
			return s.Err
		}
		if s.Reading {
			raw = bytes.Clone(raw)
		}
		if mode == pagedRange {
			if err := h.open(ref, node, 0, raw); err != nil {
				return err
			}
		}
		if s.Reading {
			meta, err = parseMetadata(raw)
			if err != nil {
				return err
			}
		}
	}
	_, n, err := rangeBounds(meta, start, end)
	if err != nil {
		return err
	}
	h.first, h.stop = start, start+n
	h.result.Metadata = meta
	if err := s.Budget.Reserve(0, 24*int(n)); err != nil {
		return err
	}
	if s.Reading {
		h.result.Segments = make([]cid.Cid, 0, int(n))
	}
	pos := listRootGeometry(meta.Count, h.profile.Slots)
	switch mode {
	case wholeRange:
		if meta.Count > MaxRangeSegments || meta.Count-n > h.policy.MaxExtraPositions || (meta.Count != n && !h.policy.WholeList) {
			return errRangePolicy
		}
		h.result.WholeList = true
		got, err := h.whole(ref, node, pos, 0, raw)
		if err != nil {
			return err
		}
		if s.Reading && !bytes.Equal(got, ref.Commitment) {
			return errors.New("reconstructed List root mismatch")
		}
	case anchoredRange:
		if n == 0 {
			return errRangePolicy
		}
		var base uint64
		for pos.height > 0 {
			digit := pos.slot(start-base, h.profile.Slots) - pos.base()
			if !s.Reading {
				ref, err = parseChild(node.cells[pos.base()+digit], ref)
				if err != nil {
					return err
				}
				node, err = h.load(ref)
				if err != nil {
					return err
				}
			}
			child, offset := pos.child(digit, h.profile.Slots)
			pos, base = child, base+offset
		}
		if h.stop-base > pos.count {
			return errRangePolicy
		}
		if s.Reading {
			if h.policy.Anchor.base != base {
				return errors.New("wrong page anchor position")
			}
			ref = h.policy.Anchor.leaf
		}
		return h.leaf(ref, node, pos, base)
	default:
		if n > 0 {
			if !s.Reading && h.policy.CanCommit && pos.height > 0 {
				if err := h.planEdges(node, pos); err != nil {
					return err
				}
			}
			return h.walk(ref, node, pos, 0)
		}
	}
	return nil
}

func (h *hybridRange) open(ref maltcid.NodeRef, node *proofNode, index uint64, cell commitment.Cell) error {
	if err := h.ctx.Err(); err != nil {
		return err
	}
	s := h.wire
	payload := len(cell)
	// Metadata was already charged by Blob.
	if index == 0 && len(cell) > 0 && cell[0] == metadataCell {
		payload = 0
	}
	if err := s.Budget.Reserve(1, payload); err != nil {
		return err
	}
	var proof []byte
	if !s.Reading {
		got, p, err := node.open(h.ctx, h.scheme, index)
		if err != nil {
			return err
		}
		if !got.Equal(cell) {
			return errors.New("inconsistent hybrid opening")
		}
		proof = p
	}
	expanded, err := transferOpening(s, h.profile.ID, index, cell, proof)
	if err != nil {
		return err
	}
	if s.Reading {
		if err := h.ctx.Err(); err != nil {
			return err
		}
		ok, err := verifyOpening(h.scheme, ref, index, cell, expanded)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("invalid hybrid opening at slot %d", index)
		}
		return h.ctx.Err()
	}
	return nil
}

// walk authenticates a parent slot once for the entire selected subinterval.
// Geometry comes from the selected Root, never from a page header.
func (h *hybridRange) walk(ref maltcid.NodeRef, node *proofNode, pos listGeometry, base uint64) error {
	if pos.height == 0 {
		return h.leaf(ref, node, pos, base)
	}
	s := h.wire
	width := h.profile.Slots
	first := pos.slot(max(h.first, base)-base, width)
	last := pos.slot(min(h.stop-base, pos.count)-1, width)
	for slot := first; slot <= last; slot++ {
		child, offset := pos.child(slot-pos.base(), width)
		childBase := base + offset
		var cell commitment.Cell
		if !s.Reading {
			cell = node.cells[slot]
		}
		present := len(cell) > 0
		tag := uint64(0)
		if present {
			tag = 1
		}
		tag = s.Uint(tag)
		if s.Err != nil {
			return s.Err
		}
		if tag > 1 || tag == 0 && child.tail {
			return errors.New("invalid hybrid child")
		}
		if tag == 1 {
			var err error
			cell, err = childWitnessCell(s, h.profile.CommitmentSize, cell)
			if err != nil {
				return err
			}
		}
		if err := h.open(ref, node, uint64(slot), cell); err != nil {
			return err
		}
		if tag == 0 {
			if s.Reading {
				n := min(h.stop-childBase, child.count) - (max(h.first, childBase) - childBase)
				h.result.Segments = h.result.Segments[:len(h.result.Segments)+int(n)]
			}
			continue
		}
		next, err := parseChild(cell, ref)
		if err != nil {
			return err
		}
		var nextNode *proofNode
		if h.edges != nil && (childBase <= h.first || h.stop-childBase <= child.count) {
			nextNode, err = h.edges.load(h.ctx, next, width)
		} else {
			nextNode, err = h.load(next)
		}
		if err != nil {
			return err
		}
		if err := h.walk(next, nextNode, child, childBase); err != nil {
			return err
		}
	}
	return nil
}

// Only the two ends of a contiguous interval can consume extra positions.
// If both fit, each leaf can decide independently. If only one fits at a
// time, reserve the allowance for the larger benefit before emitting either.
func (h *hybridRange) planEdges(root *proofNode, pos listGeometry) error {
	width := uint64(h.profile.Slots)
	left := h.first % width
	right := min((width-h.stop%width)%width, pos.count-h.stop)
	limit := h.policy.MaxExtraPositions
	if h.first/width == (h.stop-1)/width || left > limit || right > limit || left+right <= limit {
		return nil
	}
	h.edges = newProofWork(h.source)
	h.edges.budget = &h.reads
	first, err := h.edgeBenefit(root, pos, h.first)
	if err != nil {
		return err
	}
	last, err := h.edgeBenefit(root, pos, h.stop-1)
	if err != nil {
		return err
	}
	h.preferLast = last.priority > first.priority || (last.priority == first.priority && last.bytes > first.bytes)
	return nil
}

type vectorBenefit struct {
	priority uint64 // requested openings avoided at or above CommitAt
	bytes    int64
}

func (h *hybridRange) edgeBenefit(node *proofNode, pos listGeometry, index uint64) (vectorBenefit, error) {
	width := h.profile.Slots
	var base uint64
	for pos.height > 0 {
		slot := pos.slot(index-base, width)
		if len(node.cells[slot]) == 0 {
			return vectorBenefit{bytes: -1}, nil
		}
		next, err := parseChild(node.cells[slot], node.ref)
		if err != nil {
			return vectorBenefit{}, err
		}
		node, err = h.edges.load(h.ctx, next, width)
		if err != nil {
			return vectorBenefit{}, err
		}
		child, offset := pos.child(slot-pos.base(), width)
		pos, base = child, base+offset
	}
	return h.benefit(node, pos, max(h.first, base)-base, min(h.stop-base, pos.count)), nil
}

// Parent path, leaf tag and requested CIDs cost the same in both modes.
func (h *hybridRange) benefit(node *proofNode, pos listGeometry, lo, hi uint64) vectorBenefit {
	b := vectorBenefit{bytes: int64(hi-lo) * int64(commitment.WitnessSize(h.profile.ID))}
	if h.policy.CommitAt > 0 && hi-lo >= h.policy.CommitAt {
		b.priority = hi - lo
	}
	for i := uint64(0); i < pos.count; i++ {
		if i < lo || i >= hi {
			b.bytes -= int64(max(1, len(node.cells[pos.base()+int(i)])-1))
		}
	}
	return b
}

func (h *hybridRange) useVector(node *proofNode, pos listGeometry, lo, hi uint64) bool {
	if !h.policy.CanCommit || pos.count-(hi-lo) > h.policy.MaxExtraPositions-h.extra || (lo > 0 && h.preferLast) {
		return false
	}
	b := h.benefit(node, pos, lo, hi)
	return b.priority > 0 || b.bytes >= 0
}

func (h *hybridRange) leaf(ref maltcid.NodeRef, node *proofNode, pos listGeometry, base uint64) error {
	lo, hi := max(h.first, base)-base, min(h.stop-base, pos.count)
	s := h.wire
	var tag uint64
	if !s.Reading && h.useVector(node, pos, lo, hi) {
		tag = 1
	}
	tag = s.Uint(tag)
	if s.Err != nil {
		return s.Err
	}
	switch tag {
	case 0:
		for i := lo; i < hi; i++ {
			slot := pos.base() + int(i)
			cell, err := h.target(node, slot, base+i)
			if err != nil {
				return err
			}
			if len(cell) == 0 && pos.tail && i == pos.count-1 {
				return errors.New("empty List tail")
			}
			if err := h.open(ref, node, uint64(slot), cell); err != nil {
				return err
			}
			h.result.OpenedPositions++
		}
	case 1:
		extra := pos.count - (hi - lo)
		if !h.policy.CanCommit || extra > h.policy.MaxExtraPositions-h.extra {
			return errRangePolicy
		}
		if s.Reading {
			if _, ok := h.scheme.(commitment.Committer); !ok {
				return errors.New("hybrid range needs a committer")
			}
		}
		h.extra += extra
		var meta commitment.Cell
		if pos.root {
			meta = h.result.Metadata.cell()
		}
		got, err := h.whole(ref, node, pos, base, meta)
		if err != nil {
			return err
		}
		if s.Reading && !bytes.Equal(got, ref.Commitment) {
			return errors.New("reconstructed leaf mismatch")
		}
	default:
		return errors.New("invalid leaf representation")
	}
	if s.Reading {
		h.result.Anchors = append(h.result.Anchors, PageAnchor{root: h.root, base: base, meta: h.result.Metadata, leaf: ref})
	}
	return nil
}

// target transfers one position. Zero denotes a hole and cannot begin a CID.
func (h *hybridRange) target(node *proofNode, slot int, index uint64) (commitment.Cell, error) {
	if err := h.ctx.Err(); err != nil {
		return nil, err
	}
	s := h.wire
	var target cid.Cid
	var cell commitment.Cell
	if !s.Reading && node != nil {
		cell = node.cells[slot]
		if len(cell) > 0 {
			var err error
			target, err = parseList(cell)
			if err != nil {
				return nil, err
			}
		}
	}
	target = s.OptionalCID(target)
	if s.Err != nil {
		return nil, s.Err
	}
	if s.Reading {
		if target.Defined() {
			cell = append(commitment.Cell{listLeaf}, target.Bytes()...)
		}
		if index >= h.first && index < h.stop {
			h.result.Segments = append(h.result.Segments, target)
		}
	}
	return cell, nil
}

// whole reconstructs complete vectors bottom-up. A missing non-tail subtree
// contributes an empty parent cell, never a commitment to an all-empty child.
func (h *hybridRange) whole(ref maltcid.NodeRef, node *proofNode, pos listGeometry, base uint64, meta []byte) ([]byte, error) {
	if err := h.ctx.Err(); err != nil {
		return nil, err
	}
	s := h.wire
	width := h.profile.Slots
	if err := s.Budget.Reserve(1, 24*width); err != nil {
		return nil, err
	}
	var cells []commitment.Cell
	if s.Reading {
		cells = make([]commitment.Cell, width)
		if pos.root {
			cells[0] = meta
		}
	}
	occupied := false
	for digit := 0; digit < pos.used(width); digit++ {
		slot := pos.base() + digit
		var cell commitment.Cell
		if pos.height == 0 {
			var err error
			cell, err = h.target(node, slot, base+uint64(digit))
			if err != nil {
				return nil, err
			}
			if err := s.Budget.Reserve(0, len(cell)); err != nil {
				return nil, err
			}
		} else {
			child, offset := pos.child(digit, width)
			var next maltcid.NodeRef
			var childNode *proofNode
			var err error
			if !s.Reading && node != nil && len(node.cells[slot]) != 0 {
				next, err = parseChild(node.cells[slot], ref)
				if err != nil {
					return nil, err
				}
				childNode, err = h.load(next)
				if err != nil {
					return nil, err
				}
			}
			raw, err := h.whole(next, childNode, child, base+offset, nil)
			if err != nil {
				return nil, err
			}
			if len(raw) > 0 {
				cell = childCell(raw)
			}
		}
		if s.Reading {
			occupied = occupied || len(cell) != 0
			cells[slot] = cell
		}
	}
	if !s.Reading {
		return nil, nil
	}
	if !pos.root && !pos.tail && !occupied {
		return nil, nil
	}
	if err := checkListGeometry(cells, pos, width); err != nil {
		return nil, err
	}
	committer, ok := h.scheme.(commitment.Committer)
	if !ok {
		return nil, errors.New("hybrid range needs a committer")
	}
	if err := h.ctx.Err(); err != nil {
		return nil, err
	}
	value, err := committer.Commit(cells)
	if err != nil {
		return nil, err
	}
	if pos.height == 0 {
		h.result.CommittedPages++
	}
	return value.CommitmentBytes(h.profile.ID)
}
