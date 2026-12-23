package authentication

import (
	"context"
	"errors"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	cid "github.com/ipfs/go-cid"
)

var errStateLimit = errors.New("authentication session state byte limit exceeded")

// candidateCharge checks the physical vectors before copying and mirrors the
// retained DAG charge, including each logical occurrence of a shared subtree.
// This is admission accounting only. Import still verifies every binding.
func candidateCharge(ctx context.Context, c protocol.AuthenticationCandidate, limit uint64) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.Validate(); err != nil {
		return 0, err
	}
	root, err := cid.Decode(c.Root)
	if err != nil {
		return 0, err
	}
	ref, _, err := maltcid.RootNode(root)
	if err != nil {
		return 0, err
	}
	rest := limit
	debit := func(n uint64) bool {
		if n > rest {
			return false
		}
		rest -= n
		return true
	}
	if !debit(uint64(c.State.PayloadCID.ByteLen())) {
		return 0, errStateLimit
	}
	// The declared List must account for all CID bytes the expanded view
	// will own. Count shared pages by occurrence without expanding them.
	var targets uint64
	for i, entry := range c.State.Entries {
		targets += uint64(entry.Target.ByteLen())
		// A compressed binary trie has one fewer branch than leaves.
		if !debit(bindingCharge(entry)) || i > 0 && !debit(256) {
			return 0, errStateLimit
		}
	}
	type node struct {
		cells                   [][]byte
		own, total, targetBytes uint64
		visiting                bool
	}
	var work materializer.NodeBudget
	index := make(map[string]*node)
	for _, item := range c.Nodes {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		r, err := maltcid.ParseNodeRef(item.Reference)
		if err != nil {
			return 0, err
		}
		if r.Layout != ref.Layout || r.Profile != ref.Profile {
			return 0, errors.New("candidate node descriptor mismatch")
		}
		if err := materializer.CheckNode(&work, r.Layout, r.Profile, item.Cells); err != nil {
			return 0, err
		}
		key := string(r.Commitment)
		if index[key] != nil {
			return 0, errors.New("duplicate candidate node")
		}
		index[key] = &node{cells: item.Cells, own: materializer.NodeCharge(r, item.Cells)}
	}
	mismatch := errors.New("List candidate target size differs from declared state")
	var visit func([]byte, int) error
	visit = func(key []byte, depth int) error {
		n := index[string(key)]
		if n == nil || n.visiting || depth >= 256 {
			return materializer.ErrIncomplete
		}
		if n.total != 0 {
			if n.targetBytes > targets {
				return mismatch
			}
			targets -= n.targetBytes
			if !debit(n.total) {
				return errStateLimit
			}
			return nil
		}
		before, targetBefore := rest, targets
		if !debit(n.own) {
			return errStateLimit
		}
		n.visiting = true
		for _, cell := range n.cells {
			if len(cell) == 0 {
				continue
			}
			switch cell[0] {
			case maltcid.ListLeafCell:
				size := uint64(len(cell) - 1)
				if size > targets {
					return mismatch
				}
				targets -= size
			case maltcid.ChildNodeCell:
				if err := visit(cell[1:], depth+1); err != nil {
					return err
				}
			}
		}
		n.visiting = false
		n.total = before - rest
		n.targetBytes = targetBefore - targets
		return nil
	}
	if err := visit(ref.Commitment, 0); err != nil {
		return 0, err
	}
	if ref.Layout == maltcid.List && targets != 0 {
		return 0, mismatch
	}
	for _, n := range index {
		if n.total == 0 {
			return 0, errors.New("candidate includes unreachable nodes")
		}
	}
	return limit - rest, nil
}
