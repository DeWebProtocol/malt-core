package host

import (
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/authwork"
	"github.com/dewebprotocol/malt-core/protocol"
)

// Account for the decoded entries, detached view and retained binding trie
// before handing data to the writer. The session separately enforces the
// exact remaining state charge, including shared descendants.
func chargeState(b *authwork.Budget, s engine.State) error {
	if err := b.Add(3, uint64(s.PayloadCID.ByteLen())); err != nil {
		return err
	}
	for _, entry := range s.Entries {
		if err := b.Add(1, 640); err != nil {
			return err
		}
		if err := b.Add(4, uint64(len(entry.Label))+uint64(entry.Target.ByteLen())); err != nil {
			return err
		}
	}
	return nil
}

func chargeCandidate(b *authwork.Budget, c protocol.AuthenticationCandidate) error {
	if err := chargeState(b, c.State); err != nil {
		return err
	}
	for _, n := range c.Nodes {
		// Decoded vector, private import, proof work and retained vector.
		if err := b.Add(4, 64+uint64(len(n.Reference))+uint64(len(n.Cells))*24); err != nil {
			return err
		}
		for _, cell := range n.Cells {
			if err := b.Add(4, uint64(len(cell))); err != nil {
				return err
			}
		}
	}
	return nil
}
