package host

import (
	"github.com/dewebprotocol/malt-core/internal/authwork"
	"github.com/dewebprotocol/malt-core/protocol"
)

func chargeCandidate(b *authwork.Budget, c protocol.AuthenticationCandidate) error {
	if err := b.State(c.State); err != nil {
		return err
	}
	for _, n := range c.Nodes {
		if err := b.Vector(n.Reference, n.Cells); err != nil {
			return err
		}
	}
	return nil
}
