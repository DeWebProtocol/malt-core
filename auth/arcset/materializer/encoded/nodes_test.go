package encoded

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/dewebprotocol/malt-core/auth/arcset"
	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

type repeatedCarrier struct{ materializer.Lookup }

func (repeatedCarrier) BatchGet(_ context.Context, _ string, _ cid.Cid, paths []arcset.Path) (map[arcset.Path]cid.Cid, error) {
	result := map[arcset.Path]cid.Cid{paths[0]: carrier(binary.AppendUvarint(nil, uint64(len(paths)-1)))}
	value := carrier(make([]byte, materializer.MaxNodeBytes/(len(paths)-1)))
	for _, p := range paths[1:] {
		result[p] = value
	}
	return result, nil
}

func TestRepeatedCarriersExceedVectorBudget(t *testing.T) {
	n := Nodes{Lookup: repeatedCarrier{}}
	ref := maltcid.NodeRef{Layout: maltcid.List, Profile: maltcid.IPA256, Commitment: make([]byte, 32)}
	if _, err := n.GetNode(t.Context(), ref); !materializer.IsIncomplete(err) {
		t.Fatalf("carrier budget: %v", err)
	}
}
