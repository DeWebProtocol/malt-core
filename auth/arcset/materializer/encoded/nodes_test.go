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

type carrierFixture struct {
	materializer.Lookup
	values map[arcset.Path]cid.Cid
}

func (f carrierFixture) BatchGet(context.Context, string, cid.Cid, []arcset.Path) (map[arcset.Path]cid.Cid, error) {
	return f.values, nil
}

func TestInvalidLateCarrierRejectedBeforeCellCopies(t *testing.T) {
	ref := maltcid.NodeRef{Layout: maltcid.List, Profile: maltcid.IPA256, Commitment: make([]byte, 32)}
	paths, err := Paths(ref)
	if err != nil {
		t.Fatal(err)
	}
	values := map[arcset.Path]cid.Cid{paths[0]: carrier(binary.AppendUvarint(nil, 256))}
	n := Nodes{Lookup: carrierFixture{values: values}}
	good := carrier(append([]byte{maltcid.ChildNodeCell}, make([]byte, 32)...))
	bad := carrier([]byte{maltcid.ChildNodeCell, 1})
	for _, p := range paths[1:] {
		values[p] = good
	}
	last := paths[len(paths)-1]
	ctx := t.Context()
	count := func(valid bool) float64 {
		return testing.AllocsPerRun(5, func() {
			cells, err := n.GetNode(ctx, ref)
			if valid && (err != nil || len(cells) != 256) || !valid && (!materializer.IsIncomplete(err) || cells != nil) {
				t.Fatalf("valid=%v: %v", valid, err)
			}
		})
	}
	full := count(true)
	values[last] = bad
	rejected := count(false)
	// Both calls construct the same lookup paths. Only success should
	// allocate a detached slice per slot. Allow slack for error handling.
	if full-rejected < 200 {
		t.Fatalf("valid %.0f vs rejected %.0f allocations", full, rejected)
	}
}
