package tree

import (
	"testing"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/maltcid"
)

func TestEditChargesCachedVectors(t *testing.T) {
	ref := maltcid.NodeRef{Layout: maltcid.List, Profile: maltcid.IPA256, Commitment: make([]byte, 32)}
	key, err := ref.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cells := make([]commitment.Cell, 256)
	u := nodeEdit{loaded: map[string][]commitment.Cell{string(key): cells}}
	// Leave room for exactly one more copy without allocating a large page.
	n := materializer.MaxNodeBytes / (len(cells) * materializer.SlotBytes)
	for i := 1; i < n; i++ {
		if err := materializer.CheckNode(&u.reads, ref.Layout, ref.Profile, cells); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := u.GetNode(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	if got, err := u.GetNode(t.Context(), ref); got != nil || !materializer.IsIncomplete(err) {
		t.Fatalf("cached read exceeded budget: %v", err)
	}
}

func TestCommitChargesAllGeneratedVectors(t *testing.T) {
	p, err := maltcid.Profile(maltcid.IPA256)
	if err != nil {
		t.Fatal(err)
	}
	cells := make([]commitment.Cell, p.Slots)
	w := &Workspace{}
	b := builder{ctx: t.Context(), out: w, descriptor: maltcid.RootDescriptor{Layout: maltcid.List}, profile: p}
	// An exhausted shared workspace must refuse the next vector before
	// even reaching the (deliberately absent) commitment backend.
	for range materializer.MaxNodeBytes / (len(cells) * materializer.SlotBytes) {
		if err := materializer.CheckNode(&w.writes, maltcid.List, p.ID, cells); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.commit(cells); !materializer.IsIncomplete(err) {
		t.Fatalf("exhausted build: %v", err)
	}
}
