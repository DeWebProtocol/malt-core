package materializer

import (
	"testing"

	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

func TestNodeBudgetChargesEveryOccurrence(t *testing.T) {
	cell := append([]byte{maltcid.ListLeafCell}, cid.MustParse("bafkqaaa").Bytes()...)
	cells := make([][]byte, 256)
	for i := range cells {
		cells[i] = cell
	}
	b := NodeBudget{used: MaxNodeBytes - len(cells)*(SlotBytes+len(cell))}
	if err := CheckNode(&b, maltcid.List, maltcid.IPA256, cells); err != nil || b.used != MaxNodeBytes {
		t.Fatalf("exact budget: %d %v", b.used, err)
	}
	if err := CheckNode(&b, maltcid.List, maltcid.IPA256, cells); !IsIncomplete(err) {
		t.Fatalf("second load: %v", err)
	}
}

func TestInvalidCellFraming(t *testing.T) {
	cells := make([][]byte, 256)
	for _, cell := range [][]byte{{maltcid.ChildNodeCell, 0}, {maltcid.ListLeafCell, 1}, {maltcid.MetadataCell, 0, 0, 0, 0, 0, 0, 0, 0}, {maltcid.MapLeafCell, 1, 'x'}} {
		cells[255] = cell
		if err := CheckNode(&NodeBudget{}, maltcid.List, maltcid.IPA256, cells); !IsIncomplete(err) {
			t.Fatalf("accepted %x: %v", cell, err)
		}
	}
}
