package materializer

import (
	"encoding/binary"
	"fmt"

	"github.com/dewebprotocol/malt-core/maltcid"
	mh "github.com/multiformats/go-multihash"
)

// MaxNodeBytes bounds logical materialization work per tree read. Charge
// every slot, including repeated references to the same backing bytes.
const MaxNodeBytes = 96 << 20
const SlotBytes = 24

// NodeBudget is local to one operation. Its zero value has the full allowance.
type NodeBudget struct{ used int }

// CheckNode checks size and framing without copying cells. Routing, root
// geometry and commitment verification remain the tree's responsibility.
func CheckNode[T ~[]byte](b *NodeBudget, layout maltcid.Layout, id maltcid.ProfileID, cells []T) error {
	p, err := maltcid.Profile(id)
	if err != nil {
		return err
	}
	if (layout != maltcid.List && layout != maltcid.Map) || len(cells) != p.Slots {
		return ErrIncomplete
	}
	remaining := MaxNodeBytes - b.used - len(cells)*SlotBytes
	if remaining < 0 {
		return fmt.Errorf("%w: materialization byte limit", ErrIncomplete)
	}
	for _, c := range cells {
		if len(c) > remaining {
			return fmt.Errorf("%w: materialization byte limit", ErrIncomplete)
		}
		remaining -= len(c)
	}
	for i, c := range cells {
		if len(c) > 0 && !validCell(layout, p.CommitmentSize, i, c) {
			return fmt.Errorf("%w: invalid cell framing at slot %d", ErrIncomplete, i)
		}
	}
	b.used = MaxNodeBytes - remaining
	return nil
}

func validCell(layout maltcid.Layout, width, slot int, c []byte) bool {
	switch c[0] {
	case maltcid.ChildNodeCell:
		return len(c) == 1+width
	case maltcid.MetadataCell:
		return layout == maltcid.List && slot == 0 && (len(c) == 9 || len(c) > 9 && validCID(c[9:]))
	case maltcid.ListLeafCell:
		return layout == maltcid.List && validCID(c[1:])
	case maltcid.MapLeafCell:
		n, k := binary.Uvarint(c[1:])
		if layout != maltcid.Map || k <= 0 || k > 9 || n == 0 || k > 1 && c[k] == 0 || n >= uint64(len(c)-1-k) {
			return false
		}
		return validCID(c[1+k+int(n):])
	}
	return false
}

// Inspect the CID header and multihash framing in place. cid.Cast would
// materialize a string for every slot, even those outside the query.
func validCID(raw []byte) bool {
	if len(raw) == 34 && raw[0] == mh.SHA2_256 && raw[1] == 32 {
		return true
	}
	if len(raw) < 4 || raw[0] != 1 {
		return false
	}
	_, k := binary.Uvarint(raw[1:])
	if k <= 0 || k > 9 || k > 1 && raw[k] == 0 {
		return false
	}
	hash := raw[1+k:]
	n, _, err := mh.MHFromBytes(hash)
	return err == nil && n == len(hash)
}

// NodeCharge counts a checked vector once, excluding child subtrees.
func NodeCharge[T ~[]byte](ref maltcid.NodeRef, cells []T) uint64 {
	total := uint64(256 + len(cells)*32 + len(ref.Commitment)*2)
	for _, cell := range cells {
		total += uint64(len(cell)) * 2
	}
	return total
}
