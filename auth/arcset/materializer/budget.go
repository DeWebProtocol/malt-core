package materializer

import (
	"encoding/binary"
	"fmt"

	"github.com/dewebprotocol/malt-core/maltcid"
	mh "github.com/multiformats/go-multihash"
)

// MaxNodeBytes bounds logical materialization work per traversal or build. Charge
// every slot, including repeated references to the same backing bytes.
const MaxNodeBytes = 96 << 20
const SlotBytes = 24

// NodeBudget is local to one operation. Its zero value has the full allowance.
type NodeBudget struct{ used int }

// CheckNode checks size and framing without copying cells. Routing, root
// geometry and commitment verification remain the tree's responsibility.
func CheckNode[T ~[]byte | ~string](b *NodeBudget, layout maltcid.Layout, id maltcid.ProfileID, cells []T) error {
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

// readSize only touches the prefix, including for immutable carrier strings.
// CID and label lengths use minimal unsigned varints of at most 63 bits.
func readSize[T ~[]byte | ~string](raw T) (uint64, int) {
	n, k := binary.Uvarint([]byte(raw[:min(len(raw), 9)]))
	if k <= 0 || k > 1 && raw[k-1] == 0 {
		return 0, 0
	}
	return n, k
}

func validCell[T ~[]byte | ~string](layout maltcid.Layout, width, slot int, c T) bool {
	switch c[0] {
	case maltcid.ChildNodeCell:
		return len(c) == 1+width
	case maltcid.MetadataCell:
		return layout == maltcid.List && slot == 0 && (len(c) == 9 || len(c) > 9 && validCID(c[9:]))
	case maltcid.ListLeafCell:
		return layout == maltcid.List && validCID(c[1:])
	case maltcid.MapLeafCell:
		n, k := readSize(c[1:])
		if layout != maltcid.Map || k == 0 || n == 0 || n >= uint64(len(c)-1-k) {
			return false
		}
		return validCID(c[1+k+int(n):])
	}
	return false
}

// Inspect the CID header and multihash framing in place. cid.Cast would
// materialize a string for every slot, even those outside the query.
func validCID[T ~[]byte | ~string](raw T) bool {
	if len(raw) == 34 && raw[0] == mh.SHA2_256 && raw[1] == 32 {
		return true
	}
	if len(raw) < 4 || raw[0] != 1 {
		return false
	}
	// CIDv1 contains the codec, multihash code and digest length. The
	// enclosing node budget already bounds the digest below MaxInt32.
	raw = raw[1:]
	for range 2 {
		_, k := readSize(raw)
		if k == 0 {
			return false
		}
		raw = raw[k:]
	}
	n, k := readSize(raw)
	return k != 0 && n == uint64(len(raw)-k)
}

// VectorOverhead is the retained charge before Cell data and child subtrees.
func VectorOverhead(slots, width int) uint64 {
	return uint64(256 + slots*32 + width*2)
}

// NodeCharge counts a checked vector once, excluding child subtrees.
func NodeCharge[T ~[]byte](commitmentSize int, cells []T) uint64 {
	total := VectorOverhead(len(cells), commitmentSize)
	for _, cell := range cells {
		total += uint64(len(cell)) * 2
	}
	return total
}
