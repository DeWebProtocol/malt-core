package maltcid

import (
	"errors"

	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

// MaxInlineBytes is the portable limit for an inline raw Map terminal.
const MaxInlineBytes = 64

// InlineRaw returns a self-contained Map target. Its value is visible wherever
// the cell is disclosed, including some non-membership proofs. The caller must
// enforce both the label policy and the existing aggregate request budgets.
func InlineRaw(value []byte) (cid.Cid, error) {
	if len(value) > MaxInlineBytes {
		return cid.Undef, errors.New("inline raw value exceeds 64 bytes")
	}
	digest, err := mh.Encode(value, mh.IDENTITY)
	if err != nil {
		return cid.Undef, err
	}
	return cid.NewCidV1(cid.Raw, digest), nil
}

// InlineBytes extracts a bounded raw identity target. Only call it for an
// authenticated, eligible terminal. An empty value is distinct from absence.
// Roots, hashed targets and out-of-profile identities return false.
func InlineBytes(target cid.Cid) ([]byte, bool) {
	if target.ByteLen() < 4 || target.ByteLen() > 4+MaxInlineBytes {
		return nil, false
	}
	b := target.Bytes()
	if b[0] != 1 || b[1] != cid.Raw || b[2] != mh.IDENTITY || int(b[3]) != len(b)-4 {
		return nil, false
	}
	return b[4:], true
}
