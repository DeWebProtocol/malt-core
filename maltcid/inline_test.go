package maltcid_test

import (
	"bytes"
	"testing"

	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

func TestInlineRawVectors(t *testing.T) {
	for n := 0; n <= 64; n++ {
		body := bytes.Repeat([]byte{0xff}, n)
		target, err := maltcid.InlineRaw(body)
		if err != nil || !bytes.Equal(target.Bytes(), append([]byte{1, 0x55, 0, byte(n)}, body...)) {
			t.Fatalf("encode length %d", n)
		}
		clear(body)
		got, ok := maltcid.InlineBytes(target)
		if !ok || !bytes.Equal(got, bytes.Repeat([]byte{0xff}, n)) {
			t.Fatalf("decode length %d", n)
		}
		clear(got)
		if again, _ := maltcid.InlineBytes(target); !bytes.Equal(again, bytes.Repeat([]byte{0xff}, n)) {
			t.Fatal("aliased value")
		}
	}
	over := make([]byte, 65)
	if _, err := maltcid.InlineRaw(over); err == nil {
		t.Fatal("accepted oversized value")
	}
	digest, _ := mh.Sum(over, mh.SHA2_256, -1)
	oversized, _ := mh.Encode(over, mh.IDENTITY)
	other, _ := mh.Encode([]byte{0}, mh.IDENTITY)
	for _, target := range []cid.Cid{cid.Undef, cid.NewCidV1(cid.Raw, digest), cid.NewCidV1(cid.Raw, oversized), cid.NewCidV1(cid.DagProtobuf, other)} {
		if _, ok := maltcid.InlineBytes(target); ok {
			t.Fatal("accepted non-inline target")
		}
	}
}
