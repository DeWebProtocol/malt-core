package proofwire

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"testing"
	"testing/iotest"

	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

func TestCIDMustConsumeItsFullEncoding(t *testing.T) {
	// identity multihash with a zero-length digest and an extra byte
	malformed := cid.NewCidV1(cid.Raw, mh.Multihash{0, 0, 1})
	var s Stream
	s.CID(malformed)
	if s.Err == nil {
		t.Fatal("accepted trailing bytes inside a CID field")
	}
}

func TestReaderBoundaries(t *testing.T) {
	for _, n := range []uint64{0, 127, 128, math.MaxUint64} {
		raw := binary.AppendUvarint(nil, n)
		s := NewReader(iotest.OneByteReader(bytes.NewReader(raw)))
		if s.Uint(0) != n || s.Finish() != nil {
			t.Fatal(n, s.Err)
		}
	}
	for _, raw := range [][]byte{nil, {0x80}, {0x80, 0}, bytes.Repeat([]byte{0xff}, 10)} {
		s := NewReader(bytes.NewReader(raw))
		s.Uint(0)
		if s.Err == nil {
			t.Fatal("invalid varint accepted")
		}
	}
	s := NewReader(bytes.NewReader([]byte{1, 2}))
	s.remaining = 1
	s.Fixed(nil, 1)
	if s.Finish() == nil {
		t.Fatal("trailing byte beyond limit")
	}
	s = NewReader(bytes.NewReader([]byte{1, 2}))
	s.remaining = 1
	s.Fixed(nil, 2)
	if s.Err == nil {
		t.Fatal("over budget")
	}
	s = NewReader(bytes.NewReader(nil))
	s.Fixed(nil, MaxBytes)
	if s.Err != io.ErrUnexpectedEOF {
		t.Fatal(s.Err)
	}
}
func TestReaderCIDs(t *testing.T) {
	for _, raw := range [][]byte{append([]byte{0x12, 32}, make([]byte, 32)...), {1, 0x55, 0, 0}, append([]byte{1, 0x55, 0, 0x88, 0x27}, make([]byte, 5000)...)} {
		want, err := cid.Cast(raw)
		if err != nil {
			t.Fatal(err)
		}
		s := NewReader(iotest.OneByteReader(bytes.NewReader(raw)))
		if got := s.CID(cid.Undef); !got.Equals(want) || s.Finish() != nil {
			t.Fatal(s.Err)
		}
	}
}
func TestProofBudget(t *testing.T) {
	var b Budget
	if b.Reserve(1<<17, 0) != nil || b.Reserve(1, 0) == nil {
		t.Fatal("node limit")
	}
	if b.Reserve(0, MaxBytes-(128<<17)) != nil || b.Reserve(0, 1) == nil {
		t.Fatal("byte limit")
	}
}
