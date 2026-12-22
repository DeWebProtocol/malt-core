package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

func TestJSONArrayLimitsBeforeTypedDecode(t *testing.T) {
	prefix := "{\"steps\":[" + strings.Repeat("\"YQ==\",", maxTraversalSteps)
	// Even a malformed element beyond the cap must not be parsed.
	for _, suffix := range []string{"!", strings.Repeat("null,", 100000)} {
		var req AuthenticationRequest
		err := decodeAuthenticationJSON([]byte(prefix+suffix), &req)
		if err == nil || !strings.Contains(err.Error(), "array limit") || req.Steps != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		typ   reflect.Type
		limit int
	}{
		{"results", reflect.TypeFor[[]tree.Result](), 256},
		{"segments", reflect.TypeFor[[]tree.Result](), tree.MaxRangeSegments},
		{"nodes", reflect.TypeFor[[]tree.NodeOpening](), 256},
		{"nodes", reflect.TypeFor[[]AuthenticationNode](), MaxVerificationJSONBytes / candidateNodeBytes},
		{"cells", reflect.TypeFor[[][]byte](), 4096},
		{"candidates", reflect.TypeFor[[]AuthenticationCandidate](), MaxAuthenticationBatchObjects},
		{"changes", reflect.TypeFor[[]AuthenticationChange](), MaxAuthenticationChanges},
		{"entries", reflect.TypeFor[[]string](), 1 << 20},
	} {
		if itemLimit(tc.name, tc.typ) != tc.limit {
			t.Fatal(tc.name)
		}
	}
	c := jsonCheck{Decoder: json.NewDecoder(strings.NewReader("[null]"))}
	if err := c.budget.Reserve(0, MaxVerificationJSONBytes); err != nil {
		t.Fatal(err)
	}
	if err := c.value("cells", jsonField{typ: reflect.TypeFor[[][]byte](), nullableItems: true}, 0); err == nil {
		t.Fatal("aggregate limit")
	}
}

func TestPreflightBinaryBudget(t *testing.T) {
	for _, s := range []string{strings.Repeat("AAAA", 256) + "YQ==", strings.Repeat("AAAA", 255) + "YQ==AAAA", "YQ==", "YWI="} {
		c := jsonCheck{Decoder: json.NewDecoder(strings.NewReader(strconv.Quote(s)))}
		err := c.value("", jsonField{typ: reflect.TypeFor[[]byte]()}, 0)
		_, want := base64.StdEncoding.Strict().DecodeString(s)
		if (err == nil) != (want == nil) {
			t.Fatal(err, want)
		}
	}
}

func TestListRangePageLimit(t *testing.T) {
	for _, id := range []maltcid.ProfileID{maltcid.KZG4096, maltcid.IPA256} {
		profile, err := maltcid.Profile(id)
		if err != nil {
			t.Fatal(err)
		}
		root, err := maltcid.NewRoot(maltcid.RootDescriptor{DerivationProfile: uint8(derivation.Direct), Layout: maltcid.List, Profile: id}, make([]byte, profile.CommitmentSize))
		if err != nil {
			t.Fatal(err)
		}
		end := uint64(tree.MaxRangeSegments)
		q := AuthenticationRequest{Profile: AuthenticationPathProfile, Root: root.String(), Operation: "range", Start: new(uint64), End: &end}
		if err := q.Validate(); err != nil {
			t.Fatal(err)
		}
		end++
		if q.Validate() == nil {
			t.Fatal("oversized explicit range")
		}
		q.End = nil
		// A declared count is untrusted. It must be capped before reading items.
		wire := binary.BigEndian.AppendUint64([]byte{0, 1, 9, maltcid.MetadataCell}, end)
		wire = append(wire, make([]byte, commitment.WitnessSize(id))...)
		if _, err := DecodeProofList(q, wire); err == nil || !strings.Contains(err.Error(), "page limit") {
			t.Fatal(err)
		}
	}
}

func TestProofListTargetPreflight(t *testing.T) {
	for _, tc := range []struct {
		layout     maltcid.Layout
		derivation uint8
		label      []byte
		prefix     int
	}{
		{maltcid.List, uint8(derivation.Direct), make([]byte, 8), 1},
		{maltcid.Map, uint8(derivation.SHA256), make([]byte, 128), 1 + 2 + 128},
	} {
		root, err := maltcid.NewRoot(maltcid.RootDescriptor{DerivationProfile: tc.derivation, Layout: tc.layout, Profile: maltcid.IPA256}, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		for _, header := range [][]byte{{1, cid.Raw, mh.SHA2_256, 32}, {mh.SHA2_256, 32}} {
			s := proofwire.NewReader(bytes.NewReader(header))
			if err := s.Budget.Reserve(0, proofwire.MaxBytes-tc.prefix-len(header)-32+1); err != nil {
				t.Fatal(err)
			}
			// No digest is provided. The cell budget error must precede EOF.
			err := transferResult(s, root, tc.label, true, new(engine.Result), nil)
			if err == nil || !strings.Contains(err.Error(), "budget") {
				t.Fatal(tc.layout, err)
			}
		}
	}
}
