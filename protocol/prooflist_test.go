package protocol_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"testing/iotest"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer/memory"
	"github.com/dewebprotocol/malt-core/auth/commitment/kzg"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
	"github.com/dewebprotocol/malt-core/sdk/authentication/builtin"
	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

func TestProofListAuthenticationCorpus(t *testing.T) {
	raw, err := os.ReadFile("../conformance/authentication-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Vectors []struct {
			ID           string
			Valid        bool
			Verification json.RawMessage
		}
	}
	if err = json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	verifier, err := builtin.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range corpus.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			input, err := protocol.DecodeAuthenticationVerification(v.Verification)
			if err != nil {
				if v.Valid {
					t.Fatal(err)
				}
				return
			}
			wire, err := protocol.EncodeProofList(input.Request, input.Result)
			if err != nil {
				if v.Valid {
					t.Fatal(err)
				}
				return
			}
			got, err := protocol.DecodeProofList(input.Request, wire)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := authentication.Verify(verifier, input.Request, got)
			if (ok && err == nil) != v.Valid {
				t.Fatalf("valid=%v error=%v", ok, err)
			}
			before := bytes.Clone(wire)
			answer, streamErr := protocol.VerifyProofList(verifier, input.Request, iotest.OneByteReader(bytes.NewReader(wire)))
			if (streamErr == nil) != v.Valid || !bytes.Equal(before, wire) {
				t.Fatalf("stream valid=%v error=%v", v.Valid, streamErr)
			}
			if !v.Valid {
				return
			}
			if !reflect.DeepEqual(answer.AbsentStep, got.AbsentStep) || (got.AbsentStep == nil && answer.Resolved.String() != got.Resolved) {
				t.Fatal("stream traversal differs")
			}
			if got.Binding != nil && !answer.Binding.Equals(got.Binding.Target) {
				t.Fatal("stream binding differs")
			}
			if got.Range != nil {
				if answer.Metadata != got.Range.Metadata || len(answer.Segments) != len(got.Range.Segments) {
					t.Fatal("stream range differs")
				}
				for i, seg := range got.Range.Segments {
					if !seg.Target.Equals(answer.Segments[i]) {
						t.Fatal("stream segment differs", i)
					}
				}
			}
			golden := map[string]string{
				"profile-1.opaque-label": "f1a6fca87eece73490d9ec92839971b3a1d9da5a664d93708af975db9e237315",
				"profile-2.opaque-label": "fcf7f544a4505a5a6486f29e940bc2c4d18cacd669edf89e3190c1a2d8a64010",
			}
			if want := golden[v.ID]; want != "" && fmt.Sprintf("%x", sha256.Sum256(wire)) != want {
				t.Fatal("compact bytes differ from the reference encoding")
			}
			wantJSON, _ := json.Marshal(input.Result)
			gotJSON, _ := json.Marshal(got)
			if !bytes.Equal(wantJSON, gotJSON) {
				t.Fatal("compact projection changed typed evidence")
			}
			again, err := protocol.EncodeProofList(input.Request, got)
			if err != nil || !bytes.Equal(again, wire) {
				t.Fatal("noncanonical round trip", err)
			}
			for _, bad := range [][]byte{wire[:len(wire)-1], append(bytes.Clone(wire), 0), append([]byte{wire[0] | 0x80, 0}, wire[1:]...), {2}} {
				if result, err := protocol.VerifyProofList(verifier, input.Request, bytes.NewReader(bad)); err == nil || !reflect.DeepEqual(result, protocol.VerifiedProofList{}) {
					t.Fatal("accepted malformed stream or released a partial result")
				}
				if _, err := protocol.DecodeProofList(input.Request, bad); err == nil {
					t.Fatal("accepted malformed framing")
				}
			}
			size := map[string]int{"profile-1.list-range-with-gap": 207, "profile-2.list-range-with-gap": 1679}[v.ID]
			if size != 0 {
				root := cid.MustParse(input.Request.Root)
				step, err := protocol.EncodeBindingProof(root, coordinate.EncodeIndex(0), got.Range.Segments[0])
				if err != nil || len(step) != size {
					t.Fatalf("step bytes=%d want=%d error=%v", len(step), size, err)
				}
				t.Logf("List segment %d B, full range %d B (JSON %d B)", len(step), len(wire), len(wantJSON))
				corrupt := bytes.Clone(wire)
				corrupt[len(corrupt)-1] ^= 1
				if result, err := protocol.VerifyProofList(verifier, input.Request, bytes.NewReader(corrupt)); err == nil || !reflect.DeepEqual(result, protocol.VerifiedProofList{}) {
					t.Fatal("released results after invalid final opening")
				}
				segment := &got.Range.Segments[0].Proof.Nodes[0]
				bounds := got.Range.MetadataEvidence.Proof.Nodes[0]
				neighbor := got.Range.Segments[1].Proof.Nodes[0]
				segment.Metadata[0] ^= 1
				segment.MetadataProof[0] ^= 1
				if segment.Metadata[0] == bounds.Metadata[0] || segment.MetadataProof[0] == bounds.MetadataProof[0] ||
					segment.Metadata[0] == neighbor.Metadata[0] || segment.MetadataProof[0] == neighbor.MetadataProof[0] {
					t.Fatal("range results share mutable metadata buffers")
				}
				if _, err := protocol.EncodeProofList(input.Request, got); err == nil {
					t.Fatal("accepted inconsistent shared metadata")
				}
			}
			if got.Binding != nil && got.Binding.Present {
				n := &got.Binding.Proof.Nodes[0]
				n.Proof[len(n.Proof)-1] ^= 1
				if _, err := protocol.EncodeProofList(input.Request, got); err == nil {
					t.Fatal("accepted inconsistent primitive slot")
				}
			}
		})
	}
}

func TestProofListTraversalSizesAndBinding(t *testing.T) {
	scheme, err := kzg.NewScheme()
	if err != nil {
		t.Fatal(err)
	}
	registry := engine.NewRegistry()
	if err := registry.Register(scheme); err != nil {
		t.Fatal(err)
	}
	e := engine.New(registry)
	target, err := (cid.Prefix{Version: 1, Codec: cid.Raw, MhType: mh.SHA2_256, MhLength: -1}).Sum([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	d := maltcid.RootDescriptor{Layout: maltcid.Map, DerivationProfile: uint8(derivation.SHA256), Profile: maltcid.KZG4096}
	for _, depth := range []int{0, 2, 8} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			nodes := memory.NewNodes()
			root := target
			steps := make([][]byte, depth)
			for i := depth - 1; i >= 0; i-- {
				steps[i] = []byte(fmt.Sprintf("entry-%010d", i))
				root, err = e.Build(t.Context(), engine.State{Descriptor: d, Entries: []engine.Entry{{Label: steps[i], Target: root}}}, nodes)
				if err != nil {
					t.Fatal(err)
				}
			}
			if depth == 0 {
				root, err = e.Build(t.Context(), engine.State{Descriptor: d}, nodes)
				if err != nil {
					t.Fatal(err)
				}
			}
			q := protocol.AuthenticationRequest{Profile: protocol.AuthenticationPathProfile, Root: root.String(), Steps: steps, Operation: "resolve"}
			r, err := authentication.Execute(t.Context(), e, q, nodes)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := protocol.EncodeProofList(q, r)
			if err != nil {
				t.Fatal(err)
			}
			want := map[int]int{0: 1, 2: 192, 8: 828}[depth]
			if len(wire) != want {
				t.Fatalf("wire %d, want %d", len(wire), want)
			}
			var old bytes.Buffer
			if err := json.NewEncoder(&old).Encode(r); err != nil {
				t.Fatal(err)
			}
			t.Logf("HTTP body compact=%d B JSON=%d B", len(wire), old.Len())
			got, err := protocol.DecodeProofList(q, wire)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := authentication.Verify(e, q, got); !ok || err != nil {
				t.Fatal(ok, err)
			}
			answer, err := protocol.VerifyProofList(e, q, bytes.NewReader(wire))
			if err != nil || answer.Resolved.String() != r.Resolved {
				t.Fatal("stream traversal", err)
			}
			if depth > 0 {
				q.Steps[0] = []byte("different")
				if _, err := protocol.VerifyProofList(e, q, bytes.NewReader(wire)); err == nil {
					t.Fatal("stream accepted wrong label")
				}
				other, err := protocol.DecodeProofList(q, wire)
				if err == nil {
					if ok, _ := authentication.Verify(e, q, other); ok {
						t.Fatal("accepted evidence for another label")
					}
				}
			}
		})
	}
	// Two distinct keys diverge in the third radix-4096 digit. A third label
	// follows the same route to a foreign leaf, exercising nonempty absence.
	d.DerivationProfile = uint8(derivation.Direct)
	label, other := make([]byte, 32), make([]byte, 32)
	other[3] = 0x80
	nodes := memory.NewNodes()
	root, err := e.Build(t.Context(), engine.State{Descriptor: d, Entries: []engine.Entry{{Label: label, Target: target}, {Label: other, Target: target}}}, nodes)
	if err != nil {
		t.Fatal(err)
	}
	for _, present := range []bool{true, false} {
		selected := bytes.Clone(label)
		if !present {
			selected[31] = 1
		}
		q := protocol.AuthenticationRequest{Profile: protocol.AuthenticationPathProfile, Root: root.String(), Operation: "binding", Label: &selected}
		r, err := authentication.Execute(t.Context(), e, q, nodes)
		if err != nil {
			t.Fatal(err)
		}
		if r.Binding.Present != present || len(r.Binding.Proof.Nodes) != 3 {
			t.Fatal("unexpected multilevel fixture")
		}
		wire, err := protocol.EncodeProofList(q, r)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := protocol.VerifyProofList(e, q, bytes.NewReader(wire))
		if err != nil || !answer.Binding.Equals(r.Binding.Target) {
			t.Fatal("stream multilevel binding", err)
		}
		got, err := protocol.DecodeProofList(q, wire)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := authentication.Verify(e, q, got); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
}
