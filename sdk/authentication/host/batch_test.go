package host

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
	cid "github.com/ipfs/go-cid"
)

func TestBatchHostChecksDependenciesAndMaterializations(t *testing.T) {
	ctx := t.Context()
	host, err := newComputer(string(maltcid.BackendKindIPA))
	if err != nil {
		t.Fatal(err)
	}
	jsonBytes := func(v any) []byte {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	makeCandidate := func(target cid.Cid) protocol.AuthenticationCandidate {
		t.Helper()
		state := engine.State{
			Descriptor: maltcid.RootDescriptor{Layout: maltcid.Map, Profile: maltcid.IPA256, DerivationProfile: uint8(derivation.SHA256)},
			Entries:    []engine.Entry{{Label: []byte("child"), Target: target}},
		}
		c, err := authentication.Prepare(ctx, host.authEngine, state)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	child := makeCandidate(cid.MustParse("bafkqaaa"))
	parent := makeCandidate(cid.MustParse(child.Root))
	b := protocol.AuthenticationBatch{Profile: protocol.AuthenticationBatchProfile, TransactionID: "host-test", Base: child.Root, Root: parent.Root, Candidates: []protocol.AuthenticationCandidate{child, parent}}
	raw := jsonBytes(b)
	want, err := b.Digest()
	if err != nil {
		t.Fatal(err)
	}
	got, err := host.ValidateBatch(ctx, raw)
	if err != nil || string(got) != want {
		t.Fatalf("digest mismatch: %q %v", got, err)
	}
	receipt := protocol.AuthenticationReceipt{Profile: protocol.AuthenticationReceiptProfile, TransactionID: b.TransactionID, Base: b.Base, Root: b.Root, Digest: want, DurableBoundary: "commit"}
	if root, err := ValidateReceipt(raw, jsonBytes(receipt)); err != nil || string(root) != b.Root {
		t.Fatalf("receipt: %q %v", root, err)
	}
	receipt.Digest = strings.Repeat("0", 64)
	if _, err := ValidateReceipt(raw, jsonBytes(receipt)); err == nil {
		t.Fatal("accepted wrong digest")
	}
	receipt.Digest = want

	for _, kind := range []string{"target", "payload", "lineage", "duplicate"} {
		bad := b
		bad.Candidates = []protocol.AuthenticationCandidate{child, parent}
		switch kind {
		case "target":
			bad.Candidates = []protocol.AuthenticationCandidate{parent, child}
			bad.Root = child.Root
		case "payload":
			bad.Candidates[0].State.PayloadCID = cid.MustParse(parent.Root)
		case "lineage":
			bad.Candidates[0].Previous = parent.Root
		case "duplicate":
			bad.Candidates[0] = parent
		}
		data := jsonBytes(bad)
		if _, digest, err := protocol.DecodeAuthenticationBatchWithDigest(data); err == nil || digest != "" {
			t.Fatalf("decoded invalid %s", kind)
		}
		if digest, err := host.ValidateBatch(ctx, data); err == nil || digest != nil {
			t.Fatalf("host accepted invalid %s", kind)
		}
		if _, err := bad.Digest(); err == nil {
			t.Fatalf("typed digest accepted invalid %s", kind)
		}
	}
	// A well-formed batch can still lie about the state committed by its Root.
	b.Candidates[1].State.Entries[0].Target = cid.MustParse("bafkqaaa")
	changed := jsonBytes(b)
	if _, err := b.Digest(); err != nil {
		t.Fatalf("fixture should be structurally valid: %v", err)
	}
	if digest, err := host.ValidateBatch(ctx, changed); err == nil || digest != nil {
		t.Fatal("released digest before verifying materialization")
	}
	if _, err := ValidateReceipt(changed, jsonBytes(receipt)); err == nil {
		t.Fatal("accepted receipt for previous contents")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := host.ValidateBatch(cancelled, raw); err != context.Canceled {
		t.Fatalf("cancelled: %v", err)
	}
}
