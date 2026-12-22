package protocol_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"testing"
	"testing/iotest"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer/memory"
	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/auth/commitment/ipa"
	"github.com/dewebprotocol/malt-core/auth/commitment/kzg"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
	"github.com/dewebprotocol/malt-core/sdk/authentication/builtin"
	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

type rangeData struct {
	e       *engine.Engine
	store   *memory.Nodes
	q       protocol.AuthenticationRequest
	targets map[uint64]cid.Cid
}

func newRangeData(t testing.TB, id maltcid.ProfileID, count int, extra ...uint64) *rangeData {
	t.Helper()
	var scheme engine.Profile
	var err error
	if id == maltcid.IPA256 {
		scheme, err = ipa.NewCommitterScheme(ipa.ProfileDirect)
	} else {
		scheme, err = kzg.NewScheme()
	}
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	if err := reg.Register(scheme); err != nil {
		t.Fatal(err)
	}
	f := &rangeData{e: engine.New(reg), store: memory.NewNodes(), targets: map[uint64]cid.Cid{}}
	st := engine.State{Descriptor: maltcid.RootDescriptor{Layout: maltcid.List, DerivationProfile: uint8(derivation.Direct), Profile: id}}
	for i := 0; i < count+len(extra); i++ {
		idx := uint64(i)
		if i >= count {
			idx = extra[i-count]
		}
		target, err := (cid.Prefix{Version: 1, Codec: cid.Raw, MhType: mh.SHA2_256, MhLength: -1}).Sum(coordinate.EncodeIndex(idx))
		if err != nil {
			t.Fatal(err)
		}
		f.targets[idx] = target
		st.Entries = append(st.Entries, engine.Entry{Label: coordinate.EncodeIndex(idx), Target: target})
	}
	root, err := f.e.Build(t.Context(), st, f.store)
	if err != nil {
		t.Fatal(err)
	}
	f.q = protocol.AuthenticationRequest{Profile: protocol.AuthenticationPathProfile, Operation: "range", Root: root.String(), Start: new(uint64)}
	return f
}

func (f *rangeData) interval(start, end uint64) { f.q.Start = &start; f.q.End = &end }
func (f *rangeData) encode(t testing.TB, policy tree.RangePolicy) []byte {
	t.Helper()
	data, err := protocol.ProveHybridRange(t.Context(), f.e, f.q, f.store, policy)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func (f *rangeData) check(t *testing.T, policy tree.RangePolicy) protocol.VerifiedRange {
	t.Helper()
	raw := f.encode(t, policy)
	r, err := protocol.VerifyHybridRange(t.Context(), f.e, f.q, iotest.OneByteReader(bytes.NewReader(raw)), policy)
	if err != nil {
		t.Fatal(err)
	}
	end := r.Metadata.Count
	if f.q.End != nil {
		end = *f.q.End
	}
	if uint64(len(r.Segments)) != end-*f.q.Start {
		t.Fatal("wrong result length")
	}
	for i, v := range r.Segments {
		if !v.Equals(f.targets[*f.q.Start+uint64(i)]) {
			t.Fatal("wrong result", i)
		}
	}
	return r
}
func (f *rangeData) reject(t *testing.T, raw []byte, p tree.RangePolicy) {
	t.Helper()
	r, err := protocol.VerifyHybridRange(t.Context(), f.e, f.q, bytes.NewReader(raw), p)
	if err == nil || !reflect.DeepEqual(r, protocol.VerifiedRange{}) {
		t.Fatal("accepted invalid or partial response")
	}
}

func TestHybridRange(t *testing.T) {
	for _, id := range []maltcid.ProfileID{maltcid.IPA256, maltcid.KZG4096} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			profile, _ := maltcid.Profile(id)
			c := uint64(profile.Slots)
			f := newRangeData(t, id, 2*int(c)+3)
			p := tree.RangePolicy{CanCommit: true}
			f.interval(c-1, 2*c+1)
			r := f.check(t, p)
			if r.CommittedPages != 1 || r.OpenedPositions != 2 || len(r.Anchors) != 3 || r.Anchors[1].Start() != c {
				t.Fatalf("unexpected mix %d %d", r.CommittedPages, r.OpenedPositions)
			}
			f.interval(c, c+1)
			cached := tree.RangePolicy{ReusePage: true, Anchor: &r.Anchors[1]}
			f.check(t, cached)
			cached.CanCommit = true
			cached.CommitAt = 1
			cached.MaxExtraPositions = c - 1
			raw := f.encode(t, cached)
			if f.check(t, cached).CommittedPages != 1 {
				t.Fatal("cached page missing")
			}
			bad := cached
			bad.Anchor = &r.Anchors[0]
			f.reject(t, raw, bad)
			bad.Anchor = nil
			f.reject(t, raw, bad)
			bad = cached
			bad.MaxExtraPositions--
			f.reject(t, raw, bad)
			bad = cached
			bad.CanCommit = false
			f.reject(t, raw, bad)
			f.reject(t, raw[:len(raw)-1], cached)
			f.reject(t, append(bytes.Clone(raw), 0), cached)
			raw[len(raw)-1] ^= 1
			f.reject(t, raw, cached)
			f.interval(c-1, c+1)
			if _, err := protocol.ProveHybridRange(t.Context(), f.e, f.q, f.store, cached); err == nil {
				t.Fatal("cross-page reuse")
			}
			f.interval(0, 1)
			full := tree.RangePolicy{CanCommit: true, WholeList: true, MaxExtraPositions: 2*c + 2}
			if !f.check(t, full).WholeList {
				t.Fatal("expected full list")
			}
			all := f.encode(t, full)
			f.reject(t, all, p)
			all[len(all)-1] ^= 1
			f.reject(t, all, full)
			verifyOnly, err := builtin.NewVerifier(id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = protocol.VerifyHybridRange(t.Context(), verifyOnly, f.q, bytes.NewReader(f.encode(t, tree.RangePolicy{})), tree.RangePolicy{}); err != nil {
				t.Fatal(err)
			}
			if _, err = protocol.VerifyHybridRange(t.Context(), verifyOnly, f.q, bytes.NewReader(f.encode(t, full)), full); err == nil {
				t.Fatal("missing committer")
			}
			// Page and point proofs share the parent path. Dense targets cost 36 bytes each.
			p.MaxExtraPositions = c
			cross := uint64(16)
			if id == maltcid.KZG4096 {
				cross = 1756
			}
			f.interval(0, cross)
			if f.check(t, p).CommittedPages != 1 {
				t.Fatal("byte crossover")
			}
			f.interval(0, 1)
			if f.check(t, p).CommittedPages != 0 {
				t.Fatal("unexpected overfetch")
			}
			p.CommitAt = 1
			p.MaxExtraPositions = 0
			if f.check(t, p).CommittedPages != 0 {
				t.Fatal("unauthorized overfetch")
			}
		})
	}
}

func TestHybridMaximumPage(t *testing.T) {
	f := newRangeData(t, maltcid.IPA256, 0, 0, tree.MaxRangeSegments-1)
	p := tree.RangePolicy{CanCommit: true}
	if r := f.check(t, p); !r.WholeList || len(r.Segments) != tree.MaxRangeSegments {
		t.Fatal("maximum List page")
	}
	f = newRangeData(t, maltcid.IPA256, 0, tree.MaxRangeSegments)
	if _, err := protocol.ProveHybridRange(t.Context(), f.e, f.q, f.store, p); err == nil {
		t.Fatal("unbounded omitted end")
	}
}

func TestHybridSparseRange(t *testing.T) {
	p := tree.RangePolicy{CanCommit: true}
	f := newRangeData(t, maltcid.IPA256, 0, 0, 2, 900)
	if r := f.check(t, p); !r.WholeList || r.Metadata.Count != 901 {
		t.Fatal("sparse full list")
	}
	f.interval(1, 899)
	r := f.check(t, tree.RangePolicy{CanCommit: true, CommitAt: 1, MaxExtraPositions: 3})
	if r.CommittedPages != 2 {
		t.Fatal("sparse pages")
	}
	f.interval(1, 4)
	f.check(t, tree.RangePolicy{})
	f.interval(900, 900)
	f.check(t, p)
	f = newRangeData(t, maltcid.IPA256, 0, math.MaxUint64-1)
	f.interval(math.MaxUint64-3, math.MaxUint64)
	f.check(t, tree.RangePolicy{CanCommit: true, CommitAt: 1, MaxExtraPositions: 255})
	f.interval(0, 4)
	f.check(t, p)
	f = newRangeData(t, maltcid.IPA256, 0)
	f.check(t, p)
	f.check(t, tree.RangePolicy{CanCommit: true, WholeList: true})
}

func TestHybridEnvelope(t *testing.T) {
	f := newRangeData(t, maltcid.IPA256, 513)
	f.interval(0, 1)
	p := tree.RangePolicy{}
	raw := f.encode(t, p)
	for _, i := range []int{0, 5, 7, 16, len(raw) - 1} {
		bad := bytes.Clone(raw)
		bad[i] ^= 0x7f
		f.reject(t, bad, p)
	}
	f.reject(t, append(append(bytes.Clone(raw[:5]), 0x80, 0), raw[6:]...), p)
	r := f.check(t, p)
	warm := tree.RangePolicy{ReusePage: true, Anchor: &r.Anchors[0]}
	cached := f.encode(t, warm)
	f.interval(1, 2)
	f.reject(t, cached, warm)
	f.interval(0, 1)
	other := newRangeData(t, maltcid.IPA256, 514)
	other.interval(0, 1)
	other.reject(t, cached, warm)
	f.interval(255, 257)
	// Either edge can consume this allowance, but the two cannot both do so.
	p = tree.RangePolicy{CanCommit: true, CommitAt: 1, MaxExtraPositions: 255}
	if r := f.check(t, p); r.CommittedPages != 1 || r.OpenedPositions != 1 {
		t.Fatal("cumulative extra positions")
	}
	both := p
	both.MaxExtraPositions *= 2
	f.reject(t, f.encode(t, both), p)
}

func TestHybridTraversal(t *testing.T) {
	f := newRangeData(t, maltcid.IPA256, 4)
	label := []byte("file")
	st := engine.State{Descriptor: maltcid.RootDescriptor{Layout: maltcid.Map, DerivationProfile: uint8(derivation.SHA256), Profile: maltcid.IPA256}, Entries: []engine.Entry{{Label: label, Target: cid.MustParse(f.q.Root)}}}
	root, err := f.e.Build(t.Context(), st, f.store)
	if err != nil {
		t.Fatal(err)
	}
	f.q.Root = root.String()
	f.q.Steps = [][]byte{label}
	policy := tree.RangePolicy{CanCommit: true}
	f.check(t, policy)
	raw := f.encode(t, policy)
	f.q.Steps = [][]byte{[]byte("wrong")}
	f.reject(t, raw, policy)
	absent := f.encode(t, policy)
	out, err := protocol.VerifyHybridRange(t.Context(), f.e, f.q, bytes.NewReader(absent), policy)
	if err != nil || out.AbsentStep == nil || *out.AbsentStep != 0 || out.Resolved.Defined() {
		t.Fatal("absence", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := protocol.VerifyHybridRange(ctx, f.e, f.q, bytes.NewReader(absent), policy); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestHybridCompetingEdges(t *testing.T) {
	f := newRangeData(t, maltcid.IPA256, 512)
	// At 240 both edges individually fit. The last saves 255 openings
	// for one extra slot. Spending the allowance on the first saves only 16.
	for _, tc := range []struct {
		start, end, budget uint64
		points             int
	}{
		{240, 511, 239, 16}, {240, 511, 240, 16}, {240, 511, 241, 0},
		{1, 272, 240, 16},
	} {
		f.interval(tc.start, tc.end)
		p := tree.RangePolicy{CanCommit: true, MaxExtraPositions: tc.budget}
		if r := f.check(t, p); r.OpenedPositions != tc.points {
			t.Fatalf("%+v: %d openings", tc, r.OpenedPositions)
		}
	}
	// A short final leaf competes with a full-width first leaf.
	f = newRangeData(t, maltcid.IPA256, 280)
	f.interval(240, 279)
	if r := f.check(t, tree.RangePolicy{CanCommit: true, MaxExtraPositions: 240}); r.OpenedPositions != 16 {
		t.Fatal("tail geometry")
	}
	f.interval(254, 260)
	if r := f.check(t, tree.RangePolicy{CanCommit: true, MaxExtraPositions: 254, CommitAt: 1}); r.OpenedPositions != 2 {
		t.Fatal("CommitAt priority")
	}
}

type observedVerifier struct {
	*ipa.VerifierScheme
	calls, zero int
	cancel      context.CancelFunc
}

func (v *observedVerifier) VerifyIndex(c commitment.Value, index uint64, cell commitment.Cell, proof []byte) (bool, error) {
	v.calls++
	if index == 0 {
		v.zero++
	}
	valid, err := v.VerifierScheme.VerifyIndex(c, index, cell, proof)
	if v.cancel != nil {
		v.cancel()
	}
	return valid, err
}
func observingEngine(t *testing.T) (*engine.Engine, *observedVerifier) {
	t.Helper()
	s, err := ipa.NewVerifierScheme()
	if err != nil {
		t.Fatal(err)
	}
	v := &observedVerifier{VerifierScheme: s}
	reg := engine.NewRegistry()
	if err := reg.Register(v); err != nil {
		t.Fatal(err)
	}
	return engine.New(reg), v
}
func TestHybridCancelDuringTraversal(t *testing.T) {
	f := newRangeData(t, maltcid.IPA256, 3)
	label := []byte("child")
	for range 3 {
		st := engine.State{Descriptor: maltcid.RootDescriptor{Layout: maltcid.Map, DerivationProfile: uint8(derivation.SHA256), Profile: maltcid.IPA256}, Entries: []engine.Entry{{Label: label, Target: cid.MustParse(f.q.Root)}}}
		root, err := f.e.Build(t.Context(), st, f.store)
		if err != nil {
			t.Fatal(err)
		}
		f.q.Root = root.String()
		f.q.Steps = append(f.q.Steps, label)
	}
	p := tree.RangePolicy{}
	raw := f.encode(t, p)
	e, v := observingEngine(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	v.cancel = cancel
	out, err := protocol.VerifyHybridRange(ctx, e, f.q, bytes.NewReader(raw), p)
	if !errors.Is(err, context.Canceled) || v.calls != 1 || !reflect.DeepEqual(out, protocol.VerifiedRange{}) {
		t.Fatal("cancellation", v.calls, err)
	}
}

func TestRangeSharedMetadata(t *testing.T) {
	f := newRangeData(t, maltcid.IPA256, 512)
	f.interval(1, 9) // No selected content slot is zero.
	r, err := authentication.Execute(t.Context(), f.e, f.q, f.store)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protocol.EncodeProofList(f.q, r)
	if err != nil {
		t.Fatal(err)
	}
	e, v := observingEngine(t)
	out, err := protocol.VerifyProofList(e, f.q, bytes.NewReader(raw))
	if err != nil || len(out.Segments) != 8 || v.zero != 1 || v.calls != 17 {
		t.Fatal("stream", v.zero, v.calls, err)
	}
	v.calls, v.zero = 0, 0
	if ok, err := authentication.Verify(e, f.q, r); err != nil || !ok || v.zero != 1 || v.calls != 17 {
		t.Fatal("typed", v.zero, v.calls, err)
	}
	// A changed per-segment witness must not inherit the cached verification.
	n := &r.Range.Segments[0].Proof.Nodes[0]
	n.MetadataProof = bytes.Clone(n.MetadataProof)
	n.MetadataProof[0] ^= 1
	if ok, _ := authentication.Verify(e, f.q, r); ok {
		t.Fatal("accepted modified metadata witness")
	}
	n.MetadataProof[0] ^= 1
	n.Metadata = bytes.Clone(n.Metadata)
	n.Metadata[8] ^= 1
	if ok, _ := authentication.Verify(e, f.q, r); ok {
		t.Fatal("accepted modified count")
	}
}
