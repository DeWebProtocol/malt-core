package protocol_test

import (
	"bytes"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer/memory"
	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/auth/commitment/ipa"
	"github.com/dewebprotocol/malt-core/auth/commitment/kzg"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
	cid "github.com/ipfs/go-cid"
	mh "github.com/multiformats/go-multihash"
)

func rangeFixture(b testing.TB, id maltcid.ProfileID, n int) (protocol.AuthenticationRequest, []byte, *heapProbe) {
	b.Helper()
	var backend engine.Profile
	var verifier commitment.Verifier
	var err error
	if id == maltcid.KZG4096 {
		backend, err = kzg.NewScheme()
		if err == nil {
			verifier, err = kzg.NewVerifierScheme()
		}
	} else {
		backend, err = ipa.NewCommitterScheme(ipa.ProfileDirect)
		if err == nil {
			verifier, err = ipa.NewVerifierScheme()
		}
	}
	if err != nil {
		b.Fatal(err)
	}
	reg := engine.NewRegistry()
	if err = reg.Register(backend); err != nil {
		b.Fatal(err)
	}
	e := engine.New(reg)
	nodes := memory.NewNodes()
	state := engine.State{Descriptor: maltcid.RootDescriptor{Layout: maltcid.List, DerivationProfile: uint8(derivation.Direct), Profile: id}}
	for i := 0; i < n; i++ {
		target, err := (cid.Prefix{Version: 1, Codec: cid.Raw, MhType: mh.SHA2_256, MhLength: -1}).Sum([]byte(fmt.Sprint(i)))
		if err != nil {
			b.Fatal(err)
		}
		state.Entries = append(state.Entries, engine.Entry{Label: coordinate.EncodeIndex(uint64(i)), Target: target})
	}
	root, err := e.Build(b.Context(), state, nodes)
	if err != nil {
		b.Fatal(err)
	}
	q := protocol.AuthenticationRequest{Profile: protocol.AuthenticationPathProfile, Root: root.String(), Operation: "range", Start: new(uint64)}
	result, err := authentication.Execute(b.Context(), e, q, nodes)
	if err != nil {
		b.Fatal(err)
	}
	wire, err := protocol.EncodeProofList(q, result)
	if err != nil {
		b.Fatal(err)
	}
	return q, wire, &heapProbe{Verifier: verifier, id: id}
}

type heapProbe struct {
	commitment.Verifier
	id     maltcid.ProfileID
	sample func()
}

func (p *heapProbe) ProfileID() maltcid.ProfileID { return p.id }
func (p *heapProbe) VerifyIndex(root commitment.Value, index uint64, cell commitment.Cell, proof []byte) (bool, error) {
	if p.sample != nil {
		p.sample()
	}
	return p.Verifier.VerifyIndex(root, index, cell, proof)
}

func BenchmarkProofListVerify(b *testing.B) { benchmarkProofList(b, false) }

// Run separately with -benchtime=1x. Sample the live Go heap above a GC'd
// baseline at opening boundaries. Forced collections invalidate timings.
func BenchmarkProofListLiveHeap(b *testing.B) { benchmarkProofList(b, true) }

func liveHeap() int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func benchmarkProofList(b *testing.B, probe bool) {
	for _, id := range []maltcid.ProfileID{maltcid.KZG4096, maltcid.IPA256} {
		for _, n := range []int{8, 128} {
			b.Run(fmt.Sprintf("profile%d/n%d", id, n), func(b *testing.B) {
				q, wire, p := rangeFixture(b, id, n)
				reg := engine.NewRegistry()
				if err := reg.Register(p); err != nil {
					b.Fatal(err)
				}
				e := engine.New(reg)
				for _, mode := range []string{"buffered", "stream"} {
					b.Run(mode, func(b *testing.B) {
						run := func() { verifyRangeFixture(b, e, q, wire, n, mode) }
						run()
						b.ReportAllocs()
						var peak, heapPeak int64
						if probe {
							// A separate pass samples heap including transient allocations
							// at every opening, without forcing GC during verification.
							liveHeap()
							base := liveHeap()
							p.sample = func() {
								var m runtime.MemStats
								runtime.ReadMemStats(&m)
								heapPeak = max(heapPeak, int64(m.HeapAlloc)-base)
							}
							run()
							p.sample = nil
						}
						for b.Loop() {
							if probe {
								liveHeap()
								base := liveHeap()
								calls := 0
								p.sample = func() {
									if calls%n == 0 {
										peak = max(peak, liveHeap()-base)
									}
									calls++
								}
							}
							run()
							p.sample = nil
						}
						if probe {
							b.ReportMetric(float64(peak), "sampled-live-B")
							b.ReportMetric(float64(heapPeak), "sampled-heap-B")
						}
						b.ReportMetric(float64(len(wire)), "wire-B")
					})
				}
			})
		}
	}
}

func verifyRangeFixture(b *testing.B, e *engine.Engine, q protocol.AuthenticationRequest, wire []byte, n int, mode string) {
	if mode == "stream" {
		out, err := protocol.VerifyProofList(e, q, bytes.NewReader(wire))
		if err != nil || len(out.Segments) != n {
			b.Fatal(err)
		}
	} else {
		out, err := protocol.DecodeProofList(q, wire)
		if err != nil {
			b.Fatal(err)
		}
		ok, err := authentication.Verify(e, q, out)
		if err != nil || !ok || len(out.Range.Segments) != n {
			b.Fatal(err)
		}
	}
}

// Alternate which path runs first to reduce clock and GC drift between modes.
// Each iteration verifies the same response twice. Compare the two custom metrics.
func BenchmarkProofListPaired(b *testing.B) {
	for _, id := range []maltcid.ProfileID{maltcid.KZG4096, maltcid.IPA256} {
		for _, n := range []int{8, 128} {
			b.Run(fmt.Sprintf("profile%d/n%d", id, n), func(b *testing.B) {
				q, wire, p := rangeFixture(b, id, n)
				reg := engine.NewRegistry()
				if err := reg.Register(p); err != nil {
					b.Fatal(err)
				}
				e := engine.New(reg)
				modes := [2]string{"buffered", "stream"}
				for _, mode := range modes {
					verifyRangeFixture(b, e, q, wire, n, mode)
				}
				var elapsed [2]time.Duration
				first := 0
				for b.Loop() {
					for _, i := range [2]int{first, 1 - first} {
						start := time.Now()
						verifyRangeFixture(b, e, q, wire, n, modes[i])
						elapsed[i] += time.Since(start)
					}
					first = 1 - first
				}
				for i, mode := range modes {
					b.ReportMetric(float64(elapsed[i])/float64(b.N), mode+"-ns/op")
				}
			})
		}
	}
}
