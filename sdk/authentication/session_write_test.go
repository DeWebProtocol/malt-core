package authentication_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/auth/commitment/ipa"
	"github.com/dewebprotocol/malt-core/auth/commitment/kzg"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
	cid "github.com/ipfs/go-cid"
)

type observedCommitter struct {
	commitment.Backend
	id      maltcid.ProfileID
	observe func()
}

func (c *observedCommitter) ProfileID() maltcid.ProfileID { return c.id }

func (c *observedCommitter) Commit(cells []commitment.Cell) (commitment.Value, error) {
	if c.observe != nil {
		c.observe()
	}
	return c.Backend.Commit(cells)
}

func sessionFixture(t *testing.T) (*engine.Engine, *observedCommitter, engine.State) {
	t.Helper()
	scheme, err := ipa.NewCommitterScheme(ipa.ProfileDirect)
	if err != nil {
		t.Fatal(err)
	}
	c := &observedCommitter{Backend: scheme, id: maltcid.IPA256}
	profiles := engine.NewRegistry()
	if err := profiles.Register(c); err != nil {
		t.Fatal(err)
	}
	e := engine.New(profiles)
	state := engine.State{Descriptor: maltcid.RootDescriptor{Layout: maltcid.List, Profile: maltcid.IPA256, DerivationProfile: uint8(derivation.Direct)}}
	// Three logical pages, the first two sharing a physical vector.
	for _, i := range []uint64{0, 256, 513} {
		state.Entries = append(state.Entries, engine.Entry{Label: coordinate.EncodeIndex(i), Target: cid.MustParse("bafkqaaa")})
	}
	return e, c, state
}

func sessionWithLimit(t *testing.T, e *engine.Engine, n uint64) *authentication.Session {
	t.Helper()
	s, err := authentication.NewSession(e, authentication.SessionLimits{MaxStateBytes: n})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSessionWriteBudget(t *testing.T) {
	e, c, state := sessionFixture(t)
	ctx := t.Context()
	w, err := authentication.BuildWriter(ctx, e, state)
	if err != nil {
		t.Fatal(err)
	}
	n := w.StateCharge()
	calls := 0
	c.observe = func() { calls++ }
	for _, tc := range []struct {
		limit   uint64
		commits int
	}{{1, 0}, {n / 2, 1}, {n - 1, 3}, {n, 4}} {
		s := sessionWithLimit(t, e, tc.limit)
		calls = 0
		h, err := s.Build(ctx, state)
		if (err == nil) != (tc.limit == n) || calls != tc.commits {
			t.Fatalf("limit %d: commits %d, err %v", tc.limit, calls, err)
		}
		if err == nil && !h.Root.Equals(w.Root()) {
			t.Fatal("wrong build root")
		}
	}
	other := cid.MustParse("bafkreigh2akiscaildcw4535x7k5vfhq56bqddhziq3p4mwfmlz4vfu2ta")
	replace := engine.Change{Label: state.Entries[2].Label, Before: state.Entries[2].Target, After: other}
	cut := uint64(1)
	deltas := []authentication.Delta{
		{Changes: []engine.Change{replace}},
		{Count: &cut},
		{Changes: []engine.Change{{Label: state.Entries[0].Label, Before: state.Entries[0].Target, After: other}}, Count: &cut, PayloadCID: &other},
		{PayloadCID: &other},
		{},
	}
	for i, d := range deltas {
		next, err := w.Apply(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		for _, remaining := range []uint64{1, next.StateCharge() - 1, next.StateCharge()} {
			s := sessionWithLimit(t, e, n+remaining)
			h, err := s.Build(ctx, state)
			if err != nil {
				t.Fatal(err)
			}
			calls = 0
			got, err := s.Apply(ctx, h.ID, d)
			if (err == nil) != (remaining == next.StateCharge()) {
				t.Fatalf("case %d, remaining %d: %v", i, remaining, err)
			}
			if err == nil && !got.Root.Equals(next.Root()) {
				t.Fatal("wrong apply root")
			}
			if remaining == 1 && calls != 0 {
				t.Fatal("impossible edit reached backend")
			}
			if i == 0 && remaining == next.StateCharge()-1 && calls != 1 {
				t.Fatalf("unchanged shared child charges missed before root, commits %d", calls)
			}
			if err := s.Discard(h.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Build(ctx, state); err != nil {
				t.Fatalf("leaked reservation: %v", err)
			}
		}
	}
}

func TestSessionWriteDoesNotHoldLock(t *testing.T) {
	for _, edit := range []bool{false, true} {
		t.Run(fmt.Sprintf("edit=%t", edit), func(t *testing.T) {
			e, c, state := sessionFixture(t)
			ctx := t.Context()
			w, err := authentication.BuildWriter(ctx, e, state)
			if err != nil {
				t.Fatal(err)
			}
			s := sessionWithLimit(t, e, 2*w.StateCharge())
			base, err := s.Build(ctx, state)
			if err != nil {
				t.Fatal(err)
			}
			entered, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			c.observe = sync.OnceFunc(func() { close(entered); <-resume })
			done := make(chan error, 1)
			go func() {
				var err error
				if edit {
					_, err = s.Apply(ctx, base.ID, authentication.Delta{Changes: []engine.Change{{Label: state.Entries[2].Label, Before: state.Entries[2].Target}}})
				} else {
					_, err = s.Build(ctx, state)
				}
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("backend not reached: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("write blocked")
			}
			concurrent := make(chan error, 1)
			go func() {
				if _, err := s.Export(ctx, base.ID); err != nil {
					concurrent <- err
					return
				}
				if _, err := s.Import(ctx, w.Candidate()); err == nil {
					concurrent <- fmt.Errorf("pending bytes reused")
					return
				}
				if edit {
					concurrent <- s.Discard(base.ID)
				} else {
					s.Clear()
					concurrent <- nil
				}
			}()
			select {
			case err := <-concurrent:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("backend held session lock")
			}
			release()
			if err := <-done; err == nil {
				t.Fatal("invalidated operation retained")
			}
			if _, err := s.Build(ctx, state); err != nil {
				t.Fatalf("reservation not released: %v", err)
			}
		})
	}
}

func TestSessionPromotesAcrossListLevels(t *testing.T) {
	e, _, state := sessionFixture(t)
	for i, index := range []uint64{0, 1, 65536} {
		state.Entries[i].Label = coordinate.EncodeIndex(index)
	}
	ctx := t.Context()
	base, err := authentication.BuildWriter(ctx, e, state)
	if err != nil {
		t.Fatal(err)
	}
	one := state
	one.Entries = state.Entries[:1]
	want, err := authentication.BuildWriter(ctx, e, one)
	if err != nil {
		t.Fatal(err)
	}
	count := uint64(1)
	for _, delta := range []authentication.Delta{
		{Count: &count},
		{Changes: []engine.Change{
			{Label: state.Entries[1].Label, Before: state.Entries[1].Target},
			{Label: state.Entries[2].Label, Before: state.Entries[2].Target},
		}},
	} {
		s := sessionWithLimit(t, e, base.StateCharge()+want.StateCharge())
		h, err := s.Build(ctx, state)
		if err != nil {
			t.Fatal(err)
		}
		next, err := s.Apply(ctx, h.ID, delta)
		if err != nil || !next.Root.Equals(want.Root()) {
			t.Fatalf("promotion at exact quota: %v", err)
		}
	}
}

func TestSessionReservesDeepListGrowth(t *testing.T) {
	for _, id := range []maltcid.ProfileID{maltcid.IPA256, maltcid.KZG4096} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			var backend commitment.Backend
			var err error
			if id == maltcid.IPA256 {
				backend, err = ipa.NewCommitterScheme(ipa.ProfileDirect)
			} else {
				backend, err = kzg.NewScheme()
			}
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			registry := engine.NewRegistry()
			if err := registry.Register(&observedCommitter{Backend: backend, id: id, observe: func() { calls++ }}); err != nil {
				t.Fatal(err)
			}
			e := engine.New(registry)
			ctx := t.Context()
			state := engine.State{Descriptor: maltcid.RootDescriptor{Layout: maltcid.List, Profile: id, DerivationProfile: uint8(derivation.Direct)}}
			base, err := authentication.BuildWriter(ctx, e, state)
			if err != nil {
				t.Fatal(err)
			}
			// Each branch has a long chain with only child zero. None of
			// these pages can be discarded while growing an empty List.
			var delta authentication.Delta
			for i := uint64(1); i <= 4; i++ {
				delta.Changes = append(delta.Changes, engine.Change{Label: coordinate.EncodeIndex(i << 60), After: cid.MustParse("bafkqaaa")})
			}
			want, err := base.Apply(ctx, delta)
			if err != nil {
				t.Fatal(err)
			}
			for _, room := range []uint64{4*base.StateCharge() + 4096, want.StateCharge()} {
				s := sessionWithLimit(t, e, base.StateCharge()+room)
				h, err := s.Build(ctx, state)
				if err != nil {
					t.Fatal(err)
				}
				calls = 0
				got, err := s.Apply(ctx, h.ID, delta)
				if room == want.StateCharge() {
					if err != nil || !got.Root.Equals(want.Root()) {
						t.Fatalf("exact quota: %v", err)
					}
				} else if err == nil || calls > 4 {
					t.Fatalf("insufficient quota: %d commitments, %v", calls, err)
				}
			}
		})
	}
}
