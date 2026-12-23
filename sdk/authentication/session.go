package authentication

import (
	"context"
	"errors"
	"math"
	"strconv"
	"sync"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	cid "github.com/ipfs/go-cid"
)

// SessionLimits bound retained candidates and their conservative state charge.
// Shared subtrees are charged to every candidate; this is intentionally not an
// allocator-exact metric. Zero fields select the defaults.
type SessionLimits struct {
	MaxCandidates int
	MaxStateBytes uint64
}
type Handle struct {
	ID   string
	Root cid.Cid
}

// Session is a local, bounded set of immutable writer branches. Handles never
// imply publication or trusted-root acceptance. Discard releases a branch;
// Clear releases all branches and invalidates pending operations without
// reusing a previously issued handle. Discard invalidates pending edits of
// that base. Their reservations remain charged until the operations exit.
type Session struct {
	mu       sync.Mutex
	pending  int
	reserved uint64
	epoch    uint64
	engine   *engine.Engine
	limits   SessionLimits
	writers  map[string]*Writer
	charge   uint64
	next     uint64
}

func NewSession(e *engine.Engine, limits SessionLimits) (*Session, error) {
	if e == nil || e.Tree == nil {
		return nil, errors.New("authentication engine is required")
	}
	if limits.MaxCandidates == 0 {
		limits.MaxCandidates = 64
	}
	if limits.MaxStateBytes == 0 {
		limits.MaxStateBytes = 64 << 20
	}
	if limits.MaxCandidates < 1 {
		return nil, errors.New("candidate limit must be positive")
	}
	return &Session{engine: e, limits: limits, writers: make(map[string]*Writer)}, nil
}
func (s *Session) capacity() error {
	if len(s.writers)+s.pending >= s.limits.MaxCandidates || s.next == math.MaxUint64 {
		return errors.New("authentication session candidate capacity exceeded")
	}
	return nil
}
func (s *Session) retain(w *Writer) (Handle, error) {
	charge := w.stateCharge()
	if charge > s.limits.MaxStateBytes-s.charge-s.reserved {
		return Handle{}, errStateLimit
	}
	s.next++
	id := strconv.FormatUint(s.next, 10)
	s.writers[id] = w
	s.charge += charge
	return Handle{ID: id, Root: w.Root()}, nil
}

// A reservation owns one pending handle. Only the operation using it writes
// held. The session totals, epoch and handle table are protected by mu.
type reservation struct {
	s                      *Session
	epoch, held, available uint64
	base                   string
}

var errInvalidated = errors.New("authentication session cleared or base discarded during operation")

func (r *reservation) valid() bool {
	return r.epoch == r.s.epoch && (r.base == "" || r.s.writers[r.base] != nil)
}

func (r *reservation) grow(total uint64) error {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !r.valid() {
		return errInvalidated
	}
	if total <= r.held {
		return nil
	}
	extra := total - r.held
	if extra > s.limits.MaxStateBytes-s.charge-s.reserved {
		return errStateLimit
	}
	s.reserved += extra
	r.held = total
	return nil
}

// Reserve the smallest possible root before constructing vectors. Later
// calls include the actual cells and every retained child occurrence.
func (r *reservation) vectors(id maltcid.ProfileID, state uint64) (func(uint64) error, error) {
	p, err := maltcid.Profile(id)
	if err != nil {
		return nil, err
	}
	reserve := func(n uint64) error {
		if n > math.MaxUint64-state {
			return errStateLimit
		}
		return r.grow(state + n)
	}
	return reserve, reserve(materializer.VectorOverhead(p.Slots, p.CommitmentSize))
}

func (s *Session) run(ctx context.Context, base string, fn func(*reservation, *Writer) (*Writer, error)) (h Handle, err error) {
	if err = ctx.Err(); err != nil {
		return Handle{}, err
	}
	s.mu.Lock()
	w := s.writers[base]
	if base != "" && w == nil {
		s.mu.Unlock()
		return Handle{}, errors.New("unknown authentication handle")
	}
	if err = s.capacity(); err != nil {
		s.mu.Unlock()
		return Handle{}, err
	}
	r := &reservation{s: s, base: base, epoch: s.epoch, available: s.limits.MaxStateBytes - s.charge - s.reserved}
	s.pending++
	s.mu.Unlock()

	var next *Writer
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pending--
		s.reserved -= r.held
		if err != nil || next == nil {
			return
		}
		if !r.valid() {
			err = errInvalidated
			return
		}
		if err = ctx.Err(); err != nil {
			return
		}
		if err = s.capacity(); err != nil {
			return
		}
		h, err = s.retain(next)
	}()
	next, err = fn(r, w)
	return
}

func (s *Session) Build(ctx context.Context, state engine.State) (Handle, error) {
	return s.run(ctx, "", func(r *reservation, _ *Writer) (*Writer, error) {
		base, _, err := stateCost(ctx, state, r.available)
		if err != nil {
			return nil, err
		}
		reserve, err := r.vectors(state.Descriptor.Profile, base)
		if err != nil {
			return nil, err
		}
		return buildWriter(ctx, s.engine, state, reserve)
	})
}
func (s *Session) Import(ctx context.Context, candidate protocol.AuthenticationCandidate) (Handle, error) {
	return s.run(ctx, "", func(r *reservation, _ *Writer) (*Writer, error) {
		charge, err := candidateCharge(ctx, candidate, r.available)
		if err != nil {
			return nil, err
		}
		if err := r.grow(charge); err != nil {
			return nil, err
		}
		return newCheckedWriter(ctx, s.engine, candidate)
	})
}
func (s *Session) Apply(ctx context.Context, base string, delta Delta) (Handle, error) {
	if base == "" {
		return Handle{}, errors.New("unknown authentication handle")
	}
	return s.run(ctx, base, func(r *reservation, w *Writer) (*Writer, error) {
		return w.apply(ctx, delta, r)
	})
}
func (s *Session) Export(ctx context.Context, id string) (protocol.AuthenticationCandidate, error) {
	s.mu.Lock()
	w := s.writers[id]
	s.mu.Unlock()
	if w == nil {
		return protocol.AuthenticationCandidate{}, errors.New("unknown authentication handle")
	}
	return w.Export(ctx)
}
func (s *Session) Discard(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.writers[id]
	if w == nil {
		return errors.New("unknown authentication handle")
	}
	s.charge -= w.stateCharge()
	delete(s.writers, id)
	return nil
}
func (s *Session) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writers = make(map[string]*Writer)
	s.charge = 0
	s.epoch++
}
func (w *Writer) stateCharge() uint64 {
	total := w.nodes.StateCharge()
	payloadBytes := uint64(w.metadata.PayloadCID.ByteLen())
	if math.MaxUint64-total < payloadBytes {
		return math.MaxUint64
	}
	total += payloadBytes
	if w.bindings != nil {
		if math.MaxUint64-total < w.bindings.charge {
			return math.MaxUint64
		}
		total += w.bindings.charge
	}
	return total
}
