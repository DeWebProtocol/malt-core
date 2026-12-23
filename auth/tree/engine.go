// Package tree implements the Map and List authentication layouts for one ArcSet.
// Coordinates select authenticated slots; Map leaves bind original label
// bytes and targets. Coordinate derivation is an injected pure capability;
// application interpretation, graph traversal and persistence belong to callers.
package tree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"sync"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

// Profile identifies an installed implementation independently of its capabilities.
// A KZG/IPA algorithm name or vector capacity alone is not sufficient.
type Profile interface {
	MaxValues() int
	ProfileID() maltcid.ProfileID
}

type Registry struct {
	mu      sync.RWMutex
	schemes map[maltcid.ProfileID]Profile
}

func NewRegistry() *Registry { return &Registry{schemes: make(map[maltcid.ProfileID]Profile)} }
func (r *Registry) Register(s Profile) error {
	if r == nil || s == nil || (reflect.ValueOf(s).Kind() == reflect.Ptr && reflect.ValueOf(s).IsNil()) {
		return errors.New("profile registry and implementation are required")
	}
	p, err := maltcid.Profile(s.ProfileID())
	if err != nil {
		return err
	}
	if p.Slots != s.MaxValues() {
		return errors.New("implementation capacity does not match VC profile")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.schemes[p.ID]; exists {
		return fmt.Errorf("VC profile %d is already registered", p.ID)
	}
	if r.schemes == nil {
		r.schemes = make(map[maltcid.ProfileID]Profile)
	}
	r.schemes[p.ID] = s
	return nil
}
func (r *Registry) lookup(id maltcid.ProfileID) (Profile, error) {
	if r == nil {
		return nil, errors.New("profile registry is nil")
	}
	r.mu.RLock()
	s := r.schemes[id]
	r.mu.RUnlock()
	if s == nil {
		return nil, fmt.Errorf("VC profile %d is not installed", id)
	}
	return s, nil
}

// Deriver computes coordinates under the Root's derivation profile. It must be
// deterministic and must not normalize or reinterpret application label bytes.
type Deriver func(profile uint8, label []byte) (coordinate.Coordinate, error)

type Engine struct {
	Profiles *Registry
	derive   Deriver
}

func New(profiles *Registry, derive Deriver) *Engine {
	return &Engine{Profiles: profiles, derive: derive}
}

// ErrCoordinateCollision means distinct labels occupy the same full coordinate.
// Collisions are errors, never membership or authenticated absence.
var ErrCoordinateCollision = errors.New("distinct labels derive to the same authentication coordinate")

type binding struct {
	coordinate coordinate.Coordinate
	label      []byte
	target     cid.Cid
}

func (e *Engine) config(d maltcid.RootDescriptor) (Profile, maltcid.VCProfile, error) {
	if e == nil || e.derive == nil {
		return nil, maltcid.VCProfile{}, errors.New("authentication tree is not configured")
	}
	if err := d.Validate(); err != nil {
		return nil, maltcid.VCProfile{}, err
	}
	s, err := e.Profiles.lookup(d.Profile)
	if err != nil {
		return nil, maltcid.VCProfile{}, err
	}
	p, err := maltcid.Profile(d.Profile)
	return s, p, err
}

func (e *Engine) labelCoordinate(d maltcid.RootDescriptor, label []byte) (coordinate.Coordinate, error) {
	if len(label) == 0 {
		return coordinate.Coordinate{}, errors.New("label must be nonempty")
	}
	k, err := e.derive(d.DerivationProfile, bytes.Clone(label))
	if err != nil {
		return coordinate.Coordinate{}, err
	}
	return checkCoordinate(d, k)
}

// Selector retains the original identity alongside its routing coordinate.
type Selector struct {
	Coordinate coordinate.Coordinate
	Label      []byte
}

func (e *Engine) selector(d maltcid.RootDescriptor, query Selector) (coordinate.Coordinate, error) {
	k, err := e.labelCoordinate(d, query.Label)
	if err != nil {
		return coordinate.Coordinate{}, err
	}
	if k != query.Coordinate {
		return coordinate.Coordinate{}, errors.New("label does not derive to the supplied coordinate")
	}
	return k, nil
}

// CheckDescriptor validates the full Root configuration and installed VC profile.
func (e *Engine) CheckDescriptor(d maltcid.RootDescriptor) error {
	_, _, err := e.config(d)
	return err
}
func checkCoordinate(d maltcid.RootDescriptor, k coordinate.Coordinate) (coordinate.Coordinate, error) {
	if d.Layout == maltcid.Map && (k.Kind != coordinate.Key || k.Index != 0) || d.Layout == maltcid.List && (k.Kind != coordinate.Index || k.Key != ([32]byte{})) {
		return coordinate.Coordinate{}, errors.New("invalid authentication coordinate")
	}
	return k, nil
}

// View carries routing coordinates and their authenticated original identities.
type View struct {
	Descriptor maltcid.RootDescriptor
	Bindings   []CoordinateBinding
	PayloadCID cid.Cid
}
type CoordinateBinding struct {
	Coordinate coordinate.Coordinate
	Label      []byte
	Target     cid.Cid
}

// Commit checks label-derived coordinates, constructs the layout, then wraps
// its commitment in the full self-describing Root. Native keys are not rehashed.
func (e *Engine) Commit(ctx context.Context, state View, out materializer.NodeUpdater) (cid.Cid, error) {
	s, p, err := e.config(state.Descriptor)
	if err != nil {
		return cid.Undef, err
	}
	committer, ok := s.(commitment.Committer)
	if !ok {
		return cid.Undef, errors.New("VC profile cannot compute commitments")
	}
	if out == nil {
		return cid.Undef, errors.New("node materializer is nil")
	}
	items := make([]binding, len(state.Bindings))
	for i, entry := range state.Bindings {
		if err := ctx.Err(); err != nil {
			return cid.Undef, err
		}
		k, err := e.selector(state.Descriptor, Selector{Coordinate: entry.Coordinate, Label: entry.Label})
		if err != nil {
			return cid.Undef, err
		}
		if !entry.Target.Defined() {
			return cid.Undef, errors.New("undefined binding target")
		}
		items[i] = binding{coordinate: k, label: bytes.Clone(entry.Label), target: entry.Target}
	}
	build := builder{registry: e.Profiles, ctx: ctx, descriptor: state.Descriptor, profile: p, scheme: committer, out: out}
	var ref maltcid.NodeRef
	if state.Descriptor.Layout == maltcid.Map {
		if state.PayloadCID.Defined() {
			return cid.Undef, errors.New("Map cannot carry sequence metadata")
		}
		sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i].coordinate.Key[:], items[j].coordinate.Key[:]) < 0 })
		for i := 1; i < len(items); i++ {
			if items[i-1].coordinate.Key == items[i].coordinate.Key {
				if !bytes.Equal(items[i-1].label, items[i].label) {
					return cid.Undef, ErrCoordinateCollision
				}
				return cid.Undef, errors.New("duplicate authentication label")
			}
		}
		ref, err = build.mapNode(items, 0)
	} else {
		sort.Slice(items, func(i, j int) bool { return items[i].coordinate.Index < items[j].coordinate.Index })
		meta := Metadata{PayloadCID: state.PayloadCID}
		for i, item := range items {
			index := item.coordinate.Index
			if index == math.MaxUint64 {
				return cid.Undef, errors.New("List length overflows uint64")
			}
			if i > 0 && index == items[i-1].coordinate.Index {
				return cid.Undef, errors.New("duplicate List index")
			}
			meta.Count = index + 1
		}
		ref, err = build.list(items, meta)
	}
	if err != nil {
		return cid.Undef, err
	}
	return maltcid.NewRoot(state.Descriptor, ref.Commitment)
}

type builder struct {
	writes     materializer.NodeBudget
	created    uint64
	staged     map[string]uint64
	registry   *Registry
	ctx        context.Context
	descriptor maltcid.RootDescriptor
	profile    maltcid.VCProfile
	scheme     commitment.Committer
	out        materializer.NodeUpdater
}

func (b *builder) commit(cells []commitment.Cell) (maltcid.NodeRef, error) {
	return b.commitVector(cells, false)
}

func (b *builder) commitVector(cells []commitment.Cell, mayPromote bool) (maltcid.NodeRef, error) {
	if err := b.ctx.Err(); err != nil {
		return maltcid.NodeRef{}, err
	}
	out := b.out
	edit, editing := out.(*nodeEdit)
	if editing {
		out = edit.builder.out
	}
	work, _ := out.(*Workspace)
	budget := &b.writes
	if work != nil {
		budget = &work.writes
	}
	if err := materializer.CheckNode(budget, b.descriptor.Layout, b.profile.ID, cells); err != nil {
		return maltcid.NodeRef{}, err
	}
	var charge uint64
	if work != nil && work.reserve != nil {
		var err error
		charge, err = b.reserveVector(work, cells, editing, mayPromote)
		if err != nil {
			return maltcid.NodeRef{}, err
		}
	}
	root, err := b.scheme.Commit(cells)
	if err != nil {
		return maltcid.NodeRef{}, err
	}
	c, err := root.CommitmentBytes(b.profile.ID)
	if err != nil {
		return maltcid.NodeRef{}, err
	}
	if root.ProfileID() != b.profile.ID {
		return maltcid.NodeRef{}, errors.New("commitment implementation returned the wrong profile algorithm")
	}
	ref := maltcid.NodeRef{Layout: b.descriptor.Layout, Profile: b.profile.ID, Commitment: c}
	if err := putComputed(b.ctx, b.out, ref, cells, b.registry); err != nil {
		return maltcid.NodeRef{}, err
	}
	if editing && charge != 0 {
		if b.staged == nil {
			b.staged = make(map[string]uint64)
		}
		b.staged[string(c)] = charge
	}
	return ref, nil
}

const (
	mapLeaf      byte = maltcid.MapLeafCell
	childNode    byte = maltcid.ChildNodeCell
	listLeaf     byte = maltcid.ListLeafCell
	metadataCell byte = maltcid.MetadataCell
)

func childCell(raw []byte) commitment.Cell {
	return append(commitment.Cell{childNode}, raw...)
}

func childPayload(cell commitment.Cell, width int) ([]byte, error) {
	if len(cell) != 1+width || cell[0] != childNode {
		return nil, errors.New("invalid child commitment cell")
	}
	return cell[1:], nil
}

func parseChild(cell commitment.Cell, parent maltcid.NodeRef) (maltcid.NodeRef, error) {
	profile, err := maltcid.Profile(parent.Profile)
	if err != nil {
		return maltcid.NodeRef{}, err
	}
	raw, err := childPayload(cell, profile.CommitmentSize)
	if err != nil {
		return maltcid.NodeRef{}, err
	}
	return maltcid.NodeRef{Layout: parent.Layout, Profile: parent.Profile, Commitment: bytes.Clone(raw)}, nil
}
