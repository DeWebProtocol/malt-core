package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"

	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/traversal"
	cid "github.com/ipfs/go-cid"
)

// AuthenticationProfile identifies complete typed candidate state and nodes.
// Queries use AuthenticationPathProfile.
const AuthenticationProfile = "malt.authentication/6"

// AuthenticationPathProfile uses opaque labels and authenticates early traversal absence.
const AuthenticationPathProfile = "malt.authentication/5"

var errEmptyLabel = errors.New("label must be nonempty")

// AuthenticationRequest uses explicit steps. Every visited Root chooses its
// own derivation profile; the protocol assigns no path separator or application normalization.
type AuthenticationRequest struct {
	Profile   string   `json:"profile"`
	Root      string   `json:"root"`
	Steps     [][]byte `json:"steps" schema:"optional,nullable"`
	Operation string   `json:"operation"`
	Label     *[]byte  `json:"label,omitempty"`
	Start     *uint64  `json:"start,omitempty,string"`
	End       *uint64  `json:"end,omitempty,string"`
}

func (q AuthenticationRequest) Validate() error {
	if q.Profile != AuthenticationPathProfile {
		return errors.New("unsupported authentication profile")
	}
	root, err := cid.Decode(q.Root)
	if err != nil {
		return err
	}
	if _, _, err := maltcid.ParseRoot(root); err != nil {
		return err
	}
	if len(q.Steps) > maxTraversalSteps {
		return errors.New("too many traversal steps")
	}
	for _, step := range q.Steps {
		if len(step) == 0 {
			return errEmptyLabel
		}
	}
	switch q.Operation {
	case "resolve":
		if q.Label != nil || q.Start != nil || q.End != nil {
			return errors.New("resolve carries a primitive query")
		}
	case "binding":
		if q.Label == nil || q.Start != nil || q.End != nil {
			return errors.New("binding requires only label")
		}
		if len(*q.Label) == 0 {
			return errEmptyLabel
		}
		return nil
	case "range":
		if q.Label != nil || q.Start == nil {
			return errors.New("range requires start and optional end")
		}
		if q.End != nil && *q.End < *q.Start {
			return errors.New("inverted index range")
		}
		if q.End != nil && *q.End-*q.Start > tree.MaxRangeSegments {
			return errors.New("List range exceeds page limit")
		}
	default:
		return errors.New("unknown authentication operation")
	}
	return nil
}

type AuthenticationResult struct {
	AbsentStep *uint64             `json:"absent_step,omitempty,string"`
	Profile    string              `json:"profile"`
	Resolved   string              `json:"resolved"`
	Traversal  traversal.Traversal `json:"traversal"`
	Binding    *engine.Result      `json:"binding,omitempty"`
	Range      *engine.RangeResult `json:"range,omitempty"`
}
type AuthenticationVerification struct {
	Request AuthenticationRequest `json:"request"`
	Result  AuthenticationResult  `json:"result"`
}

// AuthenticationCandidate contains a client-computed Root and complete label
// view/materialization. It proves bindings, not update authorization, content
// availability, publication, freshness, or client acceptance.
type AuthenticationCandidate struct {
	Previous string               `json:"previous,omitempty"`
	Profile  string               `json:"profile"`
	Root     string               `json:"root"`
	State    engine.State         `json:"state"`
	Nodes    []AuthenticationNode `json:"nodes"`
}
type AuthenticationNode struct {
	Reference []byte   `json:"reference"`
	Cells     [][]byte `json:"cells" schema:"nullable-items"`
}

func DecodeAuthenticationRequest(data []byte) (AuthenticationRequest, error) {
	var v AuthenticationRequest
	if err := decodeAuthenticationJSON(data, &v); err != nil {
		return v, err
	}
	return v, v.Validate()
}
func DecodeAuthenticationResult(data []byte) (AuthenticationResult, error) {
	var v AuthenticationResult
	err := decodeAuthenticationJSON(data, &v)
	return v, err
}
func DecodeAuthenticationVerification(data []byte) (AuthenticationVerification, error) {
	var v AuthenticationVerification
	if err := decodeAuthenticationJSON(data, &v); err != nil {
		return v, err
	}
	return v, v.Request.Validate()
}

// EncodeAuthenticationCandidate applies the decoder's storage budget before
// marshaling the materialization. A large List can still be queried by page.
func EncodeAuthenticationCandidate(c AuthenticationCandidate) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if len(c.State.Entries) > itemLimit("entries", reflect.TypeOf(c.State.Entries)) {
		return nil, errors.New("invalid candidate arrays")
	}
	var budget proofwire.Budget
	for _, entry := range c.State.Entries {
		if err := budget.Reserve(0, arraySlotBytes+len(entry.Label)); err != nil {
			return nil, err
		}
	}
	for _, node := range c.Nodes {
		if err := budget.Reserve(0, candidateNodeBytes+len(node.Reference)+arraySlotBytes*len(node.Cells)); err != nil {
			return nil, err
		}
		for _, cell := range node.Cells {
			if err := budget.Reserve(0, len(cell)); err != nil {
				return nil, err
			}
		}
	}
	raw, err := json.Marshal(c)
	if len(raw) > MaxVerificationJSONBytes {
		return nil, errors.New("candidate exceeds authentication JSON size limit")
	}
	return raw, err
}

func DecodeAuthenticationCandidate(data []byte) (AuthenticationCandidate, error) {
	var v AuthenticationCandidate
	if err := decodeAuthenticationJSON(data, &v); err != nil {
		return v, err
	}
	return v, v.Validate()
}

func decodeAuthenticationJSON(data []byte, target any) error {
	if len(data) == 0 || len(data) > MaxVerificationJSONBytes {
		return errors.New("authentication JSON size is outside bounds")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := checkAuthenticationJSON(decoder, reflect.TypeOf(target)); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing authentication JSON")
	}
	return decodeVerificationJSON(data, target)
}

func (c AuthenticationCandidate) Validate() error {
	if c.Profile != AuthenticationProfile {
		return errors.New("unsupported candidate profile")
	}
	root, err := cid.Decode(c.Root)
	if err != nil {
		return err
	}
	d, _, err := maltcid.ParseRoot(root)
	if err != nil {
		return err
	}
	if d != c.State.Descriptor {
		return errors.New("candidate state descriptor differs from Root")
	}
	if len(c.Nodes) == 0 {
		return errors.New("candidate contains no vectors")
	}
	profile, err := maltcid.Profile(d.Profile)
	if err != nil {
		return err
	}
	for _, node := range c.Nodes {
		if len(node.Reference) == 0 || len(node.Cells) != profile.Slots {
			return errors.New("invalid candidate vector reference or width")
		}
	}
	if c.Previous != "" {
		previous, err := cid.Decode(c.Previous)
		if err != nil {
			return err
		}
		if _, _, err := maltcid.ParseRoot(previous); err != nil {
			return err
		}
	}
	for _, entry := range c.State.Entries {
		if len(entry.Label) == 0 {
			return errEmptyLabel
		}
		if !entry.Target.Defined() {
			return errors.New("undefined candidate target")
		}
	}
	return nil
}

func DecodeAuthenticationState(data []byte) (engine.State, error) {
	var state engine.State
	if err := decodeAuthenticationJSON(data, &state); err != nil {
		return state, err
	}
	if err := state.Descriptor.Validate(); err != nil {
		return state, err
	}
	for _, entry := range state.Entries {
		if len(entry.Label) == 0 {
			return state, errEmptyLabel
		}
		if !entry.Target.Defined() {
			return state, errors.New("undefined state target")
		}
	}
	return state, nil
}
