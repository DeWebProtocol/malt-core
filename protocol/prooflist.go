package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/derivation"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

// ProofListMediaType selects the compact binary projection of a typed query result.
const ProofListMediaType = "application/vnd.malt.prooflist.v1"

// EncodeProofList serializes untrusted evidence against the exact original
// request. It checks reconstructible fields, without doing a prover self-check.
func EncodeProofList(q AuthenticationRequest, r AuthenticationResult) ([]byte, error) {
	s := new(proofwire.Stream)
	if err := transferProofList(s, q, &r, nil); err != nil {
		return nil, err
	}
	return s.Data, nil
}

// DecodeProofList restores the typed result for local verification. Successful
// decoding never authenticates a target, an absence, or a List count.
func DecodeProofList(q AuthenticationRequest, data []byte) (AuthenticationResult, error) {
	if len(data) == 0 || len(data) > proofwire.MaxBytes {
		return AuthenticationResult{}, errors.New("invalid ProofList size")
	}
	s := &proofwire.Stream{Reading: true, Data: data}
	var r AuthenticationResult
	if err := transferProofList(s, q, &r, nil); err != nil {
		return AuthenticationResult{}, err
	}
	if err := s.Finish(); err != nil {
		return AuthenticationResult{}, err
	}
	return r, nil
}

// VerifiedProofList retains query answers, never proof buffers. An undefined
// Binding or Segments entry denotes absence. AbsentStep ends traversal early.
type VerifiedProofList struct {
	Resolved   cid.Cid
	AbsentStep *uint64
	Binding    cid.Cid
	Metadata   engine.Metadata
	Segments   []cid.Cid
}

// VerifyProofList reads one EOF-delimited binary response to the caller's
// exact request. It returns no claims on any decoding or verification error.
// Use DecodeProofList plus authentication.Verify to retain the full evidence.
func VerifyProofList(e *engine.Engine, q AuthenticationRequest, src io.Reader) (VerifiedProofList, error) {
	if e == nil || src == nil {
		return VerifiedProofList{}, errors.New("missing ProofList verifier or source")
	}
	s := proofwire.NewReader(src)
	v := streamVerification{engine: e, ctx: context.Background()}
	var r AuthenticationResult
	if err := transferProofList(s, q, &r, &v); err != nil {
		return VerifiedProofList{}, err
	}
	if err := s.Finish(); err != nil {
		return VerifiedProofList{}, err
	}
	v.answer.AbsentStep = r.AbsentStep
	return v.answer, nil
}

type streamVerification struct {
	ctx    context.Context
	engine *engine.Engine
	answer VerifiedProofList
}

func (v *streamVerification) check(root cid.Cid, label []byte, item engine.Result) error {
	valid, err := v.engine.VerifyContext(v.ctx, root, label, item)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("invalid ProofList opening")
	}
	return nil
}

func transferProofList(s *proofwire.Stream, q AuthenticationRequest, r *AuthenticationResult, v *streamVerification) error {
	if err := q.Validate(); err != nil {
		return err
	}
	if !s.Reading && r.Profile != q.Profile {
		return errors.New("incorrect ProofList result profile")
	}
	r.Profile = q.Profile
	current, _ := cid.Decode(q.Root)
	if v != nil {
		if err := v.engine.CheckRoot(current); err != nil {
			return err
		}
	}
	var status uint64
	if r.AbsentStep != nil {
		status = 1
	}
	status = s.Uint(status)
	count := len(q.Steps)
	switch status {
	case 0:
	case 1:
		var at uint64
		if r.AbsentStep != nil {
			at = *r.AbsentStep
		}
		at = s.Uint(at)
		if at >= uint64(count) {
			return errors.New("invalid absent step")
		}
		count = int(at) + 1
		r.AbsentStep = &at
	default:
		return errors.New("invalid ProofList outcome")
	}
	if s.Err != nil {
		return s.Err
	}
	if s.Reading && v == nil {
		r.Traversal.Results = make([]engine.Result, count)
	} else if !s.Reading && len(r.Traversal.Results) != count {
		return errors.New("incorrect ProofList step count")
	}
	for i := 0; i < count; i++ {
		if v != nil {
			if err := v.ctx.Err(); err != nil {
				return err
			}
		}
		present := status == 0 || i < count-1
		var item engine.Result
		if !s.Reading {
			item = r.Traversal.Results[i]
		}
		if err := transferResult(s, current, q.Steps[i], present, &item, nil); err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
		if v != nil {
			if err := v.check(current, q.Steps[i], item); err != nil {
				return fmt.Errorf("step %d: %w", i, err)
			}
		}
		current = item.Target
		if s.Reading && v == nil {
			r.Traversal.Results[i] = item
		}
	}
	if status == 1 {
		if r.Resolved != "" || r.Binding != nil || r.Range != nil {
			return errors.New("unexpected result after absent traversal")
		}
		return nil
	}
	if !s.Reading {
		selected, err := cid.Decode(r.Resolved)
		if err != nil || !current.Equals(selected) {
			return errors.New("resolved CID disagrees with traversal")
		}
	}
	if v != nil {
		v.answer.Resolved = current
	} else {
		r.Resolved = current.String()
	}
	switch q.Operation {
	case "resolve":
		if r.Binding != nil || r.Range != nil {
			return errors.New("unexpected primitive in resolve result")
		}
	case "binding":
		if s.Reading {
			r.Binding = new(engine.Result)
		}
		if r.Binding == nil || r.Range != nil {
			return errors.New("missing or ambiguous binding result")
		}
		// Work on a copy when encoding so concurrent readers can reuse the result.
		item := *r.Binding
		present, err := transferPresence(s, item.Present)
		if err != nil {
			return err
		}
		if err = transferResult(s, current, *q.Label, present, &item, nil); err != nil {
			return err
		}
		if v != nil {
			if err := v.check(current, *q.Label, item); err != nil {
				return err
			}
			v.answer.Binding = item.Target
		} else if s.Reading {
			*r.Binding = item
		}
	case "range":
		if s.Reading {
			r.Range = new(engine.RangeResult)
		}
		if r.Range == nil || r.Binding != nil {
			return errors.New("missing or ambiguous range result")
		}
		item := *r.Range
		if err := transferRange(s, current, q, &item, v); err != nil {
			return err
		}
		if s.Reading {
			*r.Range = item
		}
	}
	return s.Err
}

func transferPresence(s *proofwire.Stream, present bool) (bool, error) {
	var tag uint64
	if present {
		tag = 1
	}
	tag = s.Uint(tag)
	if tag > 1 {
		return false, errors.New("invalid binding outcome")
	}
	return tag == 1, s.Err
}

func transferResult(s *proofwire.Stream, root cid.Cid, label []byte, present bool, item *engine.Result, shared *tree.NodeOpening) error {
	if !s.Reading && (item.Present != present || item.Target.Defined() != present) {
		return errors.New("inconsistent binding outcome")
	}
	item.Present = present
	return transferBinding(s, root, label, item, shared, present)
}

func transferBinding(s *proofwire.Stream, root cid.Cid, label []byte, item *engine.Result, shared *tree.NodeOpening, includeTarget bool) error {
	d, _, err := maltcid.ParseRoot(root)
	if err != nil {
		return err
	}
	if d.Layout == maltcid.List && d.DerivationProfile != uint8(derivation.Direct) {
		return errors.New("invalid List derivation")
	}
	if includeTarget {
		// A Map leaf also carries the original label and its minimal length.
		prefix := 1
		if d.Layout == maltcid.Map {
			prefix += len(label) + len(binary.AppendUvarint(nil, uint64(len(label))))
		}
		item.Target = s.CID(item.Target, prefix)
		if s.Err != nil {
			return s.Err
		}
	}
	key, err := derivation.Derive(derivation.ProfileID(d.DerivationProfile), label)
	if err != nil {
		return err
	}
	return tree.TransferBindingProof(s, d, tree.Selector{Coordinate: key, Label: label}, item.Target, &item.Proof, shared)
}

// EncodeBindingProof returns the compact step evidence given the external Root,
// label and binding outcome. The returned bytes exclude that outcome and target.
func EncodeBindingProof(root cid.Cid, label []byte, result engine.Result) ([]byte, error) {
	if result.Present != result.Target.Defined() {
		return nil, errors.New("inconsistent binding outcome")
	}
	s := new(proofwire.Stream)
	if err := transferBinding(s, root, label, &result, nil, false); err != nil {
		return nil, err
	}
	return s.Data, nil
}

func transferRange(s *proofwire.Stream, root cid.Cid, q AuthenticationRequest, r *engine.RangeResult, v *streamVerification) error {
	d, _, err := maltcid.ParseRoot(root)
	if err != nil || d.Layout != maltcid.List {
		return errors.New("range requires List root")
	}
	if err := transferResult(s, root, coordinate.EncodeIndex(math.MaxUint64), false, &r.MetadataEvidence, nil); err != nil {
		return err
	}
	var verifier *tree.RangeVerifier
	if v != nil {
		if err := v.engine.CheckRoot(root); err != nil {
			return err
		}
		var valid bool
		verifier, valid, err = v.engine.Tree.VerifyRangeMetadata(root, r.MetadataEvidence)
		if err != nil {
			return err
		}
		if !valid {
			return errors.New("invalid range metadata")
		}
	}
	meta, err := r.MetadataEvidence.Proof.RootMetadata()
	if err != nil {
		return err
	}
	if !s.Reading && r.Metadata != meta {
		return errors.New("range metadata disagrees with opening")
	}
	r.Metadata = meta
	end := meta.Count
	if q.End != nil {
		end = *q.End
	}
	if *q.Start > end || end > meta.Count {
		return errors.New("range outside List bounds")
	}
	count := end - *q.Start
	if count > tree.MaxRangeSegments {
		return errors.New("List range exceeds page limit")
	}
	shared := &r.MetadataEvidence.Proof.Nodes[0]
	// Bound logical metadata work as well as the wire size. The public result
	// may be projected to JSON or verified by consumers that visit every segment.
	if count > uint64(proofwire.MaxBytes)/uint64(len(shared.Metadata)+len(shared.MetadataProof)) {
		return errors.New("expanded range metadata exceeds proof limit")
	}
	if v != nil {
		v.answer.Metadata = meta
		v.answer.Segments = make([]cid.Cid, 0, min(count, 256))
	} else if s.Reading {
		if count > uint64(len(s.Data)) {
			return errors.New("truncated range segments")
		}
		r.Segments = make([]engine.Result, 0, min(count, 256))
	} else if uint64(len(r.Segments)) != count {
		return errors.New("incorrect range segment count")
	}
	for i := uint64(0); i < count; i++ {
		var item engine.Result
		if !s.Reading {
			item = r.Segments[i]
		}
		present, err := transferPresence(s, item.Present)
		if err != nil {
			return err
		}
		label := coordinate.EncodeIndex(*q.Start + i)
		if err = transferResult(s, root, label, present, &item, shared); err != nil {
			return err
		}
		if v != nil {
			ok, err := verifier.VerifySegment(*q.Start+i, item)
			if err != nil {
				return fmt.Errorf("range segment %d: %w", i, err)
			}
			if !ok {
				return fmt.Errorf("invalid range segment %d", i)
			}
			v.answer.Segments = append(v.answer.Segments, item.Target)
		} else if s.Reading {
			r.Segments = append(r.Segments, item)
		}
	}
	return s.Err
}
