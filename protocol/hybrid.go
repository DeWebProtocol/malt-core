package protocol

import (
	"context"
	"errors"
	"io"

	"github.com/dewebprotocol/malt-core/auth/arcset/materializer"
	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	"github.com/dewebprotocol/malt-core/traversal"
	cid "github.com/ipfs/go-cid"
)

// HybridRangeMediaType is a negotiated response to a standard range request.
const HybridRangeMediaType = "application/vnd.malt.hybrid-range.v1"
const hybridHeader = "MHR\x01"

// VerifiedRange retains the requested targets and reusable local page anchors.
// Check AbsentStep before consuming the terminal List result.
type VerifiedRange struct {
	Resolved   cid.Cid
	AbsentStep *uint64
	tree.HybridResult
}

func rangePath(q AuthenticationRequest) (AuthenticationRequest, error) {
	if err := q.Validate(); err != nil {
		return q, err
	}
	if q.Operation != "range" {
		return q, errors.New("hybrid response requires range operation")
	}
	q.Operation = "resolve"
	q.Start, q.End = nil, nil
	return q, nil
}

// ProveHybridRange generates untrusted evidence. Hosts must intersect client
// capabilities with local disclosure policy before passing the policy here.
func ProveHybridRange(ctx context.Context, e *engine.Engine, q AuthenticationRequest, source materializer.NodeLookup, policy tree.RangePolicy) ([]byte, error) {
	path, err := rangePath(q)
	if err != nil {
		return nil, err
	}
	if e == nil || source == nil {
		return nil, errors.New("missing range materializer")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, _ := cid.Decode(q.Root)
	current, proof, err := traversal.ResolvePath(ctx, e, root, q.Steps, source)
	if err != nil {
		return nil, err
	}
	r := AuthenticationResult{Profile: q.Profile, Traversal: proof}
	if current.Defined() {
		r.Resolved = current.String()
	} else {
		at := uint64(len(proof.Results) - 1)
		r.AbsentStep = &at
	}
	s := &proofwire.Stream{Data: []byte(hybridHeader)}
	if err := transferProofList(s, path, &r, nil); err != nil {
		return nil, err
	}
	if current.Defined() {
		if err := e.CheckRoot(current); err != nil {
			return nil, err
		}
		if _, err := e.Tree.TransferHybridRange(ctx, s, current, *q.Start, q.End, source, policy); err != nil {
			return nil, err
		}
	}
	return s.Data, nil
}

// VerifyHybridRange verifies exactly one response against an independently
// selected query. It returns no targets or anchors before exact EOF.
func VerifyHybridRange(ctx context.Context, e *engine.Engine, q AuthenticationRequest, reader io.Reader, policy tree.RangePolicy) (VerifiedRange, error) {
	if e == nil || reader == nil {
		return VerifiedRange{}, errors.New("missing verifier or response")
	}
	path, err := rangePath(q)
	if err != nil {
		return VerifiedRange{}, err
	}
	if err := ctx.Err(); err != nil {
		return VerifiedRange{}, err
	}
	s := proofwire.NewReader(reader)
	if string(s.Fixed(nil, len(hybridHeader))) != hybridHeader {
		return VerifiedRange{}, errors.New("invalid hybrid header")
	}
	v := streamVerification{engine: e, ctx: ctx}
	var r AuthenticationResult
	if err := transferProofList(s, path, &r, &v); err != nil {
		return VerifiedRange{}, err
	}
	out := VerifiedRange{Resolved: v.answer.Resolved, AbsentStep: r.AbsentStep}
	if r.AbsentStep == nil {
		if err := e.CheckRoot(out.Resolved); err != nil {
			return VerifiedRange{}, err
		}
		out.HybridResult, err = e.Tree.TransferHybridRange(ctx, s, out.Resolved, *q.Start, q.End, nil, policy)
		if err != nil {
			return VerifiedRange{}, err
		}
	}
	if err := s.Finish(); err != nil {
		return VerifiedRange{}, err
	}
	if err := ctx.Err(); err != nil {
		return VerifiedRange{}, err
	}
	return out, nil
}
