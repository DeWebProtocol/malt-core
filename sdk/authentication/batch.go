package authentication

import (
	"context"
	"fmt"

	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/protocol"
)

// ValidateBatch verifies every candidate before a caller starts durable writes.
// It does not prove a relation between Base and Root, verify application intent,
// or promote a candidate to a trusted Root. Durable atomicity is caller-owned.
func ValidateBatch(ctx context.Context, e *engine.Engine, batch protocol.AuthenticationBatch) error {
	if err := batch.Validate(); err != nil {
		return err
	}
	return verifyBatchCandidates(ctx, e, batch)
}

// ValidateBatchJSON verifies all materializations before releasing the digest
// to the caller. Only this operation owns the freshly decoded candidate slices.
func ValidateBatchJSON(ctx context.Context, e *engine.Engine, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	batch, digest, err := protocol.DecodeAuthenticationBatchWithDigest(data)
	if err != nil {
		return "", err
	}
	if err := verifyBatchCandidates(ctx, e, batch); err != nil {
		return "", err
	}
	return digest, nil
}

func verifyBatchCandidates(ctx context.Context, e *engine.Engine, batch protocol.AuthenticationBatch) error {
	for i, candidate := range batch.Candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := checkedCandidateCharge(ctx, candidate, ^uint64(0)); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
		if _, _, err := importCandidate(ctx, e, candidate); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
	}
	return nil
}
