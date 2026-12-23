package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/dewebprotocol/malt-core/internal/authwork"
	"github.com/dewebprotocol/malt-core/maltcid"
	cid "github.com/ipfs/go-cid"
)

const (
	AuthenticationBatchProfile    = "malt.authentication-batch/3"
	AuthenticationReceiptProfile  = "malt.authentication-receipt/3"
	MaxAuthenticationBatchObjects = 4096
)

// AuthenticationBatch submits locally computed candidates in dependency order.
// A batch is an operational request, not a proof of a state transition. Base
// identifies the caller's selected starting Root; Root names the final candidate.
// Callers own application projection, durable storage, publication and trust.
type AuthenticationBatch struct {
	Profile       string                    `json:"profile"`
	TransactionID string                    `json:"transaction_id"`
	Base          string                    `json:"base"`
	Root          string                    `json:"root"`
	Candidates    []AuthenticationCandidate `json:"candidates"`
}

// AuthenticationReceipt acknowledges durable materialization of one exact
// batch. It is neither a signature nor evidence of trusted-root acceptance.
type AuthenticationReceipt struct {
	Profile         string `json:"profile"`
	TransactionID   string `json:"transaction_id"`
	Base            string `json:"base"`
	Root            string `json:"root"`
	Digest          string `json:"digest"`
	DurableBoundary string `json:"durable_boundary"`
}

func authenticationRoot(raw string) (cid.Cid, error) {
	value, err := cid.Decode(raw)
	if err != nil || value.String() != raw {
		return cid.Undef, errors.New("expected a canonical Root CID")
	}
	_, _, err = maltcid.ParseRoot(value)
	return value, err
}

func (b AuthenticationBatch) Validate() error {
	if b.Profile != AuthenticationBatchProfile {
		return errors.New("unsupported authentication batch profile")
	}
	if len(b.TransactionID) == 0 || len(b.TransactionID) > 128 {
		return errors.New("transaction ID must contain 1..128 ASCII identifier bytes")
	}
	for _, c := range []byte(b.TransactionID) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return errors.New("invalid transaction ID")
		}
	}
	if _, err := authenticationRoot(b.Base); err != nil {
		return fmt.Errorf("batch base: %w", err)
	}
	if _, err := authenticationRoot(b.Root); err != nil {
		return fmt.Errorf("batch Root: %w", err)
	}
	if len(b.Candidates) == 0 || len(b.Candidates) > MaxAuthenticationBatchObjects {
		return errors.New("authentication batch object count is outside bounds")
	}
	// Compare canonical CIDs directly. Formatting every binding as a
	// multibase string would allocate even when it names no candidate.
	positions := make(map[cid.Cid]int, len(b.Candidates))
	previous := make([]cid.Cid, len(b.Candidates))
	for i, c := range b.Candidates {
		if err := c.Validate(); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
		root, err := authenticationRoot(c.Root)
		if err != nil {
			return fmt.Errorf("candidate %d Root: %w", i, err)
		}
		if c.Previous != "" {
			if previous[i], err = authenticationRoot(c.Previous); err != nil {
				return fmt.Errorf("candidate %d previous: %w", i, err)
			}
		}
		if _, ok := positions[root]; ok {
			return errors.New("duplicate authentication candidate Root")
		}
		positions[root] = i
	}
	if b.Candidates[len(b.Candidates)-1].Root != b.Root {
		return errors.New("final candidate must be the selected batch Root")
	}
	for i, c := range b.Candidates {
		if j, ok := positions[previous[i]]; ok && j >= i {
			return errors.New("authentication candidates must follow their lineage bases")
		}
		for _, entry := range c.State.Entries {
			if j, ok := positions[entry.Target]; ok && j >= i {
				return errors.New("authentication candidates must precede their parents")
			}
		}
		if j, ok := positions[c.State.PayloadCID]; ok && j >= i {
			return errors.New("authentication payload candidates must precede their parents")
		}
	}
	return nil
}

// Digest hashes the normalized Go JSON projection of the complete batch, with
// an explicit profile prefix. SDK hosts expose this calculation so adapters do
// not implement a second canonical encoding. Candidate ordering is significant.
func (b AuthenticationBatch) Digest() (string, error) {
	if err := b.Validate(); err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(AuthenticationBatchProfile + "\x00"))
	if err := writeBatchJSON(h, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (r AuthenticationReceipt) Validate(b AuthenticationBatch) error {
	if r.Profile != AuthenticationReceiptProfile || r.TransactionID != b.TransactionID || r.Base != b.Base || r.Root != b.Root || len(r.Digest) != sha256.Size*2 || strings.TrimSpace(r.DurableBoundary) == "" {
		return errors.New("receipt does not acknowledge the exact authentication batch")
	}
	digest, err := b.Digest()
	if err != nil {
		return err
	}
	if r.Digest != digest {
		return errors.New("receipt does not acknowledge the exact authentication batch")
	}
	return nil
}

func DecodeAuthenticationBatch(data []byte) (AuthenticationBatch, error) {
	var b AuthenticationBatch
	if err := decodeAuthenticationJSON(data, &b); err != nil {
		return b, err
	}
	return b, b.Validate()
}

func DecodeAuthenticationReceipt(data []byte) (AuthenticationReceipt, error) {
	var r AuthenticationReceipt
	err := decodeAuthenticationJSON(data, &r)
	return r, err
}

// decodeHostBatch checks shape and decoded storage after the caller has
// charged all wire inputs. Digest or receipt validation checks dependencies
// exactly once before the batch can leave the operation.
func decodeHostBatch(data []byte, budget *authwork.Budget) (AuthenticationBatch, error) {
	var b AuthenticationBatch
	if err := decodeAuthenticationJSON(data, &b); err != nil {
		return b, err
	}
	for _, c := range b.Candidates {
		if err := budget.State(c.State); err != nil {
			return b, err
		}
		for _, n := range c.Nodes {
			if err := budget.Vector(n.Reference, n.Cells); err != nil {
				return b, err
			}
		}
	}
	return b, nil
}

// DecodeAuthenticationBatchWithDigest returns the normalized digest of a
// structurally valid, host-budgeted batch. It does not verify materializations.
func DecodeAuthenticationBatchWithDigest(data []byte) (AuthenticationBatch, string, error) {
	var budget authwork.Budget
	if err := budget.Input(data); err != nil {
		return AuthenticationBatch{}, "", err
	}
	b, err := decodeHostBatch(data, &budget)
	if err != nil {
		return AuthenticationBatch{}, "", err
	}
	digest, err := b.Digest()
	if err != nil {
		return AuthenticationBatch{}, "", err
	}
	return b, digest, nil
}

// ValidateAuthenticationReceiptJSON checks a receipt against the normalized
// batch under a single combined host budget. It returns the acknowledged Root.
func ValidateAuthenticationReceiptJSON(batchJSON, receiptJSON []byte) (string, error) {
	var budget authwork.Budget
	if err := budget.Input(batchJSON); err != nil {
		return "", err
	}
	if err := budget.Input(receiptJSON); err != nil {
		return "", err
	}
	r, err := DecodeAuthenticationReceipt(receiptJSON)
	if err != nil {
		return "", err
	}
	b, err := decodeHostBatch(batchJSON, &budget)
	if err != nil {
		return "", err
	}
	if err := r.Validate(b); err != nil {
		return "", err
	}
	return b.Root, nil
}
