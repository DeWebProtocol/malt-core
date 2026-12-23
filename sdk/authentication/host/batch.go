package host

import (
	"context"

	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
)

// ValidateBatch checks every candidate and returns the exact batch digest.
func (c *Computer) ValidateBatch(ctx context.Context, data []byte) ([]byte, error) {
	e, err := c.authenticationEngine()
	if err != nil {
		return nil, err
	}
	digest, err := authentication.ValidateBatchJSON(ctx, e, data)
	if err != nil {
		return nil, err
	}
	return []byte(digest), nil
}

// ValidateReceipt binds an operational acknowledgement to the caller's exact
// batch. It neither modifies retained handles nor accepts a trusted Root.
func ValidateReceipt(batchJSON, receiptJSON []byte) ([]byte, error) {
	root, err := protocol.ValidateAuthenticationReceiptJSON(batchJSON, receiptJSON)
	if err != nil {
		return nil, err
	}
	return []byte(root), nil
}
