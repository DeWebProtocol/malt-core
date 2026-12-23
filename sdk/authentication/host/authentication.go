package host

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/authwork"
	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
)

func (c *Computer) PrepareAuthentication(ctx context.Context, data []byte) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("writer is not initialized")
	}
	var budget authwork.Budget
	if err := budget.Input(data); err != nil {
		return nil, err
	}
	state, err := protocol.DecodeAuthenticationState(data)
	if err != nil {
		return nil, err
	}
	if err := chargeState(&budget, state); err != nil {
		return nil, err
	}
	e, err := c.authenticationEngine()
	if err != nil {
		return nil, err
	}
	candidate, err := authentication.Prepare(ctx, e, state)
	if err != nil {
		return nil, err
	}
	return protocol.EncodeAuthenticationCandidate(candidate)
}

func (c *Computer) authenticationEngine() (*engine.Engine, error) {
	if c == nil || c.authEngine == nil {
		return nil, fmt.Errorf("writer is not initialized")
	}
	return c.authEngine, nil
}
func (c *Computer) UpdateAuthentication(ctx context.Context, baseJSON, stateJSON []byte) ([]byte, error) {
	var budget authwork.Budget
	if err := budget.Input(baseJSON); err != nil {
		return nil, err
	}
	if err := budget.Input(stateJSON); err != nil {
		return nil, err
	}
	base, err := protocol.DecodeAuthenticationCandidate(baseJSON)
	if err != nil {
		return nil, err
	}
	if err := chargeCandidate(&budget, base); err != nil {
		return nil, err
	}
	state, err := protocol.DecodeAuthenticationState(stateJSON)
	if err != nil {
		return nil, err
	}
	e, err := c.authenticationEngine()
	if err != nil {
		return nil, err
	}
	if err := chargeState(&budget, state); err != nil {
		return nil, err
	}
	candidate, err := authentication.PrepareUpdate(ctx, e, base, state)
	if err != nil {
		return nil, err
	}
	return protocol.EncodeAuthenticationCandidate(candidate)
}

func encodeAuthenticationHandle(h authentication.Handle) ([]byte, error) {
	return json.Marshal(struct {
		Handle string `json:"handle"`
		Root   string `json:"root"`
	}{h.ID, h.Root.String()})
}
func (c *Computer) CreateAuthentication(ctx context.Context, data []byte) ([]byte, error) {
	var budget authwork.Budget
	if err := budget.Input(data); err != nil {
		return nil, err
	}
	state, err := protocol.DecodeAuthenticationState(data)
	if err != nil {
		return nil, err
	}
	if err := chargeState(&budget, state); err != nil {
		return nil, err
	}
	if _, err := c.authenticationEngine(); err != nil {
		return nil, err
	}
	h, err := c.authSession.Build(ctx, state)
	if err != nil {
		return nil, err
	}
	return encodeAuthenticationHandle(h)
}
func (c *Computer) ImportAuthentication(ctx context.Context, data []byte) ([]byte, error) {
	candidate, err := protocol.DecodeAuthenticationCandidate(data)
	if err != nil {
		return nil, err
	}
	if _, err := c.authenticationEngine(); err != nil {
		return nil, err
	}
	var budget authwork.Budget
	if err := budget.Input(data); err != nil {
		return nil, err
	}
	if err := chargeCandidate(&budget, candidate); err != nil {
		return nil, err
	}
	h, err := c.authSession.Import(ctx, candidate)
	if err != nil {
		return nil, err
	}
	return encodeAuthenticationHandle(h)
}
func (c *Computer) ApplyAuthentication(ctx context.Context, handle string, data []byte) ([]byte, error) {
	changes, count, payload, err := protocol.DecodeAuthenticationChanges(data)
	if err != nil {
		return nil, err
	}
	if _, err := c.authenticationEngine(); err != nil {
		return nil, err
	}
	h, err := c.authSession.Apply(ctx, handle, authentication.Delta{Changes: changes, Count: count, PayloadCID: payload})
	if err != nil {
		return nil, err
	}
	return encodeAuthenticationHandle(h)
}
func (c *Computer) ExportAuthentication(ctx context.Context, handle string) ([]byte, error) {
	if _, err := c.authenticationEngine(); err != nil {
		return nil, err
	}
	candidate, err := c.authSession.Export(ctx, handle)
	if err != nil {
		return nil, err
	}
	return protocol.EncodeAuthenticationCandidate(candidate)
}
func (c *Computer) DiscardAuthentication(handle string) error {
	if _, err := c.authenticationEngine(); err != nil {
		return err
	}
	return c.authSession.Discard(handle)
}
func (c *Computer) CloseAuthentication() error {
	if _, err := c.authenticationEngine(); err != nil {
		return err
	}
	c.authSession.Clear()
	return nil
}
