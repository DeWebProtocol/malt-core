package protocol

import (
	"errors"
	"fmt"

	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/internal/authwork"
	cid "github.com/ipfs/go-cid"
)

const AuthenticationDeltaProfile = "malt.authentication-delta/2"

const MaxAuthenticationChanges = 1 << 20

// AuthenticationDelta carries typed changes for a retained complete writer.
// It is neither a base-state witness nor a state-transition proof.
type AuthenticationDelta struct {
	Profile string                 `json:"profile"`
	Changes []AuthenticationChange `json:"changes"`
	Count   *uint64                `json:"count,omitempty,string"`
	// Absent preserves the payload; the empty string explicitly removes it.
	PayloadCID *string `json:"payload_cid,omitempty"`
}
type AuthenticationChange struct {
	Label  []byte  `json:"label"`
	Before *string `json:"before,omitempty"`
	After  *string `json:"after,omitempty"`
}

func DecodeAuthenticationDelta(data []byte) (AuthenticationDelta, error) {
	var d AuthenticationDelta
	if err := decodeAuthenticationJSON(data, &d); err != nil {
		return d, err
	}
	if err := d.checkHeader(); err != nil {
		return d, err
	}
	_, err := d.CorePayloadCID()
	if err != nil {
		return d, err
	}
	return d, d.convert(nil)
}

// DecodeAuthenticationChanges validates a host delta and returns the converted
// changes and payload in the same pass. The count retains omitted vs zero.
func DecodeAuthenticationChanges(data []byte) ([]engine.Change, *uint64, *cid.Cid, error) {
	var d AuthenticationDelta
	if err := decodeAuthenticationJSON(data, &d); err != nil {
		return nil, nil, nil, err
	}
	if err := d.checkHeader(); err != nil {
		return nil, nil, nil, err
	}
	var budget authwork.Budget
	if err := budget.Input(data); err != nil {
		return nil, nil, nil, err
	}
	if err := budget.Add(128, uint64(len(d.Changes))); err != nil {
		return nil, nil, nil, err
	}
	for _, c := range d.Changes {
		if err := budget.Add(3, uint64(len(c.Label))); err != nil {
			return nil, nil, nil, err
		}
		for _, s := range []*string{c.Before, c.After} {
			if s != nil {
				if err := budget.Add(2, uint64(len(*s))); err != nil {
					return nil, nil, nil, err
				}
			}
		}
	}
	if d.PayloadCID != nil {
		if err := budget.Add(2, uint64(len(*d.PayloadCID))); err != nil {
			return nil, nil, nil, err
		}
	}
	payload, err := d.CorePayloadCID()
	if err != nil {
		return nil, nil, nil, err
	}
	changes, err := d.changes()
	if err != nil {
		return nil, nil, nil, err
	}
	return changes, d.Count, payload, nil
}

func (d AuthenticationDelta) CoreChanges() ([]engine.Change, error) {
	if err := d.checkHeader(); err != nil {
		return nil, err
	}
	if _, err := d.CorePayloadCID(); err != nil {
		return nil, err
	}
	return d.changes()
}
func (d AuthenticationDelta) changes() ([]engine.Change, error) {
	changes := make([]engine.Change, len(d.Changes))
	if err := d.convert(changes); err != nil {
		return nil, err
	}
	return changes, nil
}

func (d AuthenticationDelta) checkHeader() error {
	if d.Profile != AuthenticationDeltaProfile || d.Changes == nil {
		return errors.New("invalid authentication delta profile or changes")
	}
	if len(d.Changes) > MaxAuthenticationChanges {
		return errors.New("too many authentication changes")
	}
	return nil
}

func (d AuthenticationDelta) convert(changes []engine.Change) error {
	for i, c := range d.Changes {
		if len(c.Label) == 0 {
			return errEmptyLabel
		}
		if c.Before == nil && c.After == nil {
			return errors.New("empty authentication change")
		}
		var change engine.Change
		change.Label = c.Label
		for j, raw := range []*string{c.Before, c.After} {
			if raw == nil {
				continue
			}
			value, err := cid.Decode(*raw)
			if err != nil {
				return fmt.Errorf("change %d target: %w", i, err)
			}
			if j == 0 {
				change.Before = value
			} else {
				change.After = value
			}
		}
		if changes != nil {
			changes[i] = change
		}
	}
	return nil
}

func (d AuthenticationDelta) CorePayloadCID() (*cid.Cid, error) {
	if d.PayloadCID == nil {
		return nil, nil
	}
	value := cid.Undef
	if *d.PayloadCID != "" {
		var err error
		value, err = cid.Decode(*d.PayloadCID)
		if err != nil {
			return nil, fmt.Errorf("payload CID: %w", err)
		}
	}
	return &value, nil
}
