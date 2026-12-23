// Package authwork bounds logical input and working storage in the byte host.
package authwork

import (
	"errors"

	"github.com/dewebprotocol/malt-core/engine"
)

// MaxBytes allows two 96 MiB representations plus the default 64 MiB
// retained-state allowance. It is a work limit, not a process heap limit.
const MaxBytes = 256 << 20

var ErrLimit = errors.New("authentication operation exceeds work budget")

type Budget struct{ used uint64 }

// Input charges the carrier and JSON decoder staging together.
func (b *Budget) Input(data []byte) error { return b.Add(2, uint64(len(data))) }
func (b *Budget) Add(copies, size uint64) error {
	if copies > 0 && size > (MaxBytes-b.used)/copies {
		return ErrLimit
	}
	b.used += copies * size
	return nil
}

// State accounts for decoded entries, a detached view and a retained binding trie
// before handing data to the writer. The session separately enforces the
// exact remaining state charge, including shared descendants.
func (b *Budget) State(s engine.State) error {
	if err := b.Add(3, uint64(s.PayloadCID.ByteLen())); err != nil {
		return err
	}
	for _, entry := range s.Entries {
		if err := b.Add(1, 640); err != nil {
			return err
		}
		if err := b.Add(4, uint64(len(entry.Label))+uint64(entry.Target.ByteLen())); err != nil {
			return err
		}
	}
	return nil
}

func (b *Budget) Vector(reference []byte, cells [][]byte) error {
	// Decoded vector, private import, proof work and retained vector.
	if err := b.Add(4, 64+uint64(len(reference))+uint64(len(cells))*24); err != nil {
		return err
	}
	for _, cell := range cells {
		if err := b.Add(4, uint64(len(cell))); err != nil {
			return err
		}
	}
	return nil
}
