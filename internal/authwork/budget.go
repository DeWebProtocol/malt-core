// Package authwork bounds logical input and working storage in the byte host.
package authwork

import "errors"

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
