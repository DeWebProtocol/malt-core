// Package proofwire frames the native ProofList. A field has one definition
// for both directions. The first framing error stops subsequent fields.
package proofwire

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	cid "github.com/ipfs/go-cid"
)

const MaxBytes = 96 << 20

// Two openings per position of a full two-level page plus root metadata.
const MaxNodes = 2*65536 + 1

type Stream struct {
	Reading   bool
	Data      []byte // unread input or accumulated output
	Err       error
	reader    *bufio.Reader
	scratch   []byte
	remaining int
	Budget    Budget
}

// Budget counts logical work, independent of the host's word size. Charge
// fixed storage for each node and result in addition to variable payloads.
type Budget struct{ nodes, bytes int }

func (b *Budget) Reserve(nodes, payload int) error {
	if nodes < 0 || nodes > MaxNodes-b.nodes || payload < 0 || payload > MaxBytes-b.bytes-128*nodes {
		return errors.New("expanded proof budget exceeded")
	}
	b.nodes += nodes
	b.bytes += payload + 128*nodes
	return nil
}

// NewReader consumes exactly one message. One extra byte distinguishes a
// maximum-sized message from a longer input. EOF belongs to the caller's frame.
func NewReader(r io.Reader) *Stream {
	return &Stream{Reading: true, reader: bufio.NewReaderSize(io.LimitReader(r, MaxBytes+1), 1024), scratch: make([]byte, 544), remaining: MaxBytes}
}

func (s *Stream) Streaming() bool { return s.reader != nil }

func (s *Stream) Finish() error {
	if s.Err != nil {
		return s.Err
	}
	if s.Streaming() {
		_, err := s.reader.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	} else if len(s.Data) == 0 {
		return nil
	}
	return errors.New("trailing ProofList bytes")
}

// Read large variable fields incrementally so a truncated length prefix
// cannot by itself cause a large allocation.
func (s *Stream) read(size int) []byte {
	if size < 0 || size > s.remaining {
		s.Err = errors.New("ProofList exceeds maximum size")
		return nil
	}
	s.remaining -= size
	if size > 4096 {
		var data []byte
		data, s.Err = io.ReadAll(io.LimitReader(s.reader, int64(size)))
		if s.Err == nil && len(data) != size {
			s.Err = io.ErrUnexpectedEOF
		}
		return data
	}
	data := s.scratch
	if size > len(data) {
		data = make([]byte, size)
	} else {
		data = data[:size:size]
	}
	_, s.Err = io.ReadFull(s.reader, data)
	return data
}

// Fixed and Blob may return borrowed storage until the next stream read.
func (s *Stream) Fixed(value []byte, size int) []byte {
	if s.Err != nil {
		return nil
	}
	if s.Streaming() {
		return s.read(size)
	}
	if s.Reading {
		if size < 0 || size > len(s.Data) {
			s.Err = io.ErrUnexpectedEOF
			return nil
		}
		v := s.Data[:size:size]
		s.Data = s.Data[size:]
		return v
	}
	if len(value) != size || size > MaxBytes-len(s.Data) {
		s.Err = errors.New("invalid ProofList field length")
		return nil
	}
	s.Data = append(s.Data, value...)
	return value
}

func (s *Stream) Uint(v uint64) uint64 {
	if s.Err != nil {
		return 0
	}
	if !s.Reading {
		buf := binary.AppendUvarint(nil, v)
		s.Fixed(buf, len(buf))
		return v
	}
	if s.Streaming() {
		var n uint64
		for i := 0; i < binary.MaxVarintLen64 && s.remaining > 0; i++ {
			c, err := s.reader.ReadByte()
			if err != nil {
				s.Err = err
				return 0
			}
			s.remaining--
			if i == 9 && c > 1 {
				break
			}
			n |= uint64(c&127) << (7 * i)
			if c < 128 {
				if i > 0 && c == 0 {
					break
				}
				return n
			}
		}
		s.Err = errors.New("invalid ProofList unsigned varint")
		return 0
	}
	n, used := binary.Uvarint(s.Data)
	if used <= 0 || used != len(binary.AppendUvarint(nil, n)) {
		s.Err = errors.New("invalid ProofList unsigned varint")
		return 0
	}
	s.Data = s.Data[used:]
	return n
}

// Blob checks the expanded budget before reading or copying the field.
func (s *Stream) Blob(v []byte) []byte {
	n := s.Uint(uint64(len(v)))
	if n > MaxBytes {
		s.Err = errors.New("ProofList field exceeds maximum size")
		return nil
	}
	if s.Err != nil {
		return nil
	}
	if err := s.Budget.Reserve(0, int(n)); err != nil {
		s.Err = err
		return nil
	}
	return s.Fixed(v, int(n))
}

// OptionalCID reserves the single byte 00 for a missing List slot.
// A defined CID starts with either CIDv1's 01 or CIDv0's 12.
func (s *Stream) OptionalCID(v cid.Cid) cid.Cid {
	if s.Err != nil {
		return cid.Undef
	}
	if !s.Reading {
		if v.Defined() {
			return s.CID(v)
		}
		s.Uint(0)
		return cid.Undef
	}
	data := s.Data
	if s.Streaming() {
		var err error
		data, err = s.reader.Peek(1)
		if err != nil {
			s.Err = err
			return cid.Undef
		}
	}
	if len(data) > 0 && data[0] == 0 {
		s.Uint(0)
		return cid.Undef
	}
	return s.transferCID(cid.Undef, true)
}

func (s *Stream) CID(v cid.Cid) cid.Cid {
	return s.transferCID(v, false)
}

func (s *Stream) transferCID(v cid.Cid, listCell bool) cid.Cid {
	if s.Err != nil {
		return cid.Undef
	}
	if !s.Reading {
		if !v.Defined() {
			s.Err = errors.New("undefined ProofList CID")
			return cid.Undef
		}
		raw := v.Bytes()
		if _, err := cid.Cast(raw); err != nil {
			s.Err = errors.New("invalid ProofList CID")
			return cid.Undef
		}
		s.Fixed(raw, len(raw))
		return v
	}
	if s.Streaming() {
		// Read only the CID header before accepting the declared digest size.
		// Cast below checks the same CID rules as the in-memory path.
		version := s.Uint(0)
		var header [4 * binary.MaxVarintLen64]byte
		raw := binary.AppendUvarint(header[:0], version)
		var size uint64
		switch version {
		case 0x12: // CIDv0, SHA2-256 multihash
			size = 33
		case 1:
			raw = binary.AppendUvarint(raw, s.Uint(0))
			raw = binary.AppendUvarint(raw, s.Uint(0))
			size = s.Uint(0)
			raw = binary.AppendUvarint(raw, size)
		default:
			s.Err = errors.New("invalid ProofList CID version")
			return cid.Undef
		}
		if size > uint64(s.remaining) {
			s.Err = errors.New("invalid ProofList CID size")
			return cid.Undef
		}
		if s.Err != nil {
			return cid.Undef
		}
		if listCell {
			// The tree charges the reconstructed cell in both directions.
			// Check a copy before reading the digest or building the CID.
			remaining := s.Budget
			if err := remaining.Reserve(0, 1+len(raw)+int(size)); err != nil {
				s.Err = err
				return cid.Undef
			}
		}
		raw = append(raw, s.Fixed(nil, int(size))...)
		if s.Err != nil {
			return cid.Undef
		}
		value, err := cid.Cast(raw)
		if err != nil {
			s.Err = err
			return cid.Undef
		}
		return value
	}
	n, value, err := cid.CidFromBytes(s.Data)
	if err != nil || !value.Defined() || n <= 0 || !bytes.Equal(value.Bytes(), s.Data[:n]) {
		s.Err = errors.New("invalid ProofList CID")
		return cid.Undef
	}
	s.Data = s.Data[n:]
	return value
}
