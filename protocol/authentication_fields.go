package protocol

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/internal/proofwire"
	cid "github.com/ipfs/go-cid"
)

const (
	maxTraversalSteps  = 256
	arraySlotBytes     = 24
	candidateNodeBytes = 48
)

// "nodes" denotes either a binding path or a complete materialization.
func itemLimit(name string, typ reflect.Type) int {
	switch name {
	case "steps", "results":
		return maxTraversalSteps
	case "segments":
		return tree.MaxRangeSegments
	case "candidates":
		return MaxAuthenticationBatchObjects
	case "changes":
		return MaxAuthenticationChanges
	case "entries":
		return 1 << 20
	case "cells":
		return 4096
	case "nodes":
		if typ == reflect.TypeFor[[]AuthenticationNode]() {
			// The message budget limits materialization, independent of List geometry.
			return MaxVerificationJSONBytes / candidateNodeBytes
		}
		return 256
	}
	return 0
}

type jsonField struct {
	typ                                        reflect.Type
	optional, nullable, nullableItems, decimal bool
}

var fieldCache sync.Map // reflect.Type -> map[string]jsonField

func fieldsFor(t reflect.Type) map[string]jsonField {
	if v, ok := fieldCache.Load(t); ok {
		return v.(map[string]jsonField)
	}
	fields := make(map[string]jsonField)
	if t == reflect.TypeFor[cid.Cid]() {
		fields["/"] = jsonField{typ: reflect.TypeFor[string]()}
	} else {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tags := strings.Split(f.Tag.Get("json"), ",")
			if tags[0] == "" || tags[0] == "-" {
				continue
			}
			opts := strings.Split(f.Tag.Get("schema"), ",")
			fields[tags[0]] = jsonField{
				typ:           f.Type,
				optional:      slices.Contains(tags[1:], "omitempty") || slices.Contains(opts, "optional"),
				nullable:      slices.Contains(opts, "nullable"),
				nullableItems: slices.Contains(opts, "nullable-items"),
				decimal:       slices.Contains(tags[1:], "string"),
			}
		}
	}
	fieldCache.Store(t, fields)
	return fields
}

// Check exact names, duplicates, cardinalities and scalar encodings before
// typed decoding. Never build RawMessage copies of entire collections.
type jsonCheck struct {
	*json.Decoder
	budget proofwire.Budget
}

func checkAuthenticationJSON(d *json.Decoder, t reflect.Type) error {
	c := jsonCheck{Decoder: d}
	return c.value("", jsonField{typ: t}, 0)
}

func (c *jsonCheck) value(name string, f jsonField, depth int) error {
	if depth > 256 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := c.Token()
	if err != nil {
		return err
	}
	if token == nil {
		if f.nullable {
			return nil
		}
		return errors.New("null authentication field")
	}
	t := f.typ
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	text, isString := token.(string)
	if f.decimal {
		n, err := strconv.ParseUint(text, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != text {
			return errors.New("noncanonical uint64")
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return errors.New("expected JSON object")
		}
		fields := fieldsFor(t)
		seen := make(map[string]bool)
		for c.More() {
			key, err := c.Token()
			if err != nil {
				return err
			}
			k, ok := key.(string)
			field, known := fields[k]
			if !ok || !known || seen[k] {
				return errors.New("unknown or duplicate authentication field")
			}
			seen[k] = true
			if err := c.value(k, field, depth+1); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
		for k, field := range fields {
			if !field.optional && !seen[k] {
				return fmt.Errorf("missing authentication field %q", k)
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			if !isString || strings.ContainsAny(text, "\r\n") {
				return errors.New("noncanonical base64 bytes")
			}
			if len(text)%4 != 0 {
				return errors.New("invalid base64 length")
			}
			n := base64.StdEncoding.DecodedLen(len(text))
			if strings.HasSuffix(text, "==") {
				n -= 2
			} else if strings.HasSuffix(text, "=") {
				n--
			}
			if err := c.budget.Reserve(0, n); err != nil {
				return err
			}
			// Check complete quanta in bounded scratch space. Padding may
			// occur only at the very end of the last chunk.
			var scratch [768]byte
			for len(text) > 0 {
				size := min(len(text), 1024)
				if size < len(text) && strings.Contains(text[:size], "=") {
					return errors.New("invalid base64 padding")
				}
				if _, err := base64.StdEncoding.Strict().Decode(scratch[:], []byte(text[:size])); err != nil {
					return errors.New("noncanonical base64 bytes")
				}
				text = text[size:]
			}
			return nil
		}
		if token != json.Delim('[') {
			return errors.New("expected JSON array")
		}
		limit := itemLimit(name, t)
		if limit == 0 {
			return errors.New("missing authentication array limit")
		}
		item := jsonField{typ: t.Elem(), nullable: f.nullableItems}
		for n := 0; c.More(); n++ {
			if n >= limit {
				return errors.New("authentication array limit exceeded")
			}
			nodes, cost := 0, arraySlotBytes // minimum storage per collection slot
			switch item.typ {
			case reflect.TypeFor[AuthenticationNode]():
				cost = candidateNodeBytes
			case reflect.TypeFor[tree.NodeOpening]():
				nodes, cost = 1, 0
			case reflect.TypeFor[tree.Result]():
				cost = 128
			}
			if err := c.budget.Reserve(nodes, cost); err != nil {
				return err
			}
			if err := c.value("", item, depth+1); err != nil {
				return err
			}
		}
	default:
		if _, ok := token.(json.Delim); ok {
			return errors.New("unexpected JSON container")
		}
		return nil // encoding/json checks the primitive type and width.
	}
	_, err = c.Token()
	return err
}
