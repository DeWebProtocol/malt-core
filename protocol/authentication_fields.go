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
	maxTraversalSteps = 256
	maxJSONItems      = 1 << 21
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
			return 1 << 16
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
	items  int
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
			data, err := base64.StdEncoding.Strict().DecodeString(text)
			if err != nil {
				return errors.New("noncanonical base64 bytes")
			}
			return c.budget.Reserve(0, len(data))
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
			if n >= limit || c.items >= maxJSONItems {
				return errors.New("authentication array limit exceeded")
			}
			c.items++
			nodes, cost := 0, 24 // minimum storage per collection slot
			switch item.typ {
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
