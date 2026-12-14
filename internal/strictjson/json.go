// Package strictjson rejects ambiguous JSON before decoding security-sensitive values.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var invalid = errors.New("invalid or ambiguous JSON")

// Check rejects duplicate keys, including aliases accepted by encoding/json's
// case-insensitive struct matching. It also requires exactly one complete value.
func Check(data []byte) error { return check(data, nil, nil, nil) }

// CheckKeys also checks the spelling of protocol fields before struct decoding.
func CheckKeys(data []byte, valid func(string, string) bool) error {
	return check(data, valid, nil, nil)
}

// Fold follows encoding/json's Unicode simple-fold cycles, with lowercase
// ASCII representatives for config presence checks.
func Fold(key string) string {
	return strings.Map(func(r rune) rune {
		start := r
		for next := unicode.SimpleFold(start); next != start; next = unicode.SimpleFold(next) {
			r = min(r, next)
		}
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, key)
}

// Fields describes the consumed keys of an object or array of objects.
// An empty set leaves the value opaque. A wildcard checks dynamic map keys.
type Fields map[string]Fields

func CheckFields(data []byte, fields Fields) error { return check(data, nil, fields, nil) }

// CheckProtocol compares keys exactly within the specified map and its descendants.
// The path uses folded protocol field names.
func CheckProtocol(data []byte, mapPath ...string) error {
	return check(data, nil, nil, mapPath)
}

func check(data []byte, valid func(string, string) bool, fields Fields, path []string) error {
	if !utf8.Valid(data) || !json.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return value(d, valid, fields, path)
}

func value(d *json.Decoder, valid func(string, string) bool, fields Fields, path []string) error {
	if fields != nil && len(fields) == 0 {
		var raw json.RawMessage
		return d.Decode(&raw)
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		keys := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok {
				return invalid
			}
			// A non-nil empty path means we are inside the case-sensitive map.
			folded, next := key, path
			if path == nil || len(path) > 0 {
				folded = Fold(key)
				next = nil
				if len(path) > 0 && path[0] == folded {
					next = path[1:]
				}
			}
			child := fields
			if fields != nil {
				var consumed bool
				child, consumed = fields[folded]
				if !consumed {
					child, consumed = fields["*"]
				}
				if !consumed {
					var raw json.RawMessage
					if d.Decode(&raw) != nil {
						return invalid
					}
					continue
				}
				if folded != key {
					return invalid
				}
			}
			if keys[folded] || valid != nil && !valid(key, folded) {
				return invalid
			}
			keys[folded] = true
			if err := value(d, valid, child, next); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := value(d, valid, fields, path); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}
