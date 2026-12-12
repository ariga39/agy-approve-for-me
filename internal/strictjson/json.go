// Package strictjson rejects ambiguous JSON before decoding security-sensitive values.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

var invalid = errors.New("invalid or ambiguous JSON")

// Check rejects duplicate keys, including aliases accepted by encoding/json's
// case-insensitive struct matching. It also requires exactly one complete value.
func Check(data []byte) error { return check(data, nil) }

// CheckKeys also checks the spelling of protocol fields before struct decoding.
func CheckKeys(data []byte, valid func(string, string) bool) error { return check(data, valid) }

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

func check(data []byte, valid func(string, string) bool) error {
	if !utf8.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := value(d, valid); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}
	return nil
}

func value(d *json.Decoder, valid func(string, string) bool) error {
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
			folded := Fold(key)
			if keys[folded] || valid != nil && !valid(key, folded) {
				return invalid
			}
			keys[folded] = true
			if err := value(d, valid); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := value(d, valid); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}
