// Package strictjson rejects ambiguous JSON before decoding security-sensitive values.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var invalid = errors.New("invalid or ambiguous JSON")

// Check rejects duplicate keys, including aliases accepted by encoding/json's
// case-insensitive struct matching. It also requires exactly one complete value.
func Check(data []byte) error {
	if !utf8.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := value(d); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}
	return nil
}

func value(d *json.Decoder) error {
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
			key = strings.ToUpper(key)
			if keys[key] {
				return invalid
			}
			keys[key] = true
			if err := value(d); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := value(d); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}
