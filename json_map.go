package vayu

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"unicode/utf8"
)

var errJSONUnsupportedFloat = errors.New("json: unsupported value: Inf or NaN")

// Fast-path JSON encoding for c.JSON / c.JSONMap / JSONBuilder.
//
// Semantics match encoding/json with HTML escaping enabled (the same
// as the vayu/json fallback used for every other shape), so the fast
// path and the fallback produce identical bytes for the same value:
//
//   - '<', '>' and '&' are escaped as \u003c, \u003e, \u0026.
//   - '"', '\\', '\n', '\r', '\t' use short escapes; other control
//     characters below 0x20 use \u00XX. DEL (0x7f) passes through.
//   - Valid UTF-8 passes through unescaped, except U+2028/U+2029
//     which are escaped as \u2028/\u2029. Invalid UTF-8 bytes are
//     replaced with \ufffd, one per bad byte. (go1.27 encoding/json
//     emits a literal U+FFFD and short \b/\f escapes; this encoder
//     matches the vayu/json fallback instead so c.JSON output does
//     not depend on the value's shape. See json_fast_test.go.)
//   - Map keys are sorted (encoding/json order). Sorting up to
//     jsonStackKeys keys uses a stack array and allocates nothing;
//     larger maps allocate a key slice (still cheaper than the
//     reflect-based fallback).
//   - Floats use encoding/json formatting ('f' in [1e-6, 1e21),
//     'e' outside, exponent without a leading zero). Inf/NaN are
//     not encodable: the fast path declines and the fallback
//     returns the same error encoding/json would.
//   - A nil map/slice encodes as null, an empty non-nil one as
//     {} / [] (encoding/json semantics).
//
// Any value outside the fast shapes (structs, other map/slice
// types, nested values of unsupported types, ...) makes the whole
// encode decline (ok=false) and the caller falls back to vayu/json
// for the entire value. Partial output in buf is discarded by the
// caller; respBody/content-type are only set on success.

const jsonStackKeys = 16

func appendJSONString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c < utf8.RuneSelf && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
			continue
		}
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			// A genuine U+FFFD decodes as RuneError with size 3 and
			// passes through; only size-1 RuneError is invalid UTF-8.
			if (r != utf8.RuneError || size > 1) && r != '\u2028' && r != '\u2029' {
				i += size - 1 // valid rune: pass through
				continue
			}
			buf = append(buf, s[start:i]...)
			if r == utf8.RuneError && size == 1 {
				buf = append(buf, '\\', 'u', 'f', 'f', 'f', 'd')
				start = i + 1
			} else { // U+2028 / U+2029
				const hex = "0123456789abcdef"
				buf = append(buf, '\\', 'u', '2', '0', '2', hex[r&0xf])
				i += size - 1
				start = i + 1
			}
			continue
		}
		buf = append(buf, s[start:i]...)
		switch c {
		case '"', '\\':
			buf = append(buf, '\\', c)
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default: // control chars and <>& (HTML escaping)
			const hex = "0123456789abcdef"
			buf = append(buf, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		}
		start = i + 1
	}
	buf = append(buf, s[start:]...)
	return append(buf, '"')
}

// appendJSONFloat appends f exactly as encoding/json does.
// ok=false for Inf/NaN, which encoding/json rejects.
func appendJSONFloat(buf []byte, f float64) ([]byte, bool) {
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return buf, false
	}
	abs := math.Abs(f)
	fmtByte := byte('f')
	if abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		fmtByte = 'e'
	}
	buf = strconv.AppendFloat(buf, f, fmtByte, -1, 64)
	if fmtByte == 'e' {
		// Clean e-09 to e-9 like encoding/json. ('+' exponents are
		// always >= 21 here, so never single-digit.)
		n := len(buf)
		if n >= 4 && buf[n-4] == 'e' && buf[n-3] == '-' && buf[n-2] == '0' {
			buf[n-2] = buf[n-1]
			buf = buf[:n-1]
		}
	}
	return buf, true
}

// sortedKeys returns m's keys in sorted order. Up to jsonStackKeys
// keys are sorted in the caller's stack array with no allocation;
// beyond that a heap slice is allocated.
func sortedKeys[V any](m map[string]V, stack *[jsonStackKeys]string) []string {
	if len(m) > jsonStackKeys {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	keys := stack[:0]
	for k := range m {
		keys = append(keys, k)
	}
	// Insertion sort: optimal at this size, no interface calls.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func encodeMapJSON(m Map) ([]byte, bool) { return encodeMapJSONInto(make([]byte, 0, 64), m) }

func encodeMapJSONInto(buf []byte, m Map) ([]byte, bool) {
	if m == nil {
		return append(buf, "null"...), true
	}
	buf = append(buf, '{')
	if len(m) == 1 {
		for k, v := range m {
			buf = appendJSONString(buf, k)
			buf = append(buf, ':')
			var ok bool
			buf, ok = appendJSONValue(buf, v)
			if !ok {
				return nil, false
			}
		}
		return append(buf, '}'), true
	}
	var stack [jsonStackKeys]string
	for i, k := range sortedKeys(map[string]any(m), &stack) {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendJSONString(buf, k)
		buf = append(buf, ':')
		var ok bool
		buf, ok = appendJSONValue(buf, m[k])
		if !ok {
			return nil, false
		}
	}
	buf = append(buf, '}')
	return buf, true
}

// encodeStringMapJSONInto is the map[string]string fast path (the
// shape fh/Fiber handlers use): no interface boxing, no fallback
// copy. Keys sorted as in encoding/json.
func encodeStringMapJSONInto(buf []byte, m map[string]string) []byte {
	if m == nil {
		return append(buf, "null"...)
	}
	buf = append(buf, '{')
	if len(m) == 1 {
		for k, v := range m {
			buf = appendJSONString(buf, k)
			buf = append(buf, ':')
			buf = appendJSONString(buf, v)
		}
		return append(buf, '}')
	}
	var stack [jsonStackKeys]string
	for i, k := range sortedKeys(m, &stack) {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendJSONString(buf, k)
		buf = append(buf, ':')
		buf = appendJSONString(buf, m[k])
	}
	return append(buf, '}')
}

func appendJSONValue(buf []byte, v any) ([]byte, bool) {
	switch t := v.(type) {
	case nil:
		return append(buf, "null"...), true
	case string:
		return appendJSONString(buf, t), true
	case bool:
		return strconv.AppendBool(buf, t), true
	case int:
		return strconv.AppendInt(buf, int64(t), 10), true
	case int64:
		return strconv.AppendInt(buf, t, 10), true
	case float64:
		return appendJSONFloat(buf, t)
	case Map:
		return encodeMapJSONInto(buf, t)
	case map[string]any:
		return encodeMapJSONInto(buf, Map(t))
	case map[string]string:
		return encodeStringMapJSONInto(buf, t), true
	case []string:
		if t == nil {
			return append(buf, "null"...), true
		}
		buf = append(buf, '[')
		for i, s := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendJSONString(buf, s)
		}
		return append(buf, ']'), true
	case []any:
		if t == nil {
			return append(buf, "null"...), true
		}
		buf = append(buf, '[')
		for i, e := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			var ok bool
			buf, ok = appendJSONValue(buf, e)
			if !ok {
				return nil, false
			}
		}
		return append(buf, ']'), true
	}
	return nil, false
}
