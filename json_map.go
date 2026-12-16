package vayu

import (
	"sort"
	"strconv"
)

// encodeMapJSON is a fast-path JSON encoder for Map values containing
// primitives, nested Maps and slices. Returns ok=false to fall back to
// encoding/json for anything else.
func appendJSONString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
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
		default:
			const hex = "0123456789abcdef"
			buf = append(buf, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		}
		start = i + 1
	}
	buf = append(buf, s[start:]...)
	return append(buf, '"')
}

func encodeMapJSON(m Map) ([]byte, bool) { return encodeMapJSONInto(make([]byte, 0, 64), m) }

func encodeMapJSONInto(buf []byte, m Map) ([]byte, bool) {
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
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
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
		return strconv.AppendFloat(buf, t, 'g', -1, 64), true
	case Map:
		b, ok := encodeMapJSON(t)
		return append(buf, b...), ok
	case map[string]any:
		b, ok := encodeMapJSON(t)
		return append(buf, b...), ok
	case []string:
		buf = append(buf, '[')
		for i, s := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendJSONString(buf, s)
		}
		return append(buf, ']'), true
	case []any:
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
