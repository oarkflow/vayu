package json

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// Unmarshal parses JSON into v (pointer).
func Unmarshal(data []byte, v any) error {
	return unmarshal(data, v, false)
}

func unmarshal(data []byte, v any, useNumber bool) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &InvalidUnmarshalError{Type: reflect.TypeOf(v)}
	}
	d := &decoder{data: data, useNumber: useNumber}
	d.skipWS()
	if rv.Elem().Kind() == reflect.Interface && rv.Elem().NumMethod() == 0 {
		val, err := d.parseAny()
		if err != nil {
			return err
		}
		if val == nil {
			rv.Elem().Set(reflect.Zero(rv.Elem().Type()))
		} else {
			rv.Elem().Set(reflect.ValueOf(val))
		}
	} else if err := d.value(rv.Elem()); err != nil {
		return err
	}
	d.skipWS()
	if d.pos != len(d.data) {
		return &SyntaxError{msg: "invalid character after top-level value", Offset: int64(d.pos)}
	}
	return nil
}

type decoder struct {
	data      []byte
	pos       int
	useNumber bool
}

func (d *decoder) err(msg string) error {
	return &SyntaxError{msg: msg, Offset: int64(d.pos)}
}

func (d *decoder) skipWS() {
	for d.pos < len(d.data) {
		switch d.data[d.pos] {
		case ' ', '\t', '\n', '\r':
			d.pos++
		default:
			return
		}
	}
}

func (d *decoder) value(v reflect.Value) error {
	d.skipWS()
	if d.pos >= len(d.data) {
		return d.err("unexpected end of JSON input")
	}
	// Unmarshaler
	if v.CanAddr() {
		if u, ok := v.Addr().Interface().(Unmarshaler); ok {
			end, err := scanValue(d.data, d.pos)
			if err != nil {
				return err
			}
			raw := d.data[d.pos:end]
			d.pos = end
			return u.UnmarshalJSON(raw)
		}
	}
	switch c := d.data[d.pos]; {
	case c == 'n':
		if err := d.literal("null"); err != nil {
			return err
		}
		switch v.Kind() {
		case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface:
			v.Set(reflect.Zero(v.Type()))
		}
		return nil
	case c == 't':
		if err := d.literal("true"); err != nil {
			return err
		}
		return d.setBool(v, true)
	case c == 'f':
		if err := d.literal("false"); err != nil {
			return err
		}
		return d.setBool(v, false)
	case c == '"':
		s, err := d.string()
		if err != nil {
			return err
		}
		return d.setString(v, s)
	case c == '{':
		return d.object(v)
	case c == '[':
		return d.array(v)
	default:
		return d.number(v)
	}
}

func (d *decoder) literal(lit string) error {
	if d.pos+len(lit) > len(d.data) || string(d.data[d.pos:d.pos+len(lit)]) != lit {
		return d.err("invalid character in literal")
	}
	d.pos += len(lit)
	return nil
}

func (d *decoder) setBool(v reflect.Value, b bool) error {
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(b)
	case reflect.Interface:
		v.Set(reflect.ValueOf(b))
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		if err := d.setBool(p.Elem(), b); err != nil {
			return err
		}
		v.Set(p)
	default:
		return &UnmarshalTypeError{Value: "bool", Type: v.Type(), Offset: int64(d.pos)}
	}
	return nil
}

func (d *decoder) setString(v reflect.Value, s string) error {
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b, err := base64Decode(s)
			if err != nil {
				return err
			}
			v.SetBytes(b)
			return nil
		}
		return &UnmarshalTypeError{Value: "string", Type: v.Type(), Offset: int64(d.pos)}
	case reflect.Interface:
		v.Set(reflect.ValueOf(s))
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		if err := d.setString(p.Elem(), s); err != nil {
			return err
		}
		v.Set(p)
	default:
		// ,string option handled by caller via raw capture; plain mismatch
		return &UnmarshalTypeError{Value: "string", Type: v.Type(), Offset: int64(d.pos)}
	}
	return nil
}

func (d *decoder) number(v reflect.Value) error {
	start := d.pos
	if d.pos < len(d.data) && d.data[d.pos] == '-' {
		d.pos++
	}
	for d.pos < len(d.data) {
		c := d.data[d.pos]
		if (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-' {
			d.pos++
		} else {
			break
		}
	}
	if start == d.pos {
		return d.err("invalid character looking for beginning of value")
	}
	lit := string(d.data[start:d.pos])
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(lit, 10, 64)
		if err != nil {
			f, ferr := strconv.ParseFloat(lit, 64)
			if ferr != nil {
				return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
			}
			n = int64(f)
		}
		if v.OverflowInt(n) {
			return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
		}
		v.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		n, err := strconv.ParseUint(lit, 10, 64)
		if err != nil {
			return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
		}
		v.SetUint(n)
	case reflect.Float32, reflect.Float64:
		f, err := strconv.ParseFloat(lit, 64)
		if err != nil {
			return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
		}
		v.SetFloat(f)
	case reflect.String:
		if v.Type() == numberType {
			v.SetString(lit)
		} else {
			return &UnmarshalTypeError{Value: "number", Type: v.Type(), Offset: int64(d.pos)}
		}
	case reflect.Interface:
		if d.useNumber {
			v.Set(reflect.ValueOf(Number(lit)))
		} else {
			f, _ := strconv.ParseFloat(lit, 64)
			v.Set(reflect.ValueOf(f))
		}
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		d.pos = start
		if err := d.number(p.Elem()); err != nil {
			return err
		}
		v.Set(p)
	default:
		return &UnmarshalTypeError{Value: "number", Type: v.Type(), Offset: int64(d.pos)}
	}
	return nil
}

// string parses a JSON string starting at the opening quote.
func (d *decoder) string() (string, error) {
	// d.data[d.pos] == '"'
	d.pos++
	start := d.pos
	for d.pos < len(d.data) {
		c := d.data[d.pos]
		if c == '"' {
			s := string(d.data[start:d.pos])
			d.pos++
			return s, nil
		}
		if c == '\\' {
			return d.stringEscaped(start)
		}
		if c < 0x20 {
			return "", d.err("invalid character in string literal")
		}
		d.pos++
	}
	return "", d.err("unexpected end of JSON input")
}

func (d *decoder) stringEscaped(start int) (string, error) {
	var sb strings.Builder
	sb.Write(d.data[start:d.pos])
	for d.pos < len(d.data) {
		c := d.data[d.pos]
		if c == '"' {
			d.pos++
			return sb.String(), nil
		}
		if c != '\\' {
			// copy run
			s := d.pos
			for d.pos < len(d.data) && d.data[d.pos] != '"' && d.data[d.pos] != '\\' {
				d.pos++
			}
			sb.Write(d.data[s:d.pos])
			continue
		}
		d.pos++
		if d.pos >= len(d.data) {
			break
		}
		switch e := d.data[d.pos]; e {
		case '"', '\\', '/':
			sb.WriteByte(e)
			d.pos++
		case 'b':
			sb.WriteByte('\b')
			d.pos++
		case 'f':
			sb.WriteByte('\f')
			d.pos++
		case 'n':
			sb.WriteByte('\n')
			d.pos++
		case 'r':
			sb.WriteByte('\r')
			d.pos++
		case 't':
			sb.WriteByte('\t')
			d.pos++
		case 'u':
			if d.pos+4 >= len(d.data) {
				return "", d.err("invalid \\u escape")
			}
			n, err := strconv.ParseUint(string(d.data[d.pos+1:d.pos+5]), 16, 32)
			if err != nil {
				return "", d.err("invalid \\u escape")
			}
			d.pos += 5
			r := rune(n)
			if utf16.IsSurrogate(r) {
				if d.pos+5 < len(d.data) && d.data[d.pos] == '\\' && d.data[d.pos+1] == 'u' {
					n2, err := strconv.ParseUint(string(d.data[d.pos+2:d.pos+6]), 16, 32)
					if err == nil {
						if dec := utf16.DecodeRune(r, rune(n2)); dec != unicodeReplacement {
							sb.WriteRune(dec)
							d.pos += 6
							continue
						}
					}
				}
				sb.WriteRune(unicodeReplacement)
				continue
			}
			sb.WriteRune(r)
		default:
			return "", d.err("invalid escape character")
		}
	}
	return "", d.err("unexpected end of JSON input")
}

const unicodeReplacement = '\uFFFD'

// keyView returns an unsafe view of an unescaped key (no copy).
// Only for transient matching (struct fields), never retained.
func (d *decoder) keyView() (string, error) {
	d.pos++ // opening quote
	start := d.pos
	for d.pos < len(d.data) {
		c := d.data[d.pos]
		if c == '"' {
			s := unsafe.String(&d.data[start], d.pos-start)
			d.pos++
			return s, nil
		}
		if c == '\\' {
			d.pos = start - 1
			return d.string()
		}
		d.pos++
	}
	return "", d.err("unexpected end of JSON input")
}

func (d *decoder) object(v reflect.Value) error {
	d.pos++ // {
	d.skipWS()
	if v.Kind() == reflect.Pointer {
		p := reflect.New(v.Type().Elem())
		// rewind and decode into elem
		d.pos--
		if err := d.object(p.Elem()); err != nil {
			return err
		}
		v.Set(p)
		return nil
	}
	isMap := v.Kind() == reflect.Map
	isStruct := v.Kind() == reflect.Struct
	isIface := v.Kind() == reflect.Interface
	if !isMap && !isStruct && !isIface {
		return &UnmarshalTypeError{Value: "object", Type: v.Type(), Offset: int64(d.pos)}
	}
	var m map[string]any
	if isIface {
		m = map[string]any{}
	}
	if isMap {
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
	}
	var fields []fieldInfo
	if isStruct {
		fields = cachedFields(v.Type())
	}
	if d.pos < len(d.data) && d.data[d.pos] == '}' {
		d.pos++
		if isIface {
			v.Set(reflect.ValueOf(m))
		}
		return nil
	}
	for {
		d.skipWS()
		if d.pos >= len(d.data) || d.data[d.pos] != '"' {
			return d.err("invalid character looking for beginning of object key string")
		}
		var key string
		var err error
		if isStruct {
			key, err = d.keyView()
		} else {
			key, err = d.string()
		}
		if err != nil {
			return err
		}
		d.skipWS()
		if d.pos >= len(d.data) || d.data[d.pos] != ':' {
			return d.err("invalid character after object key")
		}
		d.pos++
		switch {
		case isMap && v.Type().Elem().Kind() == reflect.Interface:
			val, err := d.parseAny()
			if err != nil {
				return err
			}
			v.SetMapIndex(reflect.ValueOf(key), reflect.ValueOf(&val).Elem())
		case isMap:
			elem := reflect.New(v.Type().Elem()).Elem()
			if err := d.value(elem); err != nil {
				return err
			}
			v.SetMapIndex(reflect.ValueOf(key), elem)
		case isIface:
			val, err := d.parseAny()
			if err != nil {
				return err
			}
			m[key] = val
		case isStruct:
			f := findField(fields, key)
			if f == nil {
				if err := d.skipValue(); err != nil {
					return err
				}
			} else {
				fv := fieldByIndexAlloc(v, f.index)
				if f.asString {
					d.skipWS()
					if d.pos < len(d.data) && d.data[d.pos] == '"' {
						s, err := d.string()
						if err != nil {
							return err
						}
						sub := &decoder{data: []byte(s), useNumber: d.useNumber}
						if err := sub.value(fv); err != nil {
							return err
						}
					} else if err := d.value(fv); err != nil {
						return err
					}
				} else if err := d.value(fv); err != nil {
					return err
				}
			}
		}
		d.skipWS()
		if d.pos >= len(d.data) {
			return d.err("unexpected end of JSON input")
		}
		if d.data[d.pos] == ',' {
			d.pos++
			continue
		}
		if d.data[d.pos] == '}' {
			d.pos++
			break
		}
		return d.err("invalid character after object key:value pair")
	}
	if isIface {
		v.Set(reflect.ValueOf(m))
	}
	return nil
}

func findField(fields []fieldInfo, key string) *fieldInfo {
	for i := range fields {
		if fields[i].name == key {
			return &fields[i]
		}
	}
	for i := range fields {
		if strings.EqualFold(fields[i].name, key) {
			return &fields[i]
		}
	}
	return nil
}

func fieldByIndexAlloc(v reflect.Value, index []int) reflect.Value {
	for _, i := range index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		v = v.Field(i)
	}
	return v
}

func (d *decoder) array(v reflect.Value) error {
	d.pos++ // [
	d.skipWS()
	if v.Kind() == reflect.Pointer {
		p := reflect.New(v.Type().Elem())
		d.pos--
		if err := d.array(p.Elem()); err != nil {
			return err
		}
		v.Set(p)
		return nil
	}
	isSlice := v.Kind() == reflect.Slice
	isArray := v.Kind() == reflect.Array
	isIface := v.Kind() == reflect.Interface
	if !isSlice && !isArray && !isIface {
		return &UnmarshalTypeError{Value: "array", Type: v.Type(), Offset: int64(d.pos)}
	}
	var out []any
	if isSlice {
		v.Set(reflect.MakeSlice(v.Type(), 0, 8))
	}
	sliceLen := 0
	if d.pos < len(d.data) && d.data[d.pos] == ']' {
		d.pos++
		if isIface {
			v.Set(reflect.ValueOf([]any{}))
		}
		return nil
	}
	i := 0
	for {
		switch {
		case isSlice:
			if sliceLen == v.Cap() {
				nv := reflect.MakeSlice(v.Type(), sliceLen, sliceLen*2+8)
				reflect.Copy(nv, v)
				v.Set(nv)
			}
			v.SetLen(sliceLen + 1)
			if err := d.value(v.Index(sliceLen)); err != nil {
				return err
			}
			sliceLen++
		case isArray:
			if i < v.Len() {
				if err := d.value(v.Index(i)); err != nil {
					return err
				}
			} else if err := d.skipValue(); err != nil {
				return err
			}
		case isIface:
			val, err := d.parseAny()
			if err != nil {
				return err
			}
			out = append(out, val)
		}
		i++
		d.skipWS()
		if d.pos >= len(d.data) {
			return d.err("unexpected end of JSON input")
		}
		if d.data[d.pos] == ',' {
			d.pos++
			continue
		}
		if d.data[d.pos] == ']' {
			d.pos++
			break
		}
		return d.err("invalid character after array element")
	}
	if isIface {
		v.Set(reflect.ValueOf(out))
	}
	return nil
}

func (d *decoder) skipValue() error {
	end, err := scanValue(d.data, d.pos)
	if err != nil {
		return err
	}
	d.pos = end
	return nil
}

// scanValue returns the end offset of the JSON value at pos.
func scanValue(data []byte, pos int) (int, error) {
	for pos < len(data) && isWS(data[pos]) {
		pos++
	}
	if pos >= len(data) {
		return pos, &SyntaxError{msg: "unexpected end of JSON input", Offset: int64(pos)}
	}
	switch c := data[pos]; {
	case c == '"':
		pos++
		for pos < len(data) {
			if data[pos] == '\\' {
				pos += 2
				continue
			}
			if data[pos] == '"' {
				return pos + 1, nil
			}
			pos++
		}
		return pos, &SyntaxError{msg: "unexpected end of JSON input", Offset: int64(pos)}
	case c == '{' || c == '[':
		depth := 0
		for pos < len(data) {
			switch data[pos] {
			case '"':
				end, err := scanValue(data, pos)
				if err != nil {
					return end, err
				}
				pos = end
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return pos + 1, nil
				}
			}
			pos++
		}
		return pos, &SyntaxError{msg: "unexpected end of JSON input", Offset: int64(pos)}
	default:
		for pos < len(data) && !isWS(data[pos]) && data[pos] != ',' && data[pos] != '}' && data[pos] != ']' {
			pos++
		}
		return pos, nil
	}
}

func isWS(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// Valid reports whether data is valid JSON.
func Valid(data []byte) bool {
	d := &decoder{data: data}
	var v any
	ev := reflect.ValueOf(&v).Elem()
	d.skipWS()
	if err := d.value(ev); err != nil {
		return false
	}
	d.skipWS()
	return d.pos == len(d.data)
}

// Compact appends the compacted form of src to dst.
func Compact(dst *bytes.Buffer, src []byte) error {
	// validate while copying without whitespace outside strings
	inStr := false
	esc := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			dst.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			dst.WriteByte(c)
		case isWS(c):
			continue
		default:
			dst.WriteByte(c)
		}
	}
	if inStr {
		return errors.New("unexpected end of JSON input")
	}
	return nil
}

// Indent appends the indented form of src to dst.
func Indent(dst *bytes.Buffer, src []byte, prefix, indent string) error {
	var compact bytes.Buffer
	if err := Compact(&compact, src); err != nil {
		return err
	}
	s := compact.Bytes()
	depth := 0
	inStr := false
	esc := false
	writeIndent := func() {
		dst.WriteByte('\n')
		dst.WriteString(prefix)
		for i := 0; i < depth; i++ {
			dst.WriteString(indent)
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			dst.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			dst.WriteByte(c)
		case '{', '[':
			dst.WriteByte(c)
			if i+1 < len(s) && (s[i+1] == '}' || s[i+1] == ']') {
				dst.WriteByte(s[i+1])
				i++
			} else {
				depth++
				writeIndent()
			}
		case '}', ']':
			depth--
			writeIndent()
			dst.WriteByte(c)
		case ',':
			dst.WriteByte(c)
			writeIndent()
		case ':':
			dst.WriteString(": ")
		default:
			dst.WriteByte(c)
		}
	}
	return nil
}

// HTMLEscape appends the HTML-escaped form of src to dst.
func HTMLEscape(dst *bytes.Buffer, src []byte) {
	start := 0
	for i := 0; i < len(src); {
		if c := src[i]; c == '<' || c == '>' || c == '&' {
			dst.Write(src[start:i])
			dst.WriteString(fmt.Sprintf("\\u%04x", c))
			i++
			start = i
			continue
		}
		// utf8 sequences for 2028/2029
		if i+2 < len(src) && src[i] == 0xe2 && src[i+1] == 0x80 && (src[i+2] == 0xa8 || src[i+2] == 0xa9) {
			dst.Write(src[start:i])
			dst.WriteString(fmt.Sprintf("\\u202%c", '8'+src[i+2]-0xa8))
			i += 3
			start = i
			continue
		}
		_, size := utf8.DecodeRune(src[i:])
		i += size
	}
	dst.Write(src[start:])
}

// parseAny decodes into plain Go values without reflection.
func (d *decoder) parseAny() (any, error) {
	d.skipWS()
	if d.pos >= len(d.data) {
		return nil, d.err("unexpected end of JSON input")
	}
	switch c := d.data[d.pos]; {
	case c == 'n':
		return nil, d.literal("null")
	case c == 't':
		return true, d.literal("true")
	case c == 'f':
		return false, d.literal("false")
	case c == '"':
		return d.string()
	case c == '{':
		d.pos++
		m := make(map[string]any, 8)
		d.skipWS()
		if d.pos < len(d.data) && d.data[d.pos] == '}' {
			d.pos++
			return m, nil
		}
		for {
			d.skipWS()
			if d.pos >= len(d.data) || d.data[d.pos] != '"' {
				return nil, d.err("invalid character looking for beginning of object key string")
			}
			key, err := d.string()
			if err != nil {
				return nil, err
			}
			d.skipWS()
			if d.pos >= len(d.data) || d.data[d.pos] != ':' {
				return nil, d.err("invalid character after object key")
			}
			d.pos++
			val, err := d.parseAny()
			if err != nil {
				return nil, err
			}
			m[key] = val
			d.skipWS()
			if d.pos >= len(d.data) {
				return nil, d.err("unexpected end of JSON input")
			}
			if d.data[d.pos] == ',' {
				d.pos++
				continue
			}
			if d.data[d.pos] == '}' {
				d.pos++
				return m, nil
			}
			return nil, d.err("invalid character after object key:value pair")
		}
	case c == '[':
		d.pos++
		out := make([]any, 0, 8)
		d.skipWS()
		if d.pos < len(d.data) && d.data[d.pos] == ']' {
			d.pos++
			return out, nil
		}
		for {
			val, err := d.parseAny()
			if err != nil {
				return nil, err
			}
			out = append(out, val)
			d.skipWS()
			if d.pos >= len(d.data) {
				return nil, d.err("unexpected end of JSON input")
			}
			if d.data[d.pos] == ',' {
				d.pos++
				continue
			}
			if d.data[d.pos] == ']' {
				d.pos++
				return out, nil
			}
			return nil, d.err("invalid character after array element")
		}
	default:
		start := d.pos
		if d.data[d.pos] == '-' {
			d.pos++
		}
		for d.pos < len(d.data) {
			ch := d.data[d.pos]
			if (ch >= '0' && ch <= '9') || ch == '.' || ch == 'e' || ch == 'E' || ch == '+' || ch == '-' {
				d.pos++
			} else {
				break
			}
		}
		if start == d.pos {
			return nil, d.err("invalid character looking for beginning of value")
		}
		lit := string(d.data[start:d.pos])
		if d.useNumber {
			return Number(lit), nil
		}
		f, err := strconv.ParseFloat(lit, 64)
		if err != nil {
			return nil, d.err("invalid number")
		}
		return f, nil
	}
}
