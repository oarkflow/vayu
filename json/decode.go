package json

import (
	"bytes"
	"encoding"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"
)

// Unmarshal parses JSON into v (pointer).
func Unmarshal(data []byte, v any) error {
	return unmarshal(data, v, false)
}

func unmarshal(data []byte, v any, useNumber bool) error {
	return unmarshalOptions(data, v, useNumber, false)
}

func unmarshalOptions(data []byte, v any, useNumber, disallowUnknown bool) error {
	if p, ok := v.(*any); ok {
		d := decoder{data: data, useNumber: useNumber, disallowUnknown: disallowUnknown}
		d.skipWS()
		val, err := d.parseAny()
		if err != nil {
			return err
		}
		d.skipWS()
		if d.pos != len(d.data) {
			return &SyntaxError{msg: "invalid character after top-level value", Offset: int64(d.pos)}
		}
		*p = val
		return nil
	}
	if p, ok := v.(*map[string]any); ok {
		d := decoder{data: data, useNumber: useNumber, disallowUnknown: disallowUnknown}
		if err := d.decodeMapStringAny(p, mapStringAnyType); err != nil {
			return err
		}
		d.skipWS()
		if d.pos != len(d.data) {
			return &SyntaxError{msg: "invalid character after top-level value", Offset: int64(d.pos)}
		}
		return nil
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &InvalidUnmarshalError{Type: reflect.TypeOf(v)}
	}
	d := decoder{data: data, useNumber: useNumber, disallowUnknown: disallowUnknown}
	d.skipWS()
	elem := rv.Elem()
	if elem.Kind() == reflect.Struct && !typeImplementsUnmarshaler(rv.Type()) && !typeImplementsUnmarshaler(elem.Type()) && !typeImplementsTextUnmarshaler(rv.Type()) {
		if d.pos < len(d.data) {
			if d.data[d.pos] == 'n' {
				if err := d.literal("null"); err != nil {
					return err
				}
			} else if d.data[d.pos] == '{' {
				if err := d.decodeCompiledStruct(getCompiledDecStruct(elem.Type()), rv.UnsafePointer()); err != nil {
					return err
				}
			} else {
				return &UnmarshalTypeError{Value: valueKindName(d.data[d.pos]), Type: elem.Type(), Offset: int64(d.pos)}
			}
		} else {
			return d.err("unexpected end of JSON input")
		}
	} else if elem.Kind() == reflect.Interface && elem.NumMethod() == 0 {
		val, err := d.parseAny()
		if err != nil {
			return err
		}
		if val == nil {
			elem.Set(reflect.Zero(elem.Type()))
		} else {
			elem.Set(reflect.ValueOf(val))
		}
	} else if err := d.value(elem); err != nil {
		return err
	}
	d.skipWS()
	if d.pos != len(d.data) {
		return &SyntaxError{msg: "invalid character after top-level value", Offset: int64(d.pos)}
	}
	return nil
}

type decoder struct {
	data            []byte
	pos             int
	useNumber       bool
	disallowUnknown bool
}

var textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
var textUnmarshalerCache sync.Map // reflect.Type -> bool

func typeImplementsTextUnmarshaler(t reflect.Type) bool {
	if cached, ok := textUnmarshalerCache.Load(t); ok {
		return cached.(bool)
	}
	implements := t.Implements(textUnmarshalerType)
	actual, _ := textUnmarshalerCache.LoadOrStore(t, implements)
	return actual.(bool)
}

var unmarshalerType = reflect.TypeOf((*Unmarshaler)(nil)).Elem()
var unmarshalerCache sync.Map // reflect.Type -> bool

func typeImplementsUnmarshaler(t reflect.Type) bool {
	if cached, ok := unmarshalerCache.Load(t); ok {
		return cached.(bool)
	}
	implements := t.Implements(unmarshalerType)
	actual, _ := unmarshalerCache.LoadOrStore(t, implements)
	return actual.(bool)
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
	if v.CanAddr() && typeImplementsUnmarshaler(v.Addr().Type()) {
		if u, ok := v.Addr().Interface().(Unmarshaler); ok {
			start := d.pos
			end, err := scanValue(d.data, start)
			if err != nil {
				return err
			}
			raw := d.data[start:end]
			d.pos = end
			return u.UnmarshalJSON(raw)
		}
	}
	if v.CanAddr() && typeImplementsTextUnmarshaler(v.Addr().Type()) {
		if tu, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok {
			if d.data[d.pos] == 'n' {
				return d.literal("null")
			}
			if d.data[d.pos] != '"' {
				return &UnmarshalTypeError{Value: valueKindName(d.data[d.pos]), Type: v.Type(), Offset: int64(d.pos)}
			}
			s, err := d.string()
			if err != nil {
				return err
			}
			return tu.UnmarshalText([]byte(s))
		}
	}
	switch c := d.data[d.pos]; c {
	case 'n':
		if err := d.literal("null"); err != nil {
			return err
		}
		switch v.Kind() {
		case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface:
			v.Set(reflect.Zero(v.Type()))
		}
		return nil
	case 't':
		if err := d.literal("true"); err != nil {
			return err
		}
		return d.setBool(v, true)
	case 'f':
		if err := d.literal("false"); err != nil {
			return err
		}
		return d.setBool(v, false)
	case '"':
		s, err := d.string()
		if err != nil {
			return err
		}
		return d.setString(v, s)
	case '{':
		return d.object(v)
	case '[':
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
	end := scanJSONNumber(d.data, start)
	if end < 0 {
		return d.err("invalid character looking for beginning of value")
	}
	d.pos = end
	litBytes := d.data[start:end]
	lit := unsafe.String(&litBytes[0], len(litBytes))
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n, ok := parseIntFast(litBytes); ok {
			if v.OverflowInt(n) {
				return &UnmarshalTypeError{Value: "number " + string(litBytes), Type: v.Type(), Offset: int64(d.pos)}
			}
			v.SetInt(n)
			return nil
		}
		if strings.ContainsAny(lit, ".eE") {
			return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
		}
		n, err := strconv.ParseInt(lit, 10, 64)
		if err != nil {
			return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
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
		bits := 64
		if v.Kind() == reflect.Float32 {
			bits = 32
		}
		f, err := strconv.ParseFloat(lit, bits)
		if err != nil {
			return &UnmarshalTypeError{Value: "number " + lit, Type: v.Type(), Offset: int64(d.pos)}
		}
		v.SetFloat(f)
	case reflect.String:
		if v.Type() == numberType {
			v.SetString(string(litBytes))
		} else {
			return &UnmarshalTypeError{Value: "number", Type: v.Type(), Offset: int64(d.pos)}
		}
	case reflect.Interface:
		if d.useNumber {
			v.Set(reflect.ValueOf(Number(litBytes)))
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
	s, pos, err := decodeEscapedString(d.data, start, d.pos)
	d.pos = pos
	return s, err
}

const unicodeReplacement = '\uFFFD'

// scanJSONNumberString returns the end of a syntactically valid JSON number, or -1.
func scanJSONNumberString(data string, start int) int {
	i := start
	if i < len(data) && data[i] == '-' {
		i++
	}
	if i >= len(data) {
		return -1
	}
	if data[i] == '0' {
		i++
		if i < len(data) && data[i] >= '0' && data[i] <= '9' {
			return -1
		}
	} else if data[i] >= '1' && data[i] <= '9' {
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	} else {
		return -1
	}
	if i < len(data) && data[i] == '.' {
		i++
		fraction := i
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
		if i == fraction {
			return -1
		}
	}
	if i < len(data) && (data[i] == 'e' || data[i] == 'E') {
		i++
		if i < len(data) && (data[i] == '+' || data[i] == '-') {
			i++
		}
		exponent := i
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
		if i == exponent {
			return -1
		}
	}
	return i
}

// scanJSONNumber returns the end of a syntactically valid JSON number, or -1.
func scanJSONNumber(data []byte, start int) int {
	i := start
	if i < len(data) && data[i] == '-' {
		i++
	}
	if i >= len(data) {
		return -1
	}
	if data[i] == '0' {
		i++
		if i < len(data) && data[i] >= '0' && data[i] <= '9' {
			return -1
		}
	} else if data[i] >= '1' && data[i] <= '9' {
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	} else {
		return -1
	}
	if i < len(data) && data[i] == '.' {
		i++
		fraction := i
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
		if i == fraction {
			return -1
		}
	}
	if i < len(data) && (data[i] == 'e' || data[i] == 'E') {
		i++
		if i < len(data) && (data[i] == '+' || data[i] == '-') {
			i++
		}
		exponent := i
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
		if i == exponent {
			return -1
		}
	}
	return i
}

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
	var fieldIndex fieldSet
	if isStruct {
		fieldIndex = cachedFieldSet(v.Type())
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
			f := findField(fieldIndex, key)
			if f == nil {
				if d.disallowUnknown {
					return fmt.Errorf("json: unknown field %q", key)
				}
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

func findField(fields fieldSet, key string) *fieldInfo {
	if i, ok := fields.byName[key]; ok {
		return &fields.fields[i]
	}
	if i, ok := fields.byFold[strings.ToLower(key)]; ok {
		return &fields.fields[i]
	}
	for i := range fields.fields {
		if strings.EqualFold(fields.fields[i].name, key) {
			return &fields.fields[i]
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
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		} else {
			v.SetLen(0)
		}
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
	} else if isArray {
		for j := i; j < v.Len(); j++ {
			v.Index(j).Set(reflect.Zero(v.Type().Elem()))
		}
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
	switch data[pos] {
	case '"':
		pos++
		for pos < len(data) {
			switch data[pos] {
			case '\\':
				pos += 2
			case '"':
				return pos + 1, nil
			default:
				pos++
			}
		}
	case '{', '[':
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
	default:
		for pos < len(data) && !isWS(data[pos]) && data[pos] != ',' && data[pos] != '}' && data[pos] != ']' {
			pos++
		}
		if pos > 0 {
			return pos, nil
		}
	}
	return pos, &SyntaxError{msg: "unexpected end of JSON input", Offset: int64(pos)}
}

func isWS(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// Valid reports whether data is valid JSON without allocating.
func Valid(data []byte) bool {
	pos, ok := validateValue(data, 0)
	if !ok {
		return false
	}
	for pos < len(data) && isWS(data[pos]) {
		pos++
	}
	return pos == len(data)
}

func validateValue(data []byte, pos int) (int, bool) {
	for pos < len(data) && isWS(data[pos]) {
		pos++
	}
	if pos >= len(data) {
		return pos, false
	}
	switch data[pos] {
	case 'n':
		if pos+4 <= len(data) && string(data[pos:pos+4]) == "null" {
			return pos + 4, true
		}
		return pos, false
	case 't':
		if pos+4 <= len(data) && string(data[pos:pos+4]) == "true" {
			return pos + 4, true
		}
		return pos, false
	case 'f':
		if pos+5 <= len(data) && string(data[pos:pos+5]) == "false" {
			return pos + 5, true
		}
		return pos, false
	case '"':
		return validateString(data, pos)
	case '{':
		pos++
		for pos < len(data) && isWS(data[pos]) {
			pos++
		}
		if pos < len(data) && data[pos] == '}' {
			return pos + 1, true
		}
		for {
			for pos < len(data) && isWS(data[pos]) {
				pos++
			}
			if pos >= len(data) || data[pos] != '"' {
				return pos, false
			}
			var ok bool
			pos, ok = validateString(data, pos)
			if !ok {
				return pos, false
			}
			for pos < len(data) && isWS(data[pos]) {
				pos++
			}
			if pos >= len(data) || data[pos] != ':' {
				return pos, false
			}
			pos++
			pos, ok = validateValue(data, pos)
			if !ok {
				return pos, false
			}
			for pos < len(data) && isWS(data[pos]) {
				pos++
			}
			if pos >= len(data) {
				return pos, false
			}
			if data[pos] == ',' {
				pos++
				continue
			}
			if data[pos] == '}' {
				return pos + 1, true
			}
			return pos, false
		}
	case '[':
		pos++
		for pos < len(data) && isWS(data[pos]) {
			pos++
		}
		if pos < len(data) && data[pos] == ']' {
			return pos + 1, true
		}
		for {
			var ok bool
			pos, ok = validateValue(data, pos)
			if !ok {
				return pos, false
			}
			for pos < len(data) && isWS(data[pos]) {
				pos++
			}
			if pos >= len(data) {
				return pos, false
			}
			if data[pos] == ',' {
				pos++
				continue
			}
			if data[pos] == ']' {
				return pos + 1, true
			}
			return pos, false
		}
	default:
		end := scanJSONNumber(data, pos)
		if end < 0 {
			return pos, false
		}
		return end, true
	}
}

func validateString(data []byte, pos int) (int, bool) {
	pos++ // opening quote
	for pos < len(data) {
		c := data[pos]
		if c == '"' {
			return pos + 1, true
		}
		if c == '\\' {
			pos++
			if pos >= len(data) {
				return pos, false
			}
			switch data[pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				pos++
			case 'u':
				if pos+4 >= len(data) {
					return pos, false
				}
				if _, ok := parseHex4(data[pos+1 : pos+5]); !ok {
					return pos, false
				}
				pos += 5
			default:
				return pos, false
			}
			continue
		}
		if c < 0x20 {
			return pos, false
		}
		pos++
	}
	return pos, false
}

// Compact appends the compacted form of src to dst.
func Compact(dst *bytes.Buffer, src []byte) error {
	inStr := false
	esc := false
	start := 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if isWS(c) {
			if start < i {
				dst.Write(src[start:i])
			}
			start = i + 1
		}
	}
	if start < len(src) {
		dst.Write(src[start:])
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
		switch src[i] {
		case '<':
			dst.Write(src[start:i])
			dst.WriteString("\\u003c")
			i++
			start = i
			continue
		case '>':
			dst.Write(src[start:i])
			dst.WriteString("\\u003e")
			i++
			start = i
			continue
		case '&':
			dst.Write(src[start:i])
			dst.WriteString("\\u0026")
			i++
			start = i
			continue
		}
		// utf8 sequences for 2028/2029
		if i+2 < len(src) && src[i] == 0xe2 && src[i+1] == 0x80 && (src[i+2] == 0xa8 || src[i+2] == 0xa9) {
			dst.Write(src[start:i])
			if src[i+2] == 0xa8 {
				dst.WriteString("\\u2028")
			} else {
				dst.WriteString("\\u2029")
			}
			i += 3
			start = i
			continue
		}
		if src[i] < utf8.RuneSelf {
			i++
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
		end := scanJSONNumber(d.data, start)
		if end < 0 {
			return nil, d.err("invalid character looking for beginning of value")
		}
		d.pos = end
		litBytes := d.data[start:end]
		if d.useNumber {
			return Number(litBytes), nil
		}
		if n, ok := parseIntFast(litBytes); ok {
			return float64(n), nil
		}
		lit := unsafe.String(&litBytes[0], len(litBytes))
		f, err := strconv.ParseFloat(lit, 64)
		if err != nil {
			return nil, d.err("invalid number")
		}
		return f, nil
	}
}
