// Package json is a lightweight, fast, drop-in replacement for
// encoding/json. Same API surface for the common cases:
//
//	Marshal, Unmarshal, MarshalIndent, Valid, Compact, Indent,
//	HTMLEscape, Encoder, Decoder, RawMessage, Number,
//	Marshaler, Unmarshaler, SyntaxError, UnmarshalTypeError,
//	InvalidUnmarshalError, MarshalerError
//
// Fast paths avoid reflection for maps, slices, and primitives;
// structs use cached field metadata. Marshal buffers are pooled.
package json

import (
	"bytes"
	"encoding"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"
)

// Marshaler is implemented by types that marshal themselves.
type Marshaler interface{ MarshalJSON() ([]byte, error) }

// Unmarshaler is implemented by types that unmarshal themselves.
type Unmarshaler interface{ UnmarshalJSON([]byte) error }

// Appender is implemented by types that append their JSON encoding directly into dst.
type Appender interface{ AppendJSON([]byte) ([]byte, error) }

// Token holds a value of one of the JSON token types (Delim, bool, float64, Number, string, nil).
type Token any

// Delim is a JSON delimiter ('[', ']', '{', '}').
type Delim rune

func (d Delim) String() string { return string(d) }

// RawMessage is a raw encoded JSON value.
type RawMessage []byte

func (m RawMessage) MarshalJSON() ([]byte, error) {
	if m == nil {
		return []byte("null"), nil
	}
	return m, nil
}
func (m *RawMessage) UnmarshalJSON(data []byte) error {
	if m == nil {
		return errors.New("json: UnmarshalJSON on nil RawMessage")
	}
	*m = append((*m)[:0], data...)
	return nil
}

// Number is a JSON number literal.
type Number string

func (n Number) String() string { return string(n) }
func (n Number) Int64() (int64, error) {
	return strconv.ParseInt(string(n), 10, 64)
}
func (n Number) Float64() (float64, error) {
	return strconv.ParseFloat(string(n), 64)
}

// SyntaxError describes a JSON syntax error.
type SyntaxError struct {
	msg    string
	Offset int64
}

func (e *SyntaxError) Error() string { return e.msg }

// UnmarshalTypeError describes a type mismatch.
type UnmarshalTypeError struct {
	Value  string
	Type   reflect.Type
	Offset int64
	Struct string
	Field  string
}

func (e *UnmarshalTypeError) Error() string {
	if e.Struct != "" || e.Field != "" {
		return "json: cannot unmarshal " + e.Value + " into Go struct field " +
			e.Struct + "." + e.Field + " of type " + e.Type.String()
	}
	return "json: cannot unmarshal " + e.Value + " into Go value of type " + e.Type.String()
}

// InvalidUnmarshalError describes an invalid Unmarshal target.
type InvalidUnmarshalError struct{ Type reflect.Type }

func (e *InvalidUnmarshalError) Error() string {
	if e.Type == nil {
		return "json: Unmarshal(nil)"
	}
	if e.Type.Kind() != reflect.Pointer {
		return "json: Unmarshal(non-pointer " + e.Type.String() + ")"
	}
	return "json: Unmarshal(nil " + e.Type.String() + ")"
}

// MarshalerError wraps an error from MarshalJSON.
type MarshalerError struct {
	Type reflect.Type
	Err  error
}

func (e *MarshalerError) Error() string {
	return "json: error calling MarshalJSON for type " + e.Type.String() + ": " + e.Err.Error()
}
func (e *MarshalerError) Unwrap() error { return e.Err }

var bufPool = sync.Pool{New: func() any {
	b := make([]byte, 0, 512)
	return &b
}}

const maxPooledBufferSize = 64 << 10

// Marshal returns the JSON encoding of v.
func Marshal(v any) ([]byte, error) {
	bp := bufPool.Get().(*[]byte)
	buf := (*bp)[:0]
	buf, err := appendAny(buf, v, true)
	if err != nil {
		if cap(buf) <= maxPooledBufferSize {
			*bp = buf
			bufPool.Put(bp)
		}
		return nil, err
	}
	out := make([]byte, len(buf))
	copy(out, buf)
	if cap(buf) <= maxPooledBufferSize {
		*bp = buf
		bufPool.Put(bp)
	}
	return out, nil
}

// MarshalAppend appends the JSON encoding of v to buf (zero alloc
// when buf has capacity). Not in stdlib; the fast path.
func MarshalAppend(buf []byte, v any) ([]byte, error) {
	return appendAny(buf, v, true)
}

func appendAny(buf []byte, v any, escapeHTML bool) ([]byte, error) {
	switch t := v.(type) {
	case nil:
		return append(buf, "null"...), nil
	case string:
		return appendString(buf, t, escapeHTML), nil
	case bool:
		return strconv.AppendBool(buf, t), nil
	case int:
		return strconv.AppendInt(buf, int64(t), 10), nil
	case int64:
		return strconv.AppendInt(buf, t, 10), nil
	case float64:
		if math.IsInf(t, 0) || math.IsNaN(t) {
			return buf, errors.New("json: unsupported value")
		}
		return appendFloat(buf, t), nil
	case float32:
		if math.IsInf(float64(t), 0) || math.IsNaN(float64(t)) {
			return buf, errors.New("json: unsupported value")
		}
		return strconv.AppendFloat(buf, float64(t), 'g', -1, 32), nil
	case uint64:
		return strconv.AppendUint(buf, t, 10), nil
	case uint:
		return strconv.AppendUint(buf, uint64(t), 10), nil
	case Number:
		if t == "" {
			return buf, errors.New("json: invalid number literal")
		}
		if scanJSONNumberString(string(t), 0) != len(t) {
			return buf, errors.New("json: invalid number literal " + strconv.Quote(string(t)))
		}
		return append(buf, string(t)...), nil
	case RawMessage:
		if t == nil {
			return append(buf, "null"...), nil
		}
		if !Valid(t) {
			return buf, errors.New("json: invalid RawMessage")
		}
		return append(buf, t...), nil
	case []byte:
		if t == nil {
			return append(buf, "null"...), nil
		}
		return appendBase64(buf, t), nil
	case map[string]any:
		if t == nil {
			return append(buf, "null"...), nil
		}
		return appendMapAny(buf, t, escapeHTML)
	case []any:
		if t == nil {
			return append(buf, "null"...), nil
		}
		buf = append(buf, '[')
		for i, e := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			var err error
			buf, err = appendAny(buf, e, escapeHTML)
			if err != nil {
				return buf, err
			}
		}
		return append(buf, ']'), nil
	case []string:
		if t == nil {
			return append(buf, "null"...), nil
		}
		buf = append(buf, '[')
		for i, e := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendString(buf, e, escapeHTML)
		}
		return append(buf, ']'), nil
	case []int:
		if t == nil {
			return append(buf, "null"...), nil
		}
		buf = append(buf, '[')
		for i, e := range t {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = strconv.AppendInt(buf, int64(e), 10)
		}
		return append(buf, ']'), nil
	case map[string]string:
		if t == nil {
			return append(buf, "null"...), nil
		}
		return appendMapString(buf, t, escapeHTML), nil
	case Appender:
		if isNilInterface(t) {
			return append(buf, "null"...), nil
		}
		out, err := t.AppendJSON(buf)
		if err != nil {
			return buf, &MarshalerError{Type: reflect.TypeOf(t), Err: err}
		}
		return out, nil
	case Marshaler:
		if m, ok := t.(*RawMessage); ok && (m == nil || *m == nil) {
			return append(buf, "null"...), nil
		}
		if isNilInterface(t) {
			return append(buf, "null"...), nil
		}
		b, err := t.MarshalJSON()
		if err != nil {
			return buf, &MarshalerError{Type: reflect.TypeOf(t), Err: err}
		}
		if !Valid(b) {
			return buf, &MarshalerError{Type: reflect.TypeOf(t), Err: errors.New("unexpected end of JSON input")}
		}
		return append(buf, b...), nil
	case encoding.TextMarshaler:
		if isNilInterface(t) {
			return append(buf, "null"...), nil
		}
		b, err := t.MarshalText()
		if err != nil {
			return buf, &MarshalerError{Type: reflect.TypeOf(t), Err: err}
		}
		return appendStringBytes(buf, b, escapeHTML), nil
	}
	rt := reflect.TypeOf(v)
	switch rt.Kind() {
	case reflect.Struct:
		if !typeImplementsMarshaler(rt) {
			cs := getCompiledStruct(rt)
			rv := reflect.ValueOf(v)
			ptr := (*[2]unsafe.Pointer)(unsafe.Pointer(&rv))[1]
			if cs.directIface {
				ptr = unsafe.Pointer(&(*[2]unsafe.Pointer)(unsafe.Pointer(&rv))[1])
			}
			return appendCompiledStruct(buf, cs, ptr, escapeHTML)
		}
	case reflect.Pointer:
		if rt.Elem().Kind() == reflect.Struct && !typeImplementsMarshaler(rt) {
			rv := reflect.ValueOf(v)
			if rv.IsNil() {
				return append(buf, "null"...), nil
			}
			return appendCompiledStruct(buf, getCompiledStruct(rt.Elem()), rv.UnsafePointer(), escapeHTML)
		}
	}
	return appendValue(buf, reflect.ValueOf(v), escapeHTML)
}

// MarshalIndent is like Marshal but indents the output.
func MarshalIndent(v any, prefix, indent string) ([]byte, error) {
	b, err := Marshal(v)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := Indent(&out, b, prefix, indent); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func appendValue(buf []byte, v reflect.Value, escapeHTML bool) ([]byte, error) {
	if !v.IsValid() {
		return append(buf, "null"...), nil
	}
	if v.CanInterface() && typeImplementsMarshaler(v.Type()) {
		if m, ok := v.Interface().(Marshaler); ok {
			if v.Kind() == reflect.Pointer && v.IsNil() {
				return append(buf, "null"...), nil
			}
			b, err := m.MarshalJSON()
			if err != nil {
				return buf, &MarshalerError{Type: v.Type(), Err: err}
			}
			if !Valid(b) {
				return buf, &MarshalerError{Type: v.Type(), Err: errors.New("unexpected end of JSON input")}
			}
			return append(buf, b...), nil
		}
	}
	if v.CanInterface() && typeImplementsTextMarshaler(v.Type()) {
		if tm, ok := v.Interface().(encoding.TextMarshaler); ok {
			if v.Kind() == reflect.Pointer && v.IsNil() {
				return append(buf, "null"...), nil
			}
			b, err := tm.MarshalText()
			if err != nil {
				return buf, &MarshalerError{Type: v.Type(), Err: err}
			}
			return appendStringBytes(buf, b, escapeHTML), nil
		}
	}
	switch v.Kind() {
	case reflect.Bool:
		return strconv.AppendBool(buf, v.Bool()), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.AppendInt(buf, v.Int(), 10), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.AppendUint(buf, v.Uint(), 10), nil
	case reflect.Float32, reflect.Float64:
		f := v.Float()
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return buf, errors.New("json: unsupported value: " + strconv.FormatFloat(f, 'g', -1, 64))
		}
		return appendFloat(buf, f), nil
	case reflect.String:
		if v.Type() == numberType {
			s := v.String()
			if s == "" {
				return append(buf, '0'), nil
			}
			if scanJSONNumber([]byte(s), 0) != len(s) {
				return buf, errors.New("json: invalid number literal " + strconv.Quote(s))
			}
			return append(buf, s...), nil
		}
		return appendString(buf, v.String(), escapeHTML), nil
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return append(buf, "null"...), nil
		}
		return appendValue(buf, v.Elem(), escapeHTML)
	case reflect.Map:
		if v.IsNil() {
			return append(buf, "null"...), nil
		}
		if v.Type().Key().Kind() != reflect.String {
			return buf, errors.New("json: unsupported type: " + v.Type().String())
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		buf = append(buf, '{')
		for i, k := range keys {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendString(buf, k.String(), escapeHTML)
			buf = append(buf, ':')
			var err error
			mv := v.MapIndex(k)
			if mv.Kind() == reflect.Interface && !mv.IsNil() {
				buf, err = appendAny(buf, mv.Elem().Interface(), escapeHTML)
			} else {
				buf, err = appendValue(buf, mv, escapeHTML)
			}
			if err != nil {
				return buf, err
			}
		}
		return append(buf, '}'), nil
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return append(buf, "null"...), nil
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return appendBase64(buf, v.Bytes()), nil
		}
		buf = append(buf, '[')
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				buf = append(buf, ',')
			}
			var err error
			buf, err = appendValue(buf, v.Index(i), escapeHTML)
			if err != nil {
				return buf, err
			}
		}
		return append(buf, ']'), nil
	case reflect.Struct:
		fields := cachedFields(v.Type())
		buf = append(buf, '{')
		first := true
		for _, f := range fields {
			fv := fieldFast(v, f.index)
			if f.omitEmpty && isEmpty(fv) {
				continue
			}
			if !first {
				buf = append(buf, ',')
			}
			first = false
			buf = append(buf, f.quoted...)
			buf = append(buf, ':')
			var err error
			if f.asString {
				var inner []byte
				inner, err = appendValue(inner, fv, escapeHTML)
				if err != nil {
					return buf, err
				}
				buf = appendStringBytes(buf, inner, escapeHTML)
				continue
			}
			switch fv.Kind() {
			case reflect.String:
				buf = appendString(buf, fv.String(), escapeHTML)
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				buf = strconv.AppendInt(buf, fv.Int(), 10)
			case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
				buf = strconv.AppendUint(buf, fv.Uint(), 10)
			case reflect.Bool:
				buf = strconv.AppendBool(buf, fv.Bool())
			case reflect.Float32, reflect.Float64:
				f := fv.Float()
				if math.IsInf(f, 0) || math.IsNaN(f) {
					return buf, errors.New("json: unsupported value: " + strconv.FormatFloat(f, 'g', -1, 64))
				}
				bits := 64
				if fv.Kind() == reflect.Float32 {
					bits = 32
				}
				buf = strconv.AppendFloat(buf, f, 'g', -1, bits)
			case reflect.Slice:
				if fv.IsNil() {
					buf = append(buf, "null"...)
				} else if fv.Type().Elem().Kind() == reflect.String {
					buf = append(buf, '[')
					for i := 0; i < fv.Len(); i++ {
						if i > 0 {
							buf = append(buf, ',')
						}
						buf = appendString(buf, fv.Index(i).String(), escapeHTML)
					}
					buf = append(buf, ']')
				} else {
					buf, err = appendValue(buf, fv, escapeHTML)
				}
			case reflect.Map:
				if fv.IsNil() {
					buf = append(buf, "null"...)
				} else {
					buf, err = appendValue(buf, fv, escapeHTML)
				}
			case reflect.Interface:
				if fv.IsNil() {
					buf = append(buf, "null"...)
				} else {
					buf, err = appendAny(buf, fv.Elem().Interface(), escapeHTML)
				}
			default:
				buf, err = appendValue(buf, fv, escapeHTML)
			}
			if err != nil {
				return buf, err
			}
		}
		return append(buf, '}'), nil
	}
	return buf, errors.New("json: unsupported type: " + v.Type().String())
}

var numberType = reflect.TypeOf(Number(""))

var textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
var textMarshalerCache sync.Map

func typeImplementsTextMarshaler(t reflect.Type) bool {
	if v, ok := textMarshalerCache.Load(t); ok {
		return v.(bool)
	}
	ok := t.Implements(textMarshalerType)
	textMarshalerCache.Store(t, ok)
	return ok
}

var marshalerType = reflect.TypeOf((*Marshaler)(nil)).Elem()
var marshalerCache sync.Map

func typeImplementsMarshaler(t reflect.Type) bool {
	if v, ok := marshalerCache.Load(t); ok {
		return v.(bool)
	}
	ok := t.Implements(marshalerType)
	marshalerCache.Store(t, ok)
	return ok
}

func fieldFast(v reflect.Value, index []int) reflect.Value {
	if len(index) == 1 {
		return v.Field(index[0])
	}
	return v.FieldByIndex(index)
}

func appendFloat(buf []byte, f float64) []byte {
	// Match encoding/json: 'g' style with exponent cleanup.
	abs := math.Abs(f)
	fmtByte := byte('f')
	if abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		fmtByte = 'e'
	}
	buf = strconv.AppendFloat(buf, f, fmtByte, -1, 64)
	if fmtByte == 'e' {
		// clean e-09 -> e-9 like stdlib
		n := len(buf)
		if n >= 4 && buf[n-4] == 'e' && buf[n-3] == '-' && buf[n-2] == '0' {
			buf[n-2] = buf[n-1]
			buf = buf[:n-1]
		}
	}
	return buf
}

const hexDigits = "0123456789abcdef"

func appendString(buf []byte, s string, escapeHTML bool) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' && (!escapeHTML || (c != '<' && c != '>' && c != '&')) {
				i++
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
				buf = append(buf, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			buf = append(buf, s[start:i]...)
			buf = append(buf, '\\', 'u', 'f', 'f', 'f', 'd')
			i++
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			buf = append(buf, s[start:i]...)
			buf = append(buf, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	buf = append(buf, s[start:]...)
	return append(buf, '"')
}

func appendStringBytes(buf []byte, b []byte, escapeHTML bool) []byte {
	return appendString(buf, unsafe.String(unsafe.SliceData(b), len(b)), escapeHTML)
}

func isEmpty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Pointer, reflect.Interface:
		return v.IsNil()
	}
	return false
}

func isNilInterface(v any) bool {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

const b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func appendBase64(buf []byte, src []byte) []byte {
	buf = append(buf, '"')
	for i := 0; i < len(src); i += 3 {
		var v uint32
		n := 0
		for j := 0; j < 3 && i+j < len(src); j++ {
			v = v<<8 | uint32(src[i+j])
			n++
		}
		v <<= uint(8 * (3 - n))
		buf = append(buf, b64chars[v>>18&63], b64chars[v>>12&63])
		if n > 1 {
			buf = append(buf, b64chars[v>>6&63])
		} else {
			buf = append(buf, '=')
		}
		if n > 2 {
			buf = append(buf, b64chars[v&63])
		} else {
			buf = append(buf, '=')
		}
	}
	return append(buf, '"')
}

func base64Decode(s string) ([]byte, error) {
	var rev [256]int8
	for i := range rev {
		rev[i] = -1
	}
	for i := 0; i < len(b64chars); i++ {
		rev[b64chars[i]] = int8(i)
	}
	out := make([]byte, 0, len(s)/4*3)
	var v uint32
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '=' {
			break
		}
		d := rev[c]
		if d < 0 {
			return nil, fmt.Errorf("illegal base64 data at input byte %d", i)
		}
		v = v<<6 | uint32(d)
		n++
		if n == 4 {
			out = append(out, byte(v>>16), byte(v>>8), byte(v))
			v, n = 0, 0
		}
	}
	switch n {
	case 2:
		out = append(out, byte(v>>4))
	case 3:
		out = append(out, byte(v>>10), byte(v>>2))
	}
	return out, nil
}

// ---- struct field cache ----

type fieldInfo struct {
	name      string
	quoted    []byte
	index     []int
	omitEmpty bool
	asString  bool
}

type fieldSet struct {
	fields []fieldInfo
	byName map[string]int
	byFold map[string]int
}

var fieldCache sync.Map // reflect.Type -> fieldSet

func cachedFields(t reflect.Type) []fieldInfo {
	return cachedFieldSet(t).fields
}

func cachedFieldSet(t reflect.Type) fieldSet {
	if f, ok := fieldCache.Load(t); ok {
		return f.(fieldSet)
	}
	fields := computeFields(t)
	set := fieldSet{fields: fields, byName: make(map[string]int, len(fields)), byFold: make(map[string]int, len(fields))}
	for i := range fields {
		set.byName[fields[i].name] = i
		set.byFold[strings.ToLower(fields[i].name)] = i
	}
	actual, _ := fieldCache.LoadOrStore(t, set)
	return actual.(fieldSet)
}

func computeFields(t reflect.Type) []fieldInfo {
	var out []fieldInfo
	var walk func(t reflect.Type, prefix []int)
	walk = func(t reflect.Type, prefix []int) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath != "" && !f.Anonymous {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, opts := parseTag(tag)
			idx := append(append([]int{}, prefix...), i)
			if f.Anonymous && name == "" {
				ft := f.Type
				if ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct {
					walk(ft, idx)
					continue
				}
			}
			if name == "" {
				name = f.Name
			}
			omitEmpty, asString := false, false
			for _, opt := range strings.Split(opts, ",") {
				switch opt {
				case "omitempty":
					omitEmpty = true
				case "string":
					asString = true
				}
			}
			out = append(out, fieldInfo{
				name:      name,
				quoted:    appendString(nil, name, true),
				index:     idx,
				omitEmpty: omitEmpty,
				asString:  asString,
			})
		}
	}
	walk(t, nil)
	return out
}

func parseTag(tag string) (string, string) {
	if i := strings.Index(tag, ","); i >= 0 {
		return tag[:i], tag[i+1:]
	}
	return tag, ""
}

// ---- Encoder / Decoder ----

// Encoder writes JSON values to a stream.
type Encoder struct {
	w          io.Writer
	escapeHTML bool
	indentPfx  string
	indent     string
	escapeSet  bool
}

func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w, escapeHTML: true} }

func (e *Encoder) SetEscapeHTML(on bool) { e.escapeHTML = on; e.escapeSet = true }
func (e *Encoder) SetIndent(prefix, indent string) {
	e.indentPfx, e.indent = prefix, indent
}

func (e *Encoder) Encode(v any) error {
	bp := bufPool.Get().(*[]byte)
	b := (*bp)[:0]
	var err error
	b, err = appendAny(b, v, e.escapeHTML)
	if err != nil {
		if cap(b) <= maxPooledBufferSize {
			*bp = b
			bufPool.Put(bp)
		}
		return err
	}
	if e.indent != "" || e.indentPfx != "" {
		var out bytes.Buffer
		if err := Indent(&out, b, e.indentPfx, e.indent); err != nil {
			if cap(b) <= maxPooledBufferSize {
				*bp = b
				bufPool.Put(bp)
			}
			return err
		}
		out.WriteByte('\n')
		_, err = e.w.Write(out.Bytes())
		if cap(b) <= maxPooledBufferSize {
			*bp = b
			bufPool.Put(bp)
		}
		return err
	}
	b = append(b, '\n')
	_, err = e.w.Write(b)
	if cap(b) <= maxPooledBufferSize {
		*bp = b
		bufPool.Put(bp)
	}
	return err
}

// Decoder reads JSON values from a stream.
type Decoder struct {
	r         io.Reader
	buf       []byte
	scanned   int64
	useNumber bool
	disallow  bool
	eof       bool
}

func NewDecoder(r io.Reader) *Decoder     { return &Decoder{r: r} }
func (d *Decoder) UseNumber()             { d.useNumber = true }
func (d *Decoder) DisallowUnknownFields() { d.disallow = true }
func (d *Decoder) InputOffset() int64     { return d.scanned }

func (d *Decoder) readMore() error {
	if len(d.buf) == 0 {
		var chunk [512]byte
		n, err := d.r.Read(chunk[:])
		if n > 0 {
			d.buf = append(d.buf, chunk[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				d.eof = true
			} else {
				return err
			}
		}
		return nil
	}
	var chunk [4096]byte
	n, err := d.r.Read(chunk[:])
	if n > 0 {
		d.buf = append(d.buf, chunk[:n]...)
	}
	if err != nil {
		if err == io.EOF {
			d.eof = true
		} else {
			return err
		}
	}
	return nil
}

func (d *Decoder) Decode(v any) error {
	for {
		d.trimBuffer()
		if len(d.buf) > 0 {
			if end, err := scanValue(d.buf, 0); err == nil {
				// A primitive ending at the current buffer boundary may be
				// only a prefix of a token from a chunked reader.
				if !d.eof && end == len(d.buf) && d.buf[0] != '{' && d.buf[0] != '[' && d.buf[0] != '"' {
					goto readMore
				}
				if err := d.decodeBuffered(d.buf[:end], v); err != nil {
					return err
				}
				d.scanned += int64(end)
				d.buf = d.buf[end:]
				if len(d.buf) == 0 {
					d.buf = d.buf[:0]
				} else if cap(d.buf) > 8192 && len(d.buf) < cap(d.buf)/4 {
					copy(d.buf[:cap(d.buf)], d.buf)
					d.buf = d.buf[:len(d.buf)]
				}
				return nil
			}
		}
	readMore:
		if d.eof {
			if len(trimLeftWS(d.buf)) == 0 {
				return io.EOF
			}
			return &SyntaxError{msg: "unexpected end of JSON input", Offset: d.scanned + int64(len(d.buf))}
		}
		if err := d.readMore(); err != nil {
			return err
		}
	}
}

// Token returns the next JSON token in the input stream.
func (d *Decoder) Token() (Token, error) {
	for {
		d.trimTokenSep()
		if len(d.buf) > 0 {
			c := d.buf[0]
			switch c {
			case '{', '}', '[', ']':
				d.buf = d.buf[1:]
				d.scanned++
				return Delim(c), nil
			case '"':
				if end, err := scanValue(d.buf, 0); err == nil {
					dec := decoder{data: d.buf[:end]}
					s, err := dec.string()
					if err != nil {
						return nil, err
					}
					d.scanned += int64(end)
					d.buf = d.buf[end:]
					return s, nil
				}
			default:
				if end, err := scanValue(d.buf, 0); err == nil {
					if !d.eof && end == len(d.buf) {
						goto readMore
					}
					dec := decoder{data: d.buf[:end], useNumber: d.useNumber}
					val, err := dec.parseAny()
					if err != nil {
						return nil, err
					}
					d.scanned += int64(end)
					d.buf = d.buf[end:]
					return val, nil
				}
			}
		}
	readMore:
		if d.eof {
			if len(trimLeftWS(d.buf)) == 0 {
				return nil, io.EOF
			}
			return nil, &SyntaxError{msg: "unexpected end of JSON input", Offset: d.scanned + int64(len(d.buf))}
		}
		if err := d.readMore(); err != nil {
			return nil, err
		}
	}
}

func (d *Decoder) trimTokenSep() {
	i := 0
	for i < len(d.buf) && (isWS(d.buf[i]) || d.buf[i] == ',' || d.buf[i] == ':') {
		i++
	}
	if i > 0 {
		d.scanned += int64(i)
		d.buf = d.buf[i:]
	}
}

func (d *Decoder) decodeBuffered(data []byte, v any) error {
	return unmarshalOptions(data, v, d.useNumber, d.disallow)
}

func (d *Decoder) trimBuffer() {
	before := len(d.buf)
	d.buf = trimLeftWS(d.buf)
	d.scanned += int64(before - len(d.buf))
}
func (d *Decoder) More() bool {
	d.trimBuffer()
	for len(d.buf) == 0 && !d.eof {
		var chunk [4096]byte
		n, err := d.r.Read(chunk[:])
		if n > 0 {
			d.buf = append(d.buf, chunk[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				d.eof = true
			} else {
				return false
			}
		}
		d.trimBuffer()
	}
	return len(d.buf) > 0 && d.buf[0] != ']' && d.buf[0] != '}'
}
func (d *Decoder) Buffered() io.Reader { return bytes.NewReader(d.buf) }
