package json

import (
	"encoding"
	"errors"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unsafe"
)

type eface struct {
	typ  unsafe.Pointer
	data unsafe.Pointer
}

var keySlicePool = sync.Pool{
	New: func() any {
		s := make([]string, 0, 64)
		return &s
	},
}

type encFunc func(buf []byte, ptr unsafe.Pointer, escapeHTML bool) ([]byte, error)
type isEmptyFunc func(ptr unsafe.Pointer) bool

type ptrStep struct {
	offset   uintptr
	deref    bool
	elemType reflect.Type
}

type encField struct {
	quotedColon []byte // e.g. `"id":`
	offset      uintptr
	steps       []ptrStep // used when embedded pointer indirection is needed
	hasPtr      bool
	omitEmpty   bool
	asString    bool
	typ         reflect.Type
	enc         encFunc
	isEmpty     isEmptyFunc
}

type compiledStruct struct {
	fields      []encField
	directIface bool
}

var structEncCache sync.Map // reflect.Type -> *compiledStruct

func getCompiledStruct(t reflect.Type) *compiledStruct {
	if v, ok := structEncCache.Load(t); ok {
		return v.(*compiledStruct)
	}
	cs := compileStruct(t)
	actual, _ := structEncCache.LoadOrStore(t, cs)
	return actual.(*compiledStruct)
}

func isDirectIfaceType(t reflect.Type) bool {
	if t.Size() != unsafe.Sizeof(uintptr(0)) {
		return false
	}
	for {
		switch t.Kind() {
		case reflect.Pointer, reflect.UnsafePointer, reflect.Map, reflect.Chan, reflect.Func:
			return true
		case reflect.Struct:
			if t.NumField() != 1 {
				return false
			}
			t = t.Field(0).Type
		case reflect.Array:
			if t.Len() != 1 {
				return false
			}
			t = t.Elem()
		default:
			return false
		}
	}
}

func compileStruct(t reflect.Type) *compiledStruct {
	cs := &compiledStruct{
		directIface: isDirectIfaceType(t),
	}
	var walk func(t reflect.Type, baseOffset uintptr, steps []ptrStep, hasPtr bool)
	walk = func(t reflect.Type, baseOffset uintptr, steps []ptrStep, hasPtr bool) {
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
			off := baseOffset + f.Offset
			if f.Anonymous && name == "" {
				ft := f.Type
				if ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
					if ft.Kind() == reflect.Struct {
						nextSteps := append(append([]ptrStep(nil), steps...), ptrStep{offset: off, deref: true, elemType: ft})
						walk(ft, 0, nextSteps, true)
						continue
					}
				} else if ft.Kind() == reflect.Struct {
					walk(ft, off, steps, hasPtr)
					continue
				}
			}
			if name == "" {
				name = f.Name
			}
			omitEmpty, asString := false, false
			if opts != "" {
				for _, opt := range strings.Split(opts, ",") {
					switch opt {
					case "omitempty":
						omitEmpty = true
					case "string":
						asString = true
					}
				}
			}
			qc := append(appendString(nil, name, true), ':')
			var fieldSteps []ptrStep
			if hasPtr {
				fieldSteps = append(append([]ptrStep(nil), steps...), ptrStep{offset: off, deref: false})
			}
			ef := encField{
				quotedColon: qc,
				offset:      off,
				steps:       fieldSteps,
				hasPtr:      hasPtr,
				omitEmpty:   omitEmpty,
				asString:    asString,
				typ:         f.Type,
				enc:         compileEncoder(f.Type),
				isEmpty:     compileIsEmpty(f.Type),
			}
			cs.fields = append(cs.fields, ef)
		}
	}
	walk(t, 0, nil, false)
	return cs
}

func compileIsEmpty(t reflect.Type) isEmptyFunc {
	switch t.Kind() {
	case reflect.String:
		return func(p unsafe.Pointer) bool { return len(*(*string)(p)) == 0 }
	case reflect.Bool:
		return func(p unsafe.Pointer) bool { return !*(*bool)(p) }
	case reflect.Int:
		return func(p unsafe.Pointer) bool { return *(*int)(p) == 0 }
	case reflect.Int8:
		return func(p unsafe.Pointer) bool { return *(*int8)(p) == 0 }
	case reflect.Int16:
		return func(p unsafe.Pointer) bool { return *(*int16)(p) == 0 }
	case reflect.Int32:
		return func(p unsafe.Pointer) bool { return *(*int32)(p) == 0 }
	case reflect.Int64:
		return func(p unsafe.Pointer) bool { return *(*int64)(p) == 0 }
	case reflect.Uint:
		return func(p unsafe.Pointer) bool { return *(*uint)(p) == 0 }
	case reflect.Uint8:
		return func(p unsafe.Pointer) bool { return *(*uint8)(p) == 0 }
	case reflect.Uint16:
		return func(p unsafe.Pointer) bool { return *(*uint16)(p) == 0 }
	case reflect.Uint32:
		return func(p unsafe.Pointer) bool { return *(*uint32)(p) == 0 }
	case reflect.Uint64:
		return func(p unsafe.Pointer) bool { return *(*uint64)(p) == 0 }
	case reflect.Uintptr:
		return func(p unsafe.Pointer) bool { return *(*uintptr)(p) == 0 }
	case reflect.Float32:
		return func(p unsafe.Pointer) bool { return *(*float32)(p) == 0 }
	case reflect.Float64:
		return func(p unsafe.Pointer) bool { return *(*float64)(p) == 0 }
	case reflect.Slice:
		return func(p unsafe.Pointer) bool {
			// slice header: {Data, Len, Cap}
			type sliceHdr struct {
				data unsafe.Pointer
				len  int
				cap  int
			}
			return (*sliceHdr)(p).len == 0
		}
	case reflect.Map:
		return func(p unsafe.Pointer) bool {
			m := *(*unsafe.Pointer)(p)
			if m == nil {
				return true
			}
			return reflect.NewAt(t, p).Elem().Len() == 0
		}
	case reflect.Array:
		l := t.Len()
		return func(p unsafe.Pointer) bool { return l == 0 }
	case reflect.Pointer, reflect.UnsafePointer:
		return func(p unsafe.Pointer) bool { return *(*unsafe.Pointer)(p) == nil }
	case reflect.Interface:
		return func(p unsafe.Pointer) bool {
			return (*eface)(p).typ == nil
		}
	default:
		return func(p unsafe.Pointer) bool { return false }
	}
}

var (
	appenderType        = reflect.TypeOf((*Appender)(nil)).Elem()
	mapStringAnyType    = reflect.TypeOf((map[string]any)(nil))
	mapStringStringType = reflect.TypeOf((map[string]string)(nil))
	sliceStringType     = reflect.TypeOf(([]string)(nil))
	sliceByteType       = reflect.TypeOf(([]byte)(nil))
	rawMessageType      = reflect.TypeOf((RawMessage)(nil))
)

func compileEncoder(t reflect.Type) encFunc {
	if t == rawMessageType {
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			rm := *(*RawMessage)(p)
			if rm == nil {
				return append(buf, "null"...), nil
			}
			if !Valid(rm) {
				return buf, &MarshalerError{Type: t, Err: errors.New("unexpected end of JSON input")}
			}
			return append(buf, rm...), nil
		}
	}
	if t == numberType {
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			s := *(*string)(p)
			if s == "" {
				return append(buf, '0'), nil
			}
			if scanJSONNumberString(s, 0) != len(s) {
				return buf, errors.New("json: invalid number literal " + strconv.Quote(s))
			}
			return append(buf, s...), nil
		}
	}
	if t.Implements(appenderType) {
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			rv := reflect.NewAt(t, p).Elem()
			if t.Kind() == reflect.Pointer && rv.IsNil() {
				return append(buf, "null"...), nil
			}
			a := rv.Interface().(Appender)
			out, err := a.AppendJSON(buf)
			if err != nil {
				return buf, &MarshalerError{Type: t, Err: err}
			}
			return out, nil
		}
	}
	if typeImplementsMarshaler(t) {
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			rv := reflect.NewAt(t, p).Elem()
			if t.Kind() == reflect.Pointer && rv.IsNil() {
				return append(buf, "null"...), nil
			}
			m := rv.Interface().(Marshaler)
			b, err := m.MarshalJSON()
			if err != nil {
				return buf, &MarshalerError{Type: t, Err: err}
			}
			if !Valid(b) {
				return buf, &MarshalerError{Type: t, Err: errors.New("unexpected end of JSON input")}
			}
			return append(buf, b...), nil
		}
	}
	if typeImplementsTextMarshaler(t) {
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			rv := reflect.NewAt(t, p).Elem()
			if t.Kind() == reflect.Pointer && rv.IsNil() {
				return append(buf, "null"...), nil
			}
			tm := rv.Interface().(encoding.TextMarshaler)
			b, err := tm.MarshalText()
			if err != nil {
				return buf, &MarshalerError{Type: t, Err: err}
			}
			return appendStringBytes(buf, b, escapeHTML), nil
		}
	}
	switch t.Kind() {
	case reflect.String:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return appendString(buf, *(*string)(p), escapeHTML), nil
		}
	case reflect.Bool:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			if *(*bool)(p) {
				return append(buf, "true"...), nil
			}
			return append(buf, "false"...), nil
		}
	case reflect.Int:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendInt(buf, int64(*(*int)(p)), 10), nil
		}
	case reflect.Int8:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendInt(buf, int64(*(*int8)(p)), 10), nil
		}
	case reflect.Int16:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendInt(buf, int64(*(*int16)(p)), 10), nil
		}
	case reflect.Int32:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendInt(buf, int64(*(*int32)(p)), 10), nil
		}
	case reflect.Int64:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendInt(buf, *(*int64)(p), 10), nil
		}
	case reflect.Uint:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendUint(buf, uint64(*(*uint)(p)), 10), nil
		}
	case reflect.Uint8:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendUint(buf, uint64(*(*uint8)(p)), 10), nil
		}
	case reflect.Uint16:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendUint(buf, uint64(*(*uint16)(p)), 10), nil
		}
	case reflect.Uint32:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendUint(buf, uint64(*(*uint32)(p)), 10), nil
		}
	case reflect.Uint64:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendUint(buf, *(*uint64)(p), 10), nil
		}
	case reflect.Uintptr:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return strconv.AppendUint(buf, uint64(*(*uintptr)(p)), 10), nil
		}
	case reflect.Float32:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			f := float64(*(*float32)(p))
			if math.IsInf(f, 0) || math.IsNaN(f) {
				return buf, errors.New("json: unsupported value: " + strconv.FormatFloat(f, 'g', -1, 64))
			}
			return strconv.AppendFloat(buf, f, 'g', -1, 32), nil
		}
	case reflect.Float64:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			f := *(*float64)(p)
			if math.IsInf(f, 0) || math.IsNaN(f) {
				return buf, errors.New("json: unsupported value: " + strconv.FormatFloat(f, 'g', -1, 64))
			}
			return appendFloat(buf, f), nil
		}
	case reflect.Slice:
		if t == sliceStringType {
			return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
				ss := *(*[]string)(p)
				if ss == nil {
					return append(buf, "null"...), nil
				}
				buf = append(buf, '[')
				for i, s := range ss {
					if i > 0 {
						buf = append(buf, ',')
					}
					buf = appendString(buf, s, escapeHTML)
				}
				return append(buf, ']'), nil
			}
		}
		if t == sliceByteType || t.Elem().Kind() == reflect.Uint8 {
			return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
				b := *(*[]byte)(p)
				if b == nil {
					return append(buf, "null"...), nil
				}
				return appendBase64(buf, b), nil
			}
		}
		elemType := t.Elem()
		elemSize := elemType.Size()
		// Avoid infinite recursion for self-referential types by resolving lazily if needed
		var elemEnc encFunc
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			type sliceHdr struct {
				data unsafe.Pointer
				len  int
				cap  int
			}
			sh := (*sliceHdr)(p)
			if sh.data == nil {
				return append(buf, "null"...), nil
			}
			if elemEnc == nil {
				elemEnc = compileEncoder(elemType)
			}
			buf = append(buf, '[')
			for i := 0; i < sh.len; i++ {
				if i > 0 {
					buf = append(buf, ',')
				}
				var err error
				buf, err = elemEnc(buf, unsafe.Add(sh.data, uintptr(i)*elemSize), escapeHTML)
				if err != nil {
					return buf, err
				}
			}
			return append(buf, ']'), nil
		}
	case reflect.Map:
		if t == mapStringAnyType {
			return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
				m := *(*map[string]any)(p)
				if m == nil {
					return append(buf, "null"...), nil
				}
				return appendMapAny(buf, m, escapeHTML)
			}
		}
		if t == mapStringStringType {
			return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
				m := *(*map[string]string)(p)
				if m == nil {
					return append(buf, "null"...), nil
				}
				return appendMapString(buf, m, escapeHTML), nil
			}
		}
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			rv := reflect.NewAt(t, p).Elem()
			return appendValue(buf, rv, escapeHTML)
		}
	case reflect.Interface:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			if (*eface)(p).typ == nil {
				return append(buf, "null"...), nil
			}
			if t.NumMethod() == 0 {
				return appendAny(buf, *(*any)(p), escapeHTML)
			}
			rv := reflect.NewAt(t, p).Elem()
			return appendValue(buf, rv, escapeHTML)
		}
	case reflect.Pointer:
		elemType := t.Elem()
		var elemEnc encFunc
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			ptr := *(*unsafe.Pointer)(p)
			if ptr == nil {
				return append(buf, "null"...), nil
			}
			if elemEnc == nil {
				elemEnc = compileEncoder(elemType)
			}
			return elemEnc(buf, ptr, escapeHTML)
		}
	case reflect.Struct:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			return appendCompiledStruct(buf, getCompiledStruct(t), p, escapeHTML)
		}
	default:
		return func(buf []byte, p unsafe.Pointer, escapeHTML bool) ([]byte, error) {
			rv := reflect.NewAt(t, p).Elem()
			return appendValue(buf, rv, escapeHTML)
		}
	}
}

func appendCompiledStruct(buf []byte, cs *compiledStruct, base unsafe.Pointer, escapeHTML bool) ([]byte, error) {
	buf = append(buf, '{')
	first := true
	for i := range cs.fields {
		f := &cs.fields[i]
		var fp unsafe.Pointer
		if !f.hasPtr {
			fp = unsafe.Add(base, f.offset)
		} else {
			fp = base
			for _, st := range f.steps {
				fp = unsafe.Add(fp, st.offset)
				if st.deref {
					fp = *(*unsafe.Pointer)(fp)
					if fp == nil {
						break
					}
				}
			}
		}
		if fp == nil {
			continue
		}
		if f.omitEmpty && f.isEmpty(fp) {
			continue
		}
		if !first {
			buf = append(buf, ',')
		}
		first = false
		buf = append(buf, f.quotedColon...)
		var err error
		if f.asString {
			var tmp [64]byte
			inner, err := f.enc(tmp[:0], fp, escapeHTML)
			if err != nil {
				return buf, err
			}
			buf = appendStringBytes(buf, inner, escapeHTML)
			continue
		}
		buf, err = f.enc(buf, fp, escapeHTML)
		if err != nil {
			return buf, err
		}
	}
	return append(buf, '}'), nil
}

func appendMapAny(buf []byte, m map[string]any, escapeHTML bool) ([]byte, error) {
	n := len(m)
	if n == 0 {
		return append(buf, "{}"...), nil
	}
	if n == 1 {
		for k, v := range m {
			buf = append(buf, '{')
			buf = appendString(buf, k, escapeHTML)
			buf = append(buf, ':')
			var err error
			buf, err = appendAny(buf, v, escapeHTML)
			if err != nil {
				return buf, err
			}
			return append(buf, '}'), nil
		}
	}
	if n <= 8 {
		var sk [8]string
		idx := 0
		for k := range m {
			sk[idx] = k
			idx++
		}
		for a := 1; a < n; a++ {
			key := sk[a]
			b := a - 1
			for b >= 0 && sk[b] > key {
				sk[b+1] = sk[b]
				b--
			}
			sk[b+1] = key
		}
		buf = append(buf, '{')
		for i := 0; i < n; i++ {
			if i > 0 {
				buf = append(buf, ',')
			}
			k := sk[i]
			buf = appendString(buf, k, escapeHTML)
			buf = append(buf, ':')
			var err error
			buf, err = appendAny(buf, m[k], escapeHTML)
			if err != nil {
				return buf, err
			}
		}
		return append(buf, '}'), nil
	}
	pooled := keySlicePool.Get().(*[]string)
	keys := (*pooled)[:0]
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	buf = append(buf, '{')
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendString(buf, k, escapeHTML)
		buf = append(buf, ':')
		var err error
		buf, err = appendAny(buf, m[k], escapeHTML)
		if err != nil {
			*pooled = keys
			keySlicePool.Put(pooled)
			return buf, err
		}
	}
	*pooled = keys
	keySlicePool.Put(pooled)
	return append(buf, '}'), nil
}

func appendMapString(buf []byte, m map[string]string, escapeHTML bool) []byte {
	n := len(m)
	if n == 0 {
		return append(buf, "{}"...)
	}
	if n == 1 {
		for k, v := range m {
			buf = append(buf, '{')
			buf = appendString(buf, k, escapeHTML)
			buf = append(buf, ':')
			buf = appendString(buf, v, escapeHTML)
			return append(buf, '}')
		}
	}
	if n <= 8 {
		var sk [8]string
		idx := 0
		for k := range m {
			sk[idx] = k
			idx++
		}
		for a := 1; a < n; a++ {
			key := sk[a]
			b := a - 1
			for b >= 0 && sk[b] > key {
				sk[b+1] = sk[b]
				b--
			}
			sk[b+1] = key
		}
		buf = append(buf, '{')
		for i := 0; i < n; i++ {
			if i > 0 {
				buf = append(buf, ',')
			}
			k := sk[i]
			buf = appendString(buf, k, escapeHTML)
			buf = append(buf, ':')
			buf = appendString(buf, m[k], escapeHTML)
		}
		return append(buf, '}')
	}
	pooled := keySlicePool.Get().(*[]string)
	keys := (*pooled)[:0]
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	buf = append(buf, '{')
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendString(buf, k, escapeHTML)
		buf = append(buf, ':')
		buf = appendString(buf, m[k], escapeHTML)
	}
	*pooled = keys
	keySlicePool.Put(pooled)
	return append(buf, '}')
}
