package codecs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
)

// CBORCodec is a dependency-free CBOR (RFC 8949) codec for the
// common data model: nil, bool, ints, float64, string, []byte,
// []any and map[string]any. Structs are encoded via their JSON
// shape (marshal to JSON, decode to any, then CBOR-encode), so
// existing json tags keep working.
type CBORCodec struct{}

func (CBORCodec) ContentType() string { return "application/cbor" }

func (CBORCodec) Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := cborEncode(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (c CBORCodec) EncodeTo(w io.Writer, v any) error { return cborEncode(w, v) }

func (CBORCodec) Decode(data []byte, v any) error {
	val, n, err := cborDecode(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return errors.New("vayu: trailing bytes after CBOR value")
	}
	return assignDecoded(val, v)
}

func (c CBORCodec) DecodeFrom(r io.Reader, v any) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return c.Decode(data, v)
}

func assignDecoded(val any, v any) error {
	switch p := v.(type) {
	case *any:
		*p = val
		return nil
	case *map[string]any:
		m, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("vayu: cbor value is %T, not a map", val)
		}
		*p = m
		return nil
	case *[]any:
		s, ok := val.([]any)
		if !ok {
			return fmt.Errorf("vayu: cbor value is %T, not an array", val)
		}
		*p = s
		return nil
	case *string:
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("vayu: cbor value is %T, not a string", val)
		}
		*p = s
		return nil
	case *[]byte:
		b, ok := val.([]byte)
		if !ok {
			return fmt.Errorf("vayu: cbor value is %T, not bytes", val)
		}
		*p = b
		return nil
	case *int64:
		n, ok := val.(int64)
		if !ok {
			return fmt.Errorf("vayu: cbor value is %T, not an int", val)
		}
		*p = n
		return nil
	case *float64:
		switch n := val.(type) {
		case float64:
			*p = n
			return nil
		case int64:
			*p = float64(n)
			return nil
		}
		return fmt.Errorf("vayu: cbor value is %T, not a float", val)
	case *bool:
		b, ok := val.(bool)
		if !ok {
			return fmt.Errorf("vayu: cbor value is %T, not a bool", val)
		}
		*p = b
		return nil
	default:
		// Structs etc.: round-trip through JSON shape.
		return jsonRoundTrip(val, v)
	}
}

func cborHead(w io.Writer, major byte, n uint64) error {
	mt := major << 5
	switch {
	case n < 24:
		_, err := w.Write([]byte{mt | byte(n)})
		return err
	case n < 256:
		_, err := w.Write([]byte{mt | 24, byte(n)})
		return err
	case n < 65536:
		var b [3]byte
		b[0] = mt | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		_, err := w.Write(b[:])
		return err
	case n < 1<<32:
		var b [5]byte
		b[0] = mt | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		_, err := w.Write(b[:])
		return err
	default:
		var b [9]byte
		b[0] = mt | 27
		binary.BigEndian.PutUint64(b[1:], n)
		_, err := w.Write(b[:])
		return err
	}
}

func cborEncode(w io.Writer, v any) error {
	switch t := v.(type) {
	case nil:
		_, err := w.Write([]byte{0xf6})
		return err
	case bool:
		if t {
			_, err := w.Write([]byte{0xf5})
			return err
		}
		_, err := w.Write([]byte{0xf4})
		return err
	case int:
		return cborEncodeInt(w, int64(t))
	case int8:
		return cborEncodeInt(w, int64(t))
	case int16:
		return cborEncodeInt(w, int64(t))
	case int32:
		return cborEncodeInt(w, int64(t))
	case int64:
		return cborEncodeInt(w, t)
	case uint:
		return cborHead(w, 0, uint64(t))
	case uint32:
		return cborHead(w, 0, uint64(t))
	case uint64:
		return cborHead(w, 0, t)
	case float32:
		return cborEncode(w, float64(t))
	case float64:
		var b [9]byte
		b[0] = 0xfb
		binary.BigEndian.PutUint64(b[1:], math.Float64bits(t))
		_, err := w.Write(b[:])
		return err
	case string:
		if err := cborHead(w, 3, uint64(len(t))); err != nil {
			return err
		}
		_, err := io.WriteString(w, t)
		return err
	case []byte:
		if err := cborHead(w, 2, uint64(len(t))); err != nil {
			return err
		}
		_, err := w.Write(t)
		return err
	case []any:
		if err := cborHead(w, 4, uint64(len(t))); err != nil {
			return err
		}
		for _, e := range t {
			if err := cborEncode(w, e); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if err := cborHead(w, 5, uint64(len(t))); err != nil {
			return err
		}
		for _, k := range keys {
			if err := cborEncode(w, k); err != nil {
				return err
			}
			if err := cborEncode(w, t[k]); err != nil {
				return err
			}
		}
		return nil
	default:
		anyVal, err := toAnyViaJSON(v)
		if err != nil {
			return err
		}
		return cborEncode(w, anyVal)
	}
}

func cborEncodeInt(w io.Writer, n int64) error {
	if n >= 0 {
		return cborHead(w, 0, uint64(n))
	}
	return cborHead(w, 1, uint64(-1-n))
}

func cborDecode(data []byte) (any, int, error) {
	if len(data) == 0 {
		return nil, 0, io.ErrUnexpectedEOF
	}
	major, ai := data[0]>>5, data[0]&0x1f
	pos := 1
	var arg uint64
	switch {
	case ai < 24:
		arg = uint64(ai)
	case ai == 24:
		if len(data) < 2 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		arg, pos = uint64(data[1]), 2
	case ai == 25:
		if major == 7 { // float16: decode via float32 approximation path
			if len(data) < 3 {
				return nil, 0, io.ErrUnexpectedEOF
			}
			return float16To64(binary.BigEndian.Uint16(data[1:])), 3, nil
		}
		if len(data) < 3 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		arg, pos = uint64(binary.BigEndian.Uint16(data[1:])), 3
	case ai == 26:
		if len(data) < 5 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		if major == 7 {
			return float64(math.Float32frombits(binary.BigEndian.Uint32(data[1:]))), 5, nil
		}
		arg, pos = uint64(binary.BigEndian.Uint32(data[1:])), 5
	case ai == 27:
		if len(data) < 9 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		if major == 7 {
			return math.Float64frombits(binary.BigEndian.Uint64(data[1:])), 9, nil
		}
		arg, pos = binary.BigEndian.Uint64(data[1:]), 9
	case ai == 31:
		return nil, 0, errors.New("vayu: indefinite-length CBOR not supported")
	default:
		return nil, 0, errors.New("vayu: reserved CBOR additional info")
	}
	switch major {
	case 0:
		if arg > math.MaxInt64 {
			return arg, pos, nil
		}
		return int64(arg), pos, nil
	case 1:
		return -1 - int64(arg), pos, nil
	case 2, 3:
		if uint64(len(data)-pos) < arg {
			return nil, 0, io.ErrUnexpectedEOF
		}
		b := data[pos : pos+int(arg)]
		if major == 2 {
			return append([]byte{}, b...), pos + int(arg), nil
		}
		return string(b), pos + int(arg), nil
	case 4:
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, n, err := cborDecode(data[pos:])
			if err != nil {
				return nil, 0, err
			}
			pos += n
			out = append(out, v)
		}
		return out, pos, nil
	case 5:
		out := make(map[string]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, n, err := cborDecode(data[pos:])
			if err != nil {
				return nil, 0, err
			}
			pos += n
			ks, ok := k.(string)
			if !ok {
				return nil, 0, errors.New("vayu: CBOR map key is not a string")
			}
			v, n, err := cborDecode(data[pos:])
			if err != nil {
				return nil, 0, err
			}
			pos += n
			out[ks] = v
		}
		return out, pos, nil
	case 6: // tag: skip, decode tagged value
		v, n, err := cborDecode(data[pos:])
		return v, pos + n, err
	case 7:
		switch ai {
		case 20:
			return false, pos, nil
		case 21:
			return true, pos, nil
		case 22, 23:
			return nil, pos, nil
		}
		return nil, 0, fmt.Errorf("vayu: unsupported CBOR simple value %d", ai)
	}
	return nil, 0, errors.New("vayu: bad CBOR major type")
}

func float16To64(h uint16) float64 {
	sign := 1.0
	if h>>15 != 0 {
		sign = -1
	}
	exp := int(h>>10) & 0x1f
	frac := float64(h & 0x3ff)
	switch {
	case exp == 0:
		return sign * (frac / 1024) * math.Pow(2, -14)
	case exp == 31:
		if frac == 0 {
			return sign * math.Inf(1)
		}
		return math.NaN()
	default:
		return sign * (1 + frac/1024) * math.Pow(2, float64(exp-15))
	}
}
