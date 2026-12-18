// Package codecs is Vayu's message-codec registry: JSON-adjacent
// formats (XML, CSV, NDJSON, CBOR, opaque protobuf) negotiated per
// exchange by content type. The registry is safe for concurrent
// use and is frozen while the server is serving.
package codecs

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/oarkflow/vayu/json"
)

// Codec encodes/decodes one content type.
type Codec interface {
	ContentType() string
	Encode(v any) ([]byte, error)
	Decode(data []byte, v any) error
}

// StreamCodec additionally encodes/decodes incrementally, so large
// messages never need whole-buffering.
type StreamCodec interface {
	Codec
	EncodeTo(w io.Writer, v any) error
	DecodeFrom(r io.Reader, v any) error
}

type XMLCodec struct{}

func (XMLCodec) ContentType() string             { return "application/xml" }
func (XMLCodec) Encode(v any) ([]byte, error)    { return xml.Marshal(v) }
func (XMLCodec) Decode(data []byte, v any) error { return xml.Unmarshal(data, v) }
func (c XMLCodec) EncodeTo(w io.Writer, v any) error {
	return xml.NewEncoder(w).Encode(v)
}
func (c XMLCodec) DecodeFrom(r io.Reader, v any) error {
	return xml.NewDecoder(r).Decode(v)
}

type CSVCodec struct{}

func (CSVCodec) ContentType() string { return "text/csv" }
func (CSVCodec) Encode(v any) ([]byte, error) {
	rows, ok := v.([][]string)
	if !ok {
		return nil, errors.New("vayu: csv codec expects [][]string")
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.WriteAll(rows)
	return buf.Bytes(), nil
}
func (CSVCodec) Decode(data []byte, v any) error {
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return err
	}
	if p, ok := v.(*[][]string); ok {
		*p = rows
	}
	return nil
}

type NDJSONCodec struct{}

func (NDJSONCodec) ContentType() string { return "application/x-ndjson" }
func (NDJSONCodec) Encode(v any) ([]byte, error) {
	items, ok := v.([]any)
	if !ok {
		return nil, errors.New("vayu: ndjson codec expects []any")
	}
	var buf bytes.Buffer
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}
func (NDJSONCodec) Decode(data []byte, v any) error {
	var out []any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var item any
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return err
		}
		out = append(out, item)
	}
	if p, ok := v.(*[]any); ok {
		*p = out
	}
	return nil
}

// ProtobufCodec passes protobuf payloads through as opaque bytes;
// generated marshal/unmarshal stays with the application so the
// core remains dependency-free.
type ProtobufCodec struct{}

func (ProtobufCodec) ContentType() string { return "application/x-protobuf" }
func (ProtobufCodec) Encode(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, errors.New("vayu: protobuf codec expects []byte (bring generated marshal)")
	}
	return b, nil
}
func (ProtobufCodec) Decode(data []byte, v any) error {
	if p, ok := v.(*[]byte); ok {
		*p = append((*p)[:0], data...)
		return nil
	}
	return errors.New("vayu: protobuf codec expects *[]byte")
}

// ---- registry (concurrent-safe, frozen while serving) ----

var (
	mu       sync.RWMutex
	registry = map[string]Codec{
		"application/xml":        XMLCodec{},
		"text/xml":               XMLCodec{},
		"text/csv":               CSVCodec{},
		"application/x-ndjson":   NDJSONCodec{},
		"application/cbor":       CBORCodec{},
		"application/x-protobuf": ProtobufCodec{},
		"application/protobuf":   ProtobufCodec{},
	}
	frozen bool
)

// Register adds/replaces a codec. It panics while frozen (server
// serving): register codecs before Listen/Start.
func Register(c Codec) {
	mu.Lock()
	defer mu.Unlock()
	if frozen {
		panic("vayu: codec registry frozen while serving; register before Listen")
	}
	registry[c.ContentType()] = c
}

// For returns the codec for a content type, or nil.
func For(contentType string) Codec {
	ct := strings.TrimSpace(strings.Split(contentType, ";")[0])
	mu.RLock()
	defer mu.RUnlock()
	return registry[ct]
}

// Types lists registered content types, sorted.
func Types() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Freeze/Unfreeze are called by the app lifecycle.
func Freeze()   { mu.Lock(); frozen = true; mu.Unlock() }
func Unfreeze() { mu.Lock(); frozen = false; mu.Unlock() }

// Frozen reports the registry state.
func Frozen() bool { mu.RLock(); defer mu.RUnlock(); return frozen }

var _ = fmt.Sprint
