package vayu

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"strings"

	"github.com/sujit/vayu/json"
)

// ---- Codec system: XML / CSV / NDJSON / form / text / binary ----
type Codec interface {
	ContentType() string
	Encode(v any) ([]byte, error)
	Decode(data []byte, v any) error
}

type XMLCodec struct{}

func (XMLCodec) ContentType() string             { return "application/xml" }
func (XMLCodec) Encode(v any) ([]byte, error)    { return xml.Marshal(v) }
func (XMLCodec) Decode(data []byte, v any) error { return xml.Unmarshal(data, v) }

type CSVCodec struct{}

func (CSVCodec) ContentType() string { return "text/csv" }
func (CSVCodec) Encode(v any) ([]byte, error) {
	rows, ok := v.([][]string)
	if !ok {
		return nil, Err(500, "csv codec expects [][]string")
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
		return nil, Err(500, "ndjson codec expects []any")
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

var codecs = map[string]Codec{
	"application/xml": XMLCodec{}, "text/xml": XMLCodec{},
	"text/csv": CSVCodec{}, "application/x-ndjson": NDJSONCodec{},
}

func RegisterCodec(c Codec) { codecs[c.ContentType()] = c }
func CodecFor(contentType string) Codec {
	ct := strings.Split(contentType, ";")[0]
	return codecs[strings.TrimSpace(ct)]
}
