package json

import (
	stdjson "encoding/json"
	"reflect"
	"testing"
)

type user struct {
	ID     int            `json:"id"`
	Name   string         `json:"name"`
	Email  string         `json:"email,omitempty"`
	Tags   []string       `json:"tags"`
	Score  float64        `json:"score"`
	Active bool           `json:"active"`
	Meta   map[string]any `json:"meta,omitempty"`
}

var sample = user{ID: 42, Name: "Sujit <b>&", Tags: []string{"go", "json"}, Score: 9.5, Active: true,
	Meta: map[string]any{"role": "admin", "level": float64(3)}}

func TestMarshalMatchesStdlib(t *testing.T) {
	vals := []any{
		sample,
		map[string]any{"hello": "world", "n": 42, "f": 1.5, "b": true, "x": nil},
		[]any{1, "two", 3.5, false, nil, []int{1, 2}},
		"escapes \" \\ \n \t <>& \u2028 é",
		123, -4.25, true, nil,
		[]byte("hello"),
		struct {
			A int    `json:"a,string"`
			B string `json:"-"`
			C string `json:",omitempty"`
		}{A: 7, B: "hidden"},
	}
	for _, v := range vals {
		got, err := Marshal(v)
		if err != nil {
			t.Fatalf("Marshal(%#v): %v", v, err)
		}
		want, err := stdjson.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("Marshal(%#v)\n got %s\nwant %s", v, got, want)
		}
	}
}

func TestUnmarshalStruct(t *testing.T) {
	data := []byte(`{"id":42,"name":"Sujit","tags":["go","json"],"score":9.5,"active":true,"unknown":[1,2]}`)
	var u user
	if err := Unmarshal(data, &u); err != nil {
		t.Fatal(err)
	}
	if u.ID != 42 || u.Name != "Sujit" || len(u.Tags) != 2 || u.Score != 9.5 || !u.Active {
		t.Fatalf("bad unmarshal: %+v", u)
	}
}

func TestUnmarshalAny(t *testing.T) {
	data := []byte(`{"a":[1,2.5,"x",true,null],"b":{"c":"é\ud83d\ude00"}}`)
	var v any
	if err := Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var want any
	if err := stdjson.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("got %#v want %#v", v, want)
	}
}

func TestRoundtripAndValid(t *testing.T) {
	b, err := Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if !Valid(b) {
		t.Fatal("Valid false")
	}
	if Valid([]byte("{bad")) {
		t.Fatal("Valid true for bad")
	}
	var u user
	if err := Unmarshal(b, &u); err != nil {
		t.Fatal(err)
	}
	if u.Name != sample.Name || u.ID != sample.ID {
		t.Fatalf("%+v", u)
	}
	ind, err := MarshalIndent(sample, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := stdjson.MarshalIndent(sample, "", "  ")
	if string(ind) != string(want) {
		t.Errorf("indent\n got %s\nwant %s", ind, want)
	}
}

func TestErrors(t *testing.T) {
	var u user
	if err := Unmarshal([]byte(`{"id":"x"}`), &u); err == nil {
		t.Fatal("expected type error")
	}
	if err := Unmarshal([]byte(`{`), &u); err == nil {
		t.Fatal("expected syntax error")
	}
	if err := Unmarshal([]byte(`{}`), u); err == nil {
		t.Fatal("expected invalid unmarshal")
	}
}

var sink []byte
var sinkUser user
var sinkAny any

func BenchmarkMarshalStruct(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sink, _ = Marshal(sample)
	}
}
func BenchmarkMarshalStructStdlib(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sink, _ = stdjson.Marshal(sample)
	}
}
func BenchmarkMarshalAppendStruct(b *testing.B) {
	b.ReportAllocs()
	buf := make([]byte, 0, 256)
	for i := 0; i < b.N; i++ {
		buf, _ = MarshalAppend(buf[:0], sample)
	}
	sink = buf
}
func BenchmarkMarshalMap(b *testing.B) {
	m := map[string]any{"hello": "world", "n": 42, "ok": true}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sink, _ = Marshal(m)
	}
}
func BenchmarkMarshalMapStdlib(b *testing.B) {
	m := map[string]any{"hello": "world", "n": 42, "ok": true}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sink, _ = stdjson.Marshal(m)
	}
}
func BenchmarkUnmarshalStruct(b *testing.B) {
	data, _ := Marshal(sample)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Unmarshal(data, &sinkUser)
	}
}
func BenchmarkUnmarshalStructStdlib(b *testing.B) {
	data, _ := stdjson.Marshal(sample)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = stdjson.Unmarshal(data, &sinkUser)
	}
}
func BenchmarkUnmarshalAny(b *testing.B) {
	data := []byte(`{"hello":"world","n":42,"items":[1,2,3],"ok":true}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Unmarshal(data, &sinkAny)
	}
}
func BenchmarkUnmarshalAnyStdlib(b *testing.B) {
	data := []byte(`{"hello":"world","n":42,"items":[1,2,3],"ok":true}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = stdjson.Unmarshal(data, &sinkAny)
	}
}
