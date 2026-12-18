package vayu

import "github.com/oarkflow/vayu/codecs"

// Codec types live in the codecs subpackage (kernel-adjacent,
// importable by adapters/plugins without cycles); these aliases
// keep the vayu.Codec surface stable.
type Codec = codecs.Codec
type StreamCodec = codecs.StreamCodec
type XMLCodec = codecs.XMLCodec
type CSVCodec = codecs.CSVCodec
type NDJSONCodec = codecs.NDJSONCodec
type CBORCodec = codecs.CBORCodec
type ProtobufCodec = codecs.ProtobufCodec

// RegisterCodec adds/replaces a codec by content type. Panics
// while serving (registry frozen); register before Listen.
func RegisterCodec(c Codec) { codecs.Register(c) }

// CodecFor returns the codec for a content type, or nil.
func CodecFor(contentType string) Codec { return codecs.For(contentType) }

// CodecTypes lists registered content types, sorted.
func CodecTypes() []string { return codecs.Types() }
