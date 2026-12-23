//go:build vayu_lite

package vayu

import (
	"context"
	"io"
)

// Lite build: HTTP/3 (and therefore WebTransport streams) is compiled out.

const wtMaxAcceptBacklog = 32

type quicConnState struct{}

// WTStream is unavailable in the lite build.
type WTStream struct{}

func (*WTStream) ID() uint64                                  { return 0 }
func (*WTStream) Read([]byte) (int, error)                    { return 0, ErrLiteProtocol }
func (*WTStream) Write([]byte) (int, error)                   { return 0, ErrLiteProtocol }
func (*WTStream) Close() error                                { return nil }
func (s *WebTransportSession) ready() (*quicConnState, error) { return nil, ErrLiteProtocol }
func (s *WebTransportSession) Done() <-chan struct{}          { return nil }
func (s *WebTransportSession) Accept() error                  { return ErrLiteProtocol }
func (s *WebTransportSession) AcceptStream(context.Context) (*WTStream, error) {
	return nil, ErrLiteProtocol
}
func (s *WebTransportSession) AcceptUniStream(context.Context) (*WTStream, error) {
	return nil, ErrLiteProtocol
}
func (s *WebTransportSession) OpenStream() (*WTStream, error)    { return nil, ErrLiteProtocol }
func (s *WebTransportSession) OpenUniStream() (*WTStream, error) { return nil, ErrLiteProtocol }

var _ io.ReadWriter = (*WTStream)(nil)
