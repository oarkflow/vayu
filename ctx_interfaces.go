package vayu

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"mime/multipart"
	"time"
)

// Ctx is composed of focused sub-interfaces (v7): handlers and
// middleware that only need part of the surface can depend on the
// narrow interface; Ctx itself keeps the full method set, so
// existing handler signatures are unchanged.

type ExchangeContext interface {
	Method() string
	Path() string
	Host() string
	Protocol() string
	Operation() string
	Target() string
	Metadata(key string) string
	Principal() Principal
	SetPrincipal(p Principal)
	Ext(key string) any
	SetExt(key string, v any)
	Authority() string
	RemoteIP() string
	TLSState() *tls.ConnectionState
	ClientCertificates() []*x509.Certificate
	Cap(action string) Cap
	Fetch(cap Cap, req FetchReq) (FetchResp, error)
	ChannelBinding() ([]byte, error)
	Context() context.Context
	SetContext(ctx context.Context)
}

type RequestContext interface {
	Params(key string) string
	ParamsInt(key string) int
	AllParams() map[string]string
	Query(key string) string
	QueryInt(key string, def int) int
	Get(key string) string
	Headers() map[string][]string
	SetRequestHeader(k, v string)
	Body() []byte
	SetBody(b []byte)
	JSONData() any
	BindJSON(v any) error
	FormValue(key string) string
	FormFile(name string) (*UploadedFile, error)
	FormFiles(name string) ([]*UploadedFile, error)
	Bind(v any) error
	BindQuery(v any) error
	BindHeaders(v any) error
	ContentType() string
	Negotiate(offers ...string) string
	CheckETag() bool
	IP(trustedProxies ...string) string
	Locals(key string, v ...any) any
	Var(key string, v ...any) any
	Output(key string, v ...any) any
}

type ResponseContext interface {
	SetContentType(ct string)
	HasResponseHeader(k string) bool
	Problem(status int, title, detail string) error
	Status(code int) Ctx
	StatusCode() int
	Set(key, value string) Ctx
	Append(key, value string) Ctx
	SetTrailer(key, value string)
	RequestTrailer(name string) string
	RequestTrailers() map[string][]string
	SendString(s string) error
	SendBytes(b []byte) error
	JSON(v any) error
	JSONMap(m Map) error
	JSONString(s string) error
	JSONBuilder() *JSONBuilder
	HTML(s string) error
	NoContent() error
	Redirect(location string, status ...int) error
	Render(name string, data any) error
	RenderCached(name string, data any, ttl time.Duration) error
	RenderWithoutLayout(name string, data any) error
	SendFile(path string) error
	Download(path, filename string) error
	ResponseBody() []byte
	SetResponseBody(b []byte)
}

type StreamContext interface {
	IsStreaming() bool
	MaterializeBody()
	Stream(contentType string, r io.Reader) error
	BodyReader() io.Reader
	ResponseWriter() io.Writer
	WriteStream(p []byte) error
	EndStream() error
	GRPCStream() *GRPCStream
	MultipartReader() (*multipart.Reader, error)
	StreamUploadToFile(field, destPath string) (string, int64, error)
	WebSocket() (*WSConn, error)
	StartSSE() error
	SSEvent(event string, data any) error
	SSEComment(s string) error
	LastEventID() string
	Tunnel(addr string) error
	ReadGRPCMessage() ([]byte, error)
	SendGRPCMessage(payload []byte) error
	GRPCError(code int, message string) error
}

type SessionContext interface {
	Cookie(name string) string
	SetCookie(name, value string, maxAge int)
	SetCookieOpts(name, value string, o CookieOptions)
	SetSignedCookie(name, value, secret string, o CookieOptions)
	SignedCookie(name, secret string) (string, bool)
	Session() map[string]any
	Cookies() map[string]string
	ClearCookie(name string)
	SetEncryptedCookie(name, value, secret string, o CookieOptions)
	EncryptedCookie(name, secret string) (string, bool)
	Sess() *Session
}

type RouteContext interface {
	App() *App
	RouteName() string
	Clone() Ctx
	SetPath(p string)
	SetMethod(m string)
	SetRequestContext(ctx context.Context)
	RouteSkipsAuth() bool
}

// Ctx is the request/workflow context passed to handlers.
type Ctx interface {
	ExchangeContext
	RequestContext
	ResponseContext
	StreamContext
	SessionContext
	RouteContext
}
