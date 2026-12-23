package vayu

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ---- Dependency injection ----

// Container is a simple DI registry (singletons + factories).
type Container struct {
	mu         sync.Mutex
	singletons map[string]any
	factories  map[string]func() any
}

func NewContainer() *Container {
	return &Container{singletons: map[string]any{}, factories: map[string]func() any{}}
}
func (c *Container) Register(name string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.singletons[name] = v
}
func (c *Container) Factory(name string, fn func() any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.factories[name] = fn
}
func (c *Container) Resolve(name string) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.singletons[name]; ok {
		return v
	}
	if fn, ok := c.factories[name]; ok {
		return fn()
	}
	return nil
}

// Provide/Resolve on App (container created lazily).
func (a *App) Provide(name string, v any) *App {
	if a.container == nil {
		a.container = NewContainer()
	}
	a.container.Register(name, v)
	return a
}
func (a *App) Resolve(name string) any {
	if a.container == nil {
		return nil
	}
	return a.container.Resolve(name)
}

// ---- Config / .env ----

// LoadEnv loads KEY=VALUE lines from a .env file into the process env
// (existing vars win). Returns count loaded.
func LoadEnv(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, exists := os.LookupEnv(k); !exists {
			os.Setenv(k, v)
			n++
		}
	}
	return n, nil
}

// EnvProfile returns APP_ENV or "development".
func EnvProfile() string {
	if v := os.Getenv("APP_ENV"); v != "" {
		return v
	}
	return "development"
}

// BindEnv fills struct fields from env vars (env:"NAME" tag).
func BindEnv(v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("vayu: BindEnv needs *struct")
	}
	sv := rv.Elem()
	t := sv.Type()
	for i := 0; i < t.NumField(); i++ {
		name := t.Field(i).Tag.Get("env")
		if name == "" {
			continue
		}
		if val, ok := os.LookupEnv(name); ok {
			setField(sv.Field(i), val)
		}
	}
	return nil
}

// ---- Structured logger ----

type LogLevel int

const (
	LogDebug LogLevel = iota
	LogInfo
	LogWarn
	LogError
)

// Logger is a structured JSON logger.
type SimpleLogger struct {
	Level LogLevel
	Out   io.Writer
	mu    sync.Mutex
}

func NewSimpleLogger(level LogLevel) *SimpleLogger {
	return &SimpleLogger{Level: level, Out: os.Stdout}
}

func (l *SimpleLogger) log(level LogLevel, name, msg string, fields Map) {
	if level < l.Level {
		return
	}
	entry := Map{"level": name, "msg": msg, "time": time.Now().UTC().Format(time.RFC3339)}
	for k, v := range fields {
		entry[k] = v
	}
	b, _ := json.Marshal(entry)
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.Out
	if out == nil {
		out = os.Stdout
	}
	out.Write(append(b, '\n'))
}
func (l *SimpleLogger) Debug(msg string, fields ...Map) {
	l.log(LogDebug, "debug", msg, firstMap(fields))
}
func (l *SimpleLogger) Info(msg string, fields ...Map) { l.log(LogInfo, "info", msg, firstMap(fields)) }
func (l *SimpleLogger) Warn(msg string, fields ...Map) { l.log(LogWarn, "warn", msg, firstMap(fields)) }
func (l *SimpleLogger) Error(msg string, fields ...Map) {
	l.log(LogError, "error", msg, firstMap(fields))
}
func firstMap(m []Map) Map {
	if len(m) > 0 {
		return m[0]
	}
	return nil
}

// SetLogger / Log on App.
func (a *App) SetLogger(l *SimpleLogger) *App { a.logger = l; return a }
func (a *App) Log() *SimpleLogger {
	if a.logger == nil {
		a.logger = NewSimpleLogger(LogInfo)
	}
	return a.logger
}

// ---- Error taxonomy (RFC 9457 problem+json) ----

func BadRequest(msg string) error    { return Err(400, msg) }
func Unauthorized(msg string) error  { return Err(401, msg) }
func Forbidden(msg string) error     { return Err(403, msg) }
func NotFound(msg string) error      { return Err(404, msg) }
func Conflict(msg string) error      { return Err(409, msg) }
func Unprocessable(msg string) error { return Err(422, msg) }

// Problem sends an RFC 9457 problem+json response.
func (c *ctx) Problem(status int, title, detail string) error {
	c.status = status
	c.contentType = "application/problem+json"
	return c.JSONMap(Map{
		"type": "about:blank", "title": title,
		"status": status, "detail": detail, "instance": c.path,
	})
}

// ---- Sub-app mounting ----

// Mount mounts another App under prefix (routes copied with prefix).
func (a *App) Mount(prefix string, sub *App) *App {
	prefix = "/" + strings.Trim(prefix, "/")
	for _, rt := range sub.Routes() {
		pattern := prefix + rt.Pattern
		if rt.Pattern == "/" {
			pattern = prefix
		}
		h := rt.handler
		a.addRoute(rt.Method, rt.Host, pattern, rt.Name, nil, h)
	}
	return a
}

// ---- Test client ----

// TestResponse is app.Test's result.
type TestResponse struct {
	Status  int
	Headers map[string][]string
	Body    []byte
}

func (r *TestResponse) String() string   { return string(r.Body) }
func (r *TestResponse) JSON(v any) error { return json.Unmarshal(r.Body, v) }

// Test runs a request in-process without network (Fiber-style).
func (a *App) Test(req *http.Request) *TestResponse {
	c := getCtx(a)
	c.method = req.Method
	c.path = req.URL.Path
	c.rawQuery = req.URL.RawQuery
	c.host = req.Host
	if h, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		c.remoteIP = h // lets tests exercise IP-based policy
	}
	for k, vs := range req.Header {
		key := strings.ToLower(k)
		if !c.setCommonHeader(key, vs[0]) {
			c.headers[key] = append([]string{}, vs...)
		}
	}
	if req.Body != nil {
		c.body, _ = io.ReadAll(req.Body)
	}
	a.dispatch(c)
	resp := &TestResponse{
		Status:  c.status,
		Headers: map[string][]string{},
		Body:    append([]byte{}, c.ResponseBody()...),
	}
	if c.contentType != "" {
		resp.Headers["Content-Type"] = []string{c.contentType}
	}
	for k, vs := range c.respHeader {
		if len(vs) > 0 {
			resp.Headers[k] = append([]string{}, vs...)
		}
	}
	putCtx(c)
	return resp
}

// TestRequest builds a request for app.Test.
func TestRequest(method, path string, body ...string) *http.Request {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewBufferString(body[0])
	}
	req, _ := http.NewRequest(method, path, r)
	return req
}

// ---- OpenAPI schema from struct ----

// JSONSchemaFor returns a JSON Schema for a struct type (validation
// tags become constraints).
func JSONSchemaFor(v any) Map {
	t := reflect.TypeOf(v)
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return Map{"type": "object"}
	}
	props := Map{}
	var required []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := f.Tag.Get("json")
		if j := strings.Index(name, ","); j >= 0 {
			name = name[:j]
		}
		if name == "" || name == "-" {
			name = strings.ToLower(f.Name)
		}
		typ := "string"
		switch f.Type.Kind() {
		case reflect.Int, reflect.Int64, reflect.Int32:
			typ = "integer"
		case reflect.Float64, reflect.Float32:
			typ = "number"
		case reflect.Bool:
			typ = "boolean"
		case reflect.Slice, reflect.Array:
			typ = "array"
		case reflect.Map, reflect.Struct:
			typ = "object"
		}
		props[name] = Map{"type": typ}
		if strings.Contains(f.Tag.Get("validate"), "required") {
			required = append(required, name)
		}
	}
	schema := Map{"type": "object", "properties": props}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}
