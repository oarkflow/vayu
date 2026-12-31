package vayu

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu/json"
)

// Metrics + tracing hooks (Prometheus exposition, zero-dependency).

type metrics struct {
	requestsTotal atomic.Int64
	errorsTotal   atomic.Int64
	bytesOut      atomic.Int64
	mu            sync.Mutex
	byStatus      map[int]int64
	byRoute       map[string]int64
	durations     []float64 // ring of recent seconds
	durIdx        int
	workflowsOK   atomic.Int64
	workflowsFail atomic.Int64
	proto         sync.Map // event name -> *atomic.Int64
}

// CountEvent adds delta to a named protocol event counter, exported as
// vayu_protocol_events_total{event="..."}. Event names are fixed strings
// chosen by the server (never request-derived), so the label set is bounded.
func (a *App) CountEvent(event string, delta int64) {
	if !a.metricsOn.Load() {
		return // metrics are opt-in: zero cost until MountMetrics/MetricsMiddleware
	}
	m := a.metricsStore()
	if v, ok := m.proto.Load(event); ok {
		v.(*atomic.Int64).Add(delta)
		return
	}
	v, _ := m.proto.LoadOrStore(event, new(atomic.Int64))
	v.(*atomic.Int64).Add(delta)
}

func (a *App) metricsStore() *metrics {
	a.metricsOnce.Do(func() {
		a.metrics = &metrics{
			byStatus:  map[int]int64{},
			byRoute:   map[string]int64{},
			durations: make([]float64, 512),
		}
	})
	return a.metrics
}

// MetricsMiddleware records request metrics; mount globally with Use.
// Skip/Enabled/SkipPaths configurable via options.
func (a *App) MetricsMiddleware(opts ...MetricsMiddlewareOption) Middleware {
	cfg := MetricsMiddlewareConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	m := a.metricsStore()
	a.metricsOn.Store(true)
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) || skipPath(cfg.SkipPaths, c.Path()) {
				return next(c)
			}
			cc := c.(*ctx)
			start := time.Now()
			err := next(c)
			m.requestsTotal.Add(1)
			if err != nil || cc.status >= 500 {
				m.errorsTotal.Add(1)
			}
			m.bytesOut.Add(int64(cc.respLen()))
			m.mu.Lock()
			m.byStatus[cc.status]++
			// Only matched route patterns become labels: raw paths are
			// attacker-controlled, so using them would let a scanner grow
			// this map (and the /metrics output) without bound.
			route := cc.method + " " + routePatternOf(cc)
			if routePatternOf(cc) == "" {
				route = "unmatched"
			}
			m.byRoute[route]++
			m.durations[m.durIdx%len(m.durations)] = time.Since(start).Seconds()
			m.durIdx++
			m.mu.Unlock()
			return err
		}
	}
}

// MountMetrics exposes Prometheus-format metrics at path.
// Internal surface: loopback-or-auth by default (see
// InternalSurfaceConfig); pass InternalAuth/InternalAllowRemote
// to expose it deliberately.
func (a *App) MountMetrics(path string, opts ...InternalSurfaceOption) {
	a.metricsOn.Store(true)
	guard := InternalSurfaceGuard(a, "metrics", opts...)
	a.Get(path, guard(func(c Ctx) error {
		m := a.metricsStore()
		var b strings.Builder
		b.WriteString("# TYPE vayu_requests_total counter\n")
		fmt.Fprintf(&b, "vayu_requests_total %d\n", m.requestsTotal.Load())
		b.WriteString("# TYPE vayu_errors_total counter\n")
		fmt.Fprintf(&b, "vayu_errors_total %d\n", m.errorsTotal.Load())
		b.WriteString("# TYPE vayu_response_bytes_total counter\n")
		fmt.Fprintf(&b, "vayu_response_bytes_total %d\n", m.bytesOut.Load())
		b.WriteString("# TYPE vayu_in_flight_requests gauge\n")
		fmt.Fprintf(&b, "vayu_in_flight_requests %d\n", a.inFlightReqs.Load())
		b.WriteString("# TYPE vayu_draining gauge\n")
		draining := 0
		if a.isClosing() {
			draining = 1
		}
		fmt.Fprintf(&b, "vayu_draining %d\n", draining)
		var evNames []string
		m.proto.Range(func(k, _ any) bool { evNames = append(evNames, k.(string)); return true })
		sort.Strings(evNames)
		if len(evNames) > 0 {
			b.WriteString("# TYPE vayu_protocol_events_total counter\n")
		}
		for _, n := range evNames {
			v, _ := m.proto.Load(n)
			fmt.Fprintf(&b, "vayu_protocol_events_total{event=%q} %d\n", n, v.(*atomic.Int64).Load())
		}
		b.WriteString("# TYPE vayu_workflows_total counter\n")
		fmt.Fprintf(&b, "vayu_workflows_total{status=\"succeeded\"} %d\n", m.workflowsOK.Load())
		fmt.Fprintf(&b, "vayu_workflows_total{status=\"failed\"} %d\n", m.workflowsFail.Load())
		m.mu.Lock()
		b.WriteString("# TYPE vayu_requests_by_status counter\n")
		statuses := make([]int, 0, len(m.byStatus))
		for s := range m.byStatus {
			statuses = append(statuses, s)
		}
		sort.Ints(statuses)
		for _, s := range statuses {
			fmt.Fprintf(&b, "vayu_requests_by_status{status=\"%d\"} %d\n", s, m.byStatus[s])
		}
		b.WriteString("# TYPE vayu_requests_by_route counter\n")
		routes := make([]string, 0, len(m.byRoute))
		for r := range m.byRoute {
			routes = append(routes, r)
		}
		sort.Strings(routes)
		for _, r := range routes {
			fmt.Fprintf(&b, "vayu_requests_by_route{route=%s} %d\n", strconv.Quote(sanitizeLabel(r)), m.byRoute[r])
		}
		// Latency summary from ring buffer.
		var sum, max float64
		n := 0
		for _, d := range m.durations {
			if d > 0 {
				sum += d
				if d > max {
					max = d
				}
				n++
			}
		}
		m.mu.Unlock()
		b.WriteString("# TYPE vayu_request_duration_seconds summary\n")
		fmt.Fprintf(&b, "vayu_request_duration_seconds_sum %f\n", sum)
		fmt.Fprintf(&b, "vayu_request_duration_seconds_count %d\n", n)
		fmt.Fprintf(&b, "vayu_request_duration_seconds_max %f\n", max)
		c.Set("Content-Type", "text/plain; version=0.0.4")
		return c.SendString(b.String())
	}))
}

// Span is a minimal tracing span passed to the tracer hook.
type Span struct {
	Name       string
	TraceID    string
	SpanID     string
	Start      time.Time
	Duration   time.Duration
	Attributes map[string]string
	Error      string
}

// Tracer receives finished spans (adapt to OpenTelemetry etc).
type Tracer func(span Span)

// SetTracer installs a tracing hook invoked per request.
func (a *App) SetTracer(t Tracer) { a.tracer = t }

// TracingMiddleware creates a span per request with W3C traceparent
// propagation (trace-id from incoming header when present).
func (a *App) TracingMiddleware(opts ...TracingMiddlewareOption) Middleware {
	cfg := TracingMiddlewareConfig{Header: "Traceparent", ResponseHeader: "Traceparent"}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Traceparent"
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) || skipPath(cfg.SkipPaths, c.Path()) {
				return next(c)
			}
			cc := c.(*ctx)
			if a.tracer == nil {
				return next(c)
			}
			traceID := ""
			if tp := c.Get(cfg.Header); tp != "" {
				parts := strings.Split(tp, "-")
				if len(parts) >= 2 {
					traceID = parts[1]
				}
			}
			if traceID == "" {
				traceID = randomHex(16)
			}
			spanID := randomHex(8)
			if cfg.ResponseHeader != "-" && cfg.ResponseHeader != "" {
				c.Set(cfg.ResponseHeader, "00-"+traceID+"-"+spanID+"-01")
			}
			start := time.Now()
			err := next(c)
			spanName := cc.method + " " + cc.path
			if cfg.SpanNameFn != nil {
				spanName = cfg.SpanNameFn(c)
			}
			span := Span{
				Name: spanName, TraceID: traceID,
				SpanID: spanID, Start: start, Duration: time.Since(start),
				Attributes: map[string]string{
					"http.method": cc.method, "http.route": routePatternOf(cc),
					"http.status": fmt.Sprint(cc.status),
					"protocol":    cc.protocol,
				},
			}
			if err != nil {
				span.Error = err.Error()
			}
			a.tracer(span)
			return err
		}
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func routePatternOf(c *ctx) string {
	if c.route != nil {
		return c.route.Pattern
	}
	return ""
}

// ---- Logging framework ----
//
// LogSink is the plugin point: console, file (rotating), ring buffer
// built-in; plugins add syslog/OTLP/Elastic/etc.
// StructuredLogger supports levels, structured fields, sampling, child loggers
// with bound fields, and multiple sinks.

type LogEntry struct {
	Time    time.Time
	Level   LogLevel
	Message string
	Fields  Map
}

type LogSink interface {
	Write(entry LogEntry)
}

type logFormatOpts struct {
	format       string
	timeFormat   string
	utc          bool
	disableTime  bool
	disableLevel bool
}

// LogConfig configures StructuredLogger and stdout/file sinks.
type LogConfig struct {
	Level        LogLevel
	Format       string // "json" (default), "stdout", "text", or "logfmt"
	TimeFormat   string // Go time layout; default time.RFC3339
	UTC          bool   // format timestamps in UTC (default true when TimeFormat is empty)
	Writer       io.Writer
	DisableTime  bool
	DisableLevel bool
}

type LogOption func(*LogConfig)

func WithLogLevel(l LogLevel) LogOption     { return func(c *LogConfig) { c.Level = l } }
func WithLogFormat(f string) LogOption      { return func(c *LogConfig) { c.Format = f } }
func WithLogTimeFormat(tf string) LogOption { return func(c *LogConfig) { c.TimeFormat = tf } }
func WithLogUTC(u bool) LogOption           { return func(c *LogConfig) { c.UTC = u } }
func WithLogWriter(w io.Writer) LogOption   { return func(c *LogConfig) { c.Writer = w } }
func WithLogDisableTime(d bool) LogOption   { return func(c *LogConfig) { c.DisableTime = d } }
func WithLogDisableLevel(d bool) LogOption  { return func(c *LogConfig) { c.DisableLevel = d } }

type consoleSink struct {
	mu   sync.Mutex
	w    io.Writer
	opts logFormatOpts
}

func formatLogTime(t time.Time, opts logFormatOpts) string {
	if opts.utc {
		t = t.UTC()
	}
	tf := opts.timeFormat
	if tf == "" {
		tf = time.RFC3339
	}
	return t.Format(tf)
}

func formatLogEntry(e LogEntry, format string, extra ...logFormatOpts) []byte {
	var opts logFormatOpts
	if len(extra) > 0 {
		opts = extra[0]
	} else {
		opts = logFormatOpts{format: format, utc: true}
	}
	if format != "" {
		opts.format = format
	}
	ts := formatLogTime(e.Time, opts)
	lvl := levelName(e.Level)
	switch strings.ToLower(opts.format) {
	case "stdout", "text", "logfmt", "console":
		var b strings.Builder
		if !opts.disableTime {
			b.WriteString("time=")
			b.WriteString(ts)
			b.WriteByte(' ')
		}
		if !opts.disableLevel {
			b.WriteString("level=")
			b.WriteString(lvl)
			b.WriteByte(' ')
		}
		b.WriteString("msg=")
		b.WriteString(fmt.Sprintf("%q", e.Message))
		if len(e.Fields) > 0 {
			keys := make([]string, 0, len(e.Fields))
			for k := range e.Fields {
				if k == "time" || k == "level" || k == "msg" {
					continue
				}
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				b.WriteByte(' ')
				b.WriteString(k)
				b.WriteByte('=')
				v := e.Fields[k]
				if s, ok := v.(string); ok {
					b.WriteString(fmt.Sprintf("%q", s))
				} else {
					b.WriteString(fmt.Sprint(v))
				}
			}
		}
		return []byte(b.String())
	default:
		flat := make(Map, 3+len(e.Fields))
		for k, v := range e.Fields {
			flat[k] = v
		}
		if !opts.disableTime {
			flat["time"] = ts
		}
		if !opts.disableLevel {
			flat["level"] = lvl
		}
		flat["msg"] = e.Message
		b, _ := json.Marshal(flat)
		return b
	}
}

func (s *consoleSink) Write(e LogEntry) {
	s.mu.Lock()
	opts := s.opts
	w := s.w
	if w == nil {
		w = os.Stdout
	}
	b := formatLogEntry(e, opts.format, opts)
	_, _ = w.Write(append(b, '\n'))
	s.mu.Unlock()
}

// FileSink appends flat JSON/text log lines with size rotation.
type FileSink struct {
	Path       string
	MaxBytes   int64
	Format     string
	TimeFormat string
	UTC        bool
	mu         sync.Mutex
	size       int64
}

func (s *FileSink) Write(e LogEntry) {
	b := formatLogEntry(e, s.Format, logFormatOpts{
		format:     s.Format,
		timeFormat: s.TimeFormat,
		utc:        s.UTC || s.TimeFormat == "",
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.MaxBytes > 0 && s.size > s.MaxBytes {
		os.Rename(s.Path, s.Path+".1")
		s.size = 0
	}
	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	n, _ := f.Write(append(b, '\n'))
	s.size += int64(n)
	f.Close()
}

// RingSink keeps last N entries in memory (admin/debug).
type RingSink struct {
	mu      sync.Mutex
	entries []LogEntry
	cap     int
}

func NewRingSink(capacity int) *RingSink { return &RingSink{cap: capacity} }
func (s *RingSink) Write(e LogEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
	if len(s.entries) > s.cap {
		s.entries = s.entries[len(s.entries)-s.cap:]
	}
}
func (s *RingSink) Entries() []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]LogEntry{}, s.entries...)
}

func levelName(l LogLevel) string {
	switch l {
	case LogDebug:
		return "debug"
	case LogInfo:
		return "info"
	case LogWarn:
		return "warn"
	default:
		return "error"
	}
}

// StructuredLogger is the framework logger.
type StructuredLogger struct {
	Level  LogLevel
	Sinks  []LogSink
	fields Map
	sample uint64 // log 1 in N debug/info (0/1 = all)
	count  atomic.Uint64
}

func NewStructuredLogger(level LogLevel, sinks ...LogSink) *StructuredLogger {
	if len(sinks) == 0 {
		sinks = []LogSink{&consoleSink{w: os.Stdout, opts: logFormatOpts{utc: true}}}
	}
	return &StructuredLogger{Level: level, Sinks: sinks}
}

// NewStructuredLoggerWithConfig creates a StructuredLogger with format, time format, UTC, and writer options.
func NewStructuredLoggerWithConfig(opts ...LogOption) *StructuredLogger {
	cfg := LogConfig{Level: LogInfo, Format: "json", TimeFormat: time.RFC3339, UTC: true, Writer: os.Stdout}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Writer == nil {
		cfg.Writer = os.Stdout
	}
	sink := &consoleSink{
		w: cfg.Writer,
		opts: logFormatOpts{
			format:       cfg.Format,
			timeFormat:   cfg.TimeFormat,
			utc:          cfg.UTC,
			disableTime:  cfg.DisableTime,
			disableLevel: cfg.DisableLevel,
		},
	}
	return &StructuredLogger{Level: cfg.Level, Sinks: []LogSink{sink}}
}

func (l *StructuredLogger) AddSink(s LogSink) *StructuredLogger {
	l.Sinks = append(l.Sinks, s)
	return l
}
func (l *StructuredLogger) SetFormat(format string) *StructuredLogger {
	for _, s := range l.Sinks {
		switch sk := s.(type) {
		case *consoleSink:
			sk.mu.Lock()
			sk.opts.format = format
			sk.mu.Unlock()
		case *FileSink:
			sk.mu.Lock()
			sk.Format = format
			sk.mu.Unlock()
		}
	}
	return l
}
func (l *StructuredLogger) SetTimeFormat(layout string) *StructuredLogger {
	for _, s := range l.Sinks {
		switch sk := s.(type) {
		case *consoleSink:
			sk.mu.Lock()
			sk.opts.timeFormat = layout
			sk.mu.Unlock()
		case *FileSink:
			sk.mu.Lock()
			sk.TimeFormat = layout
			sk.mu.Unlock()
		}
	}
	return l
}
func (l *StructuredLogger) SetUTC(utc bool) *StructuredLogger {
	for _, s := range l.Sinks {
		switch sk := s.(type) {
		case *consoleSink:
			sk.mu.Lock()
			sk.opts.utc = utc
			sk.mu.Unlock()
		case *FileSink:
			sk.mu.Lock()
			sk.UTC = utc
			sk.mu.Unlock()
		}
	}
	return l
}
func (l *StructuredLogger) SetWriter(w io.Writer) *StructuredLogger {
	if w == nil {
		return l
	}
	for _, s := range l.Sinks {
		if sk, ok := s.(*consoleSink); ok {
			sk.mu.Lock()
			sk.w = w
			sk.mu.Unlock()
		}
	}
	return l
}
func (l *StructuredLogger) SetSampling(oneInN uint64) *StructuredLogger { l.sample = oneInN; return l }

// With returns a child logger with bound fields.
func (l *StructuredLogger) With(fields Map) *StructuredLogger {
	child := &StructuredLogger{Level: l.Level, Sinks: l.Sinks, sample: l.sample}
	child.fields = Map{}
	for k, v := range l.fields {
		child.fields[k] = v
	}
	for k, v := range fields {
		child.fields[k] = v
	}
	return child
}

func (l *StructuredLogger) log(level LogLevel, msg string, fields Map) {
	if level < l.Level {
		return
	}
	if l.sample > 1 && level <= LogInfo {
		if l.count.Add(1)%l.sample != 0 {
			return
		}
	}
	merged := Map{}
	for k, v := range l.fields {
		merged[k] = v
	}
	for k, v := range fields {
		merged[k] = v
	}
	e := LogEntry{Time: time.Now(), Level: level, Message: msg, Fields: merged}
	for _, s := range l.Sinks {
		s.Write(e)
	}
}
func (l *StructuredLogger) Debug(msg string, f ...Map) { l.log(LogDebug, msg, firstMap(f)) }
func (l *StructuredLogger) Info(msg string, f ...Map)  { l.log(LogInfo, msg, firstMap(f)) }
func (l *StructuredLogger) Warn(msg string, f ...Map)  { l.log(LogWarn, msg, firstMap(f)) }
func (l *StructuredLogger) Error(msg string, f ...Map) { l.log(LogError, msg, firstMap(f)) }

func formatLogDuration(d time.Duration) string {
	switch {
	case d < time.Microsecond:
		return d.String()
	case d < time.Millisecond:
		return strings.ReplaceAll(d.Round(time.Microsecond).String(), "µs", "us")
	case d < time.Second:
		return d.Round(10 * time.Microsecond).String()
	default:
		return d.Round(time.Millisecond).String()
	}
}

// RequestLogger middleware: structured access log via interchangeable Logger.
// Message/request-id header/skip configurable via options.
func (a *App) RequestLogger(opts ...RequestLoggerOption) Middleware {
	cfg := RequestLoggerConfig{Message: "request", RequestIDHeader: "X-Request-Id"}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Message == "" {
		cfg.Message = "request"
	}
	if cfg.RequestIDHeader == "" {
		cfg.RequestIDHeader = "X-Request-Id"
	}
	if sl, ok := a.ActiveLogger().(*StructuredLogger); ok {
		if cfg.Format != "" {
			sl.SetFormat(cfg.Format)
		}
		if cfg.TimeFormat != "" {
			sl.SetTimeFormat(cfg.TimeFormat)
		}
		if cfg.UTC {
			sl.SetUTC(true)
		}
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) || skipPath(cfg.SkipPaths, c.Path()) {
				return next(c)
			}
			start := time.Now()
			err := next(c)
			logger := cfg.Logger
			if logger == nil {
				logger = a.ActiveLogger()
			}
			reqID := c.Get(cfg.RequestIDHeader)
			if reqID == "" {
				if id, ok := c.Locals("request_id").(string); ok && id != "" {
					reqID = id
				}
			}
			if reqID == "" {
				if id, ok := c.Locals("correlation_id").(string); ok && id != "" {
					reqID = id
				}
			}
			fields := Map{
				"method": c.Method(), "path": c.Path(),
				"status": c.StatusCode(), "dur": formatLogDuration(time.Since(start)),
				"ip": c.RemoteIP(), "request_id": reqID,
			}
			if tid, ok := c.Locals("trace_id").(string); ok && tid != "" {
				fields["trace_id"] = tid
			} else if tp := c.Get("traceparent"); tp != "" {
				parts := strings.Split(tp, "-")
				if len(parts) >= 3 && len(parts[1]) == 32 {
					fields["trace_id"] = parts[1]
					fields["span_id"] = parts[2]
				}
			}
			logger.Info(cfg.Message, fields)
			return err
		}
	}
}

func (a *App) SetStructuredLogger(l *StructuredLogger) *App { a.structuredLogger = l; return a }
func (a *App) Logger() *StructuredLogger {
	if a.structuredLogger == nil {
		a.structuredLogger = NewStructuredLogger(LogInfo)
	}
	return a.structuredLogger
}

// ---- Metrics framework ----
//
// Counter/Gauge/Histogram with labels; Prometheus exposition;
// Collector plugin point for custom metrics; runtime collector.

type metricKey struct {
	name   string
	labels string
}

type Metrics struct {
	mu         sync.Mutex
	counters   map[metricKey]*atomic.Int64
	gauges     map[metricKey]*atomic.Int64
	histograms map[metricKey]*histogram
	collectors []Collector
}

type histogram struct {
	mu      sync.Mutex
	buckets []float64
	counts  []uint64
	sum     float64
	count   uint64
}

// Collector is the plugin point for custom metrics.
type Collector interface {
	Collect(m *Metrics)
}

func NewMetrics() *Metrics {
	return &Metrics{
		counters:   map[metricKey]*atomic.Int64{},
		gauges:     map[metricKey]*atomic.Int64{},
		histograms: map[metricKey]*histogram{},
	}
}

func labelsString(labels Map) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%v"`, k, labels[k])
	}
	b.WriteByte('}')
	return b.String()
}

func (m *Metrics) Counter(name string, labels Map) *atomic.Int64 {
	k := metricKey{name, labelsString(labels)}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.counters[k]; ok {
		return c
	}
	c := &atomic.Int64{}
	m.counters[k] = c
	return c
}
func (m *Metrics) Inc(name string, labels Map) { m.Counter(name, labels).Add(1) }

func (m *Metrics) Gauge(name string, labels Map) *atomic.Int64 {
	k := metricKey{name, labelsString(labels)}
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.gauges[k]; ok {
		return g
	}
	g := &atomic.Int64{}
	m.gauges[k] = g
	return g
}
func (m *Metrics) SetGauge(name string, labels Map, v int64) {
	m.Gauge(name, labels).Store(v)
}

var defaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

func (m *Metrics) Observe(name string, labels Map, value float64) {
	k := metricKey{name, labelsString(labels)}
	m.mu.Lock()
	h, ok := m.histograms[k]
	if !ok {
		h = &histogram{buckets: defaultBuckets, counts: make([]uint64, len(defaultBuckets))}
		m.histograms[k] = h
	}
	m.mu.Unlock()
	h.mu.Lock()
	for i, b := range h.buckets {
		if value <= b {
			h.counts[i]++
		}
	}
	h.sum += value
	h.count++
	h.mu.Unlock()
}

func (m *Metrics) AddCollector(c Collector) { m.collectors = append(m.collectors, c) }

// Prometheus renders exposition format.
func (m *Metrics) Prometheus() string {
	for _, c := range m.collectors {
		c.Collect(m)
	}
	// runtime collector
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.SetGauge("go_goroutines", nil, int64(runtime.NumGoroutine()))
	m.SetGauge("go_heap_alloc_bytes", nil, int64(ms.HeapAlloc))
	m.SetGauge("go_gc_cycles_total", nil, int64(ms.NumGC))

	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	seen := map[string]bool{}
	writeType := func(name, typ string) {
		if !seen[name] {
			fmt.Fprintf(&b, "# TYPE %s %s\n", name, typ)
			seen[name] = true
		}
	}
	for k, c := range m.counters {
		writeType(k.name, "counter")
		fmt.Fprintf(&b, "%s%s %d\n", k.name, k.labels, c.Load())
	}
	for k, g := range m.gauges {
		writeType(k.name, "gauge")
		fmt.Fprintf(&b, "%s%s %d\n", k.name, k.labels, g.Load())
	}
	for k, h := range m.histograms {
		writeType(k.name, "histogram")
		h.mu.Lock()
		for i, bound := range h.buckets {
			lbl := strings.TrimSuffix(k.labels, "}")
			if lbl == "" {
				lbl = "{"
			} else {
				lbl += ","
			}
			fmt.Fprintf(&b, "%s_bucket%sle=\"%g\"} %d\n", k.name, lbl, bound, h.counts[i])
		}
		fmt.Fprintf(&b, "%s_sum%s %g\n", k.name, k.labels, h.sum)
		fmt.Fprintf(&b, "%s_count%s %d\n", k.name, k.labels, h.count)
		h.mu.Unlock()
	}
	return b.String()
}

func (a *App) Metrics() *Metrics {
	if a.metricsReg == nil {
		a.metricsReg = NewMetrics()
	}
	return a.metricsReg
}

// PrometheusMiddleware records http_requests_total + duration histogram.
// Metric names/skip configurable via options.
func (a *App) PrometheusMiddleware(opts ...PrometheusMiddlewareOption) Middleware {
	cfg := PrometheusMiddlewareConfig{RequestsMetric: "http_requests_total",
		DurationMetric: "http_request_duration_seconds"}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.RequestsMetric == "" {
		cfg.RequestsMetric = "http_requests_total"
	}
	if cfg.DurationMetric == "" {
		cfg.DurationMetric = "http_request_duration_seconds"
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) || skipPath(cfg.SkipPaths, c.Path()) {
				return next(c)
			}
			start := time.Now()
			err := next(c)
			labels := Map{"method": c.Method(), "status": fmt.Sprint(c.StatusCode())}
			if cfg.RequestsMetric != "-" {
				a.Metrics().Inc(cfg.RequestsMetric, labels)
			}
			if cfg.DurationMetric != "-" {
				a.Metrics().Observe(cfg.DurationMetric,
					Map{"method": c.Method()}, time.Since(start).Seconds())
			}
			return err
		}
	}
}

// MountPrometheus exposes /metrics in Prometheus format.
// Internal surface: loopback-or-auth by default.
func (a *App) MountPrometheus(path string, opts ...InternalSurfaceOption) *App {
	if path == "" {
		path = "/metrics"
	}
	guard := InternalSurfaceGuard(a, "prometheus", opts...)
	a.Get(path, guard(func(c Ctx) error {
		cc := c.(*ctx)
		cc.contentType = "text/plain; version=0.0.4"
		cc.bodyStr = a.Metrics().Prometheus()
		cc.respBody = nil
		return nil
	}))
	return a
}

// ---- Tracing framework ----
//
// TraceSpan API with exporter plugin point (OTLP/Jaeger via plugin).
// In-process default: ring buffer of finished spans.

type TraceSpan struct {
	Name       string
	TraceID    string
	SpanID     string
	ParentID   string
	Start      time.Time
	End        time.Time
	Attributes Map
	Events     []string
	Err        error
}

type SpanExporter interface {
	Export(spans []TraceSpan)
}

type SpanTracer struct {
	mu        sync.Mutex
	exporters []SpanExporter
	ring      []TraceSpan
}

func NewSpanTracer() *SpanTracer                 { return &SpanTracer{} }
func (t *SpanTracer) AddExporter(e SpanExporter) { t.exporters = append(t.exporters, e) }

// StartSpan begins a span; call End on the returned finisher.
func (t *SpanTracer) StartSpan(ctx context.Context, name string) (context.Context, *TraceSpan) {
	span := &TraceSpan{
		Name: name, Start: time.Now(),
		TraceID: randomToken()[:32], SpanID: randomToken()[:16],
		Attributes: Map{},
	}
	if parent, ok := ctx.Value(spanCtxKey{}).(*TraceSpan); ok {
		span.TraceID = parent.TraceID
		span.ParentID = parent.SpanID
	}
	return context.WithValue(ctx, spanCtxKey{}, span), span
}

type spanCtxKey struct{}

func (t *SpanTracer) EndSpan(span *TraceSpan, err error) {
	span.End = time.Now()
	span.Err = err
	t.mu.Lock()
	t.ring = append(t.ring, *span)
	if len(t.ring) > 1000 {
		t.ring = t.ring[len(t.ring)-1000:]
	}
	exporters := t.exporters
	t.mu.Unlock()
	for _, e := range exporters {
		e.Export([]TraceSpan{*span})
	}
}

func (t *SpanTracer) Spans() []TraceSpan {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]TraceSpan{}, t.ring...)
}

func (a *App) Tracer() *SpanTracer {
	if a.spanTracer == nil {
		a.spanTracer = NewSpanTracer()
	}
	return a.spanTracer
}

// SpanTracingMiddleware creates a span per request, propagates traceparent.
// Header/skip/span-name/status-attribute configurable via options.
func (a *App) SpanTracingMiddleware(opts ...SpanTracingMiddlewareOption) Middleware {
	cfg := SpanTracingMiddlewareConfig{Header: "X-Trace-Id", StatusAttribute: "http.status"}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "X-Trace-Id"
	}
	if cfg.StatusAttribute == "" {
		cfg.StatusAttribute = "http.status"
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) || skipPath(cfg.SkipPaths, c.Path()) {
				return next(c)
			}
			spanName := c.Method() + " " + c.Path()
			if cfg.SpanNameFn != nil {
				spanName = cfg.SpanNameFn(c)
			}
			sctx, span := a.Tracer().StartSpan(c.Context(), spanName)
			cc := c.(*ctx)
			cc.reqCtx = sctx
			if cfg.Header != "-" {
				c.Set(cfg.Header, span.TraceID)
			}
			err := next(c)
			span.Attributes[cfg.StatusAttribute] = c.StatusCode()
			a.Tracer().EndSpan(span, err)
			return err
		}
	}
}

// ---- Alerting ----

// AlertRule fires callback when metric counter crosses threshold.
func (a *App) AddAlert(name, metric string, threshold int64, fn func(name string, value int64)) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if a.isClosing() {
				return
			}
			v := a.Metrics().Counter(metric, nil).Load()
			if v >= threshold {
				fn(name, v)
				return
			}
		}
	}()
}

// sanitizeLabel strips control characters so a label can never break the
// Prometheus text format or inject extra lines.
func sanitizeLabel(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
