package vayu

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
func (a *App) MetricsMiddleware() Middleware {
	m := a.metricsStore()
	return func(next Handler) Handler {
		return func(c Ctx) error {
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
			route := cc.method + " " + routePatternOf(cc)
			if routePatternOf(cc) == "" {
				route = cc.method + " " + cc.path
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
func (a *App) MountMetrics(path string) {
	a.Get(path, func(c Ctx) error {
		m := a.metricsStore()
		var b strings.Builder
		b.WriteString("# TYPE vayu_requests_total counter\n")
		fmt.Fprintf(&b, "vayu_requests_total %d\n", m.requestsTotal.Load())
		b.WriteString("# TYPE vayu_errors_total counter\n")
		fmt.Fprintf(&b, "vayu_errors_total %d\n", m.errorsTotal.Load())
		b.WriteString("# TYPE vayu_response_bytes_total counter\n")
		fmt.Fprintf(&b, "vayu_response_bytes_total %d\n", m.bytesOut.Load())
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
			fmt.Fprintf(&b, "vayu_requests_by_route{route=%q} %d\n", r, m.byRoute[r])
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
	})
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
func (a *App) TracingMiddleware() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			if a.tracer == nil {
				return next(c)
			}
			traceID := ""
			if tp := c.Get("Traceparent"); tp != "" {
				parts := strings.Split(tp, "-")
				if len(parts) >= 2 {
					traceID = parts[1]
				}
			}
			if traceID == "" {
				traceID = randomHex(16)
			}
			spanID := randomHex(8)
			c.Set("Traceparent", "00-"+traceID+"-"+spanID+"-01")
			start := time.Now()
			err := next(c)
			span := Span{
				Name: cc.method + " " + cc.path, TraceID: traceID,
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
