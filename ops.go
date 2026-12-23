package vayu

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"time"
)

// ---- Health check registry ----

type HealthCheck func(ctx context.Context) error

func (a *App) AddHealthCheck(name string, fn HealthCheck) *App {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.healthChecks == nil {
		a.healthChecks = map[string]HealthCheck{}
	}
	a.healthChecks[name] = fn
	return a
}

// MountHealth registers /healthz (liveness) + /readyz (checks).
func (a *App) MountHealth() *App {
	a.Get("/healthz", func(c Ctx) error {
		return c.JSONBuilder().Str("status", "ok").Send()
	})
	a.Get("/readyz", func(c Ctx) error {
		results := Map{}
		ok := true
		for name, fn := range a.healthChecks {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := fn(ctx)
			cancel()
			if err != nil {
				results[name] = err.Error()
				ok = false
			} else {
				results[name] = "ok"
			}
		}
		if a.isClosing() {
			ok = false
		}
		if !ok {
			return c.Status(503).JSONMap(Map{"status": "not ready", "checks": results})
		}
		return c.JSONMap(Map{"status": "ready", "checks": results})
	})
	return a
}

// MountStats registers runtime stats + pprof under prefix. Like MountAdmin it
// answers only loopback clients; behind a local reverse proxy every client
// looks like loopback, so use MountStatsWithAuth there.
func (a *App) MountStats(prefix string) *App {
	return a.mountStats(prefix, adminLoopbackMiddleware())
}

// MountStatsWithAuth exposes stats behind a caller-supplied authentication
// middleware, for remote access.
func (a *App) MountStatsWithAuth(prefix string, auth Middleware) *App {
	if auth == nil {
		panic("vayu: MountStatsWithAuth requires an authentication middleware")
	}
	return a.mountStats(prefix, auth)
}

func (a *App) mountStats(prefix string, guard Middleware) *App {
	prefix = "/" + strings.Trim(prefix, "/")
	a.Get(prefix+"/stats", guard(func(c Ctx) error {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return c.JSONMap(Map{
			"goroutines":  runtime.NumGoroutine(),
			"heapAlloc":   ms.HeapAlloc,
			"heapObjects": ms.HeapObjects,
			"gcCycles":    ms.NumGC,
			"cpus":        runtime.NumCPU(),
			"go":          runtime.Version(),
			"routes":      len(a.Routes()),
			"plugins":     a.Plugins(),
		})
	}))
	a.Get(prefix+"/pprof/heap", guard(func(c Ctx) error {
		var buf bytes.Buffer
		_ = pprof.WriteHeapProfile(&buf)
		c.Set("Content-Type", "application/octet-stream")
		return c.SendBytes(buf.Bytes())
	}))
	return a
}

// ---- Background jobs ----

type Job struct {
	Name    string
	Payload any
	Retries int
}

type jobQueue struct {
	mu       sync.Mutex
	handlers map[string]func(ctx context.Context, payload any) error
	dead     []Job
	ch       chan Job
	once     sync.Once
}

// Jobs returns the app job queue (created lazily, 4 workers).
func (a *App) Jobs() *jobQueue {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jobsQueue == nil {
		a.jobsQueue = &jobQueue{
			handlers: map[string]func(context.Context, any) error{},
			ch:       make(chan Job, 1024),
		}
		for i := 0; i < 4; i++ {
			go a.jobsQueue.worker()
		}
	}
	return a.jobsQueue
}

func (q *jobQueue) worker() {
	for job := range q.ch {
		q.mu.Lock()
		fn := q.handlers[job.Name]
		q.mu.Unlock()
		if fn == nil {
			continue
		}
		var err error
		for attempt := 0; attempt <= job.Retries; attempt++ {
			if err = fn(context.Background(), job.Payload); err == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
		}
		if err != nil {
			q.mu.Lock()
			q.dead = append(q.dead, job)
			q.mu.Unlock()
		}
	}
}

// Handle registers a job handler; Enqueue schedules work.
func (q *jobQueue) Handle(name string, fn func(ctx context.Context, payload any) error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handlers[name] = fn
}
func (q *jobQueue) Enqueue(name string, payload any, retries ...int) {
	r := 3
	if len(retries) > 0 {
		r = retries[0]
	}
	q.ch <- Job{Name: name, Payload: payload, Retries: r}
}
func (q *jobQueue) DeadLetters() []Job {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]Job{}, q.dead...)
}

// ---- Cache abstraction ----

type Cache interface {
	Get(key string) (any, bool)
	Set(key string, v any, ttl time.Duration)
	Delete(key string)
}

type memoryCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}
type cacheEntry struct {
	v   any
	exp time.Time
}

func NewMemoryCache() Cache { return &memoryCache{m: map[string]cacheEntry{}} }
func (c *memoryCache) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || (!e.exp.IsZero() && time.Now().After(e.exp)) {
		return nil, false
	}
	return e.v, true
}
func (c *memoryCache) Set(key string, v any, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	c.m[key] = cacheEntry{v, exp}
}
func (c *memoryCache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, key)
}

func (a *App) SetCache(c Cache) *App { a.cache = c; return a }
func (a *App) Cache() Cache {
	if a.cache == nil {
		a.cache = NewMemoryCache()
	}
	return a.cache
}

// ---- Storage abstraction ----

type Storage interface {
	Put(name string, data []byte) error
	Get(name string) ([]byte, error)
	Delete(name string) error
	List(prefix string) ([]string, error)
}

type localStorage struct{ dir string }

func NewLocalStorage(dir string) Storage { return &localStorage{dir} }
func (s *localStorage) path(name string) string {
	return filepath.Join(s.dir, filepath.Clean("/"+name))
}
func (s *localStorage) Put(name string, data []byte) error {
	p := s.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0644)
}
func (s *localStorage) Get(name string) ([]byte, error) { return os.ReadFile(s.path(name)) }
func (s *localStorage) Delete(name string) error        { return os.Remove(s.path(name)) }
func (s *localStorage) List(prefix string) ([]string, error) {
	var out []string
	root := s.path(prefix)
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(s.dir, p)
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}

func (a *App) SetStorage(s Storage) *App { a.storage = s; return a }
func (a *App) Storage() Storage          { return a.storage }

// ---- Pub/Sub abstraction ----

type PubSub interface {
	Publish(topic string, data any) error
	Subscribe(topic string, fn func(data any)) (unsubscribe func())
}

type memoryPubSub struct {
	mu   sync.Mutex
	subs map[string]map[int]func(any)
	seq  int
}

func NewMemoryPubSub() PubSub {
	return &memoryPubSub{subs: map[string]map[int]func(any){}}
}
func (p *memoryPubSub) Publish(topic string, data any) error {
	p.mu.Lock()
	fns := make([]func(any), 0, len(p.subs[topic]))
	for _, fn := range p.subs[topic] {
		fns = append(fns, fn)
	}
	p.mu.Unlock()
	for _, fn := range fns {
		go fn(data)
	}
	return nil
}
func (p *memoryPubSub) Subscribe(topic string, fn func(data any)) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.subs[topic] == nil {
		p.subs[topic] = map[int]func(any){}
	}
	p.seq++
	id := p.seq
	p.subs[topic][id] = fn
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.subs[topic], id)
	}
}

func (a *App) SetPubSub(p PubSub) *App { a.pubsub = p; return a }
func (a *App) PubSub() PubSub {
	if a.pubsub == nil {
		a.pubsub = NewMemoryPubSub()
	}
	return a.pubsub
}

// ---- Mailer abstraction ----

type Mail struct {
	To, Subject, Body string
	HTML              bool
}

type Mailer interface {
	Send(m Mail) error
}

// LogMailer logs mail instead of sending (dev default).
type LogMailer struct{ Logger *SimpleLogger }

func (m LogMailer) Send(mail Mail) error {
	if m.Logger != nil {
		m.Logger.Info("mail", Map{"to": mail.To, "subject": mail.Subject})
	} else {
		fmt.Printf("[mail] to=%s subject=%s\n", mail.To, mail.Subject)
	}
	return nil
}

func (a *App) SetMailer(m Mailer) *App { a.mailer = m; return a }
func (a *App) Mailer() Mailer {
	if a.mailer == nil {
		a.mailer = LogMailer{}
	}
	return a.mailer
}
