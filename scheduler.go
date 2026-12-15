package vayu

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- Cron ----

// CronSchedule is a parsed 5-field cron expression
// (minute hour day-of-month month day-of-week).
type CronSchedule struct {
	fields [5]map[int]bool
	expr   string
}

var cronRanges = [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 6}}

// ParseCron parses a 5-field cron expression supporting *, */n, a-b,
// a-b/n and comma lists.
func ParseCron(expr string) (*CronSchedule, error) {
	parts := strings.Fields(expr)
	if len(parts) != 5 {
		return nil, fmt.Errorf("vayu: cron needs 5 fields, got %q", expr)
	}
	cs := &CronSchedule{expr: expr}
	for i, part := range parts {
		set := map[int]bool{}
		for _, item := range strings.Split(part, ",") {
			step := 1
			rng := item
			if j := strings.Index(item, "/"); j >= 0 {
				rng = item[:j]
				s, err := strconv.Atoi(item[j+1:])
				if err != nil || s <= 0 {
					return nil, fmt.Errorf("vayu: bad cron step in %q", item)
				}
				step = s
			}
			lo, hi := cronRanges[i][0], cronRanges[i][1]
			if rng != "*" {
				if j := strings.Index(rng, "-"); j >= 0 {
					var err error
					if lo, err = strconv.Atoi(rng[:j]); err != nil {
						return nil, fmt.Errorf("vayu: bad cron range %q", rng)
					}
					if hi, err = strconv.Atoi(rng[j+1:]); err != nil {
						return nil, fmt.Errorf("vayu: bad cron range %q", rng)
					}
				} else {
					v, err := strconv.Atoi(rng)
					if err != nil {
						return nil, fmt.Errorf("vayu: bad cron value %q", rng)
					}
					lo, hi = v, v
				}
			}
			if lo < cronRanges[i][0] || hi > cronRanges[i][1] || lo > hi {
				return nil, fmt.Errorf("vayu: cron value out of range in %q", item)
			}
			for v := lo; v <= hi; v += step {
				set[v] = true
			}
		}
		cs.fields[i] = set
	}
	return cs, nil
}

func (cs *CronSchedule) matches(t time.Time) bool {
	return cs.fields[0][t.Minute()] && cs.fields[1][t.Hour()] &&
		cs.fields[2][t.Day()] && cs.fields[3][int(t.Month())] &&
		cs.fields[4][int(t.Weekday())]
}

// Next returns the next fire time after t.
func (cs *CronSchedule) Next(t time.Time) time.Time {
	t = t.Truncate(time.Minute).Add(time.Minute)
	for i := 0; i < 366*24*60; i++ {
		if cs.matches(t) {
			return t
		}
		t = t.Add(time.Minute)
	}
	return time.Time{}
}

// ---- Scheduler / events / queues ----

type scheduledJob struct {
	name     string
	cron     *CronSchedule
	interval time.Duration
	next     time.Time
	h        Handler
}

// Schedule registers a cron-triggered handler.
func (a *App) Schedule(name, cronExpr string, h Handler) error {
	cs, err := ParseCron(cronExpr)
	if err != nil {
		return err
	}
	a.addJob(&scheduledJob{name: name, cron: cs, next: cs.Next(time.Now()), h: h})
	return nil
}

// Every registers an interval-triggered handler.
func (a *App) Every(name string, interval time.Duration, h Handler) {
	a.addJob(&scheduledJob{name: name, interval: interval,
		next: time.Now().Add(interval), h: h})
}

func (a *App) addJob(j *scheduledJob) {
	a.schedMu.Lock()
	a.jobs = append(a.jobs, j)
	start := !a.schedOn
	a.schedOn = true
	a.schedMu.Unlock()
	if start {
		go a.schedulerLoop()
	}
}

func (a *App) schedulerLoop() {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-a.done:
			return
		case now := <-tick.C:
			a.schedMu.Lock()
			var due []*scheduledJob
			for _, j := range a.jobs {
				if !now.Before(j.next) {
					due = append(due, j)
					if j.cron != nil {
						j.next = j.cron.Next(now)
					} else {
						j.next = now.Add(j.interval)
					}
				}
			}
			a.schedMu.Unlock()
			for _, j := range due {
				go a.runTrigger(j.name, j.h, nil)
			}
		}
	}
}

func (a *App) runTrigger(name string, h Handler, data any) {
	c := newCtx(a)
	c.method = "TRIGGER"
	c.path = "/" + name
	c.Var("trigger", name)
	c.Var("data", data)
	_ = h(c)
}

// OnCron registers the flow on a cron trigger.
func (f *Flow) OnCron(expr string) error {
	return f.app.Schedule(f.name, expr, f.Handler())
}

// OnEvent registers an event-triggered handler.
func (a *App) OnEvent(name string, h Handler) {
	a.schedMu.Lock()
	defer a.schedMu.Unlock()
	if a.events == nil {
		a.events = map[string][]Handler{}
	}
	a.events[name] = append(a.events[name], h)
}

// Emit fires an event asynchronously to all registered handlers.
func (a *App) Emit(name string, data any) {
	a.schedMu.Lock()
	hs := append([]Handler{}, a.events[name]...)
	a.schedMu.Unlock()
	for _, h := range hs {
		go a.runTrigger("event:"+name, h, data)
	}
}

// EmitSync fires an event and waits for handlers.
func (a *App) EmitSync(name string, data any) {
	a.schedMu.Lock()
	hs := append([]Handler{}, a.events[name]...)
	a.schedMu.Unlock()
	var wg sync.WaitGroup
	for _, h := range hs {
		wg.Add(1)
		go func(h Handler) { defer wg.Done(); a.runTrigger("event:"+name, h, data) }(h)
	}
	wg.Wait()
}

// Publish enqueues a message for Consume handlers.
func (a *App) Publish(queue string, data any) {
	a.schedMu.Lock()
	if a.queues == nil {
		a.queues = map[string]chan any{}
	}
	ch, ok := a.queues[queue]
	if !ok {
		ch = make(chan any, 1024)
		a.queues[queue] = ch
	}
	a.schedMu.Unlock()
	ch <- data
}

// Consume registers a queue worker (one goroutine per call; call
// multiple times for parallel workers).
func (a *App) Consume(queue string, h Handler) {
	a.schedMu.Lock()
	if a.queues == nil {
		a.queues = map[string]chan any{}
	}
	ch, ok := a.queues[queue]
	if !ok {
		ch = make(chan any, 1024)
		a.queues[queue] = ch
	}
	a.schedMu.Unlock()
	go func() {
		for {
			select {
			case <-a.done:
				return
			case data := <-ch:
				a.runTrigger("queue:"+queue, h, data)
			}
		}
	}()
}
