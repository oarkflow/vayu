package main

// Raw keep-alive load generator: one connection per worker, minimal
// parsing, so the client is not the bottleneck.
//
// Worker lifecycle (v7.3.5, after Sujit's Mac c500 churn): workers
// NEVER exit on error. A dial/io failure is counted, the worker
// backs off with jitter and redials, so target concurrency recovers
// instead of collapsing for the rest of the leg (the old generator
// exited the worker on first error: 347 dial errors at c500 meant
// achieved concurrency 153 for the whole leg). Workers ramp up
// staggered (not 500 simultaneous dials into a 128-deep darwin
// listen backlog) and warmup runs on the SAME connections as the
// measured phase (no close/redial TIME_WAIT churn between phases).
//
// achieved_concurrency is the time-weighted mean of active workers
// sampled during the measured phase (achieved_mean, 1 decimal;
// achieved_concurrency is it rounded). Validity: INVALID only when
// error_rate > 0.1% or achieved_mean < 90% of target — a handful of
// recovered resets no longer voids a leg, a collapsing server still
// does. Saturation self-report: load_cpu_cores vs LOAD_GOMAXPROCS.
import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func cpuSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return -1
	}
	return float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e9
}

type counters struct {
	done, errs, dial, ioErr, status atomic.Int64
	active                          atomic.Int64
}

func main() {
	addr := flag.String("addr", "127.0.0.1:28081", "server address host:port")
	shape := flag.String("shape", "text", "text|json|param|echo|secured")
	dur := flag.Duration("duration", 3*time.Second, "measured phase duration")
	warmup := flag.Duration("warmup", 700*time.Millisecond, "warmup on same conns, not measured")
	ramp := flag.Duration("ramp", 0, "stagger worker starts over this window (0 = auto: 2ms/worker, max 1s)")
	conc := flag.Int("concurrency", 50, "keep-alive connections / workers")
	header := flag.String("header", "", "extra request header line (secured shape)")
	flag.Parse()
	if *conc < 1 {
		fmt.Fprintln(os.Stderr, "load: -concurrency must be >= 1")
		os.Exit(2)
	}
	if *ramp == 0 {
		*ramp = min(time.Second, time.Duration(*conc)*2*time.Millisecond)
	}

	echoBody := `{"name":"Ada Lovelace","email":"ada@example.com","age":36,"tags":["admin","member","verified"]}`
	reqs := map[string]string{
		"text":    "GET /text HTTP/1.1\r\nHost: x\r\n\r\n",
		"json":    "GET /json HTTP/1.1\r\nHost: x\r\n\r\n",
		"param":   "GET /users/42 HTTP/1.1\r\nHost: x\r\n\r\n",
		"echo":    fmt.Sprintf("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(echoBody), echoBody),
		"secured": "GET /secured HTTP/1.1\r\nHost: x\r\n\r\n",
	}
	raw, ok := reqs[*shape]
	if !ok {
		fmt.Fprintf(os.Stderr, "load: unknown shape %q\n", *shape)
		os.Exit(2)
	}
	if *header != "" {
		raw = strings.Replace(raw, "\r\n\r\n", "\r\n"+*header+"\r\n\r\n", 1)
	}
	req := []byte(raw)

	var c counters
	lats := make([][]time.Duration, *conc)
	start := time.Now()
	measureStart := start.Add(*ramp + *warmup)
	end := measureStart.Add(*dur)
	dialer := net.Dialer{Timeout: 5 * time.Second}

	var wg sync.WaitGroup
	for i := 0; i < *conc; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Staggered ramp: worker idx starts at idx/conc of ramp.
			if *ramp > 0 {
				time.Sleep(time.Duration(int64(*ramp) * int64(idx) / int64(*conc)))
			}
			rng := rand.New(rand.NewSource(int64(idx)*2654435761 + start.UnixNano()))
			var mine []time.Duration
			defer func() { lats[idx] = mine }()
			backoff := time.Millisecond
			for time.Now().Before(end) {
				conn, err := dialer.Dial("tcp", *addr)
				if err != nil {
					if !time.Now().Before(measureStart) {
						c.errs.Add(1)
						c.dial.Add(1)
					}
					time.Sleep(backoff + time.Duration(rng.Int63n(int64(backoff))))
					if backoff < 100*time.Millisecond {
						backoff *= 2
					}
					continue
				}
				backoff = time.Millisecond
				c.active.Add(1)
				br := bufio.NewReaderSize(conn, 8192)
				buf := make([]byte, 8192)
				for time.Now().Before(end) {
					st := time.Now()
					if _, err := conn.Write(req); err != nil {
						if !st.Before(measureStart) {
							c.errs.Add(1)
							c.ioErr.Add(1)
						}
						break
					}
					clen, status, ok := readHead(br)
					if !ok || clen < 0 {
						if !st.Before(measureStart) {
							c.errs.Add(1)
							c.ioErr.Add(1)
						}
						break
					}
					remain := clen
					failed := false
					for remain > 0 {
						n := min(remain, len(buf))
						m, err := br.Read(buf[:n])
						if err != nil {
							failed = true
							break
						}
						remain -= m
					}
					if failed {
						if !st.Before(measureStart) {
							c.errs.Add(1)
							c.ioErr.Add(1)
						}
						break
					}
					if !st.Before(measureStart) {
						mine = append(mine, time.Since(st))
						c.done.Add(1)
						if status != 200 {
							c.errs.Add(1)
							c.status.Add(1)
						}
					}
				}
				c.active.Add(-1)
				conn.Close()
				// Brief jittered pause before redial so a resetting
				// server is not hit by a synchronized reconnect storm.
				if time.Now().Before(end) {
					time.Sleep(time.Duration(rng.Int63n(int64(5 * time.Millisecond))))
				}
			}
		}(i)
	}

	// Time-weighted achieved concurrency: sample active workers
	// through the measured phase.
	var sampleSum, sampleN int64
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		time.Sleep(time.Until(measureStart))
		t := time.NewTicker(5 * time.Millisecond)
		defer t.Stop()
		for time.Now().Before(end) {
			<-t.C
			sampleSum += c.active.Load()
			sampleN++
		}
	}()

	time.Sleep(time.Until(measureStart))
	cpu0 := cpuSeconds()
	wall0 := time.Now()
	wg.Wait()
	<-samplerDone
	wall := time.Since(wall0).Seconds()
	loadCPU := cpuSeconds() - cpu0
	if cpu0 < 0 {
		loadCPU = -1
	}
	loadCores := 0.0
	if loadCPU >= 0 && wall > 0 {
		loadCores = loadCPU / wall
	}
	achievedMean := float64(*conc)
	if sampleN > 0 {
		achievedMean = float64(sampleSum) / float64(sampleN)
	}
	var lat []time.Duration
	for _, l := range lats {
		lat = append(lat, l...)
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat)-1)*p)]
	}
	done, errs := c.done.Load(), c.errs.Load()
	errRate := 0.0
	if done+errs > 0 {
		errRate = float64(errs) / float64(done+errs)
	}
	valid := errRate <= 0.001 && achievedMean >= 0.9*float64(*conc)
	validity := "VALID"
	if !valid {
		validity = "INVALID"
	}
	fmt.Printf("shape=%s concurrency=%d achieved_concurrency=%d achieved_mean=%.1f requests=%d errors=%d error_rate=%.5f dial_errors=%d io_errors=%d status_errors=%d rps=%.0f p50=%s p95=%s p99=%s load_cpu_s=%.2f load_cpu_cores=%.2f load_gomaxprocs=%d validity=%s\n",
		*shape, *conc, int64(achievedMean+0.5), achievedMean, done, errs, errRate,
		c.dial.Load(), c.ioErr.Load(), c.status.Load(), float64(done)/dur.Seconds(),
		pct(.5), pct(.95), pct(.99), loadCPU, loadCores, runtime.GOMAXPROCS(0), validity)
	if !valid {
		fmt.Fprintf(os.Stderr, "INVALID leg: shape=%s concurrency=%d achieved_mean=%.1f error_rate=%.5f — do not rank (error_rate>0.1%% or achieved <90%% of target)\n",
			*shape, *conc, achievedMean, errRate)
		os.Exit(1)
	}
}

// readHead parses status + Content-Length without allocating.
func readHead(br *bufio.Reader) (clen, status int, ok bool) {
	clen = -1
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return clen, status, false
		}
		if status == 0 {
			// "HTTP/1.1 200 ..."
			if len(line) > 11 {
				status = int(line[9]-'0')*100 + int(line[10]-'0')*10 + int(line[11]-'0')
			}
			continue
		}
		if len(line) == 2 { // blank line
			return clen, status, true
		}
		if len(line) > 15 && bytes.EqualFold(line[:15], []byte("content-length:")) {
			n := 0
			for _, b := range line[15:] {
				if b >= '0' && b <= '9' {
					n = n*10 + int(b-'0')
				}
			}
			clen = n
		}
	}
}
