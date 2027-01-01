package main

// Raw keep-alive load generator: one connection per worker, minimal
// parsing, so the client is not the bottleneck on a small shared VM.
//
// Saturation self-report: the result line carries load_cpu_s /
// load_cpu_cores (getrusage user+sys of this process over the measured
// phase only, divided by measured wall time) and achieved_concurrency
// (peak workers simultaneously in the request loop). If load_cpu_cores
// approaches LOAD_GOMAXPROCS (or the machine's core count when unset),
// the load generator — not the server — is the ceiling and the rps
// numbers are a floor for every server, not a ranking.
//
// Validity: a leg is INVALID for ranking when errors > 0 or
// achieved_concurrency < 90% of the target concurrency. The result
// line appends validity=VALID|INVALID (existing keys unchanged) and
// the process exits nonzero, so a server that drops connections
// (e.g. fh's old default 100-per-IP cap at c200: io_errors=100 while
// achieved_concurrency still peaked at 200 because workers connected
// before being dropped) can never silently enter a ranking table.
import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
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

func main() {
	addr := flag.String("addr", "127.0.0.1:28081", "server address host:port")
	shape := flag.String("shape", "text", "text|json|param|echo|secured")
	dur := flag.Duration("duration", 3*time.Second, "measured phase duration")
	warmup := flag.Duration("warmup", 700*time.Millisecond, "warmup phase duration (not measured)")
	conc := flag.Int("concurrency", 50, "keep-alive connections / workers")
	header := flag.String("header", "", "extra request header line, e.g. 'Authorization: Cap <token>' (secured shape)")
	flag.Parse()
	if *conc < 1 {
		fmt.Fprintln(os.Stderr, "load: -concurrency must be >= 1")
		os.Exit(2)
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
		fmt.Fprintf(os.Stderr, "load: unknown shape %q (want text|json|param|echo|secured)\n", *shape)
		os.Exit(2)
	}
	if *header != "" {
		// Insert before the final blank line; works for GET and POST.
		raw = strings.Replace(raw, "\r\n\r\n", "\r\n"+*header+"\r\n\r\n", 1)
	}
	req := []byte(raw)

	run := func(phase time.Duration, collect bool) (done, errs, dialErrs, ioErrs, statusErrs uint64, lat []time.Duration, peak int64) {
		var doneA, errsA, dialA, ioA, statusA, active, peakA atomic.Int64
		lats := make([][]time.Duration, *conc)
		var ready sync.WaitGroup
		ready.Add(*conc)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < *conc; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conn, err := net.Dial("tcp", *addr)
				if err != nil {
					errsA.Add(1)
					dialA.Add(1)
					ready.Done()
					return
				}
				defer conn.Close()
				ready.Done()
				<-start // all workers connected before the clock starts
				deadline := time.Now().Add(phase)
				cur := active.Add(1)
				for {
					old := peakA.Load()
					if cur <= old || peakA.CompareAndSwap(old, cur) {
						break
					}
				}
				defer active.Add(-1)
				br := bufio.NewReaderSize(conn, 8192)
				buf := make([]byte, 8192)
				var mine []time.Duration
				if collect {
					mine = make([]time.Duration, 0, 4096)
				}
				for time.Now().Before(deadline) {
					st := time.Now()
					if _, err := conn.Write(req); err != nil {
						errsA.Add(1)
						ioA.Add(1)
						break
					}
					clen, status := -1, 0
					for {
						line, err := br.ReadSlice('\n')
						if err != nil {
							errsA.Add(1)
							ioA.Add(1)
							lats[idx] = mine
							return
						}
						if status == 0 {
							fmt.Sscanf(string(line), "HTTP/1.1 %d", &status)
						}
						if len(line) == 2 {
							break
						}
						if len(line) > 15 && strings.EqualFold(string(line[:15]), "content-length:") {
							clen, _ = strconv.Atoi(strings.TrimSpace(string(line[15:])))
						}
					}
					if clen < 0 {
						errsA.Add(1)
						ioA.Add(1)
						break
					}
					remain := clen
					failed := false
					for remain > 0 {
						n := min(remain, len(buf))
						m, err := br.Read(buf[:n])
						if err != nil {
							errsA.Add(1)
							ioA.Add(1)
							failed = true
							break
						}
						remain -= m
					}
					if failed {
						break
					}
					if collect {
						mine = append(mine, time.Since(st))
					}
					if status != 200 {
						errsA.Add(1)
						statusA.Add(1)
					}
					doneA.Add(1)
				}
				lats[idx] = mine
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()
		for _, l := range lats {
			lat = append(lat, l...)
		}
		return uint64(doneA.Load()), uint64(errsA.Load()), uint64(dialA.Load()), uint64(ioA.Load()), uint64(statusA.Load()), lat, peakA.Load()
	}

	if *warmup > 0 {
		run(*warmup, false)
	}
	cpu0 := cpuSeconds()
	wall0 := time.Now()
	done, errs, dialErrs, ioErrs, statusErrs, lat, peak := run(*dur, true)
	wall := time.Since(wall0).Seconds()
	loadCPU := cpuSeconds() - cpu0
	if cpu0 < 0 {
		loadCPU = -1
	}
	loadCores := 0.0
	if loadCPU >= 0 && wall > 0 {
		loadCores = loadCPU / wall
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat)-1)*p)]
	}
	valid := errs == 0 && peak*10 >= int64(*conc)*9
	validity := "VALID"
	if !valid {
		validity = "INVALID"
	}
	fmt.Printf("shape=%s concurrency=%d achieved_concurrency=%d requests=%d errors=%d dial_errors=%d io_errors=%d status_errors=%d rps=%.0f p50=%s p95=%s p99=%s load_cpu_s=%.2f load_cpu_cores=%.2f load_gomaxprocs=%d validity=%s\n",
		*shape, *conc, peak, done, errs, dialErrs, ioErrs, statusErrs, float64(done)/dur.Seconds(),
		pct(.5), pct(.95), pct(.99), loadCPU, loadCores, runtime.GOMAXPROCS(0), validity)
	if !valid {
		fmt.Fprintf(os.Stderr, "INVALID leg: shape=%s concurrency=%d achieved_concurrency=%d errors=%d — do not rank this leg (errors>0 or achieved <90%% of target)\n",
			*shape, *conc, peak, errs)
		os.Exit(1)
	}
}
