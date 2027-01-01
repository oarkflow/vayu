package main

// summary reads run.sh output (server= context lines + indented leg
// lines) on stdin and prints the compact paste-ready table: medians
// of VALID legs per concurrency/shape with winner and spread, plus
// invalid-leg counts. Paste ONLY this summary back, not the sweep.
import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type leg struct {
	server, shape string
	conc          int
	rps           float64
	valid         bool
}

func fields(line string) map[string]string {
	m := map[string]string{}
	for _, f := range strings.Fields(line) {
		if k, v, ok := strings.Cut(f, "="); ok {
			m[k] = v
		}
	}
	return m
}

func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

func main() {
	var legs []leg
	server := ""
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "server=") && !strings.Contains(line, "shape=") {
			server = fields(line)["server"]
			continue
		}
		f := fields(line)
		if f["shape"] == "" || f["rps"] == "" || server == "" {
			continue
		}
		conc, _ := strconv.Atoi(f["concurrency"])
		rps, _ := strconv.ParseFloat(f["rps"], 64)
		legs = append(legs, leg{server, f["shape"], conc, rps, f["validity"] == "VALID"})
	}
	if len(legs) == 0 {
		fmt.Println("SUMMARY: no legs parsed")
		return
	}
	servers := []string{"vayu", "fh", "gofiber"}
	labels := map[string]string{"vayu": "Vayu", "fh": "fh", "gofiber": "Fiber"}
	concSet, shapeSet := map[int]bool{}, map[string]bool{}
	for _, l := range legs {
		concSet[l.conc] = true
		shapeSet[l.shape] = true
	}
	var concs []int
	for c := range concSet {
		concs = append(concs, c)
	}
	sort.Ints(concs)
	shapeOrder := []string{"text", "json", "param", "echo", "secured"}

	fmt.Println("=== SUMMARY (paste this) — medians of VALID legs, req/s ===")
	invalidTotal := 0
	for _, conc := range concs {
		fmt.Printf("\nconcurrency=%d\n", conc)
		fmt.Printf("%-8s %10s %10s %10s  %s\n", "shape", "Vayu", "fh", "Fiber", "winner (spread = min-max of valid rounds)")
		for _, shape := range shapeOrder {
			if !shapeSet[shape] {
				continue
			}
			med := map[string]float64{}
			spread := map[string]string{}
			invalid := map[string]int{}
			for _, srv := range servers {
				var xs []float64
				for _, l := range legs {
					if l.server == srv && l.shape == shape && l.conc == conc {
						if l.valid {
							xs = append(xs, l.rps)
						} else {
							invalid[srv]++
							invalidTotal++
						}
					}
				}
				if len(xs) > 0 {
					med[srv] = median(xs)
					mn, mx := xs[0], xs[0]
					for _, x := range xs {
						mn, mx = min(mn, x), max(mx, x)
					}
					spread[srv] = fmt.Sprintf("%.0f-%.0f", mn, mx)
				}
			}
			winner, best, second := "—", 0.0, 0.0
			for _, srv := range servers {
				if med[srv] > best {
					second, best, winner = best, med[srv], labels[srv]
				} else if med[srv] > second {
					second = med[srv]
				}
			}
			note := ""
			if best > 0 && second > 0 && (best-second)/best < 0.02 {
				note = " (within 2% — tie/noise)"
			}
			cell := func(srv string) string {
				if med[srv] == 0 {
					return "—"
				}
				return fmt.Sprintf("%.0f", med[srv])
			}
			inv := ""
			for _, srv := range servers {
				if invalid[srv] > 0 {
					inv += fmt.Sprintf(" %s invalid=%d", labels[srv], invalid[srv])
				}
			}
			fmt.Printf("%-8s %10s %10s %10s  %s%s | spread Vayu %s fh %s Fiber %s%s\n",
				shape, cell("vayu"), cell("fh"), cell("gofiber"), winner, note,
				spread["vayu"], spread["fh"], spread["gofiber"], inv)
		}
	}
	fmt.Printf("\ninvalid legs total: %d (excluded from medians)\n", invalidTotal)
}
