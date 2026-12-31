// Command vayu-manifest is the CI gate for the Kavach route authority
// manifest: it fails when a new manifest widens authority over the
// baseline (new route, broader action/resource, dropped tenant
// binding, higher limits, longer TTL, PoP dropped).
//
// Usage:
//
//	vayu-manifest diff <old.json> <new.json>   exit 1 on widening
//	vayu-manifest bcl  <manifest.json>         print BCL rendering
//
// Manifest JSON is vayu.ManifestJSON() / CapConfig.ManifestJSON()
// output. Exit codes: 0 ok, 1 widening, 2 usage/IO/parse error.
package main

import (
	"fmt"
	"os"

	"github.com/oarkflow/vayu"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) < 1 {
		usage()
		return 2
	}
	switch args[0] {
	case "diff":
		if len(args) != 3 {
			usage()
			return 2
		}
		oldEntries, err := load(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "vayu-manifest:", err)
			return 2
		}
		newEntries, err := load(args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "vayu-manifest:", err)
			return 2
		}
		widenings, err := vayu.DiffManifest(oldEntries, newEntries)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vayu-manifest:", err)
			return 2
		}
		if len(widenings) == 0 {
			fmt.Println("manifest: no widening")
			return 0
		}
		fmt.Fprintf(os.Stderr, "manifest widening (%d):\n", len(widenings))
		for _, w := range widenings {
			fmt.Fprintln(os.Stderr, " ", w.String())
		}
		fmt.Fprintln(os.Stderr, "update the baseline manifest in the same change if this widening is approved")
		return 1
	case "bcl":
		if len(args) != 2 {
			usage()
			return 2
		}
		entries, err := load(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "vayu-manifest:", err)
			return 2
		}
		fmt.Print(vayu.ManifestBCL(entries))
		return 0
	default:
		usage()
		return 2
	}
}

func load(path string) ([]vayu.ManifestEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	entries, err := vayu.ParseManifestJSON(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return entries, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: vayu-manifest diff <old.json> <new.json> | vayu-manifest bcl <manifest.json>")
}
