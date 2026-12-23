// Command vayu-release builds reproducible release binaries for cmd/vayu,
// writes SHA256SUMS and a CycloneDX SBOM, and signs the checksum file with
// ed25519. Standard library only.
//
//	vayu-release -version v1.2.3 -out dist          build + checksum + SBOM (+ sign if key set)
//	vayu-release -genkey                            print a new key pair (hex)
//	vayu-release -verify dist -pub <hex>            verify SHA256SUMS signature and every file hash
//
// The signing key is read from $VAYU_RELEASE_KEY (hex ed25519 private key).
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var targets = []struct{ os, arch string }{
	{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

func main() {
	version := flag.String("version", "dev", "release version")
	out := flag.String("out", "dist", "output directory")
	genkey := flag.Bool("genkey", false, "generate an ed25519 key pair")
	verify := flag.String("verify", "", "verify the release in this directory")
	pub := flag.String("pub", "", "hex ed25519 public key for -verify")
	flag.Parse()
	switch {
	case *genkey:
		p, k, _ := ed25519.GenerateKey(rand.Reader)
		fmt.Printf("public:  %s\nprivate: %s\n", hex.EncodeToString(p), hex.EncodeToString(k))
	case *verify != "":
		if err := verifyDir(*verify, *pub); err != nil {
			fmt.Fprintln(os.Stderr, "VERIFY FAILED:", err)
			os.Exit(1)
		}
		fmt.Println("ok")
	default:
		if err := release(*version, *out); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func release(version, out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	var names []string
	for _, t := range targets {
		name := fmt.Sprintf("vayu_%s_%s_%s", version, t.os, t.arch)
		if t.os == "windows" {
			name += ".exe"
		}
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
			"-ldflags", "-s -w -buildid= -X main.version="+version, "-o", filepath.Join(out, name), "./cmd/vayu")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.os, "GOARCH="+t.arch)
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("build %s/%s: %w", t.os, t.arch, err)
		}
		names = append(names, name)
	}
	sbom := "vayu_" + version + "_sbom.cdx.json"
	if err := writeSBOM(filepath.Join(out, sbom), version); err != nil {
		return err
	}
	names = append(names, sbom)
	sort.Strings(names)
	var sums strings.Builder
	for _, n := range names {
		h, err := hashFile(filepath.Join(out, n))
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%s  %s\n", h, n)
	}
	sumPath := filepath.Join(out, "SHA256SUMS")
	if err := os.WriteFile(sumPath, []byte(sums.String()), 0o644); err != nil {
		return err
	}
	if k := os.Getenv("VAYU_RELEASE_KEY"); k != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(k))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return fmt.Errorf("VAYU_RELEASE_KEY must be a hex ed25519 private key")
		}
		sig := ed25519.Sign(ed25519.PrivateKey(raw), []byte(sums.String()))
		if err := os.WriteFile(sumPath+".sig", []byte(hex.EncodeToString(sig)+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Println("signed SHA256SUMS")
	} else {
		fmt.Println("VAYU_RELEASE_KEY not set: SHA256SUMS left unsigned")
	}
	fmt.Println("wrote", len(names), "artifacts to", out)
	return nil
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeSBOM emits a minimal CycloneDX 1.5 document from `go list -m -json all`.
func writeSBOM(path, version string) error {
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return err
	}
	type mod struct{ Path, Version string }
	var comps []map[string]string
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	root := ""
	for dec.More() {
		var m mod
		if err := dec.Decode(&m); err != nil {
			return err
		}
		if root == "" {
			root = m.Path
			continue
		}
		comps = append(comps, map[string]string{
			"type": "library", "name": m.Path, "version": m.Version,
			"purl": "pkg:golang/" + m.Path + "@" + m.Version,
		})
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]string{"type": "application", "name": root, "version": version},
		},
		"components": comps, // empty for a stdlib-only module, by design
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return os.WriteFile(path, b, 0o644)
}

func verifyDir(dir, pubHex string) error {
	sumPath := filepath.Join(dir, "SHA256SUMS")
	sums, err := os.ReadFile(sumPath)
	if err != nil {
		return err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("-pub must be a hex ed25519 public key")
	}
	sigHex, err := os.ReadFile(sumPath + ".sig")
	if err != nil {
		return fmt.Errorf("missing signature: %w", err)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(sigHex)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), sums, sig) {
		return fmt.Errorf("signature does not match SHA256SUMS")
	}
	sc := bufio.NewScanner(strings.NewReader(string(sums)))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "  ", 2)
		if len(parts) != 2 || strings.ContainsAny(parts[1], `/\`) {
			return fmt.Errorf("bad line %q", sc.Text())
		}
		got, err := hashFile(filepath.Join(dir, parts[1]))
		if err != nil {
			return err
		}
		if got != parts[0] {
			return fmt.Errorf("%s: hash mismatch", parts[1])
		}
	}
	return sc.Err()
}
