package vayu

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseByteRange(t *testing.T) {
	cases := []struct {
		h          string
		size       int64
		start, len int64
		st         rangeState
	}{
		{"bytes=0-9", 100, 0, 10, rangeOK},
		{"bytes=90-", 100, 90, 10, rangeOK},
		{"bytes=-10", 100, 90, 10, rangeOK},
		{"bytes=-500", 100, 0, 100, rangeOK},
		{"bytes=0-9999", 100, 0, 100, rangeOK},
		{"bytes=100-", 100, 0, 0, rangeUnsatisfiable},
		{"bytes=-0", 100, 0, 0, rangeUnsatisfiable},
		{"bytes=0-0", 0, 0, 0, rangeUnsatisfiable},
		{"bytes=99999999999999999999-", 100, 0, 0, rangeUnsatisfiable},
		{"bytes=5-2", 100, 0, 0, rangeIgnore},
		{"bytes=0-1,5-6", 100, 0, 0, rangeIgnore},
		{"bytes=abc", 100, 0, 0, rangeIgnore},
		{"bytes=-", 100, 0, 0, rangeIgnore},
		{"items=0-1", 100, 0, 0, rangeIgnore},
		{"bytes=-5-6", 100, 0, 0, rangeIgnore},
		{"", 100, 0, 0, rangeIgnore},
	}
	for _, tc := range cases {
		s, l, st := parseByteRange(tc.h, tc.size)
		if st != tc.st || (st == rangeOK && (s != tc.start || l != tc.len)) {
			t.Errorf("%q size %d: got (%d,%d,%v) want (%d,%d,%v)", tc.h, tc.size, s, l, st, tc.start, tc.len, tc.st)
		}
	}
}

func fetch(t *testing.T, method, url string, h map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	// Don't let the client transparently add Accept-Encoding or follow redirects.
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestStaticRangeConditionalStreaming(t *testing.T) {
	dir := t.TempDir()
	small := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	big := make([]byte, 3<<20+17) // larger than fileInlineMax: streamed
	_, _ = rand.Read(big)
	os.WriteFile(filepath.Join(dir, "small.txt"), small, 0o644)
	os.WriteFile(filepath.Join(dir, "big.bin"), big, 0o644)
	os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET=1"), 0o644)
	os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(dir, ".well-known"), 0o755)
	os.WriteFile(filepath.Join(dir, ".well-known", "security.txt"), []byte("Contact: x"), 0o644)

	app := New()
	app.Static("/s", dir)
	base := startTestApp(t, app)

	// Full small file with validators.
	resp, body := fetch(t, "GET", base+"/s/small.txt", nil)
	if resp.StatusCode != 200 || !bytes.Equal(body, small) {
		t.Fatalf("small: %d %q", resp.StatusCode, body)
	}
	etag, lm := resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	if etag == "" || lm == "" || resp.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("validators missing: %v", resp.Header)
	}

	// Conditional requests.
	if r, _ := fetch(t, "GET", base+"/s/small.txt", map[string]string{"If-None-Match": etag}); r.StatusCode != 304 {
		t.Errorf("If-None-Match: %d", r.StatusCode)
	}
	if r, _ := fetch(t, "GET", base+"/s/small.txt", map[string]string{"If-None-Match": `"other"`}); r.StatusCode != 200 {
		t.Errorf("non-matching INM: %d", r.StatusCode)
	}
	if r, _ := fetch(t, "GET", base+"/s/small.txt", map[string]string{"If-Modified-Since": lm}); r.StatusCode != 304 {
		t.Errorf("If-Modified-Since: %d", r.StatusCode)
	}
	old := time.Now().Add(-48 * time.Hour).UTC().Format(gmtLayout)
	if r, _ := fetch(t, "GET", base+"/s/small.txt", map[string]string{"If-Modified-Since": old}); r.StatusCode != 200 {
		t.Errorf("stale IMS: %d", r.StatusCode)
	}

	// Ranges on a small file.
	r, b := fetch(t, "GET", base+"/s/small.txt", map[string]string{"Range": "bytes=10-15"})
	if r.StatusCode != 206 || string(b) != "abcdef" || r.Header.Get("Content-Range") != "bytes 10-15/36" {
		t.Errorf("range: %d %q %q", r.StatusCode, b, r.Header.Get("Content-Range"))
	}
	r, b = fetch(t, "GET", base+"/s/small.txt", map[string]string{"Range": "bytes=-4"})
	if r.StatusCode != 206 || string(b) != "wxyz" {
		t.Errorf("suffix range: %d %q", r.StatusCode, b)
	}
	r, _ = fetch(t, "GET", base+"/s/small.txt", map[string]string{"Range": "bytes=500-"})
	if r.StatusCode != 416 || r.Header.Get("Content-Range") != "bytes */36" {
		t.Errorf("unsatisfiable: %d %q", r.StatusCode, r.Header.Get("Content-Range"))
	}
	r, b = fetch(t, "GET", base+"/s/small.txt", map[string]string{"Range": "bytes=0-1,5-6"})
	if r.StatusCode != 200 || !bytes.Equal(b, small) {
		t.Errorf("multi-range should fall back to full: %d", r.StatusCode)
	}
	r, b = fetch(t, "GET", base+"/s/small.txt", map[string]string{"Range": "bytes=0-3", "If-Range": lm})
	if r.StatusCode != 206 || string(b) != "0123" {
		t.Errorf("If-Range match: %d %q", r.StatusCode, b)
	}
	r, b = fetch(t, "GET", base+"/s/small.txt", map[string]string{"Range": "bytes=0-3", "If-Range": old})
	if r.StatusCode != 200 || !bytes.Equal(b, small) {
		t.Errorf("If-Range mismatch must send full: %d", r.StatusCode)
	}

	// HEAD reports the true length without a body.
	r, b = fetch(t, "HEAD", base+"/s/big.bin", nil)
	if r.StatusCode != 200 || len(b) != 0 || r.Header.Get("Content-Length") != strconv.Itoa(len(big)) {
		t.Errorf("HEAD big: %d len=%d CL=%q", r.StatusCode, len(b), r.Header.Get("Content-Length"))
	}

	// Large file streams intact, whole and by range.
	r, b = fetch(t, "GET", base+"/s/big.bin", nil)
	if r.StatusCode != 200 || !bytes.Equal(b, big) {
		t.Fatalf("big full: %d len=%d", r.StatusCode, len(b))
	}
	r, b = fetch(t, "GET", base+"/s/big.bin", map[string]string{"Range": "bytes=1048570-2097160"})
	if r.StatusCode != 206 || !bytes.Equal(b, big[1048570:2097161]) {
		t.Errorf("big range: %d len=%d", r.StatusCode, len(b))
	}
	r, b = fetch(t, "GET", base+"/s/big.bin", map[string]string{"Range": "bytes=-100"})
	if r.StatusCode != 206 || !bytes.Equal(b, big[len(big)-100:]) {
		t.Errorf("big suffix: %d len=%d", r.StatusCode, len(b))
	}

	// Hardening: traversal and dotfiles.
	for _, p := range []string{"/s/../etc/passwd", "/s/%2e%2e/%2e%2e/etc/passwd", "/s/.env", "/s/.git/config", "/s/%2eenv"} {
		if r, b := fetch(t, "GET", base+p, nil); r.StatusCode == 200 && strings.Contains(string(b), "SECRET") {
			t.Errorf("%s leaked dotfile", p)
		} else if r.StatusCode == 200 {
			t.Errorf("%s served with 200", p)
		}
	}
	if r, b := fetch(t, "GET", base+"/s/.well-known/security.txt", nil); r.StatusCode != 200 || string(b) != "Contact: x" {
		t.Errorf(".well-known should be served: %d", r.StatusCode)
	}
}

func TestStaticStreamingOverHTTP2(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, 2<<20+5)
	_, _ = rand.Read(big)
	os.WriteFile(filepath.Join(dir, "big.bin"), big, 0o644)
	app := New()
	app.Static("/s", dir)
	base := startTestApp(t, app)
	tr := &http.Transport{DisableCompression: true, Protocols: new(http.Protocols)}
	tr.Protocols.SetUnencryptedHTTP2(true)
	cl := &http.Client{Transport: tr}
	for _, rng := range []string{"", "bytes=1000000-1999999"} {
		req, _ := http.NewRequest("GET", base+"/s/big.bin", nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("range %q: %v", rng, err)
		}
		want, code := big, 200
		if rng != "" {
			want, code = big[1000000:2000000], 206
		}
		if resp.ProtoMajor != 2 || resp.StatusCode != code || !bytes.Equal(b, want) {
			t.Errorf("range %q: proto=%d status=%d len=%d want len=%d", rng, resp.ProtoMajor, resp.StatusCode, len(b), len(want))
		}
	}
}
