package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBareReleaseCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code == 0 {
		t.Errorf("bare vayu-release: exit 0, want non-zero (stdout=%q)", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "dist")); !os.IsNotExist(err) {
		t.Error("bare vayu-release created dist/")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("bare vayu-release created %v, want nothing", entries)
	}
}

func TestReleaseHelpExitZero(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 {
			t.Errorf("vayu-release %v: exit %d, want 0", args, code)
		}
		if out.Len() == 0 {
			t.Errorf("vayu-release %v: no help on stdout", args)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "dist")); !os.IsNotExist(err) {
		t.Error("vayu-release --help created dist/")
	}
}

func TestBuildWithoutSigningKeyRefuses(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("VAYU_RELEASE_KEY", "")
	var out, errb bytes.Buffer
	if code := run([]string{"-build", "-version", "v0.0.0", "-out", "dist"}, &out, &errb); code == 0 {
		t.Errorf("unsigned -build: exit 0, want non-zero (stderr=%q)", errb.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "dist")); !os.IsNotExist(err) {
		t.Error("unsigned -build created dist/ before refusing")
	}
	// A malformed key also refuses before building anything.
	t.Setenv("VAYU_RELEASE_KEY", "not-hex")
	out.Reset()
	errb.Reset()
	if code := run([]string{"-build", "-out", "dist"}, &out, &errb); code == 0 {
		t.Error("malformed signing key: exit 0, want non-zero")
	}
	if _, err := os.Stat(filepath.Join(dir, "dist")); !os.IsNotExist(err) {
		t.Error("malformed-key -build created dist/")
	}
}
