package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestHelpAndVersionExitZero(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"--version"}, {"-version"}, {"version"}} {
		code, out, _ := runCLI(t, args...)
		if code != 0 {
			t.Errorf("vayu %v: exit %d, want 0 (out=%q)", args, code, out)
		}
		if out == "" {
			t.Errorf("vayu %v: no stdout", args)
		}
	}
	_, out, _ := runCLI(t, "--help")
	for _, want := range []string{"new", "routes", "doctor", "gen-dispatch", "gen-template", "version"} {
		if !strings.Contains(out, want) {
			t.Errorf("help does not mention %q:\n%s", want, out)
		}
	}
}

func TestNewHelpCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	code, out, _ := runCLI(t, "new", "--help")
	if code != 0 {
		t.Fatalf("vayu new --help: exit %d", code)
	}
	if !strings.Contains(out, "usage: vayu new") {
		t.Errorf("unexpected help output: %q", out)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("vayu new --help created %v, want nothing", entries)
	}
	// doctor --help must not run doctor.
	code, out, _ = runCLI(t, "doctor", "--help")
	if code != 0 || strings.Contains(out, "methods registered") {
		t.Errorf("vayu doctor --help: exit %d out %q", code, out)
	}
}

func TestNewRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("existing", 0o755); err != nil {
		t.Fatal(err)
	}
	precious := "MY PRECIOUS CODE\n"
	if err := os.WriteFile(filepath.Join("existing", "main.go"), []byte(precious), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(t, "new", "existing")
	if code == 0 {
		t.Fatalf("vayu new existing: exit 0, want refusal (stderr=%q)", errOut)
	}
	got, err := os.ReadFile(filepath.Join("existing", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != precious {
		t.Errorf("existing main.go was overwritten: %q", got)
	}
	// A regular file in the way is refused even with -force.
	if err := os.WriteFile("afile", []byte(precious), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "new", "afile", "-force"); code == 0 {
		t.Error("vayu new afile -force: exit 0, want refusal")
	}
	// Explicit -force does overwrite a directory's scaffold files.
	if code, _, errOut := runCLI(t, "new", "existing", "-force"); code != 0 {
		t.Errorf("vayu new existing -force: exit %d stderr %q", code, errOut)
	}
}

func TestNewRejectsBadNames(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, name := range []string{"../evil", "a/b", "--bogus", ".hidden", "9lives", "a b", ".."} {
		if code, _, _ := runCLI(t, "new", name); code == 0 {
			t.Errorf("vayu new %q: exit 0, want rejection", name)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("bad names created entries: %v", entries)
	}
}

func TestScaffoldGoModValidity(t *testing.T) {
	// Inside a (fake) Vayu checkout: replace directive to it, valid version.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"),
		[]byte("module github.com/oarkflow/vayu\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	if code, _, errOut := runCLI(t, "new", "myapp"); code != 0 {
		t.Fatalf("vayu new myapp in checkout: exit %d stderr %q", code, errOut)
	}
	gomod, err := os.ReadFile(filepath.Join(root, "myapp", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gomod), "replace github.com/oarkflow/vayu => ..") {
		t.Errorf("scaffold go.mod missing replace to checkout:\n%s", gomod)
	}
	assertNoInvalidRequire(t, string(gomod))

	// Outside any checkout: placeholder require + instructions, still valid.
	elsewhere := t.TempDir()
	t.Chdir(elsewhere)
	code, out, _ := runCLI(t, "new", "solo")
	if code != 0 {
		t.Fatalf("vayu new solo: exit %d", code)
	}
	if !strings.Contains(out, "replace") {
		t.Errorf("solo scaffold output lacks replace instruction: %q", out)
	}
	gomod, err = os.ReadFile(filepath.Join(elsewhere, "solo", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoInvalidRequire(t, string(gomod))
	readme, err := os.ReadFile(filepath.Join(elsewhere, "solo", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "go mod edit -replace") {
		t.Errorf("solo scaffold README lacks replace instruction:\n%s", readme)
	}
	// Explicit -vayu flag.
	if code, _, errOut := runCLI(t, "new", "pointed", "-vayu", root); code != 0 {
		t.Fatalf("vayu new pointed -vayu %s: exit %d stderr %q", root, code, errOut)
	}
	gomod, _ = os.ReadFile(filepath.Join(elsewhere, "pointed", "go.mod"))
	if !strings.Contains(string(gomod), "replace github.com/oarkflow/vayu =>") {
		t.Errorf("-vayu scaffold go.mod missing replace:\n%s", gomod)
	}
	// -vayu pointing at a non-checkout is an error, creating nothing.
	if code, _, _ := runCLI(t, "new", "nope", "-vayu", elsewhere); code == 0 {
		t.Error("vayu new -vayu <non-checkout>: exit 0, want error")
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "nope")); !os.IsNotExist(err) {
		t.Error("failed -vayu scaffold left a directory behind")
	}
}

func assertNoInvalidRequire(t *testing.T, gomod string) {
	t.Helper()
	for _, line := range strings.Split(gomod, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "require github.com/oarkflow/vayu v") {
			ver := strings.Fields(line)[2]
			// Module path has no /vN suffix, so only v0/v1 versions are valid.
			if !strings.HasPrefix(ver, "v0.") && !strings.HasPrefix(ver, "v1.") {
				t.Errorf("invalid require version %q for module without /vN suffix:\n%s", ver, gomod)
			}
		}
	}
	if strings.Contains(gomod, "v7.") && strings.Contains(gomod, "require") {
		// The explanatory comment may mention v7.x; a require line may not.
		for _, line := range strings.Split(gomod, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "require") && strings.Contains(line, "v7.") {
				t.Errorf("go.mod requires an invalid v7.x version: %q", line)
			}
		}
	}
}

func TestGenDispatchCompiles(t *testing.T) {
	out, err := generateDispatch([]routeSpec{
		{Method: "GET", Path: "/hello", Handler: "helloHandler"},
		{Method: "QUERY", Path: "/search", Handler: "searchHandler"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"func dispatchStatic(c vayu.Ctx)", "c.Method()", "c.Path()"} {
		if !strings.Contains(out, want) {
			t.Errorf("generated dispatch missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "*vayu.Ctx") || strings.Contains(out, "c.method") || strings.Contains(out, "c.path") {
		t.Errorf("generated dispatch uses the old uncompilable shape:\n%s", out)
	}
	if _, err := generateDispatch([]routeSpec{{Method: "GET", Path: "/x", Handler: "evil(); os.Exit(1)//"}}); err == nil {
		t.Error("gen-dispatch accepted a non-identifier handler")
	}

	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..")
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":          "module dispatchtest\n\ngo 1.24\n\nrequire github.com/oarkflow/vayu v0.0.0\n\nreplace github.com/oarkflow/vayu => " + repoRoot + "\n",
		"dispatch_gen.go": out,
		"main.go": `package main

import "github.com/oarkflow/vayu"

func helloHandler(c vayu.Ctx) error  { return c.SendString("hi") }
func searchHandler(c vayu.Ctx) error { return c.SendString("found") }
func main()                           { _, _ = dispatchStatic(nil) }
`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(goBin, "build", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=-mod=mod")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated dispatch does not compile: %v\n%s", err, b)
	}
}
