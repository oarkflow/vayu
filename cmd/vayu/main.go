// Command vayu is the Vayu CLI: project scaffolding, version, route
// dispatch code generation, and environment diagnostics (io_uring probe).
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/oarkflow/vayu/json"

	"github.com/oarkflow/vayu"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `usage: vayu <command> [arguments]

commands:
  new [name] [-force] [-vayu <path>]
                        scaffold a new app in ./<name> (default: myapp).
                        Refuses to overwrite an existing directory or files
                        unless -force is given. -vayu points at a local Vayu
                        checkout to reference via a replace directive; when
                        run inside a Vayu checkout it is detected automatically.
  version               print the Vayu version
  routes                explain how to inspect the live route table
  doctor                probe io_uring and report registered methods
  gen-dispatch <routes.json>
                        emit a static dispatch table as Go source on stdout
  gen-template <FuncName> <file.tmpl>
                        compile a template to Go source on stdout
  help                  show this help

flags:
  -h, --help            show this help (also: vayu <command> --help)
  -v, --version         print the Vayu version
`

func isHelp(s string) bool { return s == "-h" || s == "--help" || s == "-help" || s == "help" }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "-help", "help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "-v", "--version", "-version":
		fmt.Fprintln(stdout, "vayu v"+vayu.Version+" (zero-dependency Go server)")
		return 0
	case "new":
		return runNew(args[1:], stdout, stderr)
	case "routes":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Fprintln(stdout, "usage: vayu routes\n\nRoutes are listed at runtime via app.Routes() and the startup banner;\nmount admin (app.MountAdmin) for the live route table.")
			return 0
		}
		fmt.Fprintln(stdout, "routes are listed at runtime via app.Routes() and the banner;")
		fmt.Fprintln(stdout, "mount admin (app.MountAdmin) for the live route table.")
		return 0
	case "doctor":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Fprintln(stdout, "usage: vayu doctor\n\nProbes io_uring availability and reports the number of registered\nHTTP methods. Takes no arguments and changes nothing.")
			return 0
		}
		if len(args) > 1 {
			fmt.Fprintf(stderr, "vayu doctor: unexpected argument %q\n", args[1])
			return 2
		}
		fmt.Fprint(stdout, "io_uring: ")
		if err := vayu.IOUringProbe(); err != nil {
			fmt.Fprintln(stdout, "unavailable:", err)
		} else {
			fmt.Fprintln(stdout, "available (ring setup + NOP completion OK)")
		}
		fmt.Fprintln(stdout, "methods registered:", len(vayu.New().Methods()))
		return 0
	case "gen-template":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Fprintln(stdout, "usage: vayu gen-template FuncName file.tmpl > render_gen.go")
			return 0
		}
		if len(args) < 3 {
			fmt.Fprintln(stderr, "usage: vayu gen-template FuncName file.tmpl > render_gen.go")
			return 2
		}
		data, err := os.ReadFile(args[2])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		out, err := vayu.CompileTemplateToGo(args[1], string(data))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprint(stdout, out)
		return 0
	case "gen-dispatch":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Fprintln(stdout, "usage: vayu gen-dispatch routes.json > dispatch_gen.go")
			return 0
		}
		if len(args) < 2 {
			fmt.Fprintln(stderr, "usage: vayu gen-dispatch routes.json > dispatch_gen.go")
			return 2
		}
		out, err := genDispatch(args[1])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprint(stdout, out)
		return 0
	default:
		fmt.Fprintf(stderr, "vayu: unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

// --- vayu new ---------------------------------------------------------------

// A scaffold name becomes both a directory name and a Go module name, so it
// must be a single safe path element: no flags, no separators, no traversal.
var scaffoldNameRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`)

func validScaffoldName(name string) bool {
	return scaffoldNameRE.MatchString(name)
}

func runNew(args []string, stdout, stderr io.Writer) int {
	name := ""
	force := false
	vayuPath := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelp(a):
			fmt.Fprintln(stdout, "usage: vayu new [name] [-force] [-vayu <path>]\n\nScaffolds a new app in ./<name> (default: myapp). Refuses to overwrite\nan existing directory or files unless -force is given. -vayu points at\na local Vayu checkout for the replace directive in the generated go.mod;\ninside a Vayu checkout it is detected automatically.")
			return 0
		case a == "-force" || a == "--force":
			force = true
		case a == "-vayu" || a == "--vayu" || a == "-vayu-path" || a == "--vayu-path":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "vayu new: %s needs a path argument\n", a)
				return 2
			}
			i++
			vayuPath = args[i]
		case strings.HasPrefix(a, "-vayu=") || strings.HasPrefix(a, "--vayu="):
			vayuPath = a[strings.Index(a, "=")+1:]
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "vayu new: unknown flag %q (try: vayu new --help)\n", a)
			return 2
		default:
			if name != "" {
				fmt.Fprintf(stderr, "vayu new: unexpected extra argument %q\n", a)
				return 2
			}
			name = a
		}
	}
	if name == "" {
		name = "myapp"
	}
	if !validScaffoldName(name) {
		fmt.Fprintf(stderr, "vayu new: invalid app name %q: use letters, digits, '-' and '_', starting with a letter (no path separators or flags)\n", name)
		return 2
	}
	if err := scaffold(name, force, vayuPath, stdout); err != nil {
		fmt.Fprintln(stderr, "vayu new:", err)
		return 1
	}
	return 0
}

// findVayuRoot walks up from dir looking for a go.mod whose module is
// github.com/oarkflow/vayu, and returns that directory ("" if none).
func findVayuRoot(dir string) string {
	for {
		if isVayuModuleRoot(dir) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func isVayuModuleRoot(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") || strings.HasPrefix(line, "module\t") {
			return strings.TrimSpace(line[len("module"):]) == "github.com/oarkflow/vayu"
		}
	}
	return false
}

func scaffold(name string, force bool, vayuPath string, stdout io.Writer) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	target := filepath.Join(cwd, name)

	// Refuse to overwrite anything that already exists (an empty directory
	// holds nothing to lose, so it is allowed). -force opts in explicitly,
	// but a regular file in the way is still an error.
	if info, err := os.Stat(target); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s already exists and is not a directory; refusing to overwrite it", name)
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			return err
		}
		if len(entries) > 0 && !force {
			return fmt.Errorf("%s/ already exists and is not empty; refusing to overwrite existing files (pass -force to overwrite main.go, go.mod and README.md)", name)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// Resolve where the generated go.mod should point for Vayu itself.
	// The module path has no /v7 suffix, so a v7.x require version would be
	// invalid Go module syntax; the scaffold therefore always uses a
	// replace directive to a local checkout (detected or explicit), or a
	// valid v0.0.0 placeholder plus instructions when no checkout is known.
	root := ""
	if vayuPath != "" {
		abs, err := filepath.Abs(vayuPath)
		if err != nil {
			return err
		}
		if !isVayuModuleRoot(abs) {
			return fmt.Errorf("-vayu %s is not a Vayu checkout (no go.mod with module github.com/oarkflow/vayu there)", vayuPath)
		}
		root = abs
	} else {
		root = findVayuRoot(cwd)
	}
	replace := ""
	if root != "" {
		if rel, err := filepath.Rel(target, root); err == nil {
			replace = filepath.ToSlash(rel)
		} else {
			replace = filepath.ToSlash(root)
		}
	}

	files := []struct{ name, body string }{
		{"main.go", scaffoldMain(name)},
		{"go.mod", scaffoldGoMod(name, replace)},
		{"README.md", scaffoldREADME(name, replace)},
	}

	createdDir := false
	if _, err := os.Stat(target); os.IsNotExist(err) {
		if err := os.Mkdir(target, 0o755); err != nil {
			return err
		}
		createdDir = true
	}
	var written []string
	rollback := func(err error) error {
		for _, f := range written {
			_ = os.Remove(f)
		}
		if createdDir {
			_ = os.Remove(target)
		}
		return err
	}
	for _, f := range files {
		path := filepath.Join(target, f.name)
		flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
		if force {
			flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		}
		fh, err := os.OpenFile(path, flags, 0o644)
		if err != nil {
			return rollback(fmt.Errorf("writing %s: %w", filepath.Join(name, f.name), err))
		}
		if _, err := fh.WriteString(f.body); err != nil {
			_ = fh.Close()
			return rollback(fmt.Errorf("writing %s: %w", filepath.Join(name, f.name), err))
		}
		if err := fh.Close(); err != nil {
			return rollback(fmt.Errorf("writing %s: %w", filepath.Join(name, f.name), err))
		}
		written = append(written, path)
	}

	fmt.Fprintf(stdout, "created %s/ (main.go, go.mod, README.md)\n", name)
	if replace != "" {
		fmt.Fprintf(stdout, "go.mod points at your local Vayu checkout via replace => %s\n", replace)
		fmt.Fprintf(stdout, "next: cd %s && go mod tidy && go run .\n", name)
	} else {
		fmt.Fprintln(stdout, "no local Vayu checkout detected, so go.mod has a placeholder require.")
		fmt.Fprintf(stdout, "before building, point it at a checkout (see %s/README.md), e.g.:\n", name)
		fmt.Fprintf(stdout, "  cd %s && go mod edit -replace github.com/oarkflow/vayu=/path/to/vayu && go mod tidy && go run .\n", name)
	}
	return nil
}

func scaffoldMain(name string) string {
	return fmt.Sprintf(`package main

import (
	"log"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New(vayu.Config{AppName: %q})
	app.Get("/", func(c vayu.Ctx) error {
		return c.JSONBuilder().Str("hello", "world").Send()
	})
	app.Health("/healthz")
	log.Fatal(app.Listen(":8080"))
}
`, name)
}

func scaffoldGoMod(name, replace string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "module %s\n\ngo 1.24\n\n", name)
	if replace != "" {
		// v0.0.0 is a valid placeholder version; the replace directive is
		// what actually resolves the module, to the local checkout.
		b.WriteString("require github.com/oarkflow/vayu v0.0.0\n\n")
		fmt.Fprintf(&b, "replace github.com/oarkflow/vayu => %s\n", replace)
	} else {
		b.WriteString("// TODO: point this at a local Vayu checkout before building:\n")
		b.WriteString("//   go mod edit -replace github.com/oarkflow/vayu=/path/to/vayu\n")
		b.WriteString("// There is no published v7.x module version to require: the module\n")
		b.WriteString("// path has no /v7 suffix, so Go would reject a v7.x version.\n")
		b.WriteString("require github.com/oarkflow/vayu v0.0.0\n")
	}
	return b.String()
}

func scaffoldREADME(name, replace string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\nA [Vayu](https://github.com/oarkflow/vayu) app scaffolded by `vayu new`.\n\n", name)
	if replace != "" {
		fmt.Fprintf(&b, "The generated `go.mod` resolves Vayu from your local checkout via a\n`replace` directive (`=> %s`). If you move this app or the checkout,\nupdate that path (or remove the replace once a published module version\nyou can require exists).\n\n", replace)
	} else {
		b.WriteString("**Before building**, point `go.mod` at a local Vayu checkout. There is\nno published v7.x module version to `require`: the module path\n`github.com/oarkflow/vayu` has no `/v7` suffix, so Go rejects v7.x\nversions for it. Use a replace directive instead:\n\n```bash\ngo mod edit -replace github.com/oarkflow/vayu=/path/to/vayu\n```\n\n(Tip: running `vayu new` inside a Vayu checkout, or passing\n`vayu new " + name + " -vayu /path/to/vayu`, writes this for you.)\n\n")
	}
	b.WriteString("## Run\n\n```bash\ngo mod tidy\ngo run .\n# then: curl http://127.0.0.1:8080/  and  curl http://127.0.0.1:8080/healthz\n```\n\nRequires Go 1.24+.\n")
	return b.String()
}

// --- gen-dispatch -----------------------------------------------------------

type routeSpec struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	Handler string `json:"handler"`
}

// Handler names are emitted verbatim into generated Go, so they must be a
// plain identifier or pkg.Name — anything else would not compile (or worse,
// inject arbitrary code into the generated file).
var handlerRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$`)

// genDispatch emits a perfect-hash-style static dispatch table as Go
// source: a switch on (method,path) with direct handler calls — the
// compile-time specialization step from ARCHITECTURE.md. Handlers take
// vayu.Ctx (an interface) and the switch keys on c.Method()/c.Path().
func genDispatch(file string) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	var routes []routeSpec
	if err := json.Unmarshal(data, &routes); err != nil {
		return "", err
	}
	return generateDispatch(routes)
}

func generateDispatch(routes []routeSpec) (string, error) {
	for _, r := range routes {
		if r.Method == "" || !strings.HasPrefix(r.Path, "/") {
			return "", fmt.Errorf("gen-dispatch: route %+v needs a method and a path starting with /", r)
		}
		if !handlerRE.MatchString(r.Handler) {
			return "", fmt.Errorf("gen-dispatch: handler %q is not a valid Go identifier or pkg.Name", r.Handler)
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].Method+routes[i].Path < routes[j].Method+routes[j].Path
	})
	var b strings.Builder
	b.WriteString("// Code generated by vayu gen-dispatch. DO NOT EDIT.\n\npackage main\n\n")
	b.WriteString("import \"github.com/oarkflow/vayu\"\n\n")
	b.WriteString("// dispatchStatic routes static paths with zero tree walking.\n")
	b.WriteString("// Handlers have the usual vayu.Handler shape: func(c vayu.Ctx) error.\n")
	b.WriteString("func dispatchStatic(c vayu.Ctx) (bool, error) {\n")
	b.WriteString("\tswitch c.Method() + \" \" + c.Path() {\n")
	for _, r := range routes {
		fmt.Fprintf(&b, "\tcase %q:\n\t\treturn true, %s(c)\n",
			strings.ToUpper(r.Method)+" "+r.Path, r.Handler)
	}
	b.WriteString("\t}\n\treturn false, nil\n}\n")
	return b.String(), nil
}
