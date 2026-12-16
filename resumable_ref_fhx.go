package vayu

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// ---- Resumable uploads (tus-style offset protocol) ----
type ResumableUploads struct {
	Dir string
	mu  sync.Mutex
}

func (a *App) MountResumableUploads(path, dir string) *App {
	_ = os.MkdirAll(dir, 0o755)
	up := &ResumableUploads{Dir: dir}
	a.Post(path, func(c Ctx) error {
		id := RandomToken()
		_ = os.WriteFile(filepath.Join(dir, id+".part"), nil, 0o644)
		c.Set("Location", path+"/"+id)
		c.Set("Upload-Offset", "0")
		c.Status(201)
		return c.SendString(id)
	})
	a.Head(path+"/:id", func(c Ctx) error {
		fi, err := os.Stat(filepath.Join(dir, c.Params("id")+".part"))
		if err != nil {
			return Err(404, "upload not found")
		}
		c.Set("Upload-Offset", strconv.FormatInt(fi.Size(), 10))
		return nil
	})
	a.Patch(path+"/:id", func(c Ctx) error {
		up.mu.Lock()
		defer up.mu.Unlock()
		p := filepath.Join(dir, c.Params("id")+".part")
		fi, err := os.Stat(p)
		if err != nil {
			return Err(404, "upload not found")
		}
		offset, _ := strconv.ParseInt(c.Get("Upload-Offset"), 10, 64)
		if offset != fi.Size() {
			return Err(409, "offset mismatch")
		}
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, _ = f.Write(c.Body())
		_ = f.Close()
		c.Set("Upload-Offset", strconv.FormatInt(fi.Size()+int64(len(c.Body())), 10))
		c.Status(204)
		return nil
	})
	return a
}

// ---- Runtime Execution Fabric: typed-fact DAG ----
type FactKey[T any] struct{ Name string }
type Facts struct {
	mu sync.Mutex
	m  map[string]any
}

func NewFacts() *Facts { return &Facts{m: map[string]any{}} }
func SetFact[T any](f *Facts, k FactKey[T], v T) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[k.Name] = v
}
func GetFact[T any](f *Facts, k FactKey[T]) (T, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[k.Name].(T)
	return v, ok
}

type REFNode struct {
	Name string
	Deps []string
	Run  func(f *Facts) error
}
type REF struct{ nodes []REFNode }

func NewREF() *REF { return &REF{} }
func (r *REF) Add(n REFNode) *REF {
	r.nodes = append(r.nodes, n)
	return r
}
func (r *REF) Execute(f *Facts) error {
	done := map[string]bool{}
	for len(done) < len(r.nodes) {
		progress := false
		for _, n := range r.nodes {
			if done[n.Name] {
				continue
			}
			ready := true
			for _, d := range n.Deps {
				if !done[d] {
					ready = false
				}
			}
			if !ready {
				continue
			}
			if err := n.Run(f); err != nil {
				return err
			}
			done[n.Name] = true
			progress = true
		}
		if !progress {
			return Err(500, "ref: dependency cycle")
		}
	}
	return nil
}

// ---- FHX replayable exchange frames ----
type FHXFrame struct {
	ID      string
	Method  string
	Path    string
	Headers map[string]string
	Body    []byte
	Status  int
}

func (f FHXFrame) Encode() []byte {
	var b strings.Builder
	b.WriteString("FHX/1 " + f.Method + " " + f.Path + "\n")
	for k, v := range f.Headers {
		b.WriteString(k + ": " + v + "\n")
	}
	b.WriteString("\n")
	return append([]byte(b.String()), f.Body...)
}
