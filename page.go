package vayu

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oarkflow/vayu/json"
)

// TemplateEngine is the interchangeable template renderer interface (e.g.
// github.com/oarkflow/template's SPLEngine wrapping github.com/oarkflow/spl).
type TemplateEngine interface {
	Render(w io.Writer, name string, data any, layout ...string) error
}

// pageEngine renders html/templates (auto-escaping on).
type pageEngine struct {
	tpl    *template.Template
	layout string
	custom TemplateEngine
}

// resolve maps "home" -> "home.html" when needed.
func (e *pageEngine) resolve(name string) string {
	if e.tpl.Lookup(name) != nil {
		return name
	}
	if e.tpl.Lookup(name+".html") != nil {
		return name + ".html"
	}
	return name
}

// Layout sets the default layout template. Rendered pages are
// injected into the layout as {{.Embed}}; page data fields are
// available alongside it (Map data is merged, other data is .Data).
//
//	app.Templates("views/*.html")
//	app.Layout("layout")   // views/layout.html with {{.Embed}}
//	c.Render("home", vayu.Map{"Title": "Home"})
func (a *App) Layout(name string) *App {
	a.templates.layout = name
	return a
}

// Views loads templates from dir/*.html and sets the layout in one call.
func (a *App) Views(dir, layout string) error {
	if err := a.Templates(dir + "/*.html"); err != nil {
		return err
	}
	a.Layout(layout)
	return nil
}

// RenderWithoutLayout renders a template bypassing the layout.
func (c *ctx) RenderWithoutLayout(name string, data any) error {
	return c.render(name, data, false)
}

func newPageEngine() *pageEngine { return &pageEngine{} }

// Templates loads templates from a glob pattern, e.g. "views/*.html".
// Layouts/components are just named templates ({{define "layout"}}...).
func (a *App) Templates(pattern string) error {
	t, err := template.ParseGlob(pattern)
	if err != nil {
		return err
	}
	a.templates.tpl = t
	return nil
}

// TemplatesFS loads templates from an fs.FS (embed.FS friendly).
func (a *App) TemplatesFS(fsys fs.FS, pattern string) error {
	t, err := template.ParseFS(fsys, pattern)
	if err != nil {
		return err
	}
	a.templates.tpl = t
	return nil
}

// SetTemplateEngine configures an interchangeable TemplateEngine (such as
// github.com/oarkflow/template.SPLEngine).
func (a *App) SetTemplateEngine(engine TemplateEngine) *App {
	a.templates.custom = engine
	return a
}

// TemplateEngine returns the configured custom TemplateEngine, if any.
func (a *App) TemplateEngine() TemplateEngine {
	return a.templates.custom
}

// Render renders a named template as the HTML response, wrapped in
// the app layout when one is set (app.Layout).
func (c *ctx) Render(name string, data any) error {
	return c.render(name, data, true)
}

func (c *ctx) render(name string, data any, useLayout bool) error {
	if c.app.templates.custom != nil {
		if m, ok := data.(Map); ok {
			data = map[string]any(m)
		}
		var buf bytes.Buffer
		var err error
		if useLayout && c.app.templates.layout != "" && c.app.templates.layout != name {
			err = c.app.templates.custom.Render(&buf, name, data, c.app.templates.layout)
		} else {
			err = c.app.templates.custom.Render(&buf, name, data)
		}
		if err != nil {
			return Err(500, "template render: "+err.Error())
		}
		c.contentType = "text/html; charset=utf-8"
		c.respBody = buf.Bytes()
		c.bodyStr = ""
		return nil
	}
	if c.app.templates.tpl == nil {
		return Err(500, "no templates loaded (call app.Templates first)")
	}
	var buf bytes.Buffer
	if err := c.app.templates.tpl.ExecuteTemplate(&buf, c.app.templates.resolve(name), data); err != nil {
		return Err(500, "template render: "+err.Error())
	}
	layout := c.app.templates.layout
	if useLayout && layout != "" && layout != name {
		layoutData := Map{"Embed": template.HTML(buf.String()), "Data": data}
		if m, ok := data.(Map); ok {
			for k, v := range m {
				layoutData[k] = v
			}
		}
		var out bytes.Buffer
		if err := c.app.templates.tpl.ExecuteTemplate(&out, c.app.templates.resolve(layout), layoutData); err != nil {
			return Err(500, "layout render: "+err.Error())
		}
		buf = out
	}
	c.contentType = "text/html; charset=utf-8"
	c.respBody = buf.Bytes()
	c.bodyStr = ""
	return nil
}

// Page registers a server-rendered page route.
func (a *App) Page(path, templateName string, data func(c Ctx) (any, error)) *Route {
	return a.Get(path, func(c Ctx) error {
		d, err := data(c)
		if err != nil {
			return err
		}
		return c.Render(templateName, d)
	})
}

// Static serves files from dir under prefix, with ETag + cache headers.
// Path traversal is rejected.
func (a *App) Static(prefix, dir string) {
	prefix = "/" + strings.Trim(prefix, "/")
	handler := func(c Ctx) error {
		cc := c.(*ctx)
		rel := c.Params("wildcard")
		if rel == "" {
			rel = strings.TrimPrefix(cc.path, prefix)
		}
		rel = strings.TrimPrefix(filepath.Clean("/"+rel), "/")
		local := filepath.FromSlash(rel)
		if !filepath.IsLocal(local) || local == "." {
			return Err(403, "forbidden")
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return Err(404, "not found")
		}
		defer root.Close()
		f, err := root.Open(local)
		if err != nil {
			return Err(404, "not found")
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			return Err(404, "not found")
		}
		data, err := io.ReadAll(f)
		if err != nil {
			return Err(500, "read file")
		}
		sum := sha256.Sum256(data)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		c.Set("ETag", etag)
		c.Set("Cache-Control", "public, max-age=3600")
		if c.Get("If-None-Match") == etag {
			c.Status(304)
			return nil
		}
		ct := mime.TypeByExtension(filepath.Ext(local))
		if ct == "" {
			ct = "application/octet-stream"
		}
		c.Set("Content-Type", ct)
		cc.respBody = data
		return nil
	}
	a.Get(prefix+"/*wildcard", handler)
}

// SendFile sends a file as the response. On HTTP/1.1 it streams via
// io.Copy (sendfile on Linux) instead of buffering the whole file.
func (c *ctx) SendFile(path string) error {
	return c.sendFile(path, "inline", filepath.Base(path))
}

// Download sends a file as an attachment.
func (c *ctx) Download(path, filename string) error {
	return c.sendFile(path, "attachment", filename)
}

func (c *ctx) sendFile(path, disposition, filename string) error {
	f, err := os.Open(path)
	if err != nil {
		return Err(404, "file not found")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return Err(404, "file not found")
	}
	ct := mime.TypeByExtension(filepath.Ext(path))
	if ct == "" {
		ct = "application/octet-stream"
	}
	c.Set("Content-Type", ct)
	c.Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disposition, filename))
	if c.conn != nil {
		var b strings.Builder
		fmt.Fprintf(&b, "HTTP/1.1 %d OK\r\n", c.status)
		for k, vs := range c.respHeader {
			for _, v := range vs {
				fmt.Fprintf(&b, "%s: %s\r\n", k, v)
			}
		}
		fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", info.Size())
		if err := c.flushFn([]byte(b.String())); err != nil {
			return err
		}
		c.streaming = true
		c.written = true
		_, err = io.Copy(c.conn, f) // sendfile fast path on Linux
		return err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return Err(500, "read file")
	}
	c.respBody = data
	return nil
}

type fragEntry struct {
	body    []byte
	expires time.Time
}

// RenderCached renders a template fragment with TTL caching.
func (c *ctx) RenderCached(name string, data any, ttl time.Duration) error {
	encoded, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("vayu: cache template data: %w", err)
	}
	keyInput := name + "\x00" + c.app.templates.layout + "\x00" + string(encoded)
	sum := sha256.Sum256([]byte(keyInput))
	key := name + ":" + hex.EncodeToString(sum[:])
	c.app.fragMu.Lock()
	if c.app.fragCache == nil {
		c.app.fragCache = map[string]fragEntry{}
	}
	now := time.Now()
	for cachedKey, cached := range c.app.fragCache {
		if !now.Before(cached.expires) {
			delete(c.app.fragCache, cachedKey)
		}
	}
	if e, ok := c.app.fragCache[key]; ok && now.Before(e.expires) {
		body := e.body
		c.app.fragMu.Unlock()
		c.Set("Content-Type", "text/html; charset=utf-8")
		c.Set("X-Fragment-Cache", "hit")
		c.respBody = body
		return nil
	}
	c.app.fragMu.Unlock()
	if err := c.Render(name, data); err != nil {
		return err
	}
	c.app.fragMu.Lock()
	const maxFragmentEntries = 1024
	if _, exists := c.app.fragCache[key]; !exists && len(c.app.fragCache) >= maxFragmentEntries {
		for cachedKey := range c.app.fragCache {
			delete(c.app.fragCache, cachedKey)
			break
		}
	}
	c.app.fragCache[key] = fragEntry{body: append([]byte{}, c.respBody...),
		expires: time.Now().Add(ttl)}
	c.app.fragMu.Unlock()
	c.Set("X-Fragment-Cache", "miss")
	return nil
}

// InvalidateFragment drops a cached fragment (call from update workflows).
func (a *App) InvalidateFragment(name string) {
	a.fragMu.Lock()
	defer a.fragMu.Unlock()
	delete(a.fragCache, name)
	for key := range a.fragCache {
		if strings.HasPrefix(key, name+":") {
			delete(a.fragCache, key)
		}
	}
}
