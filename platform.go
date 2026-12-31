package vayu

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ---- External plugin protocol (WASM/subprocess-ready) ----
//
// ExternalPlugin runs any executable (compiled from any language,
// including WASM via a WASI runtime) speaking JSON-lines:
//   -> {"method":"install"}            <- {"name":"x","routes":[...]}
//   -> {"method":"call","route":"...","body":...}
// Capability manifest declares permissions (routes/nodes/hooks).

type PluginManifest struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"` // routes|nodes|hooks|metrics
	Routes       []string `json:"routes"`
}

type ExternalPlugin struct {
	Command  string
	Args     []string
	Manifest PluginManifest
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    *bufio.Writer
	stdout   *bufio.Reader
}

func (p *ExternalPlugin) Name() string { return p.Manifest.Name }

func (p *ExternalPlugin) Install(app *App) error {
	p.cmd = exec.Command(p.Command, p.Args...)
	stdin, err := p.cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := p.cmd.Start(); err != nil {
		return err
	}
	p.stdin = bufio.NewWriter(stdin)
	p.stdout = bufio.NewReader(stdout)
	for _, route := range p.Manifest.Routes {
		parts := strings.SplitN(route, " ", 2)
		if len(parts) != 2 {
			continue
		}
		method, path := parts[0], parts[1]
		app.Method(method, path, func(c Ctx) error {
			resp, err := p.call(Map{
				"method": "call", "route": route,
				"body": string(c.Body()), "query": c.Query(""),
			})
			if err != nil {
				return Err(502, "plugin: "+err.Error())
			}
			if body, ok := resp["body"].(string); ok {
				return c.SendString(body)
			}
			return c.JSON(resp)
		})
	}
	app.OnCleanup("plugin:"+p.Name(), func(ctx context.Context) error {
		if p.cmd.Process != nil {
			return p.cmd.Process.Kill()
		}
		return nil
	})
	return nil
}

func (p *ExternalPlugin) call(req Map) (Map, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, _ := json.Marshal(req)
	p.stdin.Write(append(b, '\n'))
	p.stdin.Flush()
	line, err := p.stdout.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var out Map
	return out, json.Unmarshal(line, &out)
}

// ---- Edge/serverless adapter ----

// Fetch dispatches a request through the app without sockets
// (edge/Lambda/embedding). Fully custom, no net/http server.
func (a *App) Fetch(method, path string, headers map[string]string, body []byte) (int, map[string][]string, []byte) {
	c := getCtx(a)
	c.method = internMethod(method)
	c.path = path
	c.body = body
	c.protocol = "fetch"
	for k, v := range headers {
		key := internHeaderKey(k)
		if !c.setCommonHeader(key, v) {
			c.headers[key] = append(c.headers[key], v)
		}
	}
	a.dispatch(c)
	status := c.status
	if status == 0 {
		status = 200
	}
	respBody := c.appendRespBody(nil)
	respHeaders := map[string][]string{}
	for k, vs := range c.respHeader {
		respHeaders[k] = append([]string{}, vs...)
	}
	if c.contentType != "" {
		respHeaders["Content-Type"] = []string{c.contentType}
	}
	putCtx(c)
	return status, respHeaders, respBody
}

// ---- Embedded table database ----

// TableDB is a tiny embedded document DB (collections of Maps) with
// JSON persistence via KV store path. Zero external DB.
type TableDB struct {
	mu     sync.RWMutex
	tables map[string][]Map
	seq    int64
}

func NewTableDB() *TableDB { return &TableDB{tables: map[string][]Map{}} }

func (db *TableDB) Insert(table string, row Map) Map {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.seq++
	if row["_id"] == nil {
		row["_id"] = db.seq
	}
	db.tables[table] = append(db.tables[table], row)
	return row
}

// Find returns rows matching equality filter (empty = all).
func (db *TableDB) Find(table string, filter Map) []Map {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []Map
	for _, row := range db.tables[table] {
		ok := true
		for k, v := range filter {
			if fmt.Sprint(row[k]) != fmt.Sprint(v) {
				ok = false
			}
		}
		if ok {
			out = append(out, row)
		}
	}
	return out
}

func (db *TableDB) Update(table string, filter, patch Map) int {
	db.mu.Lock()
	defer db.mu.Unlock()
	n := 0
	for _, row := range db.tables[table] {
		ok := true
		for k, v := range filter {
			if fmt.Sprint(row[k]) != fmt.Sprint(v) {
				ok = false
			}
		}
		if ok {
			for k, v := range patch {
				row[k] = v
			}
			n++
		}
	}
	return n
}

func (db *TableDB) Delete(table string, filter Map) int {
	db.mu.Lock()
	defer db.mu.Unlock()
	var kept []Map
	n := 0
	for _, row := range db.tables[table] {
		ok := true
		for k, v := range filter {
			if fmt.Sprint(row[k]) != fmt.Sprint(v) {
				ok = false
			}
		}
		if ok {
			n++
		} else {
			kept = append(kept, row)
		}
	}
	db.tables[table] = kept
	return n
}

func (a *App) DB() *TableDB {
	if a.tableDB == nil {
		a.tableDB = NewTableDB()
	}
	return a.tableDB
}

// ---- GraphQL (basic query execution over registered resolvers) ----

type GraphQLResolver func(c Ctx, args Map) (any, error)

func (a *App) GraphQLField(name string, fn GraphQLResolver) *App {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.graphql == nil {
		a.graphql = map[string]GraphQLResolver{}
	}
	a.graphql[name] = fn
	return a
}

// MountGraphQL serves POST /graphql {query:"{ field(arg:\"x\") }"}.
// Internal surface: loopback-or-auth by default; pass
// InternalAllowRemote(true) or InternalAuth(...) for a public API.
func (a *App) MountGraphQL(path string, opts ...InternalSurfaceOption) *App {
	if path == "" {
		path = "/graphql"
	}
	guard := InternalSurfaceGuard(a, "graphql", opts...)
	a.Post(path, guard(func(c Ctx) error {
		var req struct {
			Query string `json:"query"`
		}
		if err := c.BindJSON(&req); err != nil {
			return Err(400, "invalid graphql request")
		}
		q := strings.TrimSpace(req.Query)
		q = strings.TrimPrefix(q, "query")
		q = strings.TrimSpace(strings.Trim(q, "{}"))
		// field(args) { subfields } — take field + simple args
		field := q
		args := Map{}
		if i := strings.Index(q, "("); i >= 0 {
			field = strings.TrimSpace(q[:i])
			end := strings.Index(q, ")")
			if end > i {
				for _, pair := range strings.Split(q[i+1:end], ",") {
					k, v, ok := strings.Cut(pair, ":")
					if ok {
						args[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
					}
				}
			}
		} else if i := strings.Index(q, " "); i >= 0 {
			field = q[:i]
		}
		a.mu.Lock()
		fn := a.graphql[field]
		a.mu.Unlock()
		if fn == nil {
			return c.JSONMap(Map{"errors": []Map{{"message": "unknown field: " + field}}})
		}
		result, err := fn(c, args)
		if err != nil {
			return c.JSONMap(Map{"errors": []Map{{"message": err.Error()}}})
		}
		return c.JSONMap(Map{"data": Map{field: result}})
	}))
	return a
}

// ---- CRDT LWW map (local-first sync) ----

type lwwEntry struct {
	Value     any
	Timestamp int64
	NodeID    string
}

// CRDTMap is a last-writer-wins map mergeable across replicas.
type CRDTMap struct {
	mu      sync.RWMutex
	nodeID  string
	entries map[string]lwwEntry
}

func NewCRDTMap(nodeID string) *CRDTMap {
	return &CRDTMap{nodeID: nodeID, entries: map[string]lwwEntry{}}
}

func (m *CRDTMap) Set(key string, value any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[key] = lwwEntry{value, time.Now().UnixNano(), m.nodeID}
}
func (m *CRDTMap) Get(key string) (any, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.entries[key]
	return e.Value, ok
}

// Merge merges a remote replica state (exported via State()).
func (m *CRDTMap) Merge(remote map[string]lwwEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, e := range remote {
		cur, ok := m.entries[k]
		if !ok || e.Timestamp > cur.Timestamp ||
			(e.Timestamp == cur.Timestamp && e.NodeID > cur.NodeID) {
			m.entries[k] = e
		}
	}
}
func (m *CRDTMap) State() map[string]lwwEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]lwwEntry{}
	for k, v := range m.entries {
		out[k] = v
	}
	return out
}
func (m *CRDTMap) Keys() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.entries))
	for k := range m.entries {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
