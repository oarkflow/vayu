package vayu

import (
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"net"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// Extended built-in workflow nodes (n8n-style library). Config keys are
// documented per node in API.md.

func (a *App) builtinNode(n NodeDef) (Handler, bool) {
	cfg := n.Config
	getStr := func(k string) string { s, _ := cfg[k].(string); return s }
	to := getStr("to")
	from := getStr("from")
	listVar := func(c *ctx) []any {
		if from == "" {
			from = "items"
		}
		switch v := c.Var(from).(type) {
		case []any:
			return v
		case []string:
			out := make([]any, len(v))
			for i, s := range v {
				out[i] = s
			}
			return out
		default:
			return nil
		}
	}
	switch n.Type {
	case "data.filter":
		cond := getStr("condition")
		if to == "" {
			to = "filtered"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			var out []any
			for _, item := range listVar(cc) {
				if cc.locals == nil {
					cc.locals = map[string]any{}
				}
				cc.locals["item"] = item
				ok, err := EvalCondition(cc, cond)
				if err != nil {
					return err
				}
				if ok {
					out = append(out, item)
				}
			}
			c.Var(to, out)
			return nil
		}, true
	case "data.map":
		tmpl := getStr("template")
		if to == "" {
			to = "mapped"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			var out []any
			for _, item := range listVar(cc) {
				if cc.locals == nil {
					cc.locals = map[string]any{}
				}
				cc.locals["item"] = item
				val, err := EvalTemplate(cc, tmpl)
				if err != nil {
					return err
				}
				out = append(out, val)
			}
			c.Var(to, out)
			return nil
		}, true
	case "data.merge":
		if to == "" {
			to = "merged"
		}
		return func(c Ctx) error {
			out := map[string]any{}
			if raw, ok := cfg["vars"].([]any); ok {
				for _, name := range raw {
					if m, ok := c.Var(fmt.Sprint(name)).(map[string]any); ok {
						for k, v := range m {
							out[k] = v
						}
					}
				}
			}
			c.Var(to, out)
			return nil
		}, true
	case "data.split":
		sep := getStr("separator")
		if sep == "" {
			sep = ","
		}
		if to == "" {
			to = "parts"
		}
		return func(c Ctx) error {
			var s string
			if from == "" || from == "body" {
				s = string(c.Body())
			} else {
				s = fmt.Sprint(c.Var(from))
			}
			parts := strings.Split(s, sep)
			out := make([]any, len(parts))
			for i, p := range parts {
				out[i] = strings.TrimSpace(p)
			}
			c.Var(to, out)
			return nil
		}, true
	case "data.join":
		sep := getStr("separator")
		if sep == "" {
			sep = ","
		}
		if to == "" {
			to = "joined"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			var parts []string
			for _, item := range listVar(cc) {
				parts = append(parts, fmt.Sprint(item))
			}
			c.Var(to, strings.Join(parts, sep))
			return nil
		}, true
	case "data.sort":
		if to == "" {
			to = "sorted"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			items := append([]any{}, listVar(cc)...)
			sort.Slice(items, func(i, j int) bool {
				fi, iok := toFloat(items[i])
				fj, jok := toFloat(items[j])
				if iok && jok {
					return fi < fj
				}
				return fmt.Sprint(items[i]) < fmt.Sprint(items[j])
			})
			c.Var(to, items)
			return nil
		}, true
	case "data.aggregate":
		op := getStr("op")
		if op == "" {
			op = "sum"
		}
		if to == "" {
			to = "result"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			items := listVar(cc)
			if op == "count" {
				c.Var(to, float64(len(items)))
				return nil
			}
			var sum, min, max float64
			first := true
			for _, item := range items {
				f, ok := toFloat(item)
				if !ok {
					continue
				}
				sum += f
				if first || f < min {
					min = f
				}
				if first || f > max {
					max = f
				}
				first = false
			}
			switch op {
			case "sum":
				c.Var(to, sum)
			case "avg":
				if len(items) > 0 {
					c.Var(to, sum/float64(len(items)))
				} else {
					c.Var(to, float64(0))
				}
			case "min":
				c.Var(to, min)
			case "max":
				c.Var(to, max)
			default:
				return fmt.Errorf("vayu: aggregate op %q", op)
			}
			return nil
		}, true
	case "data.csvParse":
		if to == "" {
			to = "rows"
		}
		return func(c Ctx) error {
			var raw string
			if from == "" || from == "body" {
				raw = string(c.Body())
			} else {
				raw = fmt.Sprint(c.Var(from))
			}
			records, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
			if err != nil {
				return err
			}
			if len(records) == 0 {
				c.Var(to, []any{})
				return nil
			}
			header := records[0]
			var out []any
			for _, rec := range records[1:] {
				row := map[string]any{}
				for i, h := range header {
					if i < len(rec) {
						row[h] = rec[i]
					}
				}
				out = append(out, row)
			}
			c.Var(to, out)
			return nil
		}, true
	case "encoding.base64":
		if to == "" {
			to = "encoded"
		}
		return func(c Ctx) error {
			var data []byte
			if from == "" || from == "body" {
				data = c.Body()
			} else {
				data = []byte(fmt.Sprint(c.Var(from)))
			}
			c.Var(to, base64.StdEncoding.EncodeToString(data))
			return nil
		}, true
	case "encoding.base64Decode":
		if to == "" {
			to = "decoded"
		}
		return func(c Ctx) error {
			s := fmt.Sprint(c.Var(from))
			if from == "" || from == "body" {
				s = string(c.Body())
			}
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
			if err != nil {
				return err
			}
			c.Var(to, string(data))
			return nil
		}, true
	case "crypto.uuid":
		if to == "" {
			to = "uuid"
		}
		return func(c Ctx) error {
			var b [16]byte
			if _, err := rand.Read(b[:]); err != nil {
				return err
			}
			b[6] = (b[6] & 0x0f) | 0x40
			b[8] = (b[8] & 0x3f) | 0x80
			c.Var(to, fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]))
			return nil
		}, true
	case "crypto.random":
		length := 16
		if v, ok := cfg["length"].(float64); ok {
			length = int(v)
		}
		if to == "" {
			to = "random"
		}
		return func(c Ctx) error {
			b := make([]byte, length)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			c.Var(to, hex.EncodeToString(b))
			return nil
		}, true
	case "url.parse":
		if to == "" {
			to = "url"
		}
		return func(c Ctx) error {
			s := getStr("url")
			if s == "" {
				s = fmt.Sprint(c.Var(from))
			}
			u, err := url.Parse(s)
			if err != nil {
				return err
			}
			c.Var(to, map[string]any{
				"scheme": u.Scheme, "host": u.Host, "path": u.Path,
				"query": u.RawQuery, "fragment": u.Fragment,
			})
			return nil
		}, true
	case "cache.set":
		key := getStr("key")
		return func(c Ctx) error {
			a.kvMu.Lock()
			if a.kvCache == nil {
				a.kvCache = map[string]any{}
			}
			a.kvCache[key] = c.Var(from)
			a.kvMu.Unlock()
			return nil
		}, true
	case "cache.get":
		key := getStr("key")
		if to == "" {
			to = "cached"
		}
		return func(c Ctx) error {
			a.kvMu.Lock()
			v := a.kvCache[key]
			a.kvMu.Unlock()
			c.Var(to, v)
			return nil
		}, true
	case "queue.push":
		queue := getStr("queue")
		return func(c Ctx) error {
			a.Publish(queue, c.Var(from))
			return nil
		}, true
	case "email.send":
		// config: host, port, username, password, from, to, subject, body
		return func(c Ctx) error {
			cc := c.(*ctx)
			host := getStr("host")
			port := getStr("port")
			if port == "" {
				port = "587"
			}
			body := getStr("body")
			if strings.Contains(body, "{{") {
				rendered, err := RenderTemplateString(cc, body)
				if err != nil {
					return err
				}
				body = rendered
			}
			msg := []byte("From: " + getStr("from") + "\r\nTo: " + getStr("to") +
				"\r\nSubject: " + getStr("subject") + "\r\n\r\n" + body)
			var auth smtp.Auth
			if getStr("username") != "" {
				auth = smtp.PlainAuth("", getStr("username"), getStr("password"), host)
			}
			// Kavach egress: resolve once, validate, dial pinned IP
			// (smtp.SendMail would re-resolve). Grant hosts enforced
			// in authorizeNode; ungranted legacy = operator-configured
			// relay, private allowed but still pinned.
			policy := EgressPolicy{AllowPrivate: true}
			if cfg, ok := a.wfSecurity(); ok && cfg.grantsEnforced() {
				g := cfg.grantFor(n.Name)
				policy = EgressPolicy{AllowedHosts: g.EgressHosts, AllowPrivate: g.AllowPrivateEgress}
			}
			conn, err := policy.DialContextFor(10*time.Second)(c.Context(), "tcp", net.JoinHostPort(host, port))
			if err != nil {
				return err
			}
			client, err := smtp.NewClient(conn, host)
			if err != nil {
				conn.Close()
				return err
			}
			defer client.Close()
			if ok, _ := client.Extension("STARTTLS"); ok {
				if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
					return err
				}
			} else if auth != nil {
				return fmt.Errorf("vayu: smtp server does not offer STARTTLS; refusing to send credentials in cleartext")
			}
			if auth != nil {
				if err := client.Auth(auth); err != nil {
					return err
				}
			}
			if err := client.Mail(getStr("from")); err != nil {
				return err
			}
			if err := client.Rcpt(getStr("to")); err != nil {
				return err
			}
			w, err := client.Data()
			if err != nil {
				return err
			}
			if _, err := w.Write(msg); err != nil {
				return err
			}
			if err := w.Close(); err != nil {
				return err
			}
			return client.Quit()
		}, true
	case "data.number":
		if to == "" {
			to = "number"
		}
		return func(c Ctx) error {
			f, err := strconv.ParseFloat(fmt.Sprint(c.Var(from)), 64)
			if err != nil {
				return err
			}
			c.Var(to, f)
			return nil
		}, true
	}
	return nil, false
}

// Phase: sub-workflows, loops/batches, persistent KV, SQL node,
// error workflows.

// KVStore is a tiny persistent JSON key-value store.
type KVStore struct {
	mu   sync.Mutex
	path string
	data map[string]any
}

// OpenKV opens (or creates) a persistent KV store at path and makes it
// available to kv.* workflow nodes.
func (a *App) OpenKV(path string) (*KVStore, error) {
	kv := &KVStore{path: path, data: map[string]any{}}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &kv.data)
	}
	a.kvStore = kv
	return kv, nil
}

func (kv *KVStore) save() error {
	raw, err := json.MarshalIndent(kv.data, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(kv.path); dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := kv.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, kv.path)
}

// Set stores a value persistently.
func (kv *KVStore) Set(key string, v any) error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	kv.data[key] = v
	return kv.save()
}

// Get reads a value.
func (kv *KVStore) Get(key string) any {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	return kv.data[key]
}

// Delete removes a key persistently.
func (kv *KVStore) Delete(key string) error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	delete(kv.data, key)
	return kv.save()
}

// RegisterDB makes a database/sql handle available to sql.query nodes.
// The driver is the application's choice (keeps vayu zero-dependency).
func (a *App) RegisterDB(name string, db *sql.DB) *App {
	a.dbMu.Lock()
	if a.dbs == nil {
		a.dbs = map[string]*sql.DB{}
	}
	a.dbs[name] = db
	a.dbMu.Unlock()
	return a
}

// OnWorkflowError registers a workflow to run when any workflow fails.
// It receives vars: error, workflow, executionId.
func (a *App) OnWorkflowError(workflowName string) *App {
	a.errorWorkflow = workflowName
	return a
}

func (a *App) builtinNode2(n NodeDef) (Handler, bool) {
	cfg := n.Config
	getStr := func(k string) string { s, _ := cfg[k].(string); return s }
	to := getStr("to")
	from := getStr("from")
	switch n.Type {
	case "workflow.execute":
		name := getStr("workflow")
		return func(c Ctx) error {
			h, ok := a.workflowHandler(name)
			if !ok {
				return fmt.Errorf("vayu: sub-workflow %q not found", name)
			}
			return h(c)
		}, true
	case "logic.forEach":
		// config: {from: "items", workflow: "name"} or {from, set: "var"}
		name := getStr("workflow")
		if from == "" {
			from = "items"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			items, _ := c.Var(from).([]any)
			var results []any
			for _, item := range items {
				if cc.locals == nil {
					cc.locals = map[string]any{}
				}
				cc.locals["item"] = item
				c.Var("item", item)
				if name != "" {
					h, ok := a.workflowHandler(name)
					if !ok {
						return fmt.Errorf("vayu: sub-workflow %q not found", name)
					}
					if err := h(c); err != nil {
						return err
					}
				}
				results = append(results, c.Var("result"))
			}
			if to == "" {
				to = "results"
			}
			c.Var(to, results)
			return nil
		}, true
	case "data.batch":
		size := 10
		if v, ok := cfg["size"].(float64); ok && v > 0 {
			size = int(v)
		}
		if from == "" {
			from = "items"
		}
		if to == "" {
			to = "batches"
		}
		return func(c Ctx) error {
			items, _ := c.Var(from).([]any)
			var batches []any
			for i := 0; i < len(items); i += size {
				end := i + size
				if end > len(items) {
					end = len(items)
				}
				batches = append(batches, items[i:end])
			}
			c.Var(to, batches)
			return nil
		}, true
	case "kv.set":
		key := getStr("key")
		return func(c Ctx) error {
			if a.kvStore == nil {
				return fmt.Errorf("vayu: kv store not opened (app.OpenKV)")
			}
			return a.kvStore.Set(key, c.Var(from))
		}, true
	case "kv.get":
		key := getStr("key")
		if to == "" {
			to = "value"
		}
		return func(c Ctx) error {
			if a.kvStore == nil {
				return fmt.Errorf("vayu: kv store not opened (app.OpenKV)")
			}
			c.Var(to, a.kvStore.Get(key))
			return nil
		}, true
	case "kv.delete":
		key := getStr("key")
		return func(c Ctx) error {
			if a.kvStore == nil {
				return fmt.Errorf("vayu: kv store not opened (app.OpenKV)")
			}
			return a.kvStore.Delete(key)
		}, true
	case "sql.query":
		// config: {db: "main", query: "SELECT ... WHERE id=?", args: ["varName"], to: "rows"}
		dbName := getStr("db")
		query := getStr("query")
		if to == "" {
			to = "rows"
		}
		return func(c Ctx) error {
			a.dbMu.Lock()
			db := a.dbs[dbName]
			a.dbMu.Unlock()
			if db == nil {
				return fmt.Errorf("vayu: database %q not registered (app.RegisterDB)", dbName)
			}
			var args []any
			if raw, ok := cfg["args"].([]any); ok {
				for _, name := range raw {
					args = append(args, c.Var(fmt.Sprint(name)))
				}
			}
			rows, err := db.Query(query, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			cols, err := rows.Columns()
			if err != nil {
				return err
			}
			var out []any
			for rows.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					return err
				}
				row := map[string]any{}
				for i, col := range cols {
					v := vals[i]
					if b, ok := v.([]byte); ok {
						v = string(b)
					}
					row[col] = v
				}
				out = append(out, row)
			}
			c.Var(to, out)
			return rows.Err()
		}, true
	case "sql.exec":
		dbName := getStr("db")
		query := getStr("query")
		return func(c Ctx) error {
			a.dbMu.Lock()
			db := a.dbs[dbName]
			a.dbMu.Unlock()
			if db == nil {
				return fmt.Errorf("vayu: database %q not registered", dbName)
			}
			var args []any
			if raw, ok := cfg["args"].([]any); ok {
				for _, name := range raw {
					args = append(args, c.Var(fmt.Sprint(name)))
				}
			}
			res, err := db.Exec(query, args...)
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			c.Var("rowsAffected", float64(affected))
			return nil
		}, true
	}
	return nil, false
}
