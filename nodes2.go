package vayu

import (
	"database/sql"
	"fmt"
	"github.com/sujit/vayu/json"
	"os"
	"path/filepath"
	"sync"
)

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
