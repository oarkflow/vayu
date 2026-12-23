package vayu

import (
	"strconv"
	"strings"
	"sync"

	"github.com/oarkflow/vayu/json"
)

// Editor/admin extensions: node catalog (config forms), credentials
// management, pinned test data, execution replay.

type NodeTypeInfo struct {
	Type        string         `json:"type"`
	Fields      []string       `json:"fields"`
	Category    string         `json:"category,omitempty"`
	Description string         `json:"description,omitempty"`
	Ports       []string       `json:"ports,omitempty"`   // output ports (default: main)
	Default     map[string]any `json:"default,omitempty"` // starter config
}

// nodeMeta enriches the field catalog with editor metadata.
var nodeMeta = map[string]NodeTypeInfo{
	"logic.if":        {Category: "Flow", Description: "Branch on a condition", Ports: []string{"true", "false", "error"}, Default: map[string]any{"condition": "{{ $json.value > 0 }}"}},
	"logic.switch":    {Category: "Flow", Description: "Multi-way routing by value or condition; unmatched goes to the default port", Ports: []string{"main", "default"}, Default: map[string]any{"on": "{{ $json.kind }}", "default": "default", "cases": []any{map[string]any{"value": "a", "port": "a"}}}},
	"logic.iterator":  {Category: "Loops", Description: "Run the body sub-graph once per item/batch (sequential or parallel), then continue on done", Ports: []string{"item", "done", "error"}, Default: map[string]any{"from": "items", "mode": "sequential", "to": "results", "collect": "result"}},
	"logic.while":     {Category: "Loops", Description: "Repeat the body while a condition holds (max_iterations guard)", Ports: []string{"body", "done", "error"}, Default: map[string]any{"condition": "{{ $vars.n < 3 }}", "max_iterations": 100}},
	"logic.repeat":    {Category: "Loops", Description: "Repeat the body N times", Ports: []string{"body", "done", "error"}, Default: map[string]any{"count": 3}},
	"logic.fanOut":    {Category: "Flow", Description: "Broadcast to every outgoing branch in parallel"},
	"logic.parallel":  {Category: "Flow", Description: "Alias of fanOut"},
	"logic.merge":     {Category: "Flow", Description: "Fan-in: wait for all (or any / count) incoming branches and collect their outputs", Default: map[string]any{"format": "append", "to": "merged"}},
	"logic.fanIn":     {Category: "Flow", Description: "Alias of merge"},
	"logic.stop":      {Category: "Flow", Description: "End the run successfully", Default: map[string]any{"message": "done"}},
	"logic.error":     {Category: "Flow", Description: "Fail the run (routes to the error port if connected)", Default: map[string]any{"message": "something failed", "status": 500}},
	"logic.wait":      {Category: "Flow", Description: "Sleep for ms/seconds or until a time", Default: map[string]any{"ms": 1000}},
	"logic.waitEvent": {Category: "Flow", Description: "Suspend until a signal arrives (approval/callback); timeout port otherwise", Ports: []string{"main", "timeout", "error"}, Default: map[string]any{"key": "approval-{{ $json.id }}", "timeout_ms": 30000, "to": "event"}},
	"logic.dedupe":    {Category: "Flow", Description: "Idempotency: repeated keys leave through the duplicate port", Ports: []string{"main", "duplicate"}, Default: map[string]any{"key": "{{ $json.id }}", "ttl_ms": 60000}},
	"workflow.call":   {Category: "Flow", Description: "Call another workflow in isolation with input mapping", Default: map[string]any{"workflow": "", "input": map[string]any{}, "to": "result"}},
	"data.range":      {Category: "Data", Description: "Generate a number range", Default: map[string]any{"start": 0, "end": 10, "step": 1, "to": "items"}},
	"data.limit":      {Category: "Data", Description: "Take count items after offset", Default: map[string]any{"from": "items", "count": 10, "offset": 0, "to": "items"}},
	"data.unique":     {Category: "Data", Description: "Remove duplicates (optionally by key)", Default: map[string]any{"from": "items", "to": "items"}},
	"data.flatten":    {Category: "Data", Description: "Flatten nested lists", Default: map[string]any{"from": "items", "depth": 1, "to": "items"}},
	"data.groupBy":    {Category: "Data", Description: "Group items by a field", Default: map[string]any{"from": "items", "key": "id", "to": "groups"}},
	"data.reverse":    {Category: "Data", Description: "Reverse a list", Default: map[string]any{"from": "items", "to": "items"}},
	"data.zip":        {Category: "Data", Description: "Pair two lists", Default: map[string]any{"from": "items", "with": "other", "to": "zipped"}},
	"data.pick":       {Category: "Data", Description: "Keep only listed fields", Default: map[string]any{"from": "object", "fields": []any{"id"}, "to": "object"}},
	"data.omit":       {Category: "Data", Description: "Drop listed fields", Default: map[string]any{"from": "object", "fields": []any{"password"}, "to": "object"}},
	"http.respond":    {Category: "HTTP", Description: "Send the HTTP response", Default: map[string]any{"status": 200}},
	"http.request":    {Category: "HTTP", Description: "Call an HTTP API", Default: map[string]any{"url": "https://example.com", "method": "GET", "to": "response"}},
	"util.noop":       {Category: "Utility", Description: "Do nothing (junction / gateway host)"},
	"util.log":        {Category: "Utility", Description: "Log a message", Default: map[string]any{"message": "hello"}},
	"util.delay":      {Category: "Utility", Description: "Sleep for ms", Default: map[string]any{"ms": 500}},
	"data.set":        {Category: "Data", Description: "Set variables from config", Default: map[string]any{"name": "value"}},
	"data.transform":  {Category: "Data", Description: "Compute variables from expressions", Default: map[string]any{"result": "{{ $json.value * 2 }}"}},
}

func init() { // new node types without a legacy Fields row
	extraNodeFields = []NodeTypeInfo{
		{Type: "logic.iterator", Fields: []string{"from", "items", "mode", "concurrency", "batch_size", "collect", "to", "on_item_error"}},
		{Type: "logic.while", Fields: []string{"condition", "max_iterations", "do_while", "on_limit"}},
		{Type: "logic.repeat", Fields: []string{"count"}},
		{Type: "logic.fanOut", Fields: []string{}},
		{Type: "logic.merge", Fields: []string{"format", "mode", "count", "to", "sources"}},
		{Type: "logic.stop", Fields: []string{"message"}},
		{Type: "logic.error", Fields: []string{"message", "status"}},
		{Type: "logic.wait", Fields: []string{"ms", "seconds", "until"}},
		{Type: "logic.waitEvent", Fields: []string{"key", "timeout_ms", "on_timeout", "to"}},
		{Type: "logic.dedupe", Fields: []string{"key", "ttl_ms"}},
		{Type: "workflow.call", Fields: []string{"workflow", "input", "to"}},
		{Type: "data.range", Fields: []string{"start", "end", "step", "to"}},
		{Type: "data.limit", Fields: []string{"from", "count", "offset", "to"}},
		{Type: "data.unique", Fields: []string{"from", "key", "to"}},
		{Type: "data.flatten", Fields: []string{"from", "depth", "to"}},
		{Type: "data.groupBy", Fields: []string{"from", "key", "to"}},
		{Type: "data.reverse", Fields: []string{"from", "to"}},
		{Type: "data.zip", Fields: []string{"from", "with", "to"}},
		{Type: "data.pick", Fields: []string{"from", "fields", "to"}},
		{Type: "data.omit", Fields: []string{"from", "fields", "to"}},
	}
}

var extraNodeFields []NodeTypeInfo

// NodeCatalog lists built-in node types and their config fields
// (drives editor config forms).
func NodeCatalog() []NodeTypeInfo {
	base := []NodeTypeInfo{
		{Type: "logic.if", Fields: []string{"condition"}},
		{Type: "logic.switch", Fields: []string{"on"}},
		{Type: "logic.forEach", Fields: []string{"from", "workflow", "to"}},
		{Type: "data.set", Fields: []string{}},
		{Type: "data.transform", Fields: []string{}},
		{Type: "data.validate", Fields: []string{"required"}},
		{Type: "data.filter", Fields: []string{"from", "condition", "to"}},
		{Type: "data.map", Fields: []string{"from", "template", "to"}},
		{Type: "data.merge", Fields: []string{"vars", "to"}},
		{Type: "data.split", Fields: []string{"from", "separator", "to"}},
		{Type: "data.join", Fields: []string{"from", "separator", "to"}},
		{Type: "data.sort", Fields: []string{"from", "to"}},
		{Type: "data.aggregate", Fields: []string{"from", "op", "to"}},
		{Type: "data.batch", Fields: []string{"from", "size", "to"}},
		{Type: "data.csvParse", Fields: []string{"from", "to"}},
		{Type: "data.jsonParse", Fields: []string{"from", "to"}},
		{Type: "data.jsonStringify", Fields: []string{"from", "to"}},
		{Type: "data.number", Fields: []string{"from", "to"}},
		{Type: "api.httpCall", Fields: []string{"url", "method", "headers", "body", "auth", "pagination", "to"}},
		{Type: "http.request", Fields: []string{"url", "method", "headers", "body", "auth", "pagination", "to"}},
		{Type: "http.respond", Fields: []string{"status", "body"}},
		{Type: "auth.require", Fields: []string{"role"}},
		{Type: "crypto.hash", Fields: []string{"from", "to"}},
		{Type: "crypto.uuid", Fields: []string{"to"}},
		{Type: "crypto.random", Fields: []string{"length", "to"}},
		{Type: "encoding.base64", Fields: []string{"from", "to"}},
		{Type: "encoding.base64Decode", Fields: []string{"from", "to"}},
		{Type: "url.parse", Fields: []string{"url", "from", "to"}},
		{Type: "cache.set", Fields: []string{"key", "from"}},
		{Type: "cache.get", Fields: []string{"key", "to"}},
		{Type: "kv.set", Fields: []string{"key", "from"}},
		{Type: "kv.get", Fields: []string{"key", "to"}},
		{Type: "kv.delete", Fields: []string{"key"}},
		{Type: "sql.query", Fields: []string{"db", "query", "args", "to"}},
		{Type: "sql.exec", Fields: []string{"db", "query", "args"}},
		{Type: "queue.push", Fields: []string{"queue", "from"}},
		{Type: "email.send", Fields: []string{"host", "port", "username", "password", "from", "to", "subject", "body"}},
		{Type: "time.now", Fields: []string{"to"}},
		{Type: "text.template", Fields: []string{"template", "to"}},
		{Type: "file.read", Fields: []string{"path", "to"}},
		{Type: "file.write", Fields: []string{"path", "from"}},
		{Type: "workflow.execute", Fields: []string{"workflow"}},
		{Type: "event.emit", Fields: []string{"event"}},
		{Type: "util.delay", Fields: []string{"ms"}},
		{Type: "util.log", Fields: []string{"message"}},
		{Type: "util.noop", Fields: []string{}},
	}
	have := map[string]bool{}
	for _, n := range base {
		have[n.Type] = true
	}
	for _, n := range extraNodeFields {
		if !have[n.Type] {
			base = append(base, n)
		}
	}
	for i := range base {
		m := nodeMeta[base[i].Type]
		base[i].Category, base[i].Description, base[i].Ports, base[i].Default = m.Category, m.Description, m.Ports, m.Default
		if base[i].Category == "" {
			p := strings.SplitN(base[i].Type, ".", 2)[0]
			base[i].Category = strings.ToUpper(p[:1]) + p[1:]
		}
		if f := nodeMeta[base[i].Type]; f.Type == "" && len(base[i].Fields) > 0 && base[i].Default == nil {
			d := map[string]any{}
			for _, k := range base[i].Fields {
				d[k] = ""
			}
			base[i].Default = d
		}
	}
	return base
}

var pinnedData = struct {
	sync.Mutex
	byWorkflow map[string]json.RawMessage
}{byWorkflow: map[string]json.RawMessage{}}

// SetPinnedData stores pinned test input for a workflow (editor).
func (a *App) SetPinnedData(workflow string, data json.RawMessage) {
	pinnedData.Lock()
	// Clone the key: route params may alias a pooled request buffer.
	pinnedData.byWorkflow[strings.Clone(workflow)] = data
	pinnedData.Unlock()
}

// PinnedData returns pinned test input for a workflow.
func (a *App) PinnedData(workflow string) json.RawMessage {
	pinnedData.Lock()
	defer pinnedData.Unlock()
	return pinnedData.byWorkflow[workflow]
}

func (a *App) mountAdminExt(g *Group) {
	g.Get("/node-types", func(c Ctx) error { return c.JSON(NodeCatalog()) })
	g.Get("/credentials", func(c Ctx) error {
		return c.JSON(Map{"names": a.CredentialNames()})
	})
	g.Post("/credentials", func(c Ctx) error {
		var req struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(c.Body(), &req); err != nil || req.Name == "" {
			return Err(400, "expected {name, value}")
		}
		if err := a.SetCredential(req.Name, req.Value); err != nil {
			return Err(500, err.Error())
		}
		c.Status(201)
		return c.JSON(Map{"saved": req.Name})
	})
	g.Delete("/credentials/:name", func(c Ctx) error {
		if err := a.DeleteCredential(c.Params("name")); err != nil {
			return Err(500, err.Error())
		}
		return c.JSON(Map{"deleted": c.Params("name")})
	})
	g.Get("/workflows/:name/pinned", func(c Ctx) error {
		data := a.PinnedData(c.Params("name"))
		if data == nil {
			return c.JSON(Map{})
		}
		c.Set("Content-Type", "application/json")
		return c.SendBytes(data)
	})
	g.Post("/workflows/:name/pinned", func(c Ctx) error {
		a.SetPinnedData(c.Params("name"), append(json.RawMessage{}, c.Body()...))
		return c.JSON(Map{"pinned": c.Params("name")})
	})
	// Replay: re-run the workflow of a past execution with its input.
	g.Post("/executions/:id/replay", func(c Ctx) error {
		id, _ := strconv.ParseInt(c.Params("id"), 10, 64)
		for _, exec := range a.Executions() {
			if exec.ID != id {
				continue
			}
			for _, def := range a.Workflows() {
				if def.Name != exec.Workflow {
					continue
				}
				runCtx := newCtx(a)
				runCtx.method = "POST"
				runCtx.path = "/executions/replay"
				runCtx.body = exec.Input
				runCtx.headers["content-type"] = []string{"application/json"}
				err := a.executeWorkflowDef(runCtx, def)
				if err != nil {
					c.Status(500)
					return c.JSON(Map{"error": err.Error(), "replayed": id})
				}
				return c.JSON(Map{"status": "succeeded", "replayed": id,
					"vars": runCtx.vars, "outputs": runCtx.outputs})
			}
			return Err(404, "workflow no longer loaded: "+exec.Workflow)
		}
		return Err(404, "execution not found")
	})
}
