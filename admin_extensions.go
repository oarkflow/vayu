package vayu

import (
	"strconv"
	"sync"

	"github.com/oarkflow/vayu/json"
)

// Editor/admin extensions: node catalog (config forms), credentials
// management, pinned test data, execution replay.

type NodeTypeInfo struct {
	Type   string   `json:"type"`
	Fields []string `json:"fields"`
}

// NodeCatalog lists built-in node types and their config fields
// (drives editor config forms).
func NodeCatalog() []NodeTypeInfo {
	return []NodeTypeInfo{
		{"logic.if", []string{"condition"}},
		{"logic.switch", []string{"on"}},
		{"logic.forEach", []string{"from", "workflow", "to"}},
		{"data.set", []string{}},
		{"data.transform", []string{}},
		{"data.validate", []string{"required"}},
		{"data.filter", []string{"from", "condition", "to"}},
		{"data.map", []string{"from", "template", "to"}},
		{"data.merge", []string{"vars", "to"}},
		{"data.split", []string{"from", "separator", "to"}},
		{"data.join", []string{"from", "separator", "to"}},
		{"data.sort", []string{"from", "to"}},
		{"data.aggregate", []string{"from", "op", "to"}},
		{"data.batch", []string{"from", "size", "to"}},
		{"data.csvParse", []string{"from", "to"}},
		{"data.jsonParse", []string{"from", "to"}},
		{"data.jsonStringify", []string{"from", "to"}},
		{"data.number", []string{"from", "to"}},
		{"api.httpCall", []string{"url", "method", "headers", "body", "auth", "pagination", "to"}},
		{"http.request", []string{"url", "method", "headers", "body", "auth", "pagination", "to"}},
		{"http.respond", []string{"status", "body"}},
		{"auth.require", []string{"role"}},
		{"crypto.hash", []string{"from", "to"}},
		{"crypto.uuid", []string{"to"}},
		{"crypto.random", []string{"length", "to"}},
		{"encoding.base64", []string{"from", "to"}},
		{"encoding.base64Decode", []string{"from", "to"}},
		{"url.parse", []string{"url", "from", "to"}},
		{"cache.set", []string{"key", "from"}},
		{"cache.get", []string{"key", "to"}},
		{"kv.set", []string{"key", "from"}},
		{"kv.get", []string{"key", "to"}},
		{"kv.delete", []string{"key"}},
		{"sql.query", []string{"db", "query", "args", "to"}},
		{"sql.exec", []string{"db", "query", "args"}},
		{"queue.push", []string{"queue", "from"}},
		{"email.send", []string{"host", "port", "username", "password", "from", "to", "subject", "body"}},
		{"time.now", []string{"to"}},
		{"text.template", []string{"template", "to"}},
		{"file.read", []string{"path", "to"}},
		{"file.write", []string{"path", "from"}},
		{"workflow.execute", []string{"workflow"}},
		{"event.emit", []string{"event"}},
		{"util.delay", []string{"ms"}},
		{"util.log", []string{"message"}},
		{"util.noop", []string{}},
	}
}

var pinnedData = struct {
	sync.Mutex
	byWorkflow map[string]json.RawMessage
}{byWorkflow: map[string]json.RawMessage{}}

// SetPinnedData stores pinned test input for a workflow (editor).
func (a *App) SetPinnedData(workflow string, data json.RawMessage) {
	pinnedData.Lock()
	pinnedData.byWorkflow[workflow] = data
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
