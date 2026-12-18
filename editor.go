package vayu

import _ "embed"

// Visual workflow editor: a single self-contained HTML page (no external
// assets, no dependencies) served by MountAdmin at {prefix}/ui.
//
// It is a real graph builder: server-driven node palette (drag & drop),
// drag-from-port edge creation, per-node/edge inspector (join, edge_mode,
// retry, timeout, conditions, priority, default edges), loop-body grouping,
// live validation, save (activates immediately), test runs with per-node
// trace overlays, execution history/replay and credentials.
//
//go:embed editor_ui.html
var editorHTML string

func editorHandler(c Ctx) error {
	return c.HTML(editorHTML)
}
