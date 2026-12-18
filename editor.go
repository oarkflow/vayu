package vayu

import (
	_ "embed"
	"strings"
)

// Visual workflow editor served by MountAdmin at {prefix}/ui.
// Source files live separately in editor/index.html, editor/editor.css,
// and editor/editor.js and are embedded into the binary.
var (
	//go:embed editor/index.html
	editorIndexHTML string
	//go:embed editor/editor.css
	editorCSS string
	//go:embed editor/editor.js
	editorJS string

	editorHTML string
)

func init() {
	s := strings.Replace(editorIndexHTML, "/*EDITOR_CSS*/", editorCSS, 1)
	editorHTML = strings.Replace(s, "/*EDITOR_JS*/", editorJS, 1)
}

func editorHandler(c Ctx) error {
	return c.HTML(editorHTML)
}
