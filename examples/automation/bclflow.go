package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"

	"github.com/oarkflow/bcl"
	"github.com/oarkflow/vayu"
)

// Workflows are authored in BCL. A file holds one or more workflow blocks:
//
//	workflow "name" {
//	  trigger "http.route" { method "POST" path "/x" }   # label = trigger type
//	  setting { timeout_ms 5000 max_steps 500 }
//	  node "id" { type "data.set"  join "all"  config { ... } }
//	  edge "label" { from "a" to "b" port "item" condition "..." }
//	}
//
// Node/edge/trigger attributes use the same names as vayu.NodeDef/EdgeDef/
// TriggerDef; config is free-form (nested blocks become maps, [..] lists).

// workflowInfo is the UI/API catalog entry for a workflow: presentation
// metadata declared in the BCL file next to the executable graph.
type workflowInfo struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Method      string         `json:"method,omitempty"`
	Path        string         `json:"path,omitempty"`
	Sample      map[string]any `json:"sample"`
	Expect      string         `json:"expect,omitempty"`
	UI          map[string]any `json:"ui,omitempty"`
	Internal    bool           `json:"internal,omitempty"`
	Nodes       []nodeInfo     `json:"nodes"`
	Edges       []edgeInfo     `json:"edges"`
}

type nodeInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type edgeInfo struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Port  string `json:"port,omitempty"`
	Label string `json:"label,omitempty"`
}

// loadBCLWorkflows parses every *.bcl file under dir in fsys and activates the
// workflows it defines, returning their catalog entries.
func loadBCLWorkflows(app *vayu.App, fsys embed.FS, dir string) ([]workflowInfo, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var infos []workflowInfo
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".bcl" {
			continue
		}
		src, err := fsys.ReadFile(path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		defs, meta, err := parseBCLWorkflows(src)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		for i, def := range defs {
			if _, err := app.LoadWorkflow(def); err != nil {
				return nil, fmt.Errorf("%s: %w", e.Name(), err)
			}
			infos = append(infos, meta[i])
		}
	}
	return infos, nil
}

type bclBlock struct {
	Type string         `json:"type"`
	ID   string         `json:"id"`
	Body map[string]any `json:"body"`
}

// decode copies a BCL value into a vayu struct (ints become float64 exactly
// as workflow node configs expect).
func decode(in any, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func children(body map[string]any, kind string) ([]bclBlock, error) {
	raw, ok := body[kind]
	if !ok {
		return nil, nil
	}
	var out []bclBlock
	return out, decode(raw, &out)
}

func parseBCLWorkflows(src []byte) ([]vayu.WorkflowDef, []workflowInfo, error) {
	doc, err := bcl.CompileBytes(src, &bcl.Options{Strict: true})
	if err != nil {
		return nil, nil, err
	}
	var defs []vayu.WorkflowDef
	var metas []workflowInfo
	for _, raw := range doc.Blocks {
		var blk bclBlock
		if err := decode(raw, &blk); err != nil {
			return nil, nil, err
		}
		if blk.Type != "workflow" {
			continue
		}
		def := vayu.WorkflowDef{Name: blk.ID}
		triggers, err := children(blk.Body, "trigger")
		if err != nil {
			return nil, nil, err
		}
		for _, t := range triggers {
			var td vayu.TriggerDef
			if err := decode(t.Body, &td); err != nil {
				return nil, nil, err
			}
			td.Type = t.ID
			def.Triggers = append(def.Triggers, td)
		}
		nodes, err := children(blk.Body, "node")
		if err != nil {
			return nil, nil, err
		}
		for _, n := range nodes {
			var nd vayu.NodeDef
			if err := decode(n.Body, &nd); err != nil {
				return nil, nil, fmt.Errorf("node %q: %w", n.ID, err)
			}
			nd.Name = n.ID
			def.Nodes = append(def.Nodes, nd)
		}
		edges, err := children(blk.Body, "edge")
		if err != nil {
			return nil, nil, err
		}
		for _, e := range edges {
			var ed vayu.EdgeDef
			if err := decode(e.Body, &ed); err != nil {
				return nil, nil, fmt.Errorf("edge %q: %w", e.ID, err)
			}
			def.Edges = append(def.Edges, ed)
		}
		if s, ok := blk.Body["setting"]; ok {
			if err := decode(s, &def.Settings); err != nil {
				return nil, nil, err
			}
		}
		info := workflowInfo{Name: def.Name, Sample: map[string]any{}}
		info.Title, _ = blk.Body["title"].(string)
		if info.Title == "" {
			info.Title = def.Name
		}
		info.Description, _ = blk.Body["description"].(string)
		info.Expect, _ = blk.Body["expect"].(string)
		info.Internal, _ = blk.Body["internal"].(bool)
		if sm, ok := blk.Body["sample"].(map[string]any); ok {
			info.Sample = sm
		}
		info.UI, _ = blk.Body["ui"].(map[string]any)
		for _, t := range def.Triggers {
			if t.Type == "http.route" || t.Type == "http.webhook" {
				info.Method, info.Path = t.Method, t.Path
			}
		}
		for _, n := range def.Nodes {
			info.Nodes = append(info.Nodes, nodeInfo{Name: n.Name, Type: n.Type})
		}
		for _, e := range def.Edges {
			info.Edges = append(info.Edges, edgeInfo{From: e.From, To: e.To, Port: e.Port, Label: e.Label})
		}
		defs = append(defs, def)
		metas = append(metas, info)
	}
	if len(defs) == 0 {
		return nil, nil, fmt.Errorf("no workflow blocks found")
	}
	return defs, metas, nil
}
