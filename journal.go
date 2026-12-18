package vayu

import (
	"bufio"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// Durable execution journal: append-only JSONL log of workflow execution
// lifecycle events. Survives process restarts; incomplete executions
// (started, never finished) are detectable for replay/alerting.

type journal struct {
	mu   sync.Mutex
	file *os.File
	path string
}

type journalEvent struct {
	Type      string         `json:"type"` // started|step|finished
	ID        int64          `json:"id"`
	Workflow  string         `json:"workflow"`
	Status    string         `json:"status,omitempty"`
	Error     string         `json:"error,omitempty"`
	Vars      map[string]any `json:"vars,omitempty"`
	Outputs   map[string]any `json:"outputs,omitempty"`
	Timestamp time.Time      `json:"ts"`
}

// EnableJournal opens (creating if needed) the execution journal in dir.
func (a *App) EnableJournal(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "executions.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	a.journal = &journal{file: f, path: path}
	return nil
}

func (a *App) journalWrite(ev journalEvent) {
	if a.journal == nil {
		return
	}
	ev.Timestamp = time.Now()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	a.journal.mu.Lock()
	_, _ = a.journal.file.Write(append(b, '\n'))
	_ = a.journal.file.Sync()
	a.journal.mu.Unlock()
}

// JournalEvents reads all journal events (oldest first).
func (a *App) JournalEvents() ([]journalEvent, error) {
	if a.journal == nil {
		return nil, nil
	}
	f, err := os.Open(a.journal.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []journalEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var ev journalEvent
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out, sc.Err()
}

// IncompleteExecutions returns executions that started but never
// finished (crash/interruption candidates for replay).
func (a *App) IncompleteExecutions() ([]journalEvent, error) {
	events, err := a.JournalEvents()
	if err != nil {
		return nil, err
	}
	finished := map[int64]bool{}
	for _, ev := range events {
		if ev.Type == "finished" {
			finished[ev.ID] = true
		}
	}
	var out []journalEvent
	for _, ev := range events {
		if ev.Type == "started" && !finished[ev.ID] {
			out = append(out, ev)
		}
	}
	return out, nil
}

// ResumeWorkflow re-executes a JSON workflow, skipping nodes the journal
// shows already completed in the given execution (durable resume after
// a crash). Completed side-effecting nodes are not re-run; execution
// continues from their successors. Vars/outputs snapshots recorded at
// each completed step are restored before resuming, so downstream
// nodes see the crashed run's state.
func (a *App) ResumeWorkflow(c *ctx, def *WorkflowDef, executionID int64) error {
	events, err := a.JournalEvents()
	if err != nil {
		return err
	}
	skip := map[string]bool{}
	for _, ev := range events {
		if ev.Type == "step" && ev.ID == executionID && ev.Status == "succeeded" {
			skip[ev.Error] = true // node name stored in Error field for step events
			if ev.Vars != nil {
				if c.vars == nil {
					c.vars = map[string]any{}
				}
				for k, v := range ev.Vars {
					c.vars[k] = v
				}
			}
			if ev.Outputs != nil {
				if c.outputs == nil {
					c.outputs = map[string]any{}
				}
				for k, v := range ev.Outputs {
					c.outputs[k] = v
				}
			}
		}
	}
	if c.locals == nil {
		c.locals = map[string]any{}
	}
	c.locals["resume_skip"] = skip
	return a.executeWorkflowDef(c, def)
}
