package vayu

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/oarkflow/vayu/json"
)

// Additional workflow triggers: webhook, file watch, HTTP poll, RSS.

func (a *App) workflowHandler(name string) (Handler, bool) {
	for _, def := range a.Workflows() {
		if def.Name == name {
			d := def
			return func(c Ctx) error {
				cc := c.(*ctx)
				return a.executeWorkflowDef(cc, d)
			}, true
		}
	}
	return nil, false
}

// WebhookTrigger mounts a workflow on a webhook path (any method).
// The request body/headers flow into the workflow; the workflow's
// response (http.respond node) is returned.
func (a *App) WebhookTrigger(path, workflowName string) {
	handler := func(c Ctx) error {
		h, ok := a.workflowHandler(workflowName)
		if !ok {
			return Err(404, "workflow not found: "+workflowName)
		}
		return h(c)
	}
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "QUERY"} {
		a.Route(m, path).Then(handler)
	}
}

// FileWatchTrigger runs handler when a file's modtime/size changes.
func (a *App) FileWatchTrigger(path string, interval time.Duration, h Handler) {
	if interval <= 0 {
		interval = time.Second
	}
	go func() {
		var lastMod time.Time
		var lastSize int64 = -1
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-a.done:
				return
			case <-tick.C:
				info, err := os.Stat(path)
				if err != nil {
					continue
				}
				if info.ModTime() != lastMod || info.Size() != lastSize {
					if lastSize != -1 {
						data, _ := os.ReadFile(path)
						a.runTrigger("file:"+path, h, map[string]any{
							"path": path, "size": info.Size(),
							"content": string(data),
						})
					}
					lastMod, lastSize = info.ModTime(), info.Size()
				}
			}
		}
	}()
}

// HTTPPollTrigger GETs a URL on an interval and runs handler with the
// response body when it changes (or every time if onlyOnChange=false).
// HTTPPollTrigger polls under the default egress policy
// (private/loopback/metadata denied). Use HTTPPollTriggerWithPolicy
// with AllowPrivate for trusted internal endpoints.
func (a *App) HTTPPollTrigger(url string, interval time.Duration, onlyOnChange bool, h Handler) {
	a.HTTPPollTriggerWithPolicy(url, interval, onlyOnChange, EgressPolicy{MaxBytes: 1 << 20}, h)
}

func (a *App) HTTPPollTriggerWithPolicy(url string, interval time.Duration, onlyOnChange bool, policy EgressPolicy, h Handler) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		var last string
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-a.done:
				return
			case <-tick.C:
				resp, err := Fetch(context.Background(), policy, FetchReq{Method: "GET", URL: url})
				if err != nil {
					continue
				}
				s := string(resp.Body)
				if !onlyOnChange || s != last {
					last = s
					a.runTrigger("poll:"+url, h, map[string]any{
						"url": url, "status": resp.Status, "body": s,
					})
				}
			}
		}
	}()
}

type rssFeed struct {
	Channel struct {
		Items []struct {
			Title string `xml:"title"`
			Link  string `xml:"link"`
			GUID  string `xml:"guid"`
		} `xml:"item"`
	} `xml:"channel"`
}

// RSSTrigger polls an RSS feed and runs handler for each new item.
// RSSTrigger polls under the default egress policy (feed URLs are
// user-influenced: private targets denied, redirects revalidated).
func (a *App) RSSTrigger(url string, interval time.Duration, h Handler) {
	a.RSSTriggerWithPolicy(url, interval, EgressPolicy{MaxBytes: 2 << 20}, h)
}

func (a *App) RSSTriggerWithPolicy(url string, interval time.Duration, policy EgressPolicy, h Handler) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	go func() {
		seen := map[string]bool{}
		first := true
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-a.done:
				return
			case <-tick.C:
				resp, err := Fetch(context.Background(), policy, FetchReq{Method: "GET", URL: url})
				if err != nil {
					continue
				}
				body := resp.Body
				var feed rssFeed
				if xml.Unmarshal(body, &feed) != nil {
					continue
				}
				for _, item := range feed.Channel.Items {
					id := item.GUID
					if id == "" {
						id = item.Link
					}
					if !seen[id] {
						seen[id] = true
						if !first {
							a.runTrigger("rss:"+url, h, map[string]any{
								"title": strings.TrimSpace(item.Title),
								"link":  item.Link, "guid": id,
							})
						}
					}
				}
				first = false
			}
		}
	}()
}

// WebSocketTrigger runs a workflow per WebSocket message; the
// workflow's "result" var (or response body) is sent back.
func (a *App) WebSocketTrigger(path, workflowName string) {
	a.Get(path, func(c Ctx) error {
		if !a.ProtocolEnabled(WebSocketProto) {
			return Err(404, "websocket protocol disabled")
		}
		ws, err := c.WebSocket()
		if err != nil {
			return err
		}
		defer ws.Close()
		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return nil
			}
			h, ok := a.workflowHandler(workflowName)
			if !ok {
				_ = ws.WriteMessage(1, []byte(`{"error":"workflow not found"}`))
				continue
			}
			runCtx := newCtx(a)
			runCtx.method = "WEBSOCKET"
			runCtx.path = path
			runCtx.body = msg
			if err := h(runCtx); err != nil {
				_ = ws.WriteMessage(1, []byte(`{"error":"`+err.Error()+`"}`))
				continue
			}
			reply := runCtx.respBody
			if len(reply) == 0 {
				reply = []byte(fmt.Sprint(runCtx.Var("result")))
			}
			if err := ws.WriteMessage(1, reply); err != nil {
				return nil
			}
		}
	})
}

type streamedEvent struct {
	Event string `json:"event"`
	Data  any    `json:"data"`
}

// SSETrigger streams app events (app.Emit) to SSE clients over Server-Sent Events,
// cleanly unsubscribing on disconnect or shutdown. If no events are specified,
// it subscribes to "*" (all emitted events).
func (a *App) SSETrigger(path string, events ...string) {
	if len(events) == 0 {
		events = []string{"*"}
	}
	a.Get(path, func(c Ctx) error {
		if !a.ProtocolEnabled(SSEProto) {
			return Err(404, "sse protocol disabled")
		}
		if err := c.StartSSE(); err != nil {
			return err
		}
		ch := make(chan streamedEvent, 64)
		unsubs := make([]func(), 0, len(events))
		for _, ev := range events {
			unsubs = append(unsubs, a.SubscribeEvent(ev, func(ec Ctx) error {
				evName, _ := ec.Var("event").(string)
				if evName == "" {
					evName = ev
				}
				select {
				case ch <- streamedEvent{Event: evName, Data: ec.Var("data")}:
				default:
				}
				return nil
			}))
		}
		defer func() {
			for _, u := range unsubs {
				u()
			}
		}()
		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()
		for {
			select {
			case <-a.done:
				return nil
			case <-c.Context().Done():
				return nil
			case <-heartbeat.C:
				if err := c.SSEComment("ping"); err != nil {
					return nil
				}
			case ev := <-ch:
				if err := c.SSEvent(ev.Event, ev.Data); err != nil {
					return nil
				}
			}
		}
	})
}

// WSEventTrigger streams app events (app.Emit) over WebSocket as JSON frames
// and optionally accepts incoming {"event":"...","data":...} JSON messages to
// trigger app.Emit. Cleanly unsubscribes on disconnect or shutdown.
func (a *App) WSEventTrigger(path string, events ...string) {
	if len(events) == 0 {
		events = []string{"*"}
	}
	a.Get(path, func(c Ctx) error {
		if !a.ProtocolEnabled(WebSocketProto) {
			return Err(404, "websocket protocol disabled")
		}
		ws, err := c.WebSocket()
		if err != nil {
			return err
		}
		defer ws.Close()

		ch := make(chan streamedEvent, 64)
		unsubs := make([]func(), 0, len(events))
		for _, ev := range events {
			unsubs = append(unsubs, a.SubscribeEvent(ev, func(ec Ctx) error {
				evName, _ := ec.Var("event").(string)
				if evName == "" {
					evName = ev
				}
				select {
				case ch <- streamedEvent{Event: evName, Data: ec.Var("data")}:
				default:
				}
				return nil
			}))
		}
		defer func() {
			for _, u := range unsubs {
				u()
			}
		}()

		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			for {
				_, raw, err := ws.ReadMessage()
				if err != nil {
					return
				}
				var msg streamedEvent
				if json.Unmarshal(raw, &msg) == nil && msg.Event != "" {
					a.Emit(msg.Event, msg.Data)
				}
			}
		}()

		for {
			select {
			case <-a.done:
				return nil
			case <-c.Context().Done():
				return nil
			case <-readDone:
				return nil
			case ev := <-ch:
				b, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				if err := ws.WriteMessage(1, b); err != nil {
					return nil
				}
			}
		}
	})
}
