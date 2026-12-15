package vayu

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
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
func (a *App) HTTPPollTrigger(url string, interval time.Duration, onlyOnChange bool, h Handler) {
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
				resp, err := http.Get(url) //nolint:bodyclose
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				s := string(body)
				if !onlyOnChange || s != last {
					last = s
					a.runTrigger("poll:"+url, h, map[string]any{
						"url": url, "status": resp.StatusCode, "body": s,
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
func (a *App) RSSTrigger(url string, interval time.Duration, h Handler) {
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
				resp, err := http.Get(url) //nolint:bodyclose
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
				resp.Body.Close()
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

// SSETrigger streams app events (app.Emit) to SSE clients.
func (a *App) SSETrigger(path, eventName string) {
	a.Get(path, func(c Ctx) error {
		if err := c.StartSSE(); err != nil {
			return err
		}
		ch := make(chan any, 16)
		a.OnEvent(eventName, func(ec Ctx) error {
			select {
			case ch <- ec.Var("data"):
			default:
			}
			return nil
		})
		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()
		for {
			select {
			case <-c.Context().Done():
				return nil
			case <-heartbeat.C:
				if err := c.SSEComment("ping"); err != nil {
					return nil
				}
			case data := <-ch:
				if err := c.SSEvent(eventName, data); err != nil {
					return nil
				}
			}
		}
	})
}
