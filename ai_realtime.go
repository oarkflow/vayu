package vayu

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ---- LLM provider + workflow nodes ----

// LLMProvider is the plugin point for AI providers (OpenAI, Anthropic,
// local models...). Built-in: OpenAI-compatible HTTP provider + mock.
type LLMProvider interface {
	Chat(model string, messages []Map) (string, error)
	Embed(model, text string) ([]float64, error)
}

type openAIProvider struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
}

// OpenAICompatible creates a provider for OpenAI-compatible APIs.
func OpenAICompatible(baseURL, apiKey string) LLMProvider {
	// Kavach: the API key is bound to the configured origin — egress
	// allowlist = that host only, pinned-IP dial, redirects to any
	// other host refused. A literally-configured loopback/private
	// base (local model) is the explicit AllowPrivate opt-in.
	p := policyForConfiguredURL(baseURL)
	p.Timeout = 60 * time.Second
	return &openAIProvider{BaseURL: strings.TrimSuffix(baseURL, "/"), APIKey: apiKey,
		Client: p.HTTPClient()}
}

// OpenAICompatibleWithPolicy is OpenAICompatible under an explicit
// egress policy (e.g. an allowlist covering a redirecting gateway).
func OpenAICompatibleWithPolicy(baseURL, apiKey string, policy EgressPolicy) LLMProvider {
	return &openAIProvider{BaseURL: strings.TrimSuffix(baseURL, "/"), APIKey: apiKey,
		Client: policy.HTTPClient()}
}

func (p *openAIProvider) post(path string, payload Map) (Map, error) {
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", p.BaseURL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out Map
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *openAIProvider) Chat(model string, messages []Map) (string, error) {
	out, err := p.post("/chat/completions", Map{"model": model, "messages": messages})
	if err != nil {
		return "", err
	}
	choices, _ := out["choices"].([]any)
	if len(choices) == 0 {
		return "", fmt.Errorf("llm: no choices")
	}
	msg, _ := choices[0].(map[string]any)["message"].(map[string]any)
	content, _ := msg["content"].(string)
	return content, nil
}

func (p *openAIProvider) Embed(model, text string) ([]float64, error) {
	out, err := p.post("/embeddings", Map{"model": model, "input": text})
	if err != nil {
		return nil, err
	}
	data, _ := out["data"].([]any)
	if len(data) == 0 {
		return nil, fmt.Errorf("llm: no embedding")
	}
	raw, _ := data[0].(map[string]any)["embedding"].([]any)
	vec := make([]float64, len(raw))
	for i, v := range raw {
		vec[i], _ = v.(float64)
	}
	return vec, nil
}

// MockLLM for tests/dev (deterministic).
type MockLLM struct{}

func (MockLLM) Chat(model string, messages []Map) (string, error) {
	if len(messages) > 0 {
		return "mock: " + fmt.Sprint(messages[len(messages)-1]["content"]), nil
	}
	return "mock", nil
}
func (MockLLM) Embed(model, text string) ([]float64, error) {
	vec := make([]float64, 8)
	for i, r := range text {
		vec[i%8] += float64(r) / 1000
	}
	return vec, nil
}

// RegisterLLM installs llm.chat / llm.embed workflow nodes.
func (a *App) RegisterLLM(p LLMProvider) *App {
	a.llm = p
	a.RegisterNode("llm.chat", func(c Ctx) error {
		model, _ := c.Var("model").(string)
		prompt, _ := c.Var("prompt").(string)
		if prompt == "" {
			prompt = string(c.Body())
		}
		out, err := p.Chat(model, []Map{{"role": "user", "content": prompt}})
		if err != nil {
			return err
		}
		c.Var("llm_output", out)
		a.Metrics().Inc("llm_requests_total", Map{"op": "chat"})
		return nil
	})
	a.RegisterNode("llm.embed", func(c Ctx) error {
		model, _ := c.Var("model").(string)
		text, _ := c.Var("text").(string)
		vec, err := p.Embed(model, text)
		if err != nil {
			return err
		}
		c.Var("embedding", vec)
		a.Metrics().Inc("llm_requests_total", Map{"op": "embed"})
		return nil
	})
	return a
}

func (a *App) LLM() LLMProvider { return a.llm }

// ---- Vector search (embedded, cosine; HNSW-lite interface) ----

type VectorIndex struct {
	mu    sync.RWMutex
	items map[string]vectorItem
}
type vectorItem struct {
	vec  []float64
	meta Map
}

func NewVectorIndex() *VectorIndex { return &VectorIndex{items: map[string]vectorItem{}} }

func (v *VectorIndex) Add(id string, vec []float64, meta Map) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.items[id] = vectorItem{vec, meta}
}
func (v *VectorIndex) Delete(id string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.items, id)
}

type VectorResult struct {
	ID    string
	Score float64
	Meta  Map
}

func cosine(a, b []float64) float64 {
	var dot, na, nb float64
	for i := 0; i < len(a) && i < len(b); i++ {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// Search returns top-k nearest by cosine similarity.
func (v *VectorIndex) Search(query []float64, k int) []VectorResult {
	v.mu.RLock()
	defer v.mu.RUnlock()
	results := make([]VectorResult, 0, len(v.items))
	for id, item := range v.items {
		results = append(results, VectorResult{id, cosine(query, item.vec), item.meta})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Score > results[j].Score })
	if k > 0 && len(results) > k {
		results = results[:k]
	}
	return results
}

func (a *App) Vectors() *VectorIndex {
	if a.vectors == nil {
		a.vectors = NewVectorIndex()
	}
	return a.vectors
}

// ---- Realtime rooms / presence ----

type Room struct {
	Name    string
	mu      sync.Mutex
	members map[string]func(data any)
}

func (r *Room) Join(id string, fn func(data any)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.members == nil {
		r.members = map[string]func(any){}
	}
	r.members[id] = fn
}
func (r *Room) Leave(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.members, id)
}
func (r *Room) Broadcast(data any) {
	r.mu.Lock()
	fns := make([]func(any), 0, len(r.members))
	for _, fn := range r.members {
		fns = append(fns, fn)
	}
	r.mu.Unlock()
	for _, fn := range fns {
		go fn(data)
	}
}
func (r *Room) Presence() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.members))
	for id := range r.members {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Room returns (creating if needed) a named realtime room.
func (a *App) Room(name string) *Room {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rooms == nil {
		a.rooms = map[string]*Room{}
	}
	if r, ok := a.rooms[name]; ok {
		return r
	}
	r := &Room{Name: name}
	a.rooms[name] = r
	return r
}

// ---- WebTransport-style datagram API ----

// DatagramHandler registers a QUIC datagram handler with room routing:
// payload prefix "room:<name>:" broadcasts to room members.
func (a *App) DatagramRooms() *App {
	a.HandleDatagram(func(remote string, data []byte, send func([]byte) error) {
		s := string(data)
		if strings.HasPrefix(s, "room:") {
			rest := s[5:]
			if i := strings.Index(rest, ":"); i > 0 {
				a.Room(rest[:i]).Broadcast(rest[i+1:])
				return
			}
		}
		_ = send(data) // echo
	})
	return a
}
