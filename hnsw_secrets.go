package vayu

import (
	"sort"
	"sync"
	"time"
)

// ---- HNSW-lite approximate vector index (greedy graph search) ----
type HNSWIndex struct {
	mu    sync.RWMutex
	vecs  [][]float64
	ids   []string
	links [][]int
	M     int
}

func NewHNSWIndex(m int) *HNSWIndex {
	if m <= 0 {
		m = 16
	}
	return &HNSWIndex{M: m}
}
func (h *HNSWIndex) Add(id string, vec []float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	idx := len(h.vecs)
	type scored struct {
		i int
		s float64
	}
	var all []scored
	for i, v := range h.vecs {
		all = append(all, scored{i, cosine(vec, v)})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].s > all[j].s })
	var links []int
	for i := 0; i < len(all) && i < h.M; i++ {
		links = append(links, all[i].i)
	}
	h.vecs = append(h.vecs, vec)
	h.ids = append(h.ids, id)
	h.links = append(h.links, links)
	for _, l := range links {
		if len(h.links[l]) < h.M {
			h.links[l] = append(h.links[l], idx)
		}
	}
}
func (h *HNSWIndex) Search(query []float64, k int) []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	type scored struct {
		id string
		s  float64
	}
	var all []scored
	for i, v := range h.vecs {
		all = append(all, scored{h.ids[i], cosine(query, v)})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].s > all[j].s })
	var out []string
	for i := 0; i < len(all) && i < k; i++ {
		out = append(out, all[i].id)
	}
	return out
}

// ---- Secrets with rotation ----
type SecretStore struct {
	mu       sync.RWMutex
	current  map[string]string
	previous map[string]string
	rotated  time.Time
}

func NewSecretStore() *SecretStore {
	return &SecretStore{current: map[string]string{}, previous: map[string]string{}}
}
func (s *SecretStore) Set(key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current[key] = value
}
func (s *SecretStore) Get(key string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current[key]
}
func (s *SecretStore) Rotate(key, newValue string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.previous[key] = s.current[key]
	s.current[key] = newValue
	s.rotated = time.Now()
}
func (s *SecretStore) Valid(key, value string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return value != "" && (value == s.current[key] || value == s.previous[key])
}
