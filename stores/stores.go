// Package stores holds Vayu's storage abstraction and built-in
// implementations (memory, file, null). Redis/SQL/S3 are plugins
// implementing the same Store interface.
package stores

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ---- Generic Store interface ----
//
// Store is THE storage abstraction: sessions, cache, rate limits,
// feature flags, etc. all sit on it. Built-in: MemoryStore (default),
// FileStore, NullStore. Plugins: Redis/SQL/S3 implementations.

type Store interface {
	Get(key string) ([]byte, bool)
	Set(key string, value []byte, ttl time.Duration) error
	Delete(key string) error
	Has(key string) bool
	Keys(prefix string) []string
	Clear() error
}

// MemoryStore: default, TTL + janitor + max-entries eviction.
type MemoryStore struct {
	mu         sync.RWMutex
	items      map[string]storeItem
	MaxEntries int
}
type storeItem struct {
	value   []byte
	expires time.Time
}

func NewMemoryStore() *MemoryStore {
	s := &MemoryStore{items: map[string]storeItem{}}
	go s.janitor()
	return s
}
func (s *MemoryStore) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		s.mu.Lock()
		for k, it := range s.items {
			if !it.expires.IsZero() && now.After(it.expires) {
				delete(s.items, k)
			}
		}
		s.mu.Unlock()
	}
}
func (s *MemoryStore) Get(key string) ([]byte, bool) {
	s.mu.RLock()
	it, ok := s.items[key]
	s.mu.RUnlock()
	if !ok || (!it.expires.IsZero() && time.Now().After(it.expires)) {
		return nil, false
	}
	return append([]byte{}, it.value...), true
}
func (s *MemoryStore) Set(key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.MaxEntries > 0 && len(s.items) >= s.MaxEntries {
		// evict arbitrary oldest-ish (first key)
		for k := range s.items {
			delete(s.items, k)
			break
		}
	}
	it := storeItem{value: append([]byte{}, value...)}
	if ttl > 0 {
		it.expires = time.Now().Add(ttl)
	}
	s.items[key] = it
	return nil
}
func (s *MemoryStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
	return nil
}
func (s *MemoryStore) Has(key string) bool { _, ok := s.Get(key); return ok }
func (s *MemoryStore) Keys(prefix string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for k := range s.items {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
func (s *MemoryStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = map[string]storeItem{}
	return nil
}

// FileStore: one JSON file per key under dir, atomic writes, TTL in file.
type FileStore struct {
	Dir string
	mu  sync.Mutex
}

func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &FileStore{Dir: dir}, nil
}

type fileEntry struct {
	Value   []byte    `json:"v"`
	Expires time.Time `json:"exp,omitempty"`
}

func (s *FileStore) path(key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(s.Dir, base64.RawURLEncoding.EncodeToString(h[:])+".json")
}
func (s *FileStore) Get(key string) ([]byte, bool) {
	b, err := os.ReadFile(s.path(key))
	if err != nil {
		return nil, false
	}
	var e fileEntry
	if json.Unmarshal(b, &e) != nil {
		return nil, false
	}
	if !e.Expires.IsZero() && time.Now().After(e.Expires) {
		os.Remove(s.path(key))
		return nil, false
	}
	return e.Value, true
}
func (s *FileStore) Set(key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := fileEntry{Value: value}
	if ttl > 0 {
		e.Expires = time.Now().Add(ttl)
	}
	b, _ := json.Marshal(e)
	tmp := s.path(key) + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(key))
}
func (s *FileStore) Delete(key string) error { return os.Remove(s.path(key)) }
func (s *FileStore) Has(key string) bool     { _, ok := s.Get(key); return ok }
func (s *FileStore) Keys(prefix string) []string {
	// hashed filenames: prefix filtering not possible; return all files
	entries, _ := os.ReadDir(s.Dir)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
func (s *FileStore) Clear() error {
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		os.Remove(filepath.Join(s.Dir, e.Name()))
	}
	return nil
}

// NullStore discards everything (testing/disabled).
type NullStore struct{}

func (NullStore) Get(string) ([]byte, bool)               { return nil, false }
func (NullStore) Set(string, []byte, time.Duration) error { return nil }
func (NullStore) Delete(string) error                     { return nil }
func (NullStore) Has(string) bool                         { return false }
func (NullStore) Keys(string) []string                    { return nil }
func (NullStore) Clear() error                            { return nil }

// StoreJSON helpers.
func SetJSON(s Store, key string, v any, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Set(key, b, ttl)
}
func GetJSON(s Store, key string, v any) bool {
	b, ok := s.Get(key)
	if !ok {
		return false
	}
	return json.Unmarshal(b, v) == nil
}
