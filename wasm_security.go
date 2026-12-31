package vayu

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"mime"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// WasmSecurityConfig configures sandboxed WASM request/response security inspection.
type WasmSecurityConfig struct {
	MiddlewareBaseConfig
	Module             *WasmModule
	Runtime            *WasmRuntime
	RequestExport      string // default "inspect_request(ptr, len) -> status (0=allow)"
	ResponseExport     string // default "inspect_response(status, ptr, len) -> status (0=allow)"
	MemoryOffset       int    // default 1024
	FuelLimit          int    // default 500_000
	MemoryCap          int    // default 4 MiB
	BuiltinWAF         bool   // fast pre-check for null bytes, path traversal, CRLF injection
	SetSecurityHeaders bool   // emit nosniff / X-Frame-Options / Referrer-Policy
	// AllowMissingModule explicitly opts out of fail-closed behaviour
	// when Module/exports are absent (headers/WAF only). Default false:
	// a configured security policy that cannot run denies requests.
	AllowMissingModule bool
}

func cloneWasmModule(src *WasmModule) *WasmModule {
	if src == nil {
		return nil
	}
	mem := make([]byte, len(src.memory))
	copy(mem, src.memory)
	globs := make([]uint64, len(src.globals))
	copy(globs, src.globals)
	return &WasmModule{
		types:   src.types,
		funcs:   src.funcs,
		exports: src.exports,
		memory:  mem,
		globals: globs,
	}
}

// zeroWasmModule wipes pooled memory/globals before reuse so one
// request's data/keys never leak into the next.
func zeroWasmModule(m *WasmModule) {
	if m == nil {
		return
	}
	for i := range m.memory {
		m.memory[i] = 0
	}
	for i := range m.globals {
		m.globals[i] = 0
	}
}

// WasmSecurity enforces capability-sandboxed WASM request and response security policies
// with per-invocation pooled module memory (race-free under concurrency).
func WasmSecurity(cfg WasmSecurityConfig) Middleware {
	if cfg.MemoryOffset <= 0 {
		cfg.MemoryOffset = 1024
	}
	if cfg.FuelLimit <= 0 {
		cfg.FuelLimit = 500_000
	}
	if cfg.MemoryCap <= 0 {
		cfg.MemoryCap = 4 << 20
	}
	if cfg.RequestExport == "" {
		cfg.RequestExport = "inspect_request"
	}
	if cfg.ResponseExport == "" {
		cfg.ResponseExport = "inspect_response"
	}
	rt := cfg.Runtime
	if rt == nil {
		rt = &WasmRuntime{
			Fuel:      cfg.FuelLimit,
			MemoryCap: cfg.MemoryCap,
		}
	}
	var modPool sync.Pool
	if cfg.Module != nil {
		modPool.New = func() any { return cloneWasmModule(cfg.Module) }
	}

	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if cfg.BuiltinWAF {
				if err := runBuiltinWAF(c); err != nil {
					return cfg.fail(c, err)
				}
			}
			if cfg.SetSecurityHeaders {
				c.Set("X-Content-Type-Options", "nosniff")
				c.Set("X-Frame-Options", "DENY")
				c.Set("Referrer-Policy", "no-referrer")
			}

			var m *WasmModule
			if cfg.Module == nil && !cfg.AllowMissingModule {
				return cfg.fail(c, NewError("internal", "wasm security module not configured"))
			}
			if cfg.Module != nil {
				m = modPool.Get().(*WasmModule)
				defer func() { zeroWasmModule(m); modPool.Put(m) }()
				if _, hasReq := m.exports[cfg.RequestExport]; !hasReq && !cfg.AllowMissingModule {
					return cfg.fail(c, NewError("internal", "wasm security request export missing"))
				} else if hasReq {
					body := c.Body()
					need := cfg.MemoryOffset + len(c.Method()) + 1 + len(c.Path()) + 1 + len(body)
					if need > len(m.memory) {
						return cfg.fail(c, NewError("bad_request", "request exceeds wasm security memory"))
					}
					pos := cfg.MemoryOffset
					pos += copy(m.memory[pos:], c.Method())
					m.memory[pos] = '\n'
					pos++
					pos += copy(m.memory[pos:], c.Path())
					m.memory[pos] = '\n'
					pos++
					pos += copy(m.memory[pos:], body)
					totalLen := pos - cfg.MemoryOffset

					res, err := rt.Call(m, cfg.RequestExport, uint64(cfg.MemoryOffset), uint64(totalLen))
					if err != nil {
						return cfg.fail(c, NewError("forbidden", "wasm security policy error: "+err.Error()))
					}
					if len(res) > 0 && res[0] != 0 {
						status := int(res[0])
						if status < 400 || status > 599 {
							status = 403
						}
						return cfg.fail(c, Err(status, "blocked by wasm request security policy"))
					}
				}
			}

			if err := next(c); err != nil {
				return err
			}

			if m != nil {
				if _, hasResp := m.exports[cfg.ResponseExport]; !hasResp && !cfg.AllowMissingModule {
					c.SetResponseBody(nil)
					return cfg.fail(c, NewError("internal", "wasm security response export missing"))
				} else if hasResp {
					c.MaterializeBody()
					respBody := c.ResponseBody()
					if cfg.MemoryOffset+len(respBody) <= len(m.memory) {
						copy(m.memory[cfg.MemoryOffset:], respBody)
						res, err := rt.Call(m, cfg.ResponseExport, uint64(c.StatusCode()), uint64(cfg.MemoryOffset), uint64(len(respBody)))
						if err != nil {
							return cfg.fail(c, NewError("internal", "wasm response security error: "+err.Error()))
						}
						if len(res) > 0 && res[0] != 0 {
							status := int(res[0])
							if status < 400 || status > 599 {
								status = 403
							}
							c.SetResponseBody(nil)
							return cfg.fail(c, Err(status, "blocked by wasm response security policy"))
						}
					}
				}
			}
			return nil
		}
	}
}

func runBuiltinWAF(c Ctx) error {
	p := c.Path()
	if strings.ContainsRune(p, 0) || strings.Contains(p, "..") {
		return NewError("forbidden", "blocked by WAF: suspicious path")
	}
	for _, vs := range c.Headers() {
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n\x00") {
				return NewError("bad_request", "blocked by WAF: header injection")
			}
		}
	}
	return nil
}

// buildMinimalWasmModule builds a valid .wasm binary for tests (helper).
func encodeWasmULEB(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

func encodeWasmSection(id byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(id)
	buf.Write(encodeWasmULEB(uint32(len(payload))))
	buf.Write(payload)
	return buf.Bytes()
}

// unused binary import guard
var _ = binary.LittleEndian

// AssetIntegrity holds SHA-256 hex and SRI ("sha256-<base64>") for a static asset.
type AssetIntegrity struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	SRI    string `json:"sri"`
}

// StaticAssetManifest dynamically hashes an fs.FS (e.g. React/Vite dist/ or embed.FS),
// injects SRI integrity attributes into HTML, and builds a strict CSP header.
type StaticAssetManifest struct {
	FS         fs.FS                     `json:"-"`
	Assets     map[string]AssetIntegrity `json:"assets"` // URL path (e.g. "/app.js", "/assets/index-abc.js") -> hashes
	WasmPath   string                    `json:"wasm_path"`
	WasmSHA256 string                    `json:"wasm_sha256"`
	MainJSPath string                    `json:"main_js_path"`
	MainJSSHA  string                    `json:"main_js_sha256"`
	CSP        string                    `json:"-"`
}

// BuildStaticManifest walks fsys (os.DirFS("dist"), embed.FS, etc.) and computes
// SHA-256 + SRI hashes for all .js, .mjs, .css, and .wasm assets dynamically.
func BuildStaticManifest(fsys fs.FS, wasmURLPath, mainJSURLPath string) (*StaticAssetManifest, error) {
	m := &StaticAssetManifest{
		FS:         fsys,
		Assets:     make(map[string]AssetIntegrity),
		WasmPath:   wasmURLPath,
		MainJSPath: mainJSURLPath,
	}
	var scriptHashes []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && p != "." {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			return nil // never publish dotfiles (.env, .git, ...)
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".js" && ext != ".mjs" && ext != ".css" && ext != ".wasm" {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		hexSum := hex.EncodeToString(sum[:])
		sri := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
		urlPath := "/" + strings.TrimLeft(path.Clean(p), "/")
		m.Assets[urlPath] = AssetIntegrity{Path: urlPath, SHA256: hexSum, SRI: sri}
		if ext == ".js" || ext == ".mjs" {
			scriptHashes = append(scriptHashes, "'"+sri+"'")
			if m.MainJSPath == "" || urlPath == m.MainJSPath {
				m.MainJSPath = urlPath
				m.MainJSSHA = hexSum
			}
		}
		if ext == ".wasm" && (m.WasmPath == "" || urlPath == m.WasmPath) {
			m.WasmPath = urlPath
			m.WasmSHA256 = hexSum
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	scriptSrc := "'self' 'wasm-unsafe-eval'"
	if len(scriptHashes) > 0 {
		scriptSrc += " " + strings.Join(scriptHashes, " ")
	}
	m.CSP = "default-src 'self'; script-src " + scriptSrc + "; connect-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
	return m, nil
}

// MountStaticSecured dynamically serves a built frontend directory (React, Vite, etc.) or embed.FS
// with automatic SRI injection into HTML, Content-Type detection, and SPA index.html fallback.
func (a *App) MountStaticSecured(prefix string, manifest *StaticAssetManifest, extraWasm ...struct {
	Path string
	Data []byte
}) {
	if manifest == nil || manifest.FS == nil {
		a.Get(prefix, func(c Ctx) error {
			return NewError("internal", "static manifest not configured")
		})
		return
	}
	if manifest.Assets == nil {
		manifest.Assets = map[string]AssetIntegrity{}
	}
	if prefix == "" {
		prefix = "/"
	}
	for _, w := range extraWasm {
		if w.Path != "" && len(w.Data) > 0 {
			sum := sha256.Sum256(w.Data)
			hexSum := hex.EncodeToString(sum[:])
			sri := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
			manifest.Assets[w.Path] = AssetIntegrity{Path: w.Path, SHA256: hexSum, SRI: sri}
			manifest.WasmPath = w.Path
			manifest.WasmSHA256 = hexSum
			wData := w.Data
			a.Get(w.Path, func(c Ctx) error {
				c.SetContentType("application/wasm")
				return c.SendBytes(wData)
			})
		}
	}

	// Serve integrity manifest for browser WASM verification
	a.Get("/wasm/integrity.json", func(c Ctx) error {
		c.SetContentType("application/json")
		b, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		return c.SendBytes(b)
	})

	serveHTML := func(c Ctx) error {
		raw, err := fs.ReadFile(manifest.FS, "index.html")
		if err != nil {
			return NewError("not_found", "index.html not found")
		}
		html := string(raw)
		for urlPath, info := range manifest.Assets {
			if strings.HasSuffix(urlPath, ".js") || strings.HasSuffix(urlPath, ".mjs") {
				target := `src="` + urlPath + `"`
				if strings.Contains(html, target) && !strings.Contains(html, `integrity="`+info.SRI+`"`) {
					html = strings.ReplaceAll(html, target, target+` integrity="`+info.SRI+`" crossorigin="anonymous"`)
				}
			}
		}
		c.SetContentType("text/html; charset=utf-8")
		return c.SendString(html)
	}

	a.Get(prefix, serveHTML)
	base := strings.TrimRight(prefix, "/")
	a.Get(base+"/*asset", func(c Ctx) error {
		rel := strings.TrimLeft(path.Clean("/"+c.Params("asset")), "/")
		for _, seg := range strings.Split(rel, "/") {
			if strings.HasPrefix(seg, ".") && seg != "." {
				return NewError("not_found", "asset not found") // dotfiles denied
			}
		}
		if rel == "" || rel == "." || strings.Contains(rel, "..") {
			return serveHTML(c)
		}
		// Symlink parity with App.Static: an os.DirFS symlink could
		// escape the served root, so symlinked components are refused.
		if err := rejectSymlinkPath(manifest.FS, rel); err != nil {
			return NewError("not_found", "asset not found")
		}
		data, err := fs.ReadFile(manifest.FS, rel)
		if err != nil {
			// SPA fallback for client-side routes (e.g. React Router)
			if !strings.Contains(filepath.Base(rel), ".") {
				return serveHTML(c)
			}
			return NewError("not_found", "asset not found")
		}
		ct := mime.TypeByExtension(filepath.Ext(rel))
		switch strings.ToLower(filepath.Ext(rel)) {
		case ".wasm":
			ct = "application/wasm"
		case ".js", ".mjs":
			ct = "application/javascript; charset=utf-8"
		case ".css":
			ct = "text/css; charset=utf-8"
		case ".html":
			return serveHTML(c)
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		c.SetContentType(ct)
		return c.SendBytes(data)
	})
}

// WasmSession holds an ephemeral per-session key derived via ECDH
// P-256 + HKDF-SHA256. NOTE: this is cooperative-client obfuscation,
// NOT client attestation. Any client that can fetch the page can
// perform the same handshake; the server learns nothing about whether
// a real browser/WASM module is on the other end. It raises the cost
// of casual scraping/replay and binds requests to an ephemeral key —
// it must never be the sole authorization for sensitive actions.
type WasmSession struct {
	ID      string
	Key     []byte // 32-byte HKDF-derived session key (v2 protocol)
	Keys    [4]uint32
	Expires time.Time
}

// WasmSessionStore manages ephemeral ECDH-derived cooperative-client
// session keys. Hash "binding" only checks the client *claims* the
// expected asset hashes; a non-browser client can claim anything.
type WasmSessionStore struct {
	mu               sync.RWMutex
	sessions         map[string]WasmSession
	ttl              time.Duration
	expectedWasmHash string
	expectedJSHash   string
	MaxSessions      int // hard cap, default 16384
}

func NewWasmSessionStore(ttl time.Duration, expectedWasmSHA256, expectedJSSHA256 string) *WasmSessionStore {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &WasmSessionStore{
		sessions:         make(map[string]WasmSession),
		ttl:              ttl,
		expectedWasmHash: strings.ToLower(strings.TrimSpace(expectedWasmSHA256)),
		expectedJSHash:   strings.ToLower(strings.TrimSpace(expectedJSSHA256)),
		MaxSessions:      16384,
	}
}

func (s *WasmSessionStore) Get(id string) (WasmSession, bool) {
	if s == nil || id == "" {
		return WasmSession{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return WasmSession{}, false
	}
	if time.Now().After(sess.Expires) {
		delete(s.sessions, id)
		return WasmSession{}, false
	}
	return sess, true
}

// DeriveCooperativeKey is the v2 key schedule shared by Go clients:
// HKDF-SHA256(shared, salt=sessionID, info binds asset hashes).
func DeriveCooperativeKey(shared []byte, sessionID, wasmHash, jsHash string) ([]byte, error) {
	info := "vayu-cooperative-client-v2|" + strings.ToLower(wasmHash) + "|" + strings.ToLower(jsHash)
	return hkdf.Key(sha256.New, shared, []byte(sessionID), info, 32)
}

func cooperativeSubkey(key []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, key, nil, "vayu-cooperative-client-v2/"+purpose, 32)
	if err != nil {
		return nil
	}
	return k
}

// CooperativeCanonical is the v2 signed string (body appended raw).
func CooperativeCanonical(method, host, path, rawQuery, contentType, sessionID, ts, nonce string, body []byte) []byte {
	var b bytes.Buffer
	for _, f := range []string{"v2", method, host, path, rawQuery, contentType, sessionID, ts, nonce} {
		b.WriteString(f)
		b.WriteByte('\n')
	}
	b.Write(body)
	return b.Bytes()
}

// CooperativeSign returns hex HMAC-SHA256 for a v2 request (Go clients).
func CooperativeSign(sessionKey []byte, method, host, path, rawQuery, contentType, sessionID, ts, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, cooperativeSubkey(sessionKey, "mac"))
	mac.Write(CooperativeCanonical(method, host, path, rawQuery, contentType, sessionID, ts, nonce, body))
	return hex.EncodeToString(mac.Sum(nil))
}

// CooperativeEncrypt AES-256-GCM encrypts body; wire form nonce||ct.
func CooperativeEncrypt(sessionKey, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(cooperativeSubkey(sessionKey, "enc"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// CooperativeDecrypt reverses CooperativeEncrypt.
func CooperativeDecrypt(sessionKey, wire, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(cooperativeSubkey(sessionKey, "enc"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(wire) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, wire[:gcm.NonceSize()], wire[gcm.NonceSize():], aad)
}

func (s *WasmSessionStore) Handshake(clientPubHex, wasmHash, jsHash string) (sessionID, serverPubHex string, err error) {
	if s == nil {
		return "", "", NewError("internal", "wasm session store not configured")
	}
	if s.expectedWasmHash != "" {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(wasmHash))), []byte(s.expectedWasmHash)) != 1 {
			return "", "", NewError("forbidden", "wasm integrity hash mismatch")
		}
	}
	if s.expectedJSHash != "" {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(jsHash))), []byte(s.expectedJSHash)) != 1 {
			return "", "", NewError("forbidden", "js integrity hash mismatch")
		}
	}
	clientPubBytes, err := hex.DecodeString(strings.TrimSpace(clientPubHex))
	if err != nil {
		return "", "", NewError("bad_request", "invalid client public key hex")
	}
	curve := ecdh.P256()
	clientPub, err := curve.NewPublicKey(clientPubBytes)
	if err != nil {
		return "", "", NewError("bad_request", "invalid P-256 public key")
	}
	serverPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	shared, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return "", "", NewError("bad_request", "ecdh derive failed")
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", "", err
	}
	sessionID = hex.EncodeToString(idBytes[:])
	key, err := DeriveCooperativeKey(shared, sessionID, s.expectedWasmHash, s.expectedJSHash)
	if err != nil {
		return "", "", err
	}
	var keys [4]uint32
	for i := 0; i < 4; i++ {
		keys[i] = binary.LittleEndian.Uint32(key[i*4 : i*4+4])
	}
	maxSessions := s.MaxSessions
	if maxSessions <= 0 {
		maxSessions = 16384
	}
	s.mu.Lock()
	now := time.Now()
	for k, v := range s.sessions { // cleanup expired every handshake
		if now.After(v.Expires) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxSessions {
		s.mu.Unlock()
		return "", "", NewError("too_many_requests", "wasm session capacity reached")
	}
	s.sessions[sessionID] = WasmSession{
		ID: sessionID, Key: key, Keys: keys, Expires: now.Add(s.ttl),
	}
	s.mu.Unlock()
	return sessionID, hex.EncodeToString(serverPriv.PublicKey().Bytes()), nil
}

// WasmHandshakeHandler returns a handler for POST /wasm/handshake.
// Cooperative-client handshake only — not attestation (see WasmSession).
func WasmHandshakeHandler(store *WasmSessionStore) Handler {
	type reqBody struct {
		ClientPub string `json:"client_pub"`
		WasmHash  string `json:"wasm_hash"`
		JSHash    string `json:"js_hash"`
	}
	return func(c Ctx) error {
		if store == nil {
			return NewError("internal", "wasm session store not configured")
		}
		var req reqBody
		if err := c.BindJSON(&req); err != nil {
			return NewError("bad_request", "invalid handshake payload").WithCause(err)
		}
		sid, spub, err := store.Handshake(req.ClientPub, req.WasmHash, req.JSHash)
		if err != nil {
			return err
		}
		return c.JSON(Map{
			"session_id": sid,
			"server_pub": spub,
			"ttl_sec":    int(store.ttl.Seconds()),
			"protocol":   "cooperative-v2",
		})
	}
}

// WasmClientAuthConfig configures cooperative-client request signing.
// Deprecated name/claims: this is obfuscation for cooperative clients,
// NOT attestation and NOT MITM protection beyond what TLS provides.
// v2 (default) uses HKDF + HMAC-SHA256 + AES-256-GCM in Go/WebCrypto;
// the legacy in-WASM XOR/64-bit MAC runs only with AllowLegacyWasmMAC.
type WasmClientAuthConfig struct {
	MiddlewareBaseConfig
	Module   *WasmModule // legacy only
	Runtime  *WasmRuntime
	Sessions *WasmSessionStore // required
	// Legacy WASM export names (only with AllowLegacyWasmMAC).
	SetKeyExport string
	CryptExport  string
	MacLoExport  string
	MacHiExport  string
	MemoryOffset int
	Window       time.Duration // default 60s
	// EncryptResponse encrypts+signs the response (AES-GCM in v2).
	EncryptResponse bool
	// AllowLegacyWasmMAC enables the deprecated XOR/64-bit-MAC protocol
	// (X-Vayu-Client: wasm-v1). Off by default.
	AllowLegacyWasmMAC bool
	MaxNonces          int // replay cache hard cap, default 16384
}

// CooperativeClientAuth is the honest name for WasmClientAuth.
func CooperativeClientAuth(cfg WasmClientAuthConfig) Middleware { return WasmClientAuth(cfg) }

// Deprecated: renamed CooperativeClientAuth; not attestation.
func WasmClientAuth(cfg WasmClientAuthConfig) Middleware {
	if cfg.MemoryOffset <= 0 {
		cfg.MemoryOffset = 1024
	}
	if cfg.Window <= 0 {
		cfg.Window = 60 * time.Second
	}
	if cfg.SetKeyExport == "" {
		cfg.SetKeyExport = "set_session_key"
	}
	if cfg.CryptExport == "" {
		cfg.CryptExport = "xor_crypt"
	}
	if cfg.MacLoExport == "" {
		cfg.MacLoExport = "mac_tag"
	}
	if cfg.MacHiExport == "" {
		cfg.MacHiExport = "mac_tag_hi"
	}
	if cfg.MaxNonces <= 0 {
		cfg.MaxNonces = 16384
	}
	rt := cfg.Runtime
	if rt == nil {
		rt = &WasmRuntime{Fuel: 500_000, MemoryCap: 4 << 20}
	}
	var modPool sync.Pool
	if cfg.Module != nil {
		modPool.New = func() any { return cloneWasmModule(cfg.Module) }
	}
	var nonceMu sync.Mutex
	seenNonces := make(map[string]time.Time, 256)

	// checkNonce reports replay without recording; recordNonce is
	// called only after MAC verification so attackers cannot burn a
	// victim's nonce with a forged request.
	checkNonce := func(key string, now time.Time) bool {
		nonceMu.Lock()
		defer nonceMu.Unlock()
		exp, dup := seenNonces[key]
		return dup && now.Before(exp)
	}
	recordNonce := func(key string, now time.Time) bool {
		nonceMu.Lock()
		defer nonceMu.Unlock()
		if exp, dup := seenNonces[key]; dup && now.Before(exp) {
			return false
		}
		if len(seenNonces) >= cfg.MaxNonces {
			for k, exp := range seenNonces {
				if !now.Before(exp) {
					delete(seenNonces, k)
				}
			}
			if len(seenNonces) >= cfg.MaxNonces {
				return false // fail closed at hard cap
			}
		}
		seenNonces[key] = now.Add(2 * cfg.Window)
		return true
	}

	computeLegacyMac := func(m *WasmModule, data []byte, nonce32, ts32 uint32) (string, error) {
		if cfg.MemoryOffset+len(data) > len(m.memory) {
			return "", NewError("bad_request", "payload exceeds wasm auth memory")
		}
		copy(m.memory[cfg.MemoryOffset:], data)
		loRes, err := rt.Call(m, cfg.MacLoExport, uint64(cfg.MemoryOffset), uint64(len(data)), uint64(nonce32), uint64(ts32))
		if err != nil || len(loRes) == 0 {
			return "", fmt.Errorf("wasm mac_lo failed: %v", err)
		}
		hiRes, err := rt.Call(m, cfg.MacHiExport, uint64(cfg.MemoryOffset), uint64(len(data)), uint64(nonce32), uint64(ts32))
		if err != nil || len(hiRes) == 0 {
			return "", fmt.Errorf("wasm mac_hi failed: %v", err)
		}
		var tag [8]byte
		binary.BigEndian.PutUint32(tag[0:4], uint32(hiRes[0]))
		binary.BigEndian.PutUint32(tag[4:8], uint32(loRes[0]))
		return hex.EncodeToString(tag[:]), nil
	}
	legacyCrypt := func(m *WasmModule, data []byte, nonce32, ts32 uint32) ([]byte, error) {
		if len(data) == 0 {
			return data, nil
		}
		if cfg.MemoryOffset+len(data) > len(m.memory) {
			return nil, NewError("bad_request", "payload exceeds wasm crypt memory")
		}
		copy(m.memory[cfg.MemoryOffset:], data)
		if _, err := rt.Call(m, cfg.CryptExport, uint64(cfg.MemoryOffset), uint64(len(data)), uint64(nonce32), uint64(ts32)); err != nil {
			return nil, err
		}
		out := make([]byte, len(data))
		copy(out, m.memory[cfg.MemoryOffset:cfg.MemoryOffset+len(data)])
		return out, nil
	}

	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if cfg.Sessions == nil {
				return cfg.fail(c, NewError("internal", "cooperative client session store not configured"))
			}
			clientKind := c.Get("X-Vayu-Client")
			legacy := clientKind == "wasm-v1"
			if clientKind != "cooperative-v2" && !(legacy && cfg.AllowLegacyWasmMAC) {
				return cfg.fail(c, NewError("unauthorized", "missing or invalid cooperative client headers"))
			}
			if legacy && cfg.Module == nil {
				return cfg.fail(c, NewError("internal", "legacy wasm module not configured"))
			}
			sid := c.Get("X-Vayu-Session")
			sess, ok := cfg.Sessions.Get(sid)
			if !ok {
				return cfg.fail(c, NewError("unauthorized", "invalid or expired cooperative session"))
			}
			tsStr := c.Get("X-Vayu-Timestamp")
			nonceStr := strings.ToLower(strings.TrimSpace(c.Get("X-Vayu-Nonce")))
			sig := strings.ToLower(strings.TrimSpace(c.Get("X-Vayu-Signature")))
			if tsStr == "" || nonceStr == "" || sig == "" {
				return cfg.fail(c, NewError("unauthorized", "missing cooperative client headers"))
			}
			tsVal, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil {
				return cfg.fail(c, NewError("unauthorized", "invalid timestamp"))
			}
			now := time.Now()
			if diff := now.Sub(time.Unix(tsVal, 0)); diff < -cfg.Window || diff > cfg.Window {
				return cfg.fail(c, NewError("unauthorized", "expired cooperative request timestamp"))
			}
			nonceKey := sid + "/" + nonceStr
			if checkNonce(nonceKey, now) {
				return cfg.fail(c, NewError("conflict", "replayed cooperative request nonce"))
			}
			body := c.Body()
			rawQuery := ""
			if rq, ok := c.(interface{ RawQuery() string }); ok {
				rawQuery = rq.RawQuery()
			}
			contentType := c.Get("Content-Type") // request header, not response type

			if !legacy {
				if len(nonceStr) < 32 {
					return cfg.fail(c, NewError("unauthorized", "cooperative nonce too short"))
				}
				if _, err := hex.DecodeString(nonceStr); err != nil {
					return cfg.fail(c, NewError("unauthorized", "invalid cooperative nonce"))
				}
				expect := CooperativeSign(sess.Key, c.Method(), c.Host(), c.Path(), rawQuery, contentType, sid, tsStr, nonceStr, body)
				if subtle.ConstantTimeCompare([]byte(sig), []byte(expect)) != 1 {
					return cfg.fail(c, NewError("unauthorized", "invalid cooperative client signature"))
				}
				if !recordNonce(nonceKey, now) {
					return cfg.fail(c, NewError("conflict", "replayed cooperative request nonce"))
				}
				if c.Get("X-Vayu-Encrypted") == "aesgcm-v2" && len(body) > 0 {
					aad := CooperativeCanonical(c.Method(), c.Host(), c.Path(), rawQuery, contentType, sid, tsStr, nonceStr, nil)
					plain, err := CooperativeDecrypt(sess.Key, body, aad)
					if err != nil {
						return cfg.fail(c, NewError("bad_request", "cooperative decryption failed"))
					}
					c.SetBody(plain)
				}
				if err := next(c); err != nil {
					return err
				}
				if cfg.EncryptResponse {
					c.MaterializeBody()
					respPlain := c.ResponseBody()
					statusStr := strconv.Itoa(c.StatusCode())
					aad := CooperativeCanonical(statusStr, c.Host(), c.Path(), rawQuery, contentType, sid, tsStr, nonceStr, nil)
					cipher, err := CooperativeEncrypt(sess.Key, respPlain, aad)
					if err != nil {
						return cfg.fail(c, NewError("internal", "cooperative response encryption failed"))
					}
					respSig := CooperativeSign(sess.Key, statusStr, c.Host(), c.Path(), rawQuery, contentType, sid, tsStr, nonceStr, cipher)
					c.SetResponseBody(cipher)
					c.Set("X-Vayu-Encrypted", "aesgcm-v2")
					c.Set("X-Vayu-Resp-Sig", respSig)
				}
				return nil
			}

			// Legacy path (deprecated XOR/64-bit MAC), with nonce-after-MAC
			// and canonical including query/host/content-type/session.
			if len(sig) != 16 {
				return cfg.fail(c, NewError("unauthorized", "missing legacy wasm headers"))
			}
			nonceVal, err := strconv.ParseUint(nonceStr, 16, 32)
			if err != nil {
				return cfg.fail(c, NewError("unauthorized", "invalid legacy wasm nonce"))
			}
			m := modPool.Get().(*WasmModule)
			defer func() { zeroWasmModule(m); modPool.Put(m) }()
			for _, exp := range []string{cfg.SetKeyExport, cfg.MacLoExport, cfg.MacHiExport, cfg.CryptExport} {
				if _, ok := m.exports[exp]; !ok {
					return cfg.fail(c, NewError("internal", "legacy wasm export missing: "+exp))
				}
			}
			if _, err := rt.Call(m, cfg.SetKeyExport, uint64(sess.Keys[0]), uint64(sess.Keys[1]), uint64(sess.Keys[2]), uint64(sess.Keys[3])); err != nil {
				return cfg.fail(c, NewError("internal", "wasm set_session_key failed"))
			}
			msg := CooperativeCanonical(c.Method(), c.Host(), c.Path(), rawQuery, contentType, sid, tsStr, nonceStr, body)
			expectedSig, err := computeLegacyMac(m, msg, uint32(nonceVal), uint32(tsVal))
			if err != nil {
				return cfg.fail(c, NewError("unauthorized", err.Error()))
			}
			if subtle.ConstantTimeCompare([]byte(sig), []byte(expectedSig)) != 1 {
				return cfg.fail(c, NewError("unauthorized", "invalid legacy wasm client signature"))
			}
			if !recordNonce(nonceKey, now) {
				return cfg.fail(c, NewError("conflict", "replayed wasm request nonce"))
			}
			if c.Get("X-Vayu-Encrypted") == "1" && len(body) > 0 {
				plain, err := legacyCrypt(m, body, uint32(nonceVal), uint32(tsVal))
				if err != nil {
					return cfg.fail(c, NewError("bad_request", "wasm decryption failed"))
				}
				c.SetBody(plain)
			}
			if err := next(c); err != nil {
				return err
			}
			if cfg.EncryptResponse {
				c.MaterializeBody()
				respPlain := c.ResponseBody()
				respNonce := uint32(nonceVal) ^ 0xA5A5A5A5
				cipher, err := legacyCrypt(m, respPlain, respNonce, uint32(tsVal))
				if err != nil {
					return cfg.fail(c, NewError("internal", "wasm response encryption failed"))
				}
				statusStr := strconv.Itoa(c.StatusCode())
				respMsg := CooperativeCanonical(statusStr, c.Host(), c.Path(), rawQuery, contentType, sid, tsStr, nonceStr, cipher)
				respSig, err := computeLegacyMac(m, respMsg, respNonce, uint32(tsVal))
				if err != nil {
					return cfg.fail(c, NewError("internal", "wasm response signing failed"))
				}
				c.SetResponseBody(cipher)
				c.Set("X-Vayu-Encrypted", "1")
				c.Set("X-Vayu-Resp-Sig", respSig)
			}
			return nil
		}
	}
}

// rejectSymlinkPath refuses rel when any path component is a
// symlink, for filesystems that can report that (os.DirFS via
// Lstat). Filesystems without Lstat (embed.FS) cannot contain
// symlinks, so they pass.
func rejectSymlinkPath(fsys fs.FS, rel string) error {
	ls, ok := fsys.(interface {
		Lstat(name string) (fs.FileInfo, error)
	})
	if !ok {
		return nil
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		info, err := ls.Lstat(strings.Join(parts[:i+1], "/"))
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fs.ErrInvalid
		}
	}
	return nil
}
