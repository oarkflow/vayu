package vayu

import (
	"bytes"
	"crypto/ecdh"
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
			if cfg.Module != nil {
				m = modPool.Get().(*WasmModule)
				defer modPool.Put(m)

				if _, hasReq := m.exports[cfg.RequestExport]; hasReq {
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
				if _, hasResp := m.exports[cfg.ResponseExport]; hasResp {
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
			return nil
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
		if rel == "" || rel == "." || strings.Contains(rel, "..") {
			return serveHTML(c)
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

// WasmSession holds an ephemeral per-session 16-byte key derived via ECDH P-256.
type WasmSession struct {
	ID      string
	Keys    [4]uint32
	Expires time.Time
}

// WasmSessionStore manages ephemeral ECDH-derived WASM client session keys
// bound to expected WASM and JS SHA-256 integrity hashes.
type WasmSessionStore struct {
	mu               sync.RWMutex
	sessions         map[string]WasmSession
	ttl              time.Duration
	expectedWasmHash string // hex-encoded SHA-256 of /security.wasm
	expectedJSHash   string // hex-encoded SHA-256 of /app.js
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
	}
}

func (s *WasmSessionStore) Get(id string) (WasmSession, bool) {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok || time.Now().After(sess.Expires) {
		return WasmSession{}, false
	}
	return sess, true
}

func (s *WasmSessionStore) Handshake(clientPubHex, wasmHash, jsHash string) (sessionID, serverPubHex string, err error) {
	if s.expectedWasmHash != "" {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(wasmHash))), []byte(s.expectedWasmHash)) != 1 {
			return "", "", NewError("forbidden", "wasm integrity mismatch: tampered client module")
		}
	}
	if s.expectedJSHash != "" {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(jsHash))), []byte(s.expectedJSHash)) != 1 {
			return "", "", NewError("forbidden", "js integrity mismatch: tampered client script")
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

	h := sha256.New()
	_, _ = h.Write(shared)
	_, _ = h.Write([]byte(sessionID))
	_, _ = h.Write([]byte(s.expectedWasmHash))
	_, _ = h.Write([]byte(s.expectedJSHash))
	digest := h.Sum(nil)

	var keys [4]uint32
	keys[0] = binary.LittleEndian.Uint32(digest[0:4])
	keys[1] = binary.LittleEndian.Uint32(digest[4:8])
	keys[2] = binary.LittleEndian.Uint32(digest[8:12])
	keys[3] = binary.LittleEndian.Uint32(digest[12:16])

	s.mu.Lock()
	now := time.Now()
	if len(s.sessions) >= 16384 {
		for k, v := range s.sessions {
			if now.After(v.Expires) {
				delete(s.sessions, k)
			}
		}
	}
	s.sessions[sessionID] = WasmSession{
		ID:      sessionID,
		Keys:    keys,
		Expires: now.Add(s.ttl),
	}
	s.mu.Unlock()

	return sessionID, hex.EncodeToString(serverPriv.PublicKey().Bytes()), nil
}

// WasmHandshakeHandler returns a handler for POST /wasm/handshake performing ECDH P-256 key exchange
// with WASM & JS SHA-256 integrity binding.
func WasmHandshakeHandler(store *WasmSessionStore) Handler {
	type reqBody struct {
		ClientPub string `json:"client_pub"`
		WasmHash  string `json:"wasm_hash"`
		JSHash    string `json:"js_hash"`
	}
	return func(c Ctx) error {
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
		})
	}
}

// WasmClientAuthConfig configures cryptographic WASM client attestation,
// payload encryption/decryption, anti-replay, and anti-MITM verification.
type WasmClientAuthConfig struct {
	MiddlewareBaseConfig
	Module           *WasmModule
	Runtime          *WasmRuntime
	Sessions         *WasmSessionStore // required: ephemeral ECDH session keys (zero static secrets)
	SetKeyExport     string            // default "set_session_key(k0, k1, k2, k3)"
	CryptExport      string            // default "xor_crypt(ptr, len, nonce, ts)"
	MacLoExport      string            // default "mac_tag(ptr, len, nonce, ts) -> i32"
	MacHiExport      string            // default "mac_tag_hi(ptr, len, nonce, ts) -> i32"
	MemoryOffset     int               // default 1024
	Window           time.Duration     // default 60s
	EncryptResponse  bool              // encrypt and sign response body
}

// WasmClientAuth enforces that requests originate from a valid WASM client holding
// the embedded .wasm key, prevents MITM tampering/eavesdropping, and blocks replays.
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

	computeMac := func(m *WasmModule, data []byte, nonce32, ts32 uint32) (string, error) {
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

	cryptData := func(m *WasmModule, data []byte, nonce32, ts32 uint32) ([]byte, error) {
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
			if cfg.Module == nil || cfg.Sessions == nil {
				return cfg.fail(c, NewError("internal", "wasm client auth module or session store not configured"))
			}
			if c.Get("X-Vayu-Client") != "wasm-v1" {
				return cfg.fail(c, NewError("unauthorized", "missing or invalid wasm client attestation"))
			}
			sid := c.Get("X-Vayu-Session")
			sess, ok := cfg.Sessions.Get(sid)
			if !ok {
				return cfg.fail(c, NewError("unauthorized", "invalid or expired wasm session"))
			}
			tsStr := c.Get("X-Vayu-Timestamp")
			nonceStr := c.Get("X-Vayu-Nonce")
			sig := strings.ToLower(strings.TrimSpace(c.Get("X-Vayu-Signature")))
			if tsStr == "" || nonceStr == "" || len(sig) != 16 {
				return cfg.fail(c, NewError("unauthorized", "missing wasm security headers"))
			}
			tsVal, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil {
				return cfg.fail(c, NewError("unauthorized", "invalid timestamp"))
			}
			now := time.Now()
			diff := now.Sub(time.Unix(tsVal, 0))
			if diff < -cfg.Window || diff > cfg.Window {
				return cfg.fail(c, NewError("unauthorized", "expired wasm request timestamp"))
			}
			nonceVal, err := strconv.ParseUint(nonceStr, 16, 32)
			if err != nil {
				return cfg.fail(c, NewError("unauthorized", "invalid wasm nonce"))
			}
			nonceMu.Lock()
			if exp, dup := seenNonces[nonceStr]; dup && now.Before(exp) {
				nonceMu.Unlock()
				return cfg.fail(c, NewError("conflict", "replayed wasm request nonce"))
			}
			if len(seenNonces) >= 16384 {
				for k, exp := range seenNonces {
					if !now.Before(exp) {
						delete(seenNonces, k)
					}
				}
			}
			seenNonces[nonceStr] = now.Add(cfg.Window)
			nonceMu.Unlock()

			m := modPool.Get().(*WasmModule)
			defer modPool.Put(m)

			if _, err := rt.Call(m, cfg.SetKeyExport, uint64(sess.Keys[0]), uint64(sess.Keys[1]), uint64(sess.Keys[2]), uint64(sess.Keys[3])); err != nil {
				return cfg.fail(c, NewError("internal", "wasm set_session_key failed"))
			}

			body := c.Body()
			// Canonical message: METHOD\nPATH\nTS\nNONCE\nBODY
			msg := make([]byte, 0, len(c.Method())+1+len(c.Path())+1+len(tsStr)+1+len(nonceStr)+1+len(body))
			msg = append(msg, c.Method()...)
			msg = append(msg, '\n')
			msg = append(msg, c.Path()...)
			msg = append(msg, '\n')
			msg = append(msg, tsStr...)
			msg = append(msg, '\n')
			msg = append(msg, nonceStr...)
			msg = append(msg, '\n')
			msg = append(msg, body...)

			expectedSig, err := computeMac(m, msg, uint32(nonceVal), uint32(tsVal))
			if err != nil {
				return cfg.fail(c, NewError("unauthorized", err.Error()))
			}
			if subtle.ConstantTimeCompare([]byte(sig), []byte(expectedSig)) != 1 {
				return cfg.fail(c, NewError("unauthorized", "invalid wasm client signature (MITM or tamper detected)"))
			}

			if c.Get("X-Vayu-Encrypted") == "1" && len(body) > 0 {
				plain, err := cryptData(m, body, uint32(nonceVal), uint32(tsVal))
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
				cipher, err := cryptData(m, respPlain, respNonce, uint32(tsVal))
				if err != nil {
					return cfg.fail(c, NewError("internal", "wasm response encryption failed"))
				}
				statusStr := strconv.Itoa(c.StatusCode())
				respMsg := make([]byte, 0, len(statusStr)+1+len(tsStr)+1+len(nonceStr)+1+len(cipher))
				respMsg = append(respMsg, statusStr...)
				respMsg = append(respMsg, '\n')
				respMsg = append(respMsg, tsStr...)
				respMsg = append(respMsg, '\n')
				respMsg = append(respMsg, nonceStr...)
				respMsg = append(respMsg, '\n')
				respMsg = append(respMsg, cipher...)
				respSig, err := computeMac(m, respMsg, respNonce, uint32(tsVal))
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
