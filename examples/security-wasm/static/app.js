const statusEl = document.getElementById("wasm-status");
const outputEl = document.getElementById("output");

let wasmExports = null;
let wasmSessionID = "";
let macKey = null;
let encKey = null;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let lastCapturedRequest = null;

function bytesToHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function initWasm() {
  try {
    // Fetch dynamic asset integrity manifest (works with React/Vite/any static build)
    const intResp = await fetch("/wasm/integrity.json");
    if (!intResp.ok) throw new Error(`integrity manifest failed: ${intResp.status}`);
    const manifest = await intResp.json();
    const expectedWasmHash = (manifest.wasm_sha256 || "").toLowerCase();
    const expectedJSHash = (manifest.main_js_sha256 || "").toLowerCase();
    const wasmURL = manifest.wasm_path || "/security.wasm";

    // Fetch .wasm as bytes and verify SHA-256 integrity BEFORE instantiating
    const wasmResp = await fetch(wasmURL);
    if (!wasmResp.ok) throw new Error(`wasm fetch failed: ${wasmResp.status}`);
    const wasmBuf = await wasmResp.arrayBuffer();
    const actualWasmHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", wasmBuf)));
    if (expectedWasmHash && actualWasmHash !== expectedWasmHash) {
      throw new Error(`WASM integrity mismatch: got ${actualWasmHash}, want ${expectedWasmHash}`);
    }

    const { instance } = await WebAssembly.instantiate(wasmBuf);
    wasmExports = Object.freeze({ ...instance.exports });

    // Perform ephemeral ECDH P-256 key exchange bound to WASM & JS hashes
    const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const clientPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));

    const hsResp = await fetch("/wasm/handshake", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_pub: bytesToHex(clientPubRaw),
        wasm_hash: actualWasmHash,
        js_hash: expectedJSHash,
      }),
    });
    if (!hsResp.ok) throw new Error(`handshake failed: ${hsResp.status}`);
    const hs = await hsResp.json();
    wasmSessionID = hs.session_id;

    const serverPubKey = await crypto.subtle.importKey(
      "raw",
      hexToBytes(hs.server_pub),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    const sharedBits = await crypto.subtle.deriveBits({ name: "ECDH", public: serverPubKey }, kp.privateKey, 256);
    // v2 key schedule: HKDF-SHA256(shared, salt=sessionID,
    // info="vayu-cooperative-client-v2|<wasmHash>|<jsHash>"), then
    // HKDF subkeys for HMAC-SHA256 and AES-256-GCM. Cooperative-client
    // obfuscation only — NOT attestation.
    const hkdfBase = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveBits", "deriveKey"]);
    const sessionKeyBits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: encoder.encode(wasmSessionID),
        info: encoder.encode(`vayu-cooperative-client-v2|${actualWasmHash}|${expectedJSHash}`) },
      hkdfBase, 256);
    const sessionKey = await crypto.subtle.importKey("raw", sessionKeyBits, "HKDF", false, ["deriveKey"]);
    macKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode("vayu-cooperative-client-v2/mac") },
      sessionKey, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign", "verify"]);
    encKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode("vayu-cooperative-client-v2/enc") },
      sessionKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);

    statusEl.textContent = `Cooperative client v2 (HKDF/HMAC/AES-GCM, not attestation) session ${wasmSessionID.slice(0, 8)}...`;
  } catch (err) {
    statusEl.textContent = "WASM Integrity / Init Failed";
    logResult("WASM init error", { error: String(err) });
  }
}

function canonical(method, host, path, query, contentType, sid, ts, nonce) {
  return encoder.encode(`v2\n${method}\n${host}\n${path}\n${query}\n${contentType}\n${sid}\n${ts}\n${nonce}\n`);
}
async function hmacHex(prefixBytes, bodyBytes) {
  const data = new Uint8Array(prefixBytes.length + bodyBytes.length);
  data.set(prefixBytes, 0); data.set(bodyBytes, prefixBytes.length);
  return bytesToHex(new Uint8Array(await crypto.subtle.sign("HMAC", macKey, data)));
}
async function aesEncrypt(plain, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, encKey, plain));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0); out.set(ct, iv.length);
  return out;
}
async function aesDecrypt(wire, aad) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: wire.slice(0, 12), additionalData: aad }, encKey, wire.slice(12)));
}

function logResult(label, detail) {
  const line = `[${new Date().toISOString()}] ${label}\n${JSON.stringify(detail, null, 2)}\n\n`;
  outputEl.textContent = line + outputEl.textContent;
}

async function securedWasmFetch(method, path, bodyObj, { tamperBody = false } = {}) {
  if (!macKey || !wasmSessionID) { logResult("cooperative session not ready", {}); return; }
  const plainBytes = encoder.encode(bodyObj !== undefined ? JSON.stringify(bodyObj) : "");
  const nonceHex = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  const tsStr = String(Math.floor(Date.now() / 1000));
  const contentType = "application/octet-stream";
  const prefix = canonical(method, location.host, path, "", contentType, wasmSessionID, tsStr, nonceHex);
  const cipherBytes = await aesEncrypt(plainBytes, prefix);
  const sig = await hmacHex(prefix, cipherBytes);
  const wireBytes = cipherBytes.slice();
  if (tamperBody && wireBytes.length > 0) wireBytes[0] ^= 0x01;
  const headers = {
    Accept: "application/problem+json, application/json",
    "Content-Type": contentType,
    "X-Vayu-Client": "cooperative-v2",
    "X-Vayu-Session": wasmSessionID,
    "X-Vayu-Timestamp": tsStr,
    "X-Vayu-Nonce": nonceHex,
    "X-Vayu-Signature": sig,
    "X-Vayu-Encrypted": "aesgcm-v2",
  };
  lastCapturedRequest = { method, path, headers, body: wireBytes };
  const resp = await fetch(path, { method, headers, body: wireBytes.length > 0 ? wireBytes : undefined });
  const respBytes = new Uint8Array(await resp.arrayBuffer());
  const respSig = resp.headers.get("X-Vayu-Resp-Sig");
  const respEnc = resp.headers.get("X-Vayu-Encrypted") === "aesgcm-v2";
  let displayBody = "";
  if (respEnc && respSig) {
    const rPrefix = canonical(String(resp.status), location.host, path, "", contentType, wasmSessionID, tsStr, nonceHex);
    const expected = await hmacHex(rPrefix, respBytes);
    if (expected !== respSig.toLowerCase()) {
      logResult(`RESPONSE TAMPER DETECTED (${method} ${path})`, { gotSig: respSig, expectedSig: expected });
      return;
    }
    displayBody = decoder.decode(await aesDecrypt(respBytes, rPrefix));
  } else {
    displayBody = decoder.decode(respBytes);
  }
  let parsed = displayBody;
  try { parsed = JSON.parse(displayBody); } catch {}
  logResult(`${method} ${path} -> ${resp.status} (Encrypted=${respEnc})`, {
    status: resp.status, verifiedResponseSig: Boolean(respSig), body: parsed,
  });
}

document.getElementById("btn-api-order").addEventListener("click", () => {
  const item = document.getElementById("item").value;
  const amount = Number(document.getElementById("amount").value);
  securedWasmFetch("POST", "/api/orders", { item, amount });
});

document.getElementById("btn-mitm").addEventListener("click", () => {
  const item = document.getElementById("item").value;
  const amount = Number(document.getElementById("amount").value);
  securedWasmFetch("POST", "/api/orders", { item, amount }, { tamperBody: true });
});

document.getElementById("btn-replay").addEventListener("click", async () => {
  if (!lastCapturedRequest) {
    logResult("Send an encrypted order first to capture a request for replay", {});
    return;
  }
  const { method, path, headers, body } = lastCapturedRequest;
  const resp = await fetch(path, { method, headers, body });
  const text = await resp.text();
  let parsed = text;
  try { parsed = JSON.parse(text); } catch {}
  logResult(`REPLAY ATTACK -> ${resp.status}`, { status: resp.status, body: parsed });
});

document.getElementById("btn-unauth").addEventListener("click", async () => {
  const resp = await fetch("/api/orders", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ item: "forged", amount: 10 }),
  });
  logResult(`RAW UNATTESTED FETCH -> ${resp.status}`, { status: resp.status, body: await resp.json() });
});

document.getElementById("btn-delete-server").addEventListener("click", async () => {
  const resp = await fetch("/orders/1", { method: "DELETE" });
  logResult(`DELETE /orders/1 -> ${resp.status}`, { status: resp.status, body: await resp.json() });
});

document.getElementById("btn-leak").addEventListener("click", async () => {
  const resp = await fetch("/leak");
  logResult(`GET /leak -> ${resp.status}`, { status: resp.status, body: await resp.json() });
});

document.getElementById("btn-waf").addEventListener("click", async () => {
  const resp = await fetch("/files/../etc/passwd");
  logResult(`GET /files/../etc/passwd -> ${resp.status}`, { status: resp.status, body: await resp.json() });
});

initWasm();
