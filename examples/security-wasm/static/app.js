const statusEl = document.getElementById("wasm-status");
const outputEl = document.getElementById("output");

let wasmExports = null;
let wasmSessionID = "";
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
    const sharedBits = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: serverPubKey }, kp.privateKey, 256));
    const sidBytes = encoder.encode(wasmSessionID);
    const wBytes = encoder.encode(actualWasmHash);
    const jBytes = encoder.encode(expectedJSHash);
    const kdfInput = new Uint8Array(sharedBits.length + sidBytes.length + wBytes.length + jBytes.length);
    let pos = 0;
    kdfInput.set(sharedBits, pos); pos += sharedBits.length;
    kdfInput.set(sidBytes, pos); pos += sidBytes.length;
    kdfInput.set(wBytes, pos); pos += wBytes.length;
    kdfInput.set(jBytes, pos);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", kdfInput));

    const view = new DataView(digest.buffer);
    wasmExports.set_session_key(
      view.getInt32(0, true),
      view.getInt32(4, true),
      view.getInt32(8, true),
      view.getInt32(12, true)
    );
    // Zero sensitive key material in JS heap
    sharedBits.fill(0);
    kdfInput.fill(0);
    digest.fill(0);

    statusEl.textContent = `WASM ECDH + SRI Verified (session ${wasmSessionID.slice(0, 8)}...)`;
  } catch (err) {
    statusEl.textContent = "WASM Integrity / Init Failed";
    logResult("WASM init error", { error: String(err) });
  }
}

function toHex32(n) {
  return (n >>> 0).toString(16).padStart(8, "0");
}

function wasmCrypt(bytes, nonce32, ts32) {
  if (!wasmExports || bytes.length === 0) return bytes;
  const mem = new Uint8Array(wasmExports.memory.buffer);
  const offset = 1024;
  if (offset + bytes.length > mem.length) throw new Error("payload too large");
  mem.set(bytes, offset);
  wasmExports.xor_crypt(offset, bytes.length, nonce32 | 0, ts32 | 0);
  return mem.slice(offset, offset + bytes.length);
}

function wasmMacHex(bytes, nonce32, ts32) {
  const mem = new Uint8Array(wasmExports.memory.buffer);
  const offset = 1024;
  if (offset + bytes.length > mem.length) throw new Error("mac input too large");
  mem.set(bytes, offset);
  const lo = wasmExports.mac_tag(offset, bytes.length, nonce32 | 0, ts32 | 0);
  const hi = wasmExports.mac_tag_hi(offset, bytes.length, nonce32 | 0, ts32 | 0);
  return toHex32(hi) + toHex32(lo);
}

function logResult(label, detail) {
  const line = `[${new Date().toISOString()}] ${label}\n${JSON.stringify(detail, null, 2)}\n\n`;
  outputEl.textContent = line + outputEl.textContent;
}

async function securedWasmFetch(method, path, bodyObj, { tamperBody = false } = {}) {
  if (!wasmExports || !wasmSessionID) {
    logResult("WASM ECDH session not ready", {});
    return;
  }
  const plainStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : "";
  const plainBytes = encoder.encode(plainStr);

  const rand = new Uint32Array(1);
  crypto.getRandomValues(rand);
  const nonce32 = rand[0] >>> 0;
  const nonceHex = toHex32(nonce32);
  const ts32 = Math.floor(Date.now() / 1000) >>> 0;
  const tsStr = String(ts32);

  const cipherBytes = wasmCrypt(plainBytes, nonce32, ts32);

  const prefix = encoder.encode(`${method}\n${path}\n${tsStr}\n${nonceHex}\n`);
  const macInput = new Uint8Array(prefix.length + cipherBytes.length);
  macInput.set(prefix, 0);
  macInput.set(cipherBytes, prefix.length);
  const sig = wasmMacHex(macInput, nonce32, ts32);

  const wireBytes = cipherBytes.slice();
  if (tamperBody && wireBytes.length > 0) {
    wireBytes[0] ^= 0x01;
  }

  const headers = {
    Accept: "application/problem+json, application/json",
    "Content-Type": "application/octet-stream",
    "X-Vayu-Client": "wasm-v1",
    "X-Vayu-Session": wasmSessionID,
    "X-Vayu-Timestamp": tsStr,
    "X-Vayu-Nonce": nonceHex,
    "X-Vayu-Signature": sig,
    "X-Vayu-Encrypted": "1",
  };
  lastCapturedRequest = { method, path, headers, body: wireBytes };

  const resp = await fetch(path, {
    method,
    headers,
    body: wireBytes.length > 0 ? wireBytes : undefined,
  });

  const respBytes = new Uint8Array(await resp.arrayBuffer());
  const respSig = resp.headers.get("X-Vayu-Resp-Sig");
  const respEnc = resp.headers.get("X-Vayu-Encrypted") === "1";

  let displayBody = "";
  if (respEnc && respSig) {
    const respNonce = (nonce32 ^ 0xA5A5A5A5) >>> 0;
    const rPrefix = encoder.encode(`${resp.status}\n${tsStr}\n${nonceHex}\n`);
    const rMacInput = new Uint8Array(rPrefix.length + respBytes.length);
    rMacInput.set(rPrefix, 0);
    rMacInput.set(respBytes, rPrefix.length);
    const expectedRespSig = wasmMacHex(rMacInput, respNonce, ts32);
    if (expectedRespSig !== respSig.toLowerCase()) {
      logResult(`MITM RESPONSE TAMPER DETECTED (${method} ${path})`, {
        gotSig: respSig,
        expectedSig: expectedRespSig,
      });
      return;
    }
    const plainResp = wasmCrypt(respBytes, respNonce, ts32);
    displayBody = decoder.decode(plainResp);
  } else {
    displayBody = decoder.decode(respBytes);
  }

  let parsed = displayBody;
  try { parsed = JSON.parse(displayBody); } catch {}
  logResult(`${method} ${path} -> ${resp.status} (Encrypted=${respEnc})`, {
    status: resp.status,
    verifiedResponseSig: Boolean(respSig),
    body: parsed,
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
