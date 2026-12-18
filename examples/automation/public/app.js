(() => {
  const jobsLog = document.getElementById("jobs-log");
  const eventsLog = document.getElementById("events-log");
  const apiOut = document.getElementById("api-output");
  const streamLog = document.getElementById("stream-log");
  const wsStatus = document.getElementById("ws-status");
  const sseStatus = document.getElementById("sse-status");
  const wsSendBtn = document.getElementById("ws-send-btn");
  const wasmStatus = document.getElementById("wasm-status");
  const wasmToggle = document.getElementById("wasm-toggle");
  const wasmTamperBtn = document.getElementById("wasm-tamper-btn");
  const streamEntries = [];

  function setSig(name, value, el) {
    if (window.SPL && typeof window.SPL.setSignal === "function") {
      window.SPL.setSignal(name, value);
    }
    if (el && el.textContent !== value) {
      el.textContent = value;
    }
  }
  function getSig(name, fallback) {
    if (window.SPL && typeof window.SPL.getSignal === "function") {
      const v = window.SPL.getSignal(name);
      if (v !== undefined && v !== null) return v;
    }
    return fallback;
  }

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let wasmExports = null;
  let wasmSessionID = "";

  function bytesToHex(u8) {
    return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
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

  async function initWasm() {
    try {
      const intResp = await fetch("/wasm/integrity.json");
      if (!intResp.ok) throw new Error(`integrity manifest failed: ${intResp.status}`);
      const manifest = await intResp.json();
      const expectedWasmHash = (manifest.wasm_sha256 || "").toLowerCase();
      const expectedJSHash = (manifest.main_js_sha256 || "").toLowerCase();
      const wasmURL = manifest.wasm_path || "/assets/security.wasm";

      const wasmResp = await fetch(wasmURL);
      if (!wasmResp.ok) throw new Error(`wasm fetch failed: ${wasmResp.status}`);
      const wasmBuf = await wasmResp.arrayBuffer();
      const actualWasmHash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", wasmBuf)));
      if (expectedWasmHash && actualWasmHash !== expectedWasmHash) {
        throw new Error(`WASM integrity mismatch: got ${actualWasmHash}, want ${expectedWasmHash}`);
      }

      const { instance } = await WebAssembly.instantiate(wasmBuf);
      wasmExports = Object.freeze({ ...instance.exports });

      const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
      const clientPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
      const hsResp = await fetch("/wasm/handshake", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_pub: bytesToHex(clientPubRaw), wasm_hash: actualWasmHash, js_hash: expectedJSHash }),
      });
      if (!hsResp.ok) throw new Error(`handshake failed: ${hsResp.status}`);
      const hs = await hsResp.json();
      wasmSessionID = hs.session_id;

      const serverPubKey = await crypto.subtle.importKey("raw", hexToBytes(hs.server_pub), { name: "ECDH", namedCurve: "P-256" }, false, []);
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
      wasmExports.set_session_key(view.getInt32(0, true), view.getInt32(4, true), view.getInt32(8, true), view.getInt32(12, true));
      sharedBits.fill(0); kdfInput.fill(0); digest.fill(0);

      if (wasmStatus) {
        setSig("wasmStatus", `WASM: ECDH Verified (${wasmSessionID.slice(0, 8)}…)`, wasmStatus);
        wasmStatus.className = "badge pass";
      }
    } catch (err) {
      if (wasmStatus) {
        setSig("wasmStatus", "WASM: Init Failed", wasmStatus);
        wasmStatus.className = "badge fail";
      }
      pushStream("wasm", "init.error", { error: String(err) });
    }
  }

  window.vayuUseWasm = () => Boolean(getSig("useWasm", wasmToggle ? wasmToggle.checked : false) && wasmExports && wasmSessionID);
  window.vayuSecuredFetch = async function securedWasmFetch(method, path, bodyObj, { tamperBody = false } = {}) {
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
    if (tamperBody && wireBytes.length > 0) wireBytes[0] ^= 0x01;

    const resp = await fetch(path, {
      method,
      headers: {
        Accept: "application/problem+json, application/json",
        "Content-Type": "application/octet-stream",
        "X-Vayu-Client": "wasm-v1",
        "X-Vayu-Session": wasmSessionID,
        "X-Vayu-Timestamp": tsStr,
        "X-Vayu-Nonce": nonceHex,
        "X-Vayu-Signature": sig,
        "X-Vayu-Encrypted": "1",
      },
      body: wireBytes.length > 0 ? wireBytes : undefined,
    });

    const respBytes = new Uint8Array(await resp.arrayBuffer());
    const respSig = resp.headers.get("X-Vayu-Resp-Sig");
    const respEnc = resp.headers.get("X-Vayu-Encrypted") === "1";
    let text = "";
    if (respEnc && respSig) {
      const respNonce = (nonce32 ^ 0xA5A5A5A5) >>> 0;
      const rPrefix = encoder.encode(`${resp.status}\n${tsStr}\n${nonceHex}\n`);
      const rMacInput = new Uint8Array(rPrefix.length + respBytes.length);
      rMacInput.set(rPrefix, 0);
      rMacInput.set(respBytes, rPrefix.length);
      const expectedRespSig = wasmMacHex(rMacInput, respNonce, ts32);
      if (expectedRespSig !== respSig.toLowerCase()) {
        throw new Error(`MITM response tamper detected (got ${respSig}, want ${expectedRespSig})`);
      }
      text = decoder.decode(wasmCrypt(respBytes, respNonce, ts32));
    } else {
      text = decoder.decode(respBytes);
    }
    let data = text;
    try { data = JSON.parse(text); } catch {}
    return { status: resp.status, data, text, encrypted: respEnc, verifiedSig: Boolean(respSig) };
  };

  function pushStream(transport, eventName, data) {
    streamEntries.unshift({ at: new Date().toLocaleTimeString(), transport, event: eventName, data });
    if (streamEntries.length > 25) streamEntries.length = 25;
    setSig("streamLog", JSON.stringify(streamEntries, null, 2), streamLog);
  }

  let refreshTimer = null;
  let refreshInFlight = false;
  let refreshQueued = false;

  async function refresh() {
    if (refreshInFlight) {
      refreshQueued = true;
      return;
    }
    refreshInFlight = true;
    try {
      const res = await fetch("/api/state");
      const data = await res.json();
      setSig("jobsLog", JSON.stringify(data.jobs || [], null, 2), jobsLog);
      setSig("eventsLog", JSON.stringify({ events: data.events || [], heartbeats: data.heartbeats || 0 }, null, 2), eventsLog);
    } finally {
      refreshInFlight = false;
      if (refreshQueued) {
        refreshQueued = false;
        scheduleRefresh(50);
      }
    }
  }

  function scheduleRefresh(delayMs = 120) {
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      refresh();
    }, delayMs);
  }

  async function post(url, body) {
    if (window.vayuUseWasm() && url.startsWith("/api/")) {
      const securedPath = url.replace("/api/", "/api/secured/");
      const res = await window.vayuSecuredFetch("POST", securedPath, body);
      setSig("apiOutput", JSON.stringify({ status: res.status, wasmEncrypted: res.encrypted, verifiedSig: res.verifiedSig, data: res.data }, null, 2), apiOut);
      scheduleRefresh(120);
      return;
    }
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    setSig("apiOutput", JSON.stringify({ status: res.status, data }, null, 2), apiOut);
    scheduleRefresh(120);
  }

  if (wasmTamperBtn) {
    wasmTamperBtn.addEventListener("click", async () => {
      if (!wasmExports || !wasmSessionID) {
        setSig("apiOutput", "WASM session not ready.", apiOut);
        return;
      }
      const res = await window.vayuSecuredFetch("POST", "/api/secured/orders", { customer: "Mallory", amount: 500 }, { tamperBody: true });
      setSig("apiOutput", JSON.stringify({ mitmTamperTest: true, status: res.status, data: res.data }, null, 2), apiOut);
    });
  }
  initWasm();

  document.getElementById("order-form").addEventListener("submit", (e) => {
    e.preventDefault();
    post("/api/orders", {
      customer: document.getElementById("order-customer").value,
      amount: parseFloat(document.getElementById("order-amount").value),
    });
  });

  document.getElementById("job-form").addEventListener("submit", (e) => {
    e.preventDefault();
    post("/api/jobs", { task: document.getElementById("job-task").value });
  });

  document.getElementById("emit-report-btn").addEventListener("click", () => post("/api/events/report"));
  document.getElementById("refresh-btn").addEventListener("click", refresh);

  const liveEvents = [
    "order.completed",
    "report.ready",
    "job.processed",
    "action.requested",
    "action.completed",
    "workflow.completed",
    "workflow.failed",
  ];

  if (typeof EventSource !== "undefined") {
    const es = new EventSource("/events/stream");
    es.onopen = () => { setSig("sseStatus", "SSE: connected", sseStatus); if (sseStatus) sseStatus.className = "badge pass"; };
    es.onerror = () => { setSig("sseStatus", "SSE: reconnecting", sseStatus); if (sseStatus) sseStatus.className = "badge fail"; };
    liveEvents.forEach((ev) => {
      es.addEventListener(ev, (e) => {
        let payload = e.data;
        try { payload = JSON.parse(e.data); } catch {}
        pushStream("sse", ev, payload);
        scheduleRefresh();
      });
    });
  }

  let ws = null;
  function connectWS() {
    if (typeof WebSocket === "undefined") return;
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    ws = new WebSocket(proto + location.host + "/ws/events");
    ws.onopen = () => { setSig("wsStatus", "WS: connected", wsStatus); if (wsStatus) wsStatus.className = "badge pass"; };
    ws.onclose = () => {
      setSig("wsStatus", "WS: reconnecting", wsStatus);
      if (wsStatus) wsStatus.className = "badge fail";
      setTimeout(connectWS, 1500);
    };
    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        pushStream("ws", msg.event || "message", msg.data);
        scheduleRefresh();
      } catch {
        pushStream("ws", "raw", e.data);
      }
    };
  }
  connectWS();

  if (wsSendBtn) {
    wsSendBtn.addEventListener("click", () => {
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        apiOut.textContent = "WebSocket not connected yet.";
        return;
      }
      ws.send(JSON.stringify({
        event: "action.requested",
        data: { source: "browser-ws", task: "sync-inventory", at: new Date().toISOString() },
      }));
    });
  }

  refresh();
})();

// ---- Graph workflows panel ----
(() => {
  const $ = (id) => document.getElementById(id);
  const list = $("wf-list");
  if (!list) return;
  const state = { catalog: [], current: null, lastBody: {}, results: {} };
  const NS = "http://www.w3.org/2000/svg";

  async function api(url, opts) {
    const res = await fetch(url, opts);
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    return { status: res.status, data, text };
  }

  function el(name, attrs, text) {
    const n = document.createElementNS(NS, name);
    for (const k in attrs || {}) n.setAttribute(k, attrs[k]);
    if (text != null) n.textContent = text;
    return n;
  }

  // Layered left-to-right layout: column = longest path from a source.
  function layout(wf) {
    const level = {};
    const incoming = {};
    wf.nodes.forEach((n) => { level[n.name] = 0; incoming[n.name] = []; });
    (wf.edges || []).forEach((e) => incoming[e.to].push(e.from));
    for (let i = 0; i < wf.nodes.length; i++) {
      (wf.edges || []).forEach((e) => { level[e.to] = Math.max(level[e.to], level[e.from] + 1); });
    }
    const cols = {};
    wf.nodes.forEach((n) => { (cols[level[n.name]] = cols[level[n.name]] || []).push(n); });
    const W = 150, H = 40, GX = 60, GY = 22, pos = {};
    let maxRows = 0;
    Object.keys(cols).forEach((c) => {
      maxRows = Math.max(maxRows, cols[c].length);
      cols[c].forEach((n, r) => { pos[n.name] = { x: 16 + c * (W + GX), y: 16 + r * (H + GY) }; });
    });
    const width = 32 + (Object.keys(cols).length) * (W + GX) - GX;
    const height = 32 + maxRows * (H + GY) - GY;
    return { pos, W, H, width, height };
  }

  function drawGraph(wf, steps) {
    const svg = $("wf-graph");
    svg.replaceChildren();
    const L = layout(wf);
    svg.setAttribute("viewBox", `0 0 ${L.width} ${L.height}`);
    svg.setAttribute("width", L.width);
    svg.setAttribute("height", L.height);
    const defs = el("defs");
    const marker = el("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto" });
    marker.appendChild(el("path", { d: "M0,0 L10,5 L0,10 z", fill: "#5b6b99" }));
    defs.appendChild(marker);
    svg.appendChild(defs);
    (wf.edges || []).forEach((e) => {
      const a = L.pos[e.from], b = L.pos[e.to];
      const x1 = a.x + L.W, y1 = a.y + L.H / 2, x2 = b.x, y2 = b.y + L.H / 2;
      const mx = (x1 + x2) / 2;
      svg.appendChild(el("path", { class: "edge", d: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`, "marker-end": "url(#arrow)" }));
      if (e.port && e.port !== "main") svg.appendChild(el("text", { class: "elabel", x: mx - 12, y: (y1 + y2) / 2 - 3 }, e.port));
    });
    const status = {};
    (steps || []).forEach((s) => { if (s.status === "skipped") { if (!status[s.name]) status[s.name] = "skip"; return; } status[s.name] = s.status === "failed" ? "fail" : (status[s.name] === "fail" ? "fail" : "ok"); });
    wf.nodes.forEach((n) => {
      const p = L.pos[n.name];
      const cls = steps ? (status[n.name] || "skip") : "";
      const g = el("g", { class: "node " + cls, transform: `translate(${p.x},${p.y})` });
      g.appendChild(el("rect", { width: L.W, height: L.H, rx: 8 }));
      g.appendChild(el("text", { x: 8, y: 17 }, n.name.length > 22 ? n.name.slice(0, 21) + "…" : n.name));
      g.appendChild(el("text", { class: "ntype", x: 8, y: 31 }, n.type));
      svg.appendChild(g);
    });
  }

  function pre(obj) {
    const p = document.createElement("pre");
    p.className = "console";
    p.textContent = JSON.stringify(obj, null, 2);
    return p;
  }

  function renderTrace(exec) {
    const body = $("wf-trace");
    body.replaceChildren();
    ((exec && exec.steps) || []).forEach((s) => {
      const tr = document.createElement("tr");
      tr.className = "step-row";
      const cells = [s.seq || "", s.name + (s.path ? "  " + s.path : "") + (s.pinned ? "  📌" : ""),
        s.status, (s.from || []).join(", "), (s.duration_ms || 0).toFixed(2)];
      cells.forEach((v, i) => {
        const td = document.createElement("td");
        td.textContent = v;
        if (i === 2) td.className = "st-" + s.status;
        tr.appendChild(td);
      });
      const detail = document.createElement("tr");
      detail.hidden = true;
      const dt = document.createElement("td");
      dt.colSpan = 5;
      const info = { type: s.type, port: s.port, attempt: s.attempt, reason: s.reason, error: s.error };
      Object.keys(info).forEach((k) => info[k] == null && delete info[k]);
      dt.appendChild(pre(info));
      [["input (from upstream)", s.input], ["mapped inputs", s.mapped], ["output (variables written)", s.output], ["config", s.config]].forEach(([label, val]) => {
        if (val && Object.keys(val).length) {
          const l = document.createElement("div");
          l.className = "hint";
          l.textContent = label;
          dt.append(l, pre(val));
        }
      });
      detail.appendChild(dt);
      tr.addEventListener("click", () => { detail.hidden = !detail.hidden; });
      body.append(tr, detail);
    });
    const vb = $("wf-vars");
    vb.replaceChildren();
    const vars = (exec && exec.vars) || {};
    const lineage = (exec && exec.lineage) || {};
    Object.keys(vars).sort().forEach((k) => {
      const tr = document.createElement("tr");
      let v = typeof vars[k] === "string" ? vars[k] : JSON.stringify(vars[k]);
      if (v && v.length > 80) v = v.slice(0, 79) + "…";
      [k, v, lineage[k] || "?"].forEach((x) => {
        const td = document.createElement("td");
        td.textContent = x;
        tr.appendChild(td);
      });
      vb.appendChild(tr);
    });
  }

  function verdict(wf, text, status) {
    const v = $("wf-verdict");
    if (!wf.expect) { v.textContent = ""; v.className = "badge"; return true; }
    const ok = status === 200 && text.includes(wf.expect);
    v.textContent = ok ? "✓ matches expected" : "✗ expected " + wf.expect;
    v.className = "badge " + (ok ? "pass" : "fail");
    return ok;
  }

  function mark(name, ok) {
    const m = document.querySelector(`[data-mark="${name}"]`);
    if (m) { m.textContent = ok ? "✓" : "✗"; m.className = "mark " + (ok ? "ok" : "bad"); }
  }

  function inputFor(wf, forRun) {
    let body = {};
    try { body = JSON.parse($("wf-input").value || "{}"); } catch (e) { throw new Error("Input is not valid JSON: " + e.message); }
    const f = wf.ui && wf.ui.unique_field;
    if (forRun && f && body[f] != null) body[f] = String(body[f]) + "-" + Date.now().toString(36);
    return body;
  }

  async function runWorkflow(wf, opts = {}) {
    const body = opts.body || inputFor(wf, true);
    state.lastBody[wf.name] = body;
    const t0 = performance.now();
    const pending = (window.vayuUseWasm && window.vayuUseWasm() && wf.path.startsWith("/api/wf/"))
      ? window.vayuSecuredFetch(wf.method || "POST", wf.path.replace("/api/wf/", "/api/secured/wf/"), body)
      : api(wf.path, { method: wf.method || "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (opts.autoSignal && wf.ui && wf.ui.signal_prefix) {
      setTimeout(() => sendSignal(wf, body), 200);
    }
    const res = await pending;
    const ms = performance.now() - t0;
    const ex = await api("/api/executions?workflow=" + encodeURIComponent(wf.name));
    const exec = Array.isArray(ex.data) ? ex.data[0] : null;
    return { res, ms, exec, body };
  }

  async function sendSignal(wf, body) {
    const field = wf.ui.signal_field;
    const key = wf.ui.signal_prefix + (body && body[field]);
    return api("/api/signal/" + encodeURIComponent(key), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ approved: true }) });
  }

  async function runCurrent() {
    const wf = state.current;
    const out = $("wf-output");
    let r;
    $("wf-run").disabled = true;
    out.textContent = wf.ui && wf.ui.signal_prefix ? "Waiting for a signal… press “Send approval signal”." : "Running…";
    try {
      r = await runWorkflow(wf);
    } catch (e) {
      out.textContent = String(e.message || e);
      $("wf-run").disabled = false;
      return;
    }
    $("wf-run").disabled = false;
    out.textContent = JSON.stringify({ status: r.res.status, ms: Math.round(r.ms), response: r.res.data }, null, 2);
    verdict(wf, r.res.text, r.res.status);
    renderTrace(r.exec);
    drawGraph(wf, r.exec && r.exec.steps);
    mark(wf.name, wf.expect ? r.res.text.includes(wf.expect) && r.res.status === 200 : r.res.status === 200);
  }

  function select(name) {
    const wf = state.catalog.find((w) => w.name === name);
    state.current = wf;
    document.querySelectorAll(".wf-list button").forEach((b) => b.classList.toggle("active", b.dataset.name === name));
    $("wf-title").textContent = wf.title;
    $("wf-endpoint").textContent = wf.method + " " + wf.path;
    $("wf-desc").textContent = wf.description;
    $("wf-input").value = JSON.stringify(wf.sample || {}, null, 2);
    $("wf-signal").hidden = !(wf.ui && wf.ui.signal_prefix);
    $("wf-verdict").textContent = "";
    $("wf-verdict").className = "badge";
    $("wf-output").textContent = "Press Run.";
    $("wf-trace").replaceChildren();
    $("wf-vars").replaceChildren();
    drawGraph(wf, null);
  }

  async function runAll() {
    const btn = $("run-all-btn");
    btn.disabled = true;
    $("run-all-results").hidden = false;
    const body = $("run-all-body");
    body.replaceChildren();
    let pass = 0, total = 0;
    for (const wf of state.catalog) {
      total++;
      let ok = false, note = "";
      try {
        const r = await runWorkflow(wf, { body: (() => { const b = { ...(wf.sample || {}) }; const f = wf.ui && wf.ui.unique_field; if (f && b[f] != null) b[f] = b[f] + "-" + Date.now().toString(36); return b; })(), autoSignal: true });
        ok = r.res.status === 200 && (!wf.expect || r.res.text.includes(wf.expect));
        note = ok ? "ok (" + Math.round(r.ms) + " ms)" : "HTTP " + r.res.status + " " + r.res.text.slice(0, 80);
      } catch (e) { note = String(e.message || e); }
      if (ok) pass++;
      mark(wf.name, ok);
      const tr = document.createElement("tr");
      [wf.title, (ok ? "✓ " : "✗ ") + note, wf.expect || "(any 200)"].forEach((v, i) => {
        const td = document.createElement("td");
        td.textContent = v;
        if (i === 1) td.className = ok ? "pass" : "fail";
        tr.appendChild(td);
      });
      body.appendChild(tr);
    }
    const sum = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 3;
    td.textContent = `${pass}/${total} workflows verified`;
    td.className = pass === total ? "pass" : "fail";
    sum.appendChild(td);
    body.appendChild(sum);
    btn.disabled = false;
  }

  async function init() {
    const res = await api("/api/workflows");
    if (res.status !== 200 || !Array.isArray(res.data)) {
      $("wf-output").textContent = "Could not load /api/workflows (HTTP " + res.status + "). Restart the example server so it serves the new build.";
      $("wf-count").textContent = "unavailable";
      return;
    }
    state.catalog = res.data.filter((w) => !w.internal);
    $("wf-count").textContent = state.catalog.length + " workflows";
    state.catalog.forEach((wf) => {
      const li = document.createElement("li");
      const b = document.createElement("button");
      b.dataset.name = wf.name;
      const t = document.createElement("span");
      t.textContent = wf.title;
      const m = document.createElement("span");
      m.dataset.mark = wf.name;
      m.className = "mark";
      b.append(t, m);
      b.addEventListener("click", () => select(wf.name));
      li.appendChild(b);
      list.appendChild(li);
    });
    $("wf-run").addEventListener("click", runCurrent);
    $("wf-signal").addEventListener("click", async () => {
      const wf = state.current;
      const body = state.lastBody[wf.name] || inputFor(wf, false);
      const r = await sendSignal(wf, body);
      $("wf-verdict").textContent = "signal sent (released " + (r.data && r.data.released) + ")";
      $("wf-verdict").className = "badge";
    });
    $("run-all-btn").addEventListener("click", runAll);
    if (state.catalog.length) select(state.catalog[0].name);
  }
  init().catch((e) => { $("wf-output").textContent = "Workflow panel failed: " + (e.message || e); });
})();
