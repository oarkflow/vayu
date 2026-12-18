(() => {
  let token = "";
  let lastEtag = "";

  const out = document.getElementById("output");
  const statusBadge = document.getElementById("status-badge");
  const sessionPill = document.getElementById("session-pill");

  function show(status, payload) {
    statusBadge.textContent = `HTTP ${status}`;
    out.textContent = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
  }

  function setToken(tok) {
    token = tok || "";
    if (token) {
      sessionPill.textContent = "Authenticated (JWT active)";
      sessionPill.className = "pill pill-ok";
    } else {
      sessionPill.textContent = "Not signed in";
      sessionPill.className = "pill pill-muted";
    }
  }

  async function api(method, path, body, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (token) headers["Authorization"] = `Bearer ${token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const etag = res.headers.get("ETag");
    if (etag) lastEtag = etag;
    const text = await res.text();
    let parsed = text;
    try { parsed = JSON.parse(text); } catch (_) {}
    show(res.status, parsed);
    return { status: res.status, data: parsed };
  }

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = document.getElementById("username").value;
    const password = document.getElementById("password").value;
    const res = await api("POST", "/auth/login", { username, password });
    if (res.status === 200 && res.data && res.data.token) {
      setToken(res.data.token);
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await api("POST", "/auth/logout");
    setToken("");
  });

  document.getElementById("load-invoices-btn").addEventListener("click", async () => {
    const tenant = document.getElementById("tenant-id").value;
    const hdrs = { "X-Tenant-ID": tenant };
    if (lastEtag) hdrs["If-None-Match"] = lastEtag;
    await api("GET", "/api/v1/invoices", undefined, hdrs);
  });

  document.getElementById("invoice-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tenant = document.getElementById("tenant-id").value;
    const customer = document.getElementById("inv-customer").value;
    const amount = parseFloat(document.getElementById("inv-amount").value);
    const key = `ui-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    await api("POST", "/api/v1/invoices", { customer, amount }, {
      "X-Tenant-ID": tenant,
      "X-Idempotency-Key": key,
    });
  });
})();
