(function () {
'use strict';
var BASE = location.pathname.replace(/\/ui\/?$/, '');
var NW = 178, NH = 54, HS = 17;
var CAT = { Flow: '#4f8cff', Loops: '#a48ae6', Data: '#2fb5a8', HTTP: '#e8913a', Utility: '#7d89b3', Logic: '#4f8cff' };
var S = { defs: [], wf: null, orig: '', isNew: false, catalog: [], byType: {}, pos: {}, sel: null, trace: null,
  scale: 1, token: '', execs: [], valid: null, tab: 'inspect', run: null, creds: [], delArm: false };
try { S.token = sessionStorage.getItem('vayu-admin-token') || ''; } catch (e) {}

// Zero-dependency reactive signals, watchers & component helpers (SPL-compatible model)
function createSignal(initial) {
  var val = initial, subs = [];
  return {
    get: function () { return val; },
    set: function (next) {
      if (next === val) return;
      var prev = val; val = next;
      subs.forEach(function (fn) { fn(val, prev); });
    },
    watch: function (fn, immediate) {
      subs.push(fn);
      if (immediate) fn(val, val);
      return function () { subs = subs.filter(function (f) { return f !== fn; }); };
    }
  };
}
function watch(sig, fn, immediate) { return sig.watch(fn, immediate); }
var sigScale = createSignal(1);
var sigDirty = createSignal(false);
var sigValid = createSignal(null);
var sigTab = createSignal('inspect');
function syncSPL(name, v) {
  if (window.SPL && typeof window.SPL.setSignal === 'function') window.SPL.setSignal(name, v);
}
watch(sigScale, function (v) { S.scale = v; var pct = Math.round(v * 100) + '%'; syncSPL('zoomPct', pct); if ($('zchip')) $('zchip').textContent = pct; if (S.wf) drawCanvas(); });
watch(sigDirty, function (d) { syncSPL('dirty', !!d); if ($('dchip')) $('dchip').hidden = !d; });
watch(sigValid, function (v) {
  if (!v || !$('vchip')) return;
  var c = $('vchip');
  var txt = v.ok ? '✓ valid' : '✗ ' + v.error;
  syncSPL('validText', txt);
  c.className = 'chip ' + (v.ok ? 'ok' : 'bad');
  c.textContent = txt;
  c.title = v.ok ? '' : v.error;
});
watch(sigTab, function (tab) { S.tab = tab; syncSPL('activeTab', tab); });
function Section(title, kids) {
  return h('div', { class: 'sec' }, [h('h3', { text: title })].concat(kids || []));
}

function $(id) { return document.getElementById(id); }
function h(tag, a, kids) {
  var e = document.createElement(tag);
  for (var k in (a || {})) {
    var v = a[k];
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, '');
    else e.setAttribute(k, v);
  }
  [].concat(kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
  return e;
}
var SVGNS = 'http://www.w3.org/2000/svg';
function sv(tag, a, text) {
  var e = document.createElementNS(SVGNS, tag);
  for (var k in (a || {})) if (a[k] != null) e.setAttribute(k, a[k]);
  if (text != null) e.textContent = text;
  return e;
}
function clone(o) { return JSON.parse(JSON.stringify(o)); }
function toast(msg, kind) {
  var t = $('toast'); t.textContent = msg; t.className = 'show ' + (kind || '');
  clearTimeout(toast.t); toast.t = setTimeout(function () { t.className = ''; }, 3200);
}
function api(path, opts) {
  opts = opts || {}; opts.headers = opts.headers || {};
  if (S.token) opts.headers['Authorization'] = 'Bearer ' + S.token;
  return fetch(BASE + path, opts).then(function (r) {
    return r.text().then(function (t) {
      var d = null; try { d = JSON.parse(t); } catch (e) {}
      if (r.status === 401 || r.status === 403) { $('token').hidden = false; }
      return { ok: r.ok, status: r.status, data: d, text: t };
    });
  }, function (e) { return { ok: false, status: 0, data: null, text: String(e) }; });
}
function postJSON(path, body, method) {
  return api(path, { method: method || 'POST', headers: { 'Content-Type': 'application/json' }, body: typeof body === 'string' ? body : JSON.stringify(body) });
}

// ---- model helpers ----
function clean(w) {
  var out = clone(w);
  Object.keys(out).forEach(function (k) { if (k.charAt(0) === '_') delete out[k]; });
  out.triggers = (out.triggers || []).map(function (t) { var c = {}; Object.keys(t).forEach(function (k) { if (t[k] !== '' && t[k] != null && t[k] !== 0) c[k] = t[k]; }); return c; });
  out.nodes = (out.nodes || []).map(function (n) {
    var c = {}; Object.keys(n).forEach(function (k) {
      var v = n[k];
      if (v === '' || v == null || v === false || (typeof v === 'number' && v === 0)) return;
      if (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length) return;
      c[k] = v;
    }); return c;
  });
  out.edges = (out.edges || []).map(function (e) {
    var c = {}; Object.keys(e).forEach(function (k) {
      var v = e[k]; if (v === '' || v == null || v === false || (typeof v === 'number' && v === 0)) return;
      if (k === 'port' && v === 'main') return; c[k] = v;
    }); return c;
  });
  if (out.settings && !Object.keys(out.settings).some(function (k) { return out.settings[k]; })) delete out.settings;
  return out;
}
function isDirty() { return S.wf && (S.isNew || JSON.stringify(clean(S.wf)) !== S.orig); }
function nodeByName(n) { return (S.wf.nodes || []).filter(function (x) { return x.name === n; })[0]; }
function typeInfo(t) { return S.byType[t] || null; }
function catColor(t) { var i = typeInfo(t); var c = i && i.category; return CAT[c] || CAT[(t || '').split('.')[0].replace(/^./, function (m) { return m.toUpperCase(); })] || '#7d89b3'; }
function isLoop(t) { return t === 'logic.iterator' || t === 'logic.while' || t === 'logic.repeat'; }
function portsOf(n) {
  var info = typeInfo(n.type), ports = info && info.ports ? info.ports.slice() : ['main'];
  if (n.type === 'logic.switch') {
    ports = []; var cfg = n.config || {};
    (cfg.cases || []).forEach(function (c) { var p = c.port != null ? String(c.port) : String(c.value); if (p && ports.indexOf(p) < 0) ports.push(p); });
    ports.push(String(cfg.default || 'default'));
  }
  (S.wf.edges || []).forEach(function (e) { if (e.from === n.name) { var p = e.port || 'main'; if (ports.indexOf(p) < 0) ports.push(p); } });
  ports = ports.filter(function (p, i) { return ports.indexOf(p) === i && p !== 'error'; });
  ports.push('error');
  return ports;
}
function nodeH(n) { return Math.max(NH, 20 + portsOf(n).length * HS); }
function uniqueName(base) {
  var names = {}; (S.wf.nodes || []).forEach(function (n) { names[n.name] = 1; });
  if (!names[base]) return base; var i = 2; while (names[base + i]) i++; return base + i;
}

// ---- layout ----
function autoLayout() {
  var w = S.wf, depth = {}; (w.nodes || []).forEach(function (n) { depth[n.name] = 0; });
  for (var k = 0; k < (w.nodes || []).length; k++) (w.edges || []).forEach(function (e) {
    if (depth[e.from] != null && depth[e.to] != null && depth[e.to] < depth[e.from] + 1) depth[e.to] = depth[e.from] + 1;
  });
  var rows = {}; S.pos = {};
  (w.nodes || []).forEach(function (n) { var d = depth[n.name]; var r = rows[d] = (rows[d] || 0) + 1; S.pos[n.name] = { x: 40 + d * (NW + 80), y: 30 + (r - 1) * (NH + 44) }; });
}
function loadPos() {
  var saved = null; try { saved = JSON.parse(localStorage.getItem('vayu-pos:' + S.wf.name) || 'null'); } catch (e) {}
  autoLayout();
  if (saved) Object.keys(saved).forEach(function (k) { if (S.pos[k]) S.pos[k] = saved[k]; });
}
function savePos() { try { localStorage.setItem('vayu-pos:' + S.wf.name, JSON.stringify(S.pos)); } catch (e) {} }

// ---- canvas ----
var drag = null, conn = null;
function svgPoint(ev) { var svg = $('svg'), pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY; return pt.matrixTransform(svg.getScreenCTM().inverse()); }
function handlePos(n, port) {
  var ps = portsOf(n), i = ps.indexOf(port || 'main'); if (i < 0) i = 0; var p = S.pos[n.name];
  return { x: p.x + NW, y: p.y + 24 + i * HS };
}
function bodyOf(loop) {
  var seen = {}, q = [];
  (S.wf.edges || []).forEach(function (e) { if (e.from === loop.name && (e.port === 'item' || e.port === 'body')) q.push(e.to); });
  while (q.length) { var x = q.pop(); if (seen[x]) continue; seen[x] = 1; (S.wf.edges || []).forEach(function (e) { if (e.from === x) q.push(e.to); }); }
  return Object.keys(seen);
}
function traceStatus() {
  if (!S.trace) return null; var m = {};
  (S.trace.steps || []).forEach(function (s) { if (s.status === 'skipped') { if (!m[s.name]) m[s.name] = { st: 'skip', ms: 0 }; return; } var c = m[s.name]; if (!c || c.st === 'skip') c = { st: 'ok', ms: 0 }; if (s.status === 'failed') c.st = 'fail'; c.ms += s.duration_ms || 0; m[s.name] = c; });
  return m;
}
function drawCanvas() {
  var svg = $('svg'), w = S.wf; svg.replaceChildren();
  if (!w) return;
  $('empty').hidden = (w.nodes || []).length > 0;
  var maxX = 700, maxY = 420;
  (w.nodes || []).forEach(function (n) { var p = S.pos[n.name]; if (!p) { p = S.pos[n.name] = { x: 40, y: 30 }; } maxX = Math.max(maxX, p.x + NW + 90); maxY = Math.max(maxY, p.y + nodeH(n) + 80); });
  var st = $('stage'); maxX = Math.max(maxX, st.clientWidth / S.scale); maxY = Math.max(maxY, st.clientHeight / S.scale);
  svg.setAttribute('viewBox', '0 0 ' + maxX + ' ' + maxY); svg.setAttribute('width', maxX * S.scale); svg.setAttribute('height', maxY * S.scale);
  var defs = sv('defs');
  [['arr', '#6c7799'], ['arrs', '#4f8cff'], ['arre', '#f0616d']].forEach(function (m) {
    var mk = sv('marker', { id: m[0], viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto' });
    mk.appendChild(sv('path', { d: 'M0,0 L10,5 L0,10 z', fill: m[1] })); defs.appendChild(mk);
  });
  svg.appendChild(defs);
  // loop body hulls
  (w.nodes || []).forEach(function (n) {
    if (!isLoop(n.type)) return; var ns = bodyOf(n); if (!ns.length) return;
    var x1 = 1e9, y1 = 1e9, x2 = -1e9, y2 = -1e9;
    ns.forEach(function (nm) { var nn = nodeByName(nm), p = S.pos[nm]; if (!nn || !p) return; x1 = Math.min(x1, p.x); y1 = Math.min(y1, p.y); x2 = Math.max(x2, p.x + NW); y2 = Math.max(y2, p.y + nodeH(nn)); });
    if (x1 > x2) return;
    svg.appendChild(sv('rect', { class: 'hull', x: x1 - 16, y: y1 - 26, width: x2 - x1 + 32, height: y2 - y1 + 44, rx: 12 }));
    svg.appendChild(sv('text', { class: 'hlabel', x: x1 - 6, y: y1 - 11 }, 'body of ' + n.name));
  });
  // edges
  (w.edges || []).forEach(function (e, i) {
    var a = nodeByName(e.from), b = nodeByName(e.to); if (!a || !b || !S.pos[a.name] || !S.pos[b.name]) return;
    var s = handlePos(a, e.port || 'main'), t = S.pos[b.name], ty = t.y + 24, dx = Math.max(40, Math.abs(t.x - s.x) / 2);
    var d = 'M' + s.x + ',' + s.y + ' C' + (s.x + dx) + ',' + s.y + ' ' + (t.x - dx) + ',' + ty + ' ' + t.x + ',' + ty;
    var sel = S.sel && S.sel.kind === 'edge' && S.sel.id === i, err = e.port === 'error';
    var g = sv('g', { 'data-edge': i });
    g.appendChild(sv('path', { class: 'edge hit', d: d }));
    g.appendChild(sv('path', { class: 'edge' + (err ? ' err' : '') + (sel ? ' sel' : ''), d: d, 'marker-end': 'url(#' + (sel ? 'arrs' : err ? 'arre' : 'arr') + ')' }));
    var lbl = (e.condition ? 'if ' + e.condition : '') + (e.default ? 'default' : '') + (e.priority ? ' #' + e.priority : '') + (e.label ? ' ' + e.label : '');
    if (lbl) g.appendChild(sv('text', { class: 'elabel', x: (s.x + t.x) / 2 - 20, y: (s.y + ty) / 2 - 5 }, lbl.length > 34 ? lbl.slice(0, 33) + '…' : lbl));
    svg.appendChild(g);
  });
  // nodes
  var ts = traceStatus();
  (w.nodes || []).forEach(function (n) {
    var p = S.pos[n.name], H = nodeH(n), cls = 'node';
    if (S.sel && S.sel.kind === 'node' && S.sel.id === n.name) cls += ' sel';
    if (n.disabled) cls += ' off';
    if (ts) cls += ' ' + (ts[n.name] ? ts[n.name].st : 'skip');
    var g = sv('g', { class: cls, 'data-node': n.name, transform: 'translate(' + p.x + ',' + p.y + ')', style: 'cursor:move' });
    g.appendChild(sv('rect', { class: 'nbox', width: NW, height: H, rx: 9 }));
    g.appendChild(sv('rect', { x: 0, y: 0, width: 5, height: H, rx: 2, fill: catColor(n.type) }));
    g.appendChild(sv('text', { class: 'nname', x: 14, y: 20 }, n.name.length > 20 ? n.name.slice(0, 19) + '…' : n.name));
    g.appendChild(sv('text', { class: 'ntype', x: 14, y: 35 }, n.type));
    if (ts && ts[n.name]) g.appendChild(sv('text', { class: 'nms', x: 14, y: 48 }, ts[n.name].ms.toFixed(1) + ' ms'));
    var badge = []; if (n.join && n.join !== 'any') badge.push('join:' + n.join + (n.join === 'n' ? n.join_count || '' : '')); if (n.retry) badge.push('retry×' + n.retry); if (n.edge_mode === 'first') badge.push('exclusive'); if (n.run_if) badge.push('if'); if (n.once) badge.push('once'); if (n.always_run) badge.push('always'); if (n.pinned) badge.push('pinned'); if (n.inputs) badge.push('inputs');
    if (badge.length) g.appendChild(sv('text', { class: 'plabel', x: 14, y: H - 6 }, badge.join(' · ')));
    g.appendChild(sv('circle', { class: 'in', cx: 0, cy: 24, r: 5 }));
    var ps = portsOf(n);
    ps.forEach(function (pt, i) {
      var y = 24 + i * HS;
      g.appendChild(sv('circle', { class: 'hdl' + (pt === 'error' ? ' err' : ''), cx: NW, cy: y, r: 5.5, 'data-handle': pt, 'data-from': n.name }));
      if (ps.length > 1) g.appendChild(sv('text', { class: 'plabel', x: NW - 10, y: y + 3, 'text-anchor': 'end' }, pt));
    });
    svg.appendChild(g);
  });
  if (conn) {
    var a = nodeByName(conn.from);
    if (a) { var s = handlePos(a, conn.port); svg.appendChild(sv('path', { class: 'edge sel', d: 'M' + s.x + ',' + s.y + ' L' + conn.x + ',' + conn.y, 'stroke-dasharray': '4 3', style: 'pointer-events:none' })); }
  }
}
function select(sel) { S.sel = sel; if (sel) S.tab = 'inspect'; drawCanvas(); renderPanel(); }
function changed(opts) {
  opts = opts || {}; drawCanvas();
  sigDirty.set(isDirty());
  if (!opts.keepPanel) renderPanel();
  scheduleValidate();
}

// canvas pointer events
function initCanvas() {
  var svg = $('svg');
  svg.addEventListener('pointerdown', function (ev) {
    var hd = ev.target.closest('[data-handle]');
    if (hd) { var pt = svgPoint(ev); conn = { from: hd.getAttribute('data-from'), port: hd.getAttribute('data-handle'), x: pt.x, y: pt.y }; ev.preventDefault(); return; }
    var ng = ev.target.closest('[data-node]');
    if (ng) { var name = ng.getAttribute('data-node'), p = svgPoint(ev);
      drag = { name: name, dx: p.x - S.pos[name].x, dy: p.y - S.pos[name].y, moved: false };
      if (!(S.sel && S.sel.kind === 'node' && S.sel.id === name)) select({ kind: 'node', id: name }); ev.preventDefault(); return; }
    var eg = ev.target.closest('[data-edge]');
    if (eg) { select({ kind: 'edge', id: +eg.getAttribute('data-edge') }); return; }
    select(null);
  });
  window.addEventListener('pointermove', function (ev) {
    if (drag) { var p = svgPoint(ev); S.pos[drag.name] = { x: Math.max(4, Math.round((p.x - drag.dx) / 10) * 10), y: Math.max(4, Math.round((p.y - drag.dy) / 10) * 10) }; drag.moved = true; drawCanvas(); }
    else if (conn) { var q = svgPoint(ev); conn.x = q.x; conn.y = q.y; drawCanvas(); }
  });
  window.addEventListener('pointerup', function (ev) {
    if (drag) { if (drag.moved) savePos(); drag = null; }
    if (conn) {
      var c = conn; conn = null; var el = document.elementFromPoint(ev.clientX, ev.clientY), tg = el && el.closest ? el.closest('[data-node]') : null;
      if (tg) { var to = tg.getAttribute('data-node'); if (to !== c.from) addEdge(c.from, c.port, to); else drawCanvas(); } else drawCanvas();
    }
  });
  var st = $('stage');
  st.addEventListener('dragover', function (e) { e.preventDefault(); st.classList.add('drop'); });
  st.addEventListener('dragleave', function () { st.classList.remove('drop'); });
  st.addEventListener('drop', function (e) {
    e.preventDefault(); st.classList.remove('drop'); var t = e.dataTransfer.getData('text/plain'); if (!t || !S.wf) return;
    var p = svgPoint(e); addNode(t, { x: Math.round((p.x - NW / 2) / 10) * 10, y: Math.round((p.y - 20) / 10) * 10 });
  });
  document.addEventListener('keydown', function (e) {
    var tag = (e.target.tagName || '').toLowerCase();
    if ((e.metaKey || e.ctrlKey) && e.key === 's') { e.preventDefault(); save(); return; }
    if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
    if ((e.key === 'Delete' || e.key === 'Backspace') && S.sel) { e.preventDefault(); deleteSelection(); }
    if (e.key === 'Escape') select(null);
  });
}

// ---- mutations ----
function addNode(type, at) {
  if (!S.wf) return; var info = typeInfo(type), base = type.split('.').pop() || 'node';
  var n = { name: uniqueName(base), type: type };
  if (info && info.default && Object.keys(info.default).length) n.config = clone(info.default);
  S.wf.nodes = S.wf.nodes || [];
  if (!at) {
    var sel = S.sel && S.sel.kind === 'node' ? S.pos[S.sel.id] : null, maxY = 0;
    S.wf.nodes.forEach(function (x) { var p = S.pos[x.name]; if (p) maxY = Math.max(maxY, p.y); });
    at = sel ? { x: sel.x + NW + 80, y: sel.y } : { x: 40, y: S.wf.nodes.length ? maxY + NH + 44 : 30 };
  }
  S.wf.nodes.push(n); S.pos[n.name] = at; savePos();
  S.sel = { kind: 'node', id: n.name }; S.tab = 'inspect'; changed();
}
function addEdge(from, port, to) {
  S.wf.edges = S.wf.edges || [];
  var p = port === 'main' ? '' : port;
  if (S.wf.edges.some(function (e) { return e.from === from && (e.port || '') === p && e.to === to; })) { toast('Edge already exists', 'bad'); drawCanvas(); return; }
  var e = { from: from, to: to }; if (p) e.port = p; S.wf.edges.push(e);
  S.sel = { kind: 'edge', id: S.wf.edges.length - 1 }; S.tab = 'inspect'; changed();
}
function deleteSelection() {
  if (!S.sel) return;
  if (S.sel.kind === 'node') {
    var nm = S.sel.id; S.wf.nodes = S.wf.nodes.filter(function (n) { return n.name !== nm; });
    S.wf.edges = (S.wf.edges || []).filter(function (e) { return e.from !== nm && e.to !== nm; }); delete S.pos[nm];
  } else S.wf.edges.splice(S.sel.id, 1);
  S.sel = null; changed();
}
function renameNode(old, nu) {
  nu = nu.trim(); if (!nu || nu === old) return old;
  if (nodeByName(nu)) { toast('A node named "' + nu + '" already exists', 'bad'); return old; }
  nodeByName(old).name = nu; (S.wf.edges || []).forEach(function (e) { if (e.from === old) e.from = nu; if (e.to === old) e.to = nu; });
  S.pos[nu] = S.pos[old]; delete S.pos[old]; if (S.sel && S.sel.id === old) S.sel.id = nu; savePos(); return nu;
}

// ---- validation / save ----
var vt = null;
function scheduleValidate() { clearTimeout(vt); vt = setTimeout(validate, 500); }
function validate(manual) {
  if (!S.wf) return Promise.resolve();
  return postJSON('/workflows/validate', clean(S.wf)).then(function (r) {
    S.valid = r.ok ? { ok: true } : { ok: false, error: (r.data && r.data.error) || r.text || ('HTTP ' + r.status) };
    sigValid.set(S.valid);
    if (manual === true) toast(S.valid.ok ? 'Workflow is valid' : S.valid.error, S.valid.ok ? 'ok' : 'bad');
  });
}
function save() {
  if (!S.wf) return; var def = clean(S.wf);
  if (!def.name) { toast('Workflow needs a name', 'bad'); return; }
  postJSON('/workflows', def).then(function (r) {
    if (!r.ok) { toast('Save failed: ' + ((r.data && r.data.error) || r.text), 'bad'); return; }
    S.isNew = false; S.orig = JSON.stringify(clean(S.wf)); $('dchip').hidden = true; toast('Saved ' + def.name + ' (live now)', 'ok');
    loadDefs(def.name, true);
  });
}
function delWorkflow() {
  if (!S.wf) return; var b = $('b-del');
  if (S.isNew) { S.isNew = false; loadDefs(); return; }
  if (!S.delArm) { S.delArm = true; b.textContent = 'Click to confirm'; setTimeout(function () { S.delArm = false; b.textContent = 'Delete'; }, 3000); return; }
  S.delArm = false; b.textContent = 'Delete';
  api('/workflows/' + encodeURIComponent(S.wf.name), { method: 'DELETE' }).then(function (r) { toast(r.ok ? 'Deleted' : 'Delete failed: ' + r.text, r.ok ? 'ok' : 'bad'); loadDefs(); });
}

// ---- panel ----
var TABS = [['inspect', 'Inspector'], ['run', 'Run'], ['hist', 'History'], ['wf', 'Workflow'], ['creds', 'Secrets']];
function renderPanel() {
  var t = $('tabs'); t.replaceChildren();
  TABS.forEach(function (x) { t.appendChild(h('button', { class: S.tab === x[0] ? 'on' : '', text: x[1], onclick: function () { S.tab = x[0]; renderPanel(); if (x[0] === 'hist') loadExecs(); if (x[0] === 'creds') loadCreds(); } })); });
  var b = $('body'); b.replaceChildren();
  if (!S.wf) { b.appendChild(h('p', { class: 'hint', text: 'No workflow loaded.' })); return; }
  ({ inspect: panelInspect, run: panelRun, hist: panelHist, wf: panelWf, creds: panelCreds })[S.tab](b);
}
function fld(label, input) { return [h('label', { class: 'f', text: label }), input]; }
function textIn(obj, key, o) {
  o = o || {};
  var i = h('input', { class: 'f2', value: obj[key] == null ? '' : obj[key], placeholder: o.ph || '', list: o.list || null });
  i.addEventListener('input', function () { var v = i.value; if (o.num) v = v === '' ? 0 : Number(v); obj[key] = v; if (o.after) o.after(v); else changed({ keepPanel: true }); });
  if (o.num) i.setAttribute('type', 'number');
  return i;
}
function selIn(obj, key, opts) {
  var s = h('select', { class: 'f2' }, opts.map(function (o) { return h('option', { value: o[0], text: o[1] }); }));
  s.value = obj[key] || ''; s.addEventListener('change', function () { obj[key] = s.value; changed(); }); return s;
}
function chk(obj, key, label) {
  var c = h('input', { type: 'checkbox' }); c.checked = !!obj[key];
  c.addEventListener('change', function () { obj[key] = c.checked; changed(); });
  return h('label', { class: 'f' }, [c, ' ' + label]);
}
function jsonField(obj, key, label, rows, hint) {
  var ta = h('textarea', { rows: rows || 4, spellcheck: 'false' }); ta.value = obj[key] ? JSON.stringify(obj[key], null, 2) : '';
  ta.addEventListener('input', function () {
    if (!ta.value.trim()) { delete obj[key]; ta.className = ''; changed({ keepPanel: true }); return; }
    try { obj[key] = JSON.parse(ta.value); ta.className = ''; changed({ keepPanel: true }); } catch (e) { ta.className = 'bad'; }
  });
  return [h('label', { class: 'f', text: label }), ta].concat(hint ? [h('p', { class: 'hint', text: hint })] : []);
}
function dataSection(b, n) {
  b.appendChild(h('h3', { text: 'Data at this node' }));
  var steps = S.trace ? (S.trace.steps || []).filter(function (x) { return x.name === n.name; }) : [];
  if (!steps.length) { b.appendChild(h('p', { class: 'hint', text: 'Run the workflow (Run tab) or open an execution in History to see what flowed into and out of this node.' })); return; }
  steps.forEach(function (st) {
    var head = '#' + (st.seq || '?') + (st.path ? '  ' + st.path : '') + '  ' + st.status + (st.attempt > 1 ? '  (attempt ' + st.attempt + ')' : '') + '  ' + (st.duration_ms || 0).toFixed(2) + ' ms';
    b.appendChild(h('div', { class: 'chip ' + (st.status === 'succeeded' ? 'ok' : st.status === 'failed' ? 'bad' : 'warn'), text: head, style: 'display:block;margin:8px 0 4px' }));
    if (st.reason) b.appendChild(h('p', { class: 'hint', text: 'Skipped: ' + st.reason }));
    if (st.error) b.appendChild(h('pre', { text: st.error }));
    if (st.from && st.from.length) b.appendChild(h('p', { class: 'hint', text: 'Received from: ' + st.from.join(', ') + (st.port ? '   ·   fired port: ' + st.port : '') }));
    else if (st.port) b.appendChild(h('p', { class: 'hint', text: 'Fired port: ' + st.port }));
    if (st.pinned) b.appendChild(h('p', { class: 'hint', text: '📌 Output came from pinned data (node was not executed).' }));
    [['Input (from upstream)', st.input], ['Mapped inputs', st.mapped], ['Output (variables written)', st.output]].forEach(function (x) {
      if (x[1] && Object.keys(x[1]).length) { b.appendChild(h('label', { class: 'f', text: x[0] })); b.appendChild(h('pre', { text: JSON.stringify(x[1], null, 2) })); }
    });
  });
}
function lineageTable(vars, lineage) {
  var keys = Object.keys(vars || {}).sort();
  if (!keys.length) return h('p', { class: 'hint', text: 'No variables.' });
  var tb = h('table', {}, [h('tr', {}, ['Variable', 'Value', 'Produced by'].map(function (x) { return h('th', { text: x }); }))]);
  keys.forEach(function (k) {
    var v = vars[k], txt = typeof v === 'string' ? v : JSON.stringify(v); if (txt && txt.length > 70) txt = txt.slice(0, 69) + '…';
    var src = (lineage || {})[k] || '?';
    var link = h('a', { href: '#', text: src, style: 'color:var(--pri)', onclick: function (e) { e.preventDefault(); if (nodeByName(src)) select({ kind: 'node', id: src }); } });
    tb.appendChild(h('tr', {}, [h('td', { text: k }), h('td', { text: txt, title: txt }), h('td', {}, [link])]));
  });
  return tb;
}
function panelInspect(b) {
  if (!S.sel) {
    b.appendChild(h('p', { class: 'hint', text: 'Select a node or an edge to edit it.' }));
    b.appendChild(h('p', { class: 'hint', text: 'Nodes: ' + (S.wf.nodes || []).length + ' · Edges: ' + (S.wf.edges || []).length }));
    b.appendChild(h('p', { class: 'hint', text: 'Tips: drag from a right-hand port to connect nodes. Loop nodes (iterator / while / repeat) use the item/body port for the repeated sub-graph and the done port to continue. Del removes the selection, ⌘/Ctrl+S saves.' })); return;
  }
  if (S.sel.kind === 'edge') return panelEdge(b);
  var n = nodeByName(S.sel.id); if (!n) return;
  var info = typeInfo(n.type);
  n.config = n.config || {};
  var sec1 = h('div', { class: 'sec' });
  sec1.appendChild(h('h3', { text: 'Node' }));
  var nm = h('input', { class: 'f2', value: n.name });
  nm.addEventListener('change', function () { nm.value = renameNode(n.name, nm.value); changed({ keepPanel: true }); });
  fld('Name', nm).forEach(function (x) { sec1.appendChild(x); });
  var dl = h('datalist', { id: 'types' }, S.catalog.map(function (c) { return h('option', { value: c.type }); })); sec1.appendChild(dl);
  fld('Type', textIn(n, 'type', { list: 'types', after: function () { changed(); } })).forEach(function (x) { sec1.appendChild(x); });
  if (info && info.description) sec1.appendChild(h('p', { class: 'hint', text: info.description }));
  sec1.appendChild(chk(n, 'disabled', 'Disabled (pass data through without running)'));
  b.appendChild(sec1);

  var sec2 = h('div', { class: 'sec' });
  sec2.appendChild(h('h3', { text: 'Config' }));
  var ta = h('textarea', { rows: 6, spellcheck: 'false' });
  function syncRaw() { ta.value = JSON.stringify(n.config || {}, null, 2); ta.className = ''; }
  var fieldNames = [];
  if (info && info.fields) info.fields.forEach(function (f) { if (fieldNames.indexOf(f) < 0) fieldNames.push(f); });
  Object.keys(n.config).forEach(function (k) { if (fieldNames.indexOf(k) < 0) fieldNames.push(k); });
  fieldNames.forEach(function (k) {
    var val = n.config[k];
    if (typeof val === 'boolean') {
      var cb = h('input', { type: 'checkbox' }); cb.checked = val;
      cb.addEventListener('change', function () { n.config[k] = cb.checked; syncRaw(); changed({ keepPanel: true }); });
      sec2.appendChild(h('label', { class: 'f' }, [cb, ' ' + k]));
    } else if (typeof val === 'number') {
      var ni = h('input', { class: 'f2', type: 'number', value: val });
      ni.addEventListener('input', function () { n.config[k] = ni.value === '' ? 0 : Number(ni.value); syncRaw(); changed({ keepPanel: true }); });
      fld(k, ni).forEach(function (x) { sec2.appendChild(x); });
    } else if (val != null && typeof val === 'object') {
      var jt = h('textarea', { rows: 3, spellcheck: 'false', value: JSON.stringify(val, null, 2) });
      jt.addEventListener('input', function () { try { n.config[k] = JSON.parse(jt.value); jt.className = ''; syncRaw(); changed({ keepPanel: true }); } catch (e) { jt.className = 'bad'; } });
      fld(k + ' (JSON)', jt).forEach(function (x) { sec2.appendChild(x); });
    } else {
      var si = h('input', { class: 'f2', value: val == null ? '' : String(val), placeholder: 'value or {{ $vars.* }}' });
      si.addEventListener('input', function () { if (si.value === '' && !(info && info.default && k in info.default)) delete n.config[k]; else n.config[k] = si.value; syncRaw(); changed({ keepPanel: true }); });
      fld(k, si).forEach(function (x) { sec2.appendChild(x); });
    }
  });
  syncRaw();
  ta.addEventListener('input', function () {
    try { var v = JSON.parse(ta.value || '{}'); ta.className = ''; n.config = v; changed({ keepPanel: true }); } catch (e) { ta.className = 'bad'; }
  });
  sec2.appendChild(h('label', { class: 'f', text: 'Raw JSON Config' }));
  sec2.appendChild(ta);
  if (info && info.fields && info.fields.length) {
    var chips = h('div', { class: 'fchips' }); chips.appendChild(h('span', { text: 'fields:', style: 'border:0;cursor:default' }));
    info.fields.forEach(function (f) { chips.appendChild(h('span', { text: f, title: 'Add to config', onclick: function () { n.config = n.config || {}; if (!(f in n.config)) n.config[f] = ''; changed(); } })); });
    sec2.appendChild(chips);
  }
  if (info && info.default) sec2.appendChild(h('button', { style: 'margin-top:8px', text: 'Reset to template', onclick: function () { n.config = clone(info.default); changed(); } }));
  b.appendChild(sec2);

  var secConn = h('div', { class: 'sec' });
  secConn.appendChild(h('h3', { text: 'Connect Outgoing Edge' }));
  var otherNodes = (S.wf.nodes || []).filter(function (x) { return x.name !== n.name; });
  if (otherNodes.length) {
    var pSel = h('select', { class: 'f2' }, portsOf(n).map(function (pt) { return h('option', { value: pt, text: pt }); }));
    var tSel = h('select', { class: 'f2' }, otherNodes.map(function (x) { return h('option', { value: x.name, text: x.name }); }));
    secConn.appendChild(h('div', { class: 'row' }, [
      h('div', {}, fld('From port', pSel)),
      h('div', {}, fld('To node', tSel)),
      h('button', { class: 'pri', style: 'flex:0;align-self:flex-end', text: 'Connect', onclick: function () { addEdge(n.name, pSel.value, tSel.value); } })
    ]));
  } else {
    secConn.appendChild(h('p', { class: 'hint', text: 'Add another node to connect an edge.' }));
  }
  b.appendChild(secConn);

  var sec3 = h('div', { class: 'sec' });
  sec3.appendChild(h('h3', { text: 'Flow control' }));
  sec3.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('Join (fan-in)', selIn(n, 'join', [['', 'any (first)'], ['all', 'all'], ['n', 'quorum (n)'], ['each', 'each arrival']]))),
    h('div', {}, fld('Join count', textIn(n, 'join_count', { num: true })))]));
  sec3.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('Edge mode', selIn(n, 'edge_mode', [['', 'all matching (fan-out)'], ['first', 'first match (exclusive)']]))),
    h('div', {}, fld('On error', selIn(n, 'on_error', [['', 'error port / fail'], ['continue', 'continue']])))]));
  sec3.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('Retries', textIn(n, 'retry', { num: true }))), h('div', {}, fld('Retry delay ms', textIn(n, 'retry_delay_ms', { num: true }))), h('div', {}, fld('Backoff ×', textIn(n, 'retry_backoff', { num: true })))]));
  sec3.appendChild(h('div', {}, fld('Timeout ms', textIn(n, 'timeout_ms', { num: true }))));
  b.appendChild(sec3);

  var sec4 = h('div', { class: 'sec' });
  sec4.appendChild(h('h3', { text: 'Execution config' }));
  fld('Run only if (expression)', textIn(n, 'run_if', { ph: '{{ $vars.total > 0 }}' })).forEach(function (x) { sec4.appendChild(x); });
  sec4.appendChild(chk(n, 'once', 'Run at most once per execution'));
  sec4.appendChild(chk(n, 'always_run', 'Always run (cleanup/finally, even if inputs are dead or the run failed)'));
  fld('Output variable (for $node.' + n.name + '.output)', textIn(n, 'output', { ph: 'defaults to config.to / what the node wrote' })).forEach(function (x) { sec4.appendChild(x); });
  jsonField(n, 'inputs', 'Input mapping (variable → expression)', 4, 'Evaluated just before the node runs, e.g. {"items": "{{ $node.fetch.output }}"}').forEach(function (x) { sec4.appendChild(x); });
  jsonField(n, 'pinned', 'Pinned output (skips execution; test data)', 3).forEach(function (x) { sec4.appendChild(x); });
  fld('Notes', textIn(n, 'notes')).forEach(function (x) { sec4.appendChild(x); });
  b.appendChild(sec4);

  dataSection(b, n);
  b.appendChild(h('div', { class: 'row', style: 'margin-top:14px' }, [
    h('button', { text: 'Duplicate', onclick: function () { var c = clone(n); c.name = uniqueName(n.name); S.wf.nodes.push(c); var p = S.pos[n.name]; S.pos[c.name] = { x: p.x + 30, y: p.y + 70 }; select({ kind: 'node', id: c.name }); changed(); } }),
    h('button', { class: 'danger', text: 'Delete node', onclick: deleteSelection })]));
}
function panelEdge(b) {
  var e = S.wf.edges[S.sel.id]; if (!e) return;
  var sec = h('div', { class: 'sec' });
  sec.appendChild(h('h3', { text: 'Edge Connection' }));
  var nodeOpts = (S.wf.nodes || []).map(function (n) { return [n.name, n.name]; });
  var fromSel = h('select', { class: 'f2' }, nodeOpts.map(function (o) { return h('option', { value: o[0], text: o[1] }); }));
  fromSel.value = e.from;
  fromSel.addEventListener('change', function () { e.from = fromSel.value; changed(); });
  var toSel = h('select', { class: 'f2' }, nodeOpts.map(function (o) { return h('option', { value: o[0], text: o[1] }); }));
  toSel.value = e.to;
  toSel.addEventListener('change', function () { e.to = toSel.value; changed(); });
  sec.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('From node', fromSel)), h('div', {}, fld('To node', toSel))]));
  var from = nodeByName(e.from), ps = from ? portsOf(from) : ['main'];
  sec.appendChild(h('datalist', { id: 'ports' }, ps.concat(['main', 'true', 'false', 'error', 'item', 'body', 'done', 'default', 'timeout', 'duplicate']).map(function (p) { return h('option', { value: p }); })));
  var pi = h('input', { class: 'f2', value: e.port || 'main', list: 'ports' });
  pi.addEventListener('input', function () { e.port = pi.value === 'main' ? '' : pi.value; changed({ keepPanel: true }); });
  fld('Port (output of the source node)', pi).forEach(function (x) { sec.appendChild(x); });
  fld('Condition (optional expression)', textIn(e, 'condition', { ph: '{{ $json.total > 100 }}' })).forEach(function (x) { sec.appendChild(x); });
  sec.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('Priority (lower first)', textIn(e, 'priority', { num: true }))), h('div', {}, fld('Label', textIn(e, 'label')))]));
  sec.appendChild(chk(e, 'default', 'Default edge (taken when no sibling edge matches)'));
  b.appendChild(sec);
  b.appendChild(h('button', { class: 'danger', style: 'margin-top:8px', text: 'Delete edge', onclick: deleteSelection }));
}
function triggerBox(t, i) {
  var types = [['http.route', 'HTTP route'], ['http.webhook', 'Webhook'], ['schedule.cron', 'Cron'], ['schedule.interval', 'Interval'], ['event.emit', 'Event'], ['manual', 'Manual']];
  var box = h('div', { class: 'trig' });
  box.appendChild(h('div', {}, fld('Type', selIn(t, 'type', types))));
  if (t.type === 'http.route' || t.type === 'http.webhook') box.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('Method', textIn(t, 'method', { ph: 'POST' }))), h('div', {}, fld('Path', textIn(t, 'path', { ph: '/api/x' })))]));
  if (t.type === 'schedule.cron') box.appendChild(h('div', {}, fld('Cron', textIn(t, 'cron', { ph: '0 9 * * 1-5' }))));
  if (t.type === 'schedule.interval') box.appendChild(h('div', {}, fld('Every (seconds)', textIn(t, 'interval_sec', { num: true }))));
  if (t.type === 'event.emit') box.appendChild(h('div', {}, fld('Event name', textIn(t, 'event'))));
  box.appendChild(h('button', { class: 'danger', style: 'margin-top:8px', text: 'Remove trigger', onclick: function () { S.wf.triggers.splice(i, 1); changed(); } }));
  return box;
}
function panelWf(b) {
  var w = S.wf; b.appendChild(h('h3', { text: 'Workflow' }));
  var nm = h('input', { class: 'f2', value: w.name, disabled: !S.isNew });
  nm.addEventListener('input', function () { w.name = nm.value; changed({ keepPanel: true }); });
  fld('Name' + (S.isNew ? '' : ' (fixed once saved)'), nm).forEach(function (x) { b.appendChild(x); });
  b.appendChild(h('h3', { text: 'Triggers' }));
  w.triggers = w.triggers || []; w.triggers.forEach(function (t, i) { b.appendChild(triggerBox(t, i)); });
  b.appendChild(h('button', { text: '+ Trigger', onclick: function () { w.triggers.push({ type: 'http.route', method: 'POST', path: '/api/' + (w.name || 'workflow') }); changed(); } }));
  b.appendChild(h('h3', { text: 'Settings' }));
  w.settings = w.settings || {};
  b.appendChild(h('div', { class: 'row' }, [h('div', {}, fld('Timeout ms', textIn(w.settings, 'timeout_ms', { num: true }))), h('div', {}, fld('Max steps', textIn(w.settings, 'max_steps', { num: true })))]));
  jsonField(w.settings, 'variables', 'Workflow variables (defaults for $vars / $workflow.variables)', 4).forEach(function (x) { b.appendChild(x); });
  b.appendChild(chk(w.settings, 'no_trace_data', 'Do not record node input/output in traces'));
}
function execSummary(ex) { return ex.status + ' · ' + (ex.duration_ms || 0).toFixed(1) + ' ms'; }
function stepsTable(steps) {
  var tb = h('table', {}, [h('tr', {}, [h('th', { text: 'Node' }), h('th', { text: 'Status' }), h('th', { text: 'ms' })])]);
  (steps || []).forEach(function (s) { tb.appendChild(h('tr', { title: s.error || s.reason || '', style: 'cursor:pointer', onclick: function () { if (nodeByName(s.name)) select({ kind: 'node', id: s.name }); } }, [h('td', { text: s.name + (s.path ? ' ' + s.path : '') }), h('td', { class: s.status === 'succeeded' ? 'okc' : s.status === 'skipped' ? '' : 'badc', text: s.status }), h('td', { text: (s.duration_ms || 0).toFixed(2) })])); });
  return tb;
}
function panelRun(b) {
  b.appendChild(h('h3', { text: 'Test input (JSON)' }));
  var ta = h('textarea', { rows: 6, spellcheck: 'false', id: 'runin' }); ta.value = S.run && S.run.input != null ? S.run.input : '{}';
  ta.addEventListener('input', function () { S.run = S.run || {}; S.run.input = ta.value; });
  b.appendChild(ta);
  b.appendChild(h('p', { class: 'hint', text: 'Runs the saved version of this workflow. Save first to test edits.' }));
  b.appendChild(h('div', { class: 'row' }, [
    h('button', { class: 'pri', text: '▶ Run', onclick: function () { runNow(ta.value); } }),
    h('button', { text: 'Pin', title: 'Save as pinned test data', onclick: function () { postJSON('/workflows/' + encodeURIComponent(S.wf.name) + '/pinned', ta.value).then(function (r) { toast(r.ok ? 'Pinned' : 'Pin failed', r.ok ? 'ok' : 'bad'); }); } }),
    h('button', { text: 'Load pinned', onclick: function () { api('/workflows/' + encodeURIComponent(S.wf.name) + '/pinned').then(function (r) { if (r.ok) { ta.value = r.text; S.run = S.run || {}; S.run.input = r.text; } }); } }),
    h('button', { text: 'Clear trace', onclick: function () { S.trace = null; drawCanvas(); } })]));
  if (S.run && S.run.result) {
    var r = S.run.result;
    b.appendChild(h('h3', { text: 'Result' }));
    b.appendChild(h('div', { class: 'chip ' + (r.ok ? 'ok' : 'bad'), text: (r.ok ? '✓ ' : '✗ ') + 'HTTP ' + r.status + (r.exec ? ' · ' + execSummary(r.exec) : '') }));
    if (r.error) b.appendChild(h('pre', { text: r.error }));
    if (r.vars) { b.appendChild(h('h3', { text: 'Variables & where they came from' })); b.appendChild(lineageTable(r.vars, r.exec && r.exec.lineage)); }
    if (r.exec) { b.appendChild(h('h3', { text: 'Node trace' })); b.appendChild(stepsTable(r.exec.steps)); }
  }
}
function runNow(input) {
  try { JSON.parse(input || '{}'); } catch (e) { toast('Input is not valid JSON', 'bad'); return; }
  S.run = S.run || {}; S.run.input = input;
  postJSON('/workflows/' + encodeURIComponent(S.wf.name) + '/run', input || '{}').then(function (r) {
    var d = r.data || {}, exec = d.execution || null;
    S.run.result = { ok: r.ok, status: r.status, error: d.error || (r.data ? null : r.text), vars: d.vars, exec: exec };
    if (exec) S.trace = { steps: exec.steps || [], label: '#' + exec.id };
    drawCanvas(); renderPanel(); loadExecs(true);
  });
}
function loadExecs(quiet) {
  return api('/executions').then(function (r) {
    S.execs = Array.isArray(r.data) ? r.data.filter(function (e) { return !S.wf || e.workflow === S.wf.name; }).reverse().slice(0, 25) : [];
    if (!quiet && S.tab === 'hist') renderPanel();
  });
}
function panelHist(b) {
  b.appendChild(h('div', { class: 'row' }, [h('button', { text: 'Refresh', onclick: function () { loadExecs(); } })]));
  if (!S.execs.length) { b.appendChild(h('p', { class: 'hint', text: 'No executions yet for this workflow.' })); return; }
  var tb = h('table', {}, [h('tr', {}, ['ID', 'Status', 'ms', ''].map(function (x) { return h('th', { text: x }); }))]);
  S.execs.forEach(function (ex) {
    tb.appendChild(h('tr', {}, [h('td', { text: '#' + ex.id }), h('td', { class: ex.status === 'succeeded' ? 'okc' : 'badc', text: ex.status, title: ex.error || '' }), h('td', { text: (ex.duration_ms || 0).toFixed(1) }),
      h('td', {}, [h('button', { text: 'View', onclick: function () { S.trace = { steps: ex.steps || [], label: '#' + ex.id }; drawCanvas(); toast('Showing trace of #' + ex.id); } }), ' ',
        h('button', { text: 'Replay', onclick: function () { api('/executions/' + ex.id + '/replay', { method: 'POST' }).then(function (r) { toast('Replay: HTTP ' + r.status, r.ok ? 'ok' : 'bad'); loadExecs(); }); } })])]));
  });
  b.appendChild(tb);
}
function loadCreds() { api('/credentials').then(function (r) { S.creds = (r.data && r.data.names) || []; if (S.tab === 'creds') renderPanel(); }); }
function panelCreds(b) {
  b.appendChild(h('h3', { text: 'Stored credentials (encrypted)' }));
  if (!S.creds.length) b.appendChild(h('p', { class: 'hint', text: 'None yet.' }));
  S.creds.forEach(function (n) { b.appendChild(h('div', { class: 'row', style: 'margin:4px 0' }, [h('code', { text: n }), h('button', { class: 'danger', text: 'Delete', onclick: function () { api('/credentials/' + encodeURIComponent(n), { method: 'DELETE' }).then(loadCreds); } })])); });
  var nm = h('input', { class: 'f2', placeholder: 'name' }), vl = h('input', { class: 'f2', type: 'password', placeholder: 'value' });
  b.appendChild(h('h3', { text: 'Add / replace' })); b.appendChild(nm); b.appendChild(h('div', { style: 'height:6px' })); b.appendChild(vl);
  b.appendChild(h('button', { class: 'pri', style: 'margin-top:8px', text: 'Save credential', onclick: function () {
    if (!nm.value) { toast('Name required', 'bad'); return; }
    postJSON('/credentials', { name: nm.value, value: vl.value }).then(function (r) { toast(r.ok ? 'Saved' : 'Failed: ' + r.text, r.ok ? 'ok' : 'bad'); loadCreds(); }); } }));
  b.appendChild(h('p', { class: 'hint', text: 'Reference a credential from a node with its "credential" field.' }));
}

// ---- palette ----
function renderPalette() {
  var q = ($('psearch').value || '').toLowerCase(), list = $('plist'); list.replaceChildren();
  var cats = {}; S.catalog.forEach(function (c) { if (q && (c.type + ' ' + (c.description || '')).toLowerCase().indexOf(q) < 0) return; (cats[c.category || 'Other'] = cats[c.category || 'Other'] || []).push(c); });
  var order = ['Flow', 'Loops', 'Data', 'HTTP', 'Utility']; Object.keys(cats).sort(function (a, b) { var i = order.indexOf(a), j = order.indexOf(b); return (i < 0 ? 99 : i) - (j < 0 ? 99 : j) || a.localeCompare(b); }).forEach(function (cat) {
    list.appendChild(h('h4', { text: cat }));
    cats[cat].forEach(function (c) {
      var el = h('div', { class: 'pi', draggable: 'true', title: c.description || c.type, style: 'border-left-color:' + (CAT[cat] || '#7d89b3') }, [c.type, c.description ? h('small', { text: c.description.length > 52 ? c.description.slice(0, 51) + '…' : c.description }) : null]);
      el.addEventListener('dragstart', function (e) { e.dataTransfer.setData('text/plain', c.type); });
      el.addEventListener('click', function () { addNode(c.type); });
      list.appendChild(el);
    });
  });
}

// ---- loading ----
function setWorkflow(def, isNew) {
  S.wf = clone(def); S.isNew = !!isNew; S.sel = null; S.trace = null; S.run = null; S.wf.nodes = S.wf.nodes || []; S.wf.edges = S.wf.edges || []; S.wf.triggers = S.wf.triggers || [];
  S.orig = isNew ? '' : JSON.stringify(clean(S.wf)); loadPos(); $('dchip').hidden = !isNew; drawCanvas(); renderPanel(); validate(); loadExecs(true);
}
function fillSelect(selected) {
  var s = $('wf'); s.replaceChildren();
  S.defs.forEach(function (d) { s.appendChild(h('option', { value: d.name, text: d.name })); });
  if (S.isNew && S.wf) { s.appendChild(h('option', { value: S.wf.name, text: S.wf.name + ' (new)' })); selected = S.wf.name; }
  if (selected) s.value = selected;
}
function loadDefs(select, keepView) {
  return api('/workflows').then(function (r) {
    if (r.status === 401 || r.status === 403) { toast('Admin API requires a token (top right)', 'bad'); return; }
    S.defs = Array.isArray(r.data) ? r.data : [];
    var name = select || (S.defs[0] && S.defs[0].name); fillSelect(name);
    var def = S.defs.filter(function (d) { return d.name === name; })[0];
    if (def && !keepView) setWorkflow(def); else if (def) { S.orig = JSON.stringify(clean(S.wf)); fillSelect(name); }
    else { S.wf = null; drawCanvas(); renderPanel(); $('vchip').textContent = 'no workflows'; $('empty').hidden = false; $('empty').firstChild.textContent = 'No workflows loaded. Press New to create one.'; }
  });
}
function openByName(name) {
  if (isDirty() && !window.confirm('Discard unsaved changes?')) { fillSelect(S.wf && S.wf.name); return; }
  var def = S.defs.filter(function (d) { return d.name === name; })[0]; if (def) setWorkflow(def);
}

function init() {
  $('token').value = S.token; $('token').addEventListener('change', function () { S.token = $('token').value; try { sessionStorage.setItem('vayu-admin-token', S.token); } catch (e) {} init2(); });
  $('wf').addEventListener('change', function () { openByName($('wf').value); });
  $('b-new').addEventListener('click', function () { $('newbox').hidden = false; $('newname').focus(); });
  $('b-cancel').addEventListener('click', function () { $('newbox').hidden = true; });
  $('b-create').addEventListener('click', function () {
    var n = $('newname').value.trim(); if (!/^[\w.-]+$/.test(n)) { toast('Use letters, digits, - _ .', 'bad'); return; }
    if (S.defs.some(function (d) { return d.name === n; })) { toast('Already exists', 'bad'); return; }
    $('newbox').hidden = true; $('newname').value = '';
    S.isNew = true; setWorkflow({ name: n, triggers: [{ type: 'http.route', method: 'POST', path: '/api/wf/' + n }], nodes: [], edges: [] }, true); fillSelect(n);
  });
  $('b-layout').addEventListener('click', function () { if (!S.wf) return; autoLayout(); savePos(); drawCanvas(); });
  function setScale(s) { sigScale.set(Math.max(0.4, Math.min(2, s))); }
  $('b-zin').addEventListener('click', function () { setScale(S.scale + 0.15); });
  $('b-zout').addEventListener('click', function () { setScale(S.scale - 0.15); });
  if ($('b-fit')) $('b-fit').addEventListener('click', function () {
    if (!S.wf || !(S.wf.nodes || []).length) return;
    var maxX = 400, maxY = 300;
    (S.wf.nodes || []).forEach(function (n) { var p = S.pos[n.name]; if (p) { maxX = Math.max(maxX, p.x + NW + 60); maxY = Math.max(maxY, p.y + nodeH(n) + 60); } });
    var st = $('stage');
    setScale(Math.min(1.2, st.clientWidth / maxX, st.clientHeight / maxY));
  });
  $('b-validate').addEventListener('click', function () { validate(true); });
  $('b-save').addEventListener('click', save); $('b-del').addEventListener('click', delWorkflow);
  $('psearch').addEventListener('input', renderPalette);
  $('b-cadd').addEventListener('click', function () { var t = $('ctype').value.trim(); if (t) { addNode(t); $('ctype').value = ''; } });
  window.addEventListener('beforeunload', function (e) { if (isDirty()) { e.preventDefault(); e.returnValue = ''; } });
  initCanvas(); init2();
}
function init2() {
  api('/node-types').then(function (r) {
    S.catalog = Array.isArray(r.data) ? r.data : []; S.byType = {}; S.catalog.forEach(function (c) { S.byType[c.type] = c; });
    renderPalette(); return loadDefs();
  });
}
init();
})();
