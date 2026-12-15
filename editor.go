package vayu

// Visual workflow editor: a single self-contained HTML page (no external
// assets, no dependencies) served by MountAdmin at {prefix}/ui. It reads
// workflows/executions from the management API and renders the node/edge
// graph as SVG, n8n-style.

const editorHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Vayu Workflow Editor</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}
 header{padding:12px 16px;background:#171a21;display:flex;gap:12px;align-items:center}
 select,button{background:#232733;color:#e6e6e6;border:1px solid #3a4054;border-radius:6px;padding:6px 10px}
 main{display:flex;gap:0;height:calc(100vh - 53px)}
 #canvas{flex:1;overflow:auto}
 #side{width:340px;background:#171a21;padding:12px;overflow:auto}
 .node{fill:#232733;stroke:#4a90d9;rx:8}
 .nlabel{fill:#e6e6e6;font-size:13px}
 .ntype{fill:#9aa3b2;font-size:11px}
 .edge{stroke:#7a8499;fill:none;marker-end:url(#arrow)}
 .elabel{fill:#c9a227;font-size:11px}
 table{border-collapse:collapse;width:100%;font-size:12px}
 td,th{border-bottom:1px solid #2a2f3d;padding:4px;text-align:left}
 .ok{color:#4caf50}.bad{color:#ef5350}
</style></head><body>
<header><strong>Vayu Workflow Editor</strong>
 <select id="wf"></select>
 <button onclick="load()">Reload</button><button onclick="addNode()">+ Node</button><button onclick="save()">Save workflow</button><button onclick="editConfig()">Edit node config</button><button onclick="testRun()">Test run</button><button onclick="connectMode()">Connect nodes</button><button onclick="deleteNode()">Delete node</button><button onclick="pinData()">Pin test data</button><button onclick="runPinned()">Run pinned</button><button onclick="replayExec()">Replay execution</button><button onclick="manageCreds()">Credentials</button>
 <span id="meta"></span></header>
<main><div id="canvas"></div>
<div id="side"><h3>Executions</h3><div id="execs"></div>
<h3>Node palette</h3><div id="palette"></div></div></main>
<script>
const base = location.pathname.replace(/\/ui$/,'');
let workflows = [];
async function load(){
  workflows = await (await fetch(base+'/workflows')).json() || [];
  const sel = document.getElementById('wf');
  sel.innerHTML = workflows.map((w,i)=>'<option value="'+i+'">'+w.name+'</option>').join('');
  sel.onchange = draw;
  draw(); loadExecs(); loadPalette();
}
function draw(){
  const w = workflows[document.getElementById('wf').value];
  const cv = document.getElementById('canvas');
  if(!w){ cv.innerHTML='<p style="padding:16px">No JSON workflows loaded. POST one to '+base+'/workflows</p>'; return; }
  document.getElementById('meta').textContent =
    (w.triggers||[]).map(t=>t.type+' '+(t.method||'')+' '+(t.path||t.cron||'')).join(' · ');
  // Layout: columns by longest-path depth.
  const depth = {}; w.nodes.forEach(n=>depth[n.name]=0);
  for(let k=0;k<w.nodes.length;k++)
    (w.edges||[]).forEach(e=>{ if(depth[e.to] < depth[e.from]+1) depth[e.to]=depth[e.from]+1; });
  const colCount = {}, pos = {};
  w.nodes.forEach(n=>{ const d=depth[n.name]; const r=colCount[d]=(colCount[d]||0)+1;
    pos[n.name]={x:40+d*230, y:30+(r-1)*110}; });
  const W = 120+Math.max(...Object.values(depth),0)*230+200;
  const H = 60+Math.max(...Object.values(colCount),1)*110;
  let s = '<svg width="'+W+'" height="'+H+'"><defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="8" refY="3" orient="auto"><path d="M0,0 L8,3 L0,6" fill="#7a8499"/></marker></defs>';
  (w.edges||[]).forEach(e=>{
    const a=pos[e.from], b=pos[e.to]; if(!a||!b) return;
    const x1=a.x+180,y1=a.y+35,x2=b.x,y2=b.y+35;
    s+='<path class="edge" d="M'+x1+','+y1+' C'+(x1+40)+','+y1+' '+(x2-40)+','+y2+' '+x2+','+y2+'"/>';
    const lbl=(e.port&&e.port!=='main'?e.port:'')+(e.label?' '+e.label:'')+(e.condition?' if '+e.condition:'');
    if(lbl) s+='<text class="elabel" x="'+((x1+x2)/2)+'" y="'+((y1+y2)/2-4)+'">'+lbl+'</text>';
  });
  w.nodes.forEach(n=>{ const p=pos[n.name];
    const off=(w._pos&&w._pos[n.name])||{x:0,y:0}; p.x+=off.x; p.y+=off.y;
    s+='<g data-node="'+n.name+'" style="cursor:move">';
    s+='<rect class="node" x="'+p.x+'" y="'+p.y+'" width="180" height="70" rx="8"/>';
    s+='<text class="nlabel" x="'+(p.x+12)+'" y="'+(p.y+28)+'">'+n.name+'</text>';
    s+='<text class="ntype" x="'+(p.x+12)+'" y="'+(p.y+48)+'">'+n.type+'</text></g>';
  });
  cv.innerHTML = s+'</svg>';
}
async function loadExecs(){
  const ex = await (await fetch(base+'/executions')).json() || [];
  document.getElementById('execs').innerHTML =
    '<table><tr><th>ID</th><th>Workflow</th><th>Status</th><th>ms</th></tr>'+
    ex.slice(-20).reverse().map(e=>'<tr><td>'+e.id+'</td><td>'+e.workflow+
      '</td><td class="'+(e.status==='succeeded'?'ok':'bad')+'">'+e.status+
      '</td><td>'+e.duration_ms.toFixed(1)+'</td></tr>').join('')+'</table>';
}
async function loadPalette(){
  const types = ['http.route (trigger)','logic.if','logic.switch','logic.merge',
   'logic.forEach','data.validate','data.set','api.httpCall','auth.require',
   'resilience.retry','page.render','http.respond','util.log','util.delay','custom node'];
  document.getElementById('palette').innerHTML =
    types.map(t=>'<div style="padding:4px 0">'+t+'</div>').join('');
}
let drag=null;
document.addEventListener('mousedown',e=>{
  const g=e.target.closest('[data-node]'); if(!g) return;
  drag={name:g.dataset.node,dx:e.clientX,dy:e.clientY};
});
document.addEventListener('mousemove',e=>{
  if(!drag) return;
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  w._pos=w._pos||{}; const p=w._pos[drag.name]||{x:0,y:0};
  p.x+=e.clientX-drag.dx; p.y+=e.clientY-drag.dy;
  drag.dx=e.clientX; drag.dy=e.clientY; w._pos[drag.name]=p; draw();
});
document.addEventListener('mouseup',()=>drag=null);
let connectFrom=null, connecting=false;
function connectMode(){ connecting=true; connectFrom=null;
  document.getElementById('meta').textContent='Connect: click source node, then target node'; }
function deleteNode(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const name=prompt('Delete node named'); if(!name) return;
  w.nodes=w.nodes.filter(n=>n.name!==name);
  w.edges=(w.edges||[]).filter(e=>e.from!==name&&e.to!==name); draw();
}
document.addEventListener('click',e=>{
  if(!connecting) return;
  const g=e.target.closest('[data-node]'); if(!g) return;
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  if(!connectFrom){ connectFrom=g.dataset.node;
    document.getElementById('meta').textContent='Connect from '+connectFrom+': click target'; return; }
  const port=prompt('Edge port (main/true/false/error)','main')||'main';
  const cond=prompt('Edge condition (optional, e.g. {{ $json.total > 0 }})','')||'';
  w.edges=w.edges||[];
  const edge={from:connectFrom,port:port,to:g.dataset.node};
  if(cond) edge.condition=cond;
  w.edges.push(edge);
  connecting=false; connectFrom=null; draw();
});
async function testRun(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const payload=prompt('Test payload JSON','{}')||'{}';
  const r=await fetch(base+'/workflows/'+encodeURIComponent(w.name)+'/run',
    {method:'POST',headers:{'Content-Type':'application/json'},body:payload});
  const out=await r.text();
  document.getElementById('meta').textContent='Test run '+r.status+': '+out.slice(0,300);
}
function editConfig(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const name=prompt('Node name to configure'); if(!name) return;
  const node=w.nodes.find(n=>n.name===name); if(!node){ alert('no such node'); return; }
  const cfg=prompt('Config JSON for '+name+' ('+node.type+')',
    JSON.stringify(node.config||{},null,2));
  if(cfg===null) return;
  try{ node.config=JSON.parse(cfg); draw(); }
  catch(e){ alert('invalid JSON: '+e.message); }
}
function addNode(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const name=prompt('Node name'); if(!name) return;
  const type=prompt('Node type','util.noop'); if(!type) return;
  w.nodes.push({name:name,type:type}); draw();
}
async function save(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const clean={name:w.name,triggers:w.triggers,nodes:w.nodes,edges:w.edges,settings:w.settings};
  const r=await fetch(base+'/workflows',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(clean)});
  alert(r.ok?'Saved '+w.name:'Save failed: '+await r.text());
  load();
}
async function pinData(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const cur=await (await fetch(base+'/workflows/'+encodeURIComponent(w.name)+'/pinned')).text();
  const payload=prompt('Pinned test data JSON',cur||'{}'); if(payload===null) return;
  await fetch(base+'/workflows/'+encodeURIComponent(w.name)+'/pinned',
    {method:'POST',headers:{'Content-Type':'application/json'},body:payload});
  document.getElementById('meta').textContent='Pinned data saved for '+w.name;
}
async function runPinned(){
  const w=workflows[document.getElementById('wf').value]; if(!w) return;
  const payload=await (await fetch(base+'/workflows/'+encodeURIComponent(w.name)+'/pinned')).text();
  const r=await fetch(base+'/workflows/'+encodeURIComponent(w.name)+'/run',
    {method:'POST',headers:{'Content-Type':'application/json'},body:payload||'{}'});
  document.getElementById('meta').textContent='Pinned run '+r.status+': '+(await r.text()).slice(0,300);
  loadExecs();
}
async function replayExec(){
  const id=prompt('Execution ID to replay'); if(!id) return;
  const r=await fetch(base+'/executions/'+encodeURIComponent(id)+'/replay',{method:'POST'});
  document.getElementById('meta').textContent='Replay '+r.status+': '+(await r.text()).slice(0,300);
  loadExecs();
}
async function manageCreds(){
  const data=await (await fetch(base+'/credentials')).json();
  const action=prompt('Credentials: '+(data.names||[]).join(', ')+'\nType "add" or "delete"','add');
  if(action==='add'){
    const name=prompt('Credential name'); if(!name) return;
    const value=prompt('Credential value (stored encrypted)'); if(value===null) return;
    await fetch(base+'/credentials',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({name:name,value:value})});
    alert('Saved credential '+name);
  } else if(action==='delete'){
    const name=prompt('Credential name to delete'); if(!name) return;
    await fetch(base+'/credentials/'+encodeURIComponent(name),{method:'DELETE'});
    alert('Deleted credential '+name);
  }
}
load();
</script></body></html>`

func editorHandler(c Ctx) error {
	return c.HTML(editorHTML)
}
