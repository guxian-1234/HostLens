/* Run with Node.js 18+. Unit tests execute the bundled client against simple
 * in-memory controls. They test rendering functions and state, not browser layout. */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {test} = require('node:test');
const html = fs.readFileSync(path.join(__dirname,'..','HostLens-Demo.html'),'utf8');
const script = html.match(/<script nonce="">([\s\S]+?)<\/script>/)[1];

function setup(){
  const nodes = new Map(), output=[];
  function node(id){
    if(nodes.has(id)) return nodes.get(id);
    const el={innerHTML:'',value:'',checked:true,open:false,addEventListener(){},
      classList:{add(){},remove(){}},querySelector(){return null},
      showModal(){this.open=true},close(){this.open=false},remove(){},click(){}};
    nodes.set(id,el); return el;
  }
  const document={getElementById:node,createElement:node,body:{append(){}},addEventListener(){}};
  const context=vm.createContext({document,window:{scrollTo(){}},setTimeout(){},clearTimeout(){},
    Blob, URL:{createObjectURL(blob){output.push(blob);return 'blob:test'}}});
  const run=source=>vm.runInContext(source,context);
  run(script);
  return {run,node,output};
}

test('standalone overview, data source and chart agree',()=>{
  const {run,node}=setup();
  assert.equal(run('summary().length'),7);
  assert.match(node('zone').innerHTML,/演示模式/);
  assert.match(node('content').innerHTML,/最新告警/);
  assert.equal(run("['procs','conns','files','startups'].every((k,i)=>S[k].length===S.samples.at(-1).counts[i])"),true);
  assert.equal((node('trend').innerHTML.match(/class="barGroup"/g)||[]).length,7);
  run("days=14;chart()");
  assert.equal((node('trend').innerHTML.match(/class="barGroup"/g)||[]).length,14);
});
test('filter by status, date, level and text',()=>{
  const {run}=setup();
  run("navigate('events','procs','open','high','2026-12-25')");
  assert.equal(run('filtered().length'),3);
  assert.equal(run("query='UpdateHelper';filtered().length"),1);
  assert.equal(run("query='nothing-to-match';filtered().length"),0);
});
test('process, network, startup, file and rule views',()=>{
  const {run,node}=setup();
  for(const tab of ['procs','conns','startups','files']){
    run("navigate('"+(tab==='files'?'files':'assets')+"','"+tab+"');assetDetails(0)");
    assert.ok(node('modal').open);
    assert.match(node('inside').innerHTML,/搜索相关告警/);
    assert.match(node('gridBody').innerHTML,/上一页/);
  }
  run("navigate('rules')");
  assert.equal((node('content').innerHTML.match(/class="rule card"/g)||[]).length,14);
});
test('scenario, review, reopen and reset',async()=>{
  const {run,node}=setup();
  run("replay('FIM-01')");
  assert.equal(run('summary().length'),8);
  assert.match(node('inside').innerHTML,/上次摘要/);
  node('note').value='expected change';
  await run("review({id:S.events[0].id,status:'false',rev:1})");
  assert.equal(run('summary().length'),7);
  await run("review({id:S.events[0].id,status:'open',rev:2})");
  assert.equal(run('S.events[0].history.length'),2);
  await run("action({act:'resetDemo'})");
  assert.equal(run('summary().length'),7);
});
test('all exports hide host, object, evidence and note by default',async()=>{
  const {run,output}=setup();
  run("S.events[0].history=[{status:'open',at:S.at,note:'private-note'}]");
  for(const format of ['json','csv','html']){
    run("download('"+format+"')");
    const text=await output.at(-1).text();
    assert.match(text,/模拟数据/);
    assert.doesNotMatch(text,/UpdateHelper|private-note|STUDY-PC|1\.1\.1\.1/);
    if(format==='json')assert.equal(JSON.parse(text).events.length,66);
  }
});
test('full export HTML escaping and CSV formula protection',async()=>{
  const {run,output,node}=setup();
  node('redact').checked=false;
  run("S.events[0].object='=5+4'; S.events[0].history=[{note:'<img src=x>',at:S.at,status:'open'}];download('html')");
  const report=await output[0].text();
  assert.doesNotMatch(report,/<img src=x>/);
  assert.match(report,/&lt;img src=x&gt;/);
  run("download('csv')");
  assert.match(await output[1].text(),/"'=5\+4"/);
  assert.equal(run("csvCell('  @abc')"),'"\'  @abc"');
});
test('untrusted file names are escaped on the page',()=>{
  const {run,node}=setup();
  run("S.files[0].name='<img onerror=bad>';navigate('files');assetDetails(0)");
  for(const k of ['inside','gridBody']){
    assert.doesNotMatch(node(k).innerHTML,/<img onerror/);
    assert.match(node(k).innerHTML,/&lt;img onerror=bad&gt;/);
  }
});

async function setupLive(overrides={},replies={}){
  const fixture={...JSON.parse(setup().run("JSON.stringify(S)")),mode:'live',windows:false,canSample:true,events:[],startups:[],...overrides};
  const nodes={}, calls=[];
  const make=id=>nodes[id]??={innerHTML:'',addEventListener(){},insertAdjacentHTML(pos,text){this.innerHTML+=text},
    close(){this.open=false},showModal(){this.open=true},querySelector(){return null},classList:{add(){},remove(){}}};
  const document={hidden:false,getElementById:make,addEventListener(){}};
  const ctx=vm.createContext({document,window:{scrollTo(){}},setTimeout(){},clearTimeout(){},AbortController,
    location:{hash:'#temporary-key',pathname:'/'},history:{replaceState(){}},sessionStorage:{setItem(){}},
    fetch:async (url,opts)=>{
      calls.push([url,opts]);return {ok:true,json:async()=>JSON.parse(JSON.stringify(replies[url]||fixture))};
    }});
  const source=['analysis.js','tree.js','scenes.js','lab.js','investigate.js','changes.js','health.js','defense.js','app.js'].map(f=>fs.readFileSync(path.join(__dirname,'..','hostlens','ui',f),'utf8')).join('\n');
  const run=s=>vm.runInContext(s,ctx);
  run('const seed=null;\n'+source);
  await new Promise(resolve=>setImmediate(resolve));
  return {nodes,make,calls,run};
}
test('live mode reads session key, renders clean state and sends review request',async()=>{
  const {nodes,make,calls,run}=await setupLive();
  assert.equal(calls[0][0],'/api/state');
  assert.equal(calls[0][1].headers['X-HostLens'],'temporary-key');
  assert.match(nodes.zone.innerHTML,/本机模式/);
  assert.match(nodes.content.innerHTML,/尚无告警/);
  assert.doesNotMatch(nodes.content.innerHTML,/undefined|NaN/);
  make('note').value='confirmed';
  await run("review({id:1,rev:2,status:'closed'})");
  assert.equal(calls[1][0],'/api/review');
  assert.equal(calls[1][1].method,'POST');
  assert.equal(JSON.parse(calls[1][1].body).note,'confirmed');
});

test('a process chain has three chronological signals and survives process exit',()=>{
  const {run,node}=setup();
  run("navigate('events','cases');query='6480';renderCases()");
  assert.match(node('gridBody').innerHTML,/UpdateHelper.exe/);
  assert.equal(run('visibleGroups().length'),1);
  assert.equal(run("timeline(visibleGroups()[0]).map(p=>p.e.rule).join(',')"),'PROC-01,NET-01,COR-01');
  run("S.procs=[];caseDetails(S.events[0].id)");
  assert.match(node('inside').innerHTML,/时间线/);
  assert.match(node('inside').innerHTML,/父进程 explorer.exe/);
  assert.match(node('inside').innerHTML,/1\.1\.1\.1:443/);
});
test('PID reuse, different file paths and incomplete legacy evidence never merge',()=>{
  const {run}=setup();
  assert.equal(run('byEvent(S.events[0].id).events.length'),3);
  run("S.events[1].evidence['进程启动时间']+=1;delete S.events[2].evidence['进程启动时间']");
  assert.equal(run('byEvent(S.events[0].id).events.length'),1);
  assert.equal(run('byEvent(S.events[2].id).type'),'single');
  run("S.events.push({...S.events.find(e=>e.rule==='FIM-03'),id:999,evidence:{'位置':'Z:/another/policy.txt'}})");
  assert.equal(run('byEvent(999).events.length'),1);
});
test('review all selected process alerts without affecting a file or its reference',async()=>{
  const {run,node}=setup();
  run("navigate('events','cases');batchForm(S.events[0].id)");
  assert.equal(run('pendingReview.items.length'),3);
  await assert.rejects(run("saveBatch('closed')"),/复核依据/);
  node('batchNote').value='approved example';
  await run("saveBatch('closed')");
  assert.equal(run('summary().length'),4);
  assert.equal(run('S.pins[0].state'),'changed');
  assert.equal(run('timeline(byEvent(S.events[0].id)).length'),6);
  assert.match(node('inside').innerHTML,/approved example/);
});
test('a stale batch never partly updates the demo',async()=>{
  const {run,node}=setup();
  run("batchForm(S.events[0].id);S.events[2].rev++");
  node('batchNote').value='example';
  await assert.rejects(run("saveBatch('false')"),/记录已更新/);
  assert.equal(run("summary().length"),7);
});
test('export exactly one group with no leaked identifiers in the default report',async()=>{
  const {run,output}=setup();
  run("exportOptions(byEvent(S.events[0].id));download('json')");
  const text=await output[0].text();
  const data=JSON.parse(text);
  assert.equal(data.events.length,3);
  assert.equal(data.scope,'单一调查对象的关联告警');
  assert.doesNotMatch(text,/6480|UpdateHelper|policy\.txt|PID|进程启动时间|1\.1\.1\.1|STUDY-PC/);
});
test('restoration and drift update current digest while retaining timeline',()=>{
  const {run,node}=setup();
  run("navigate('files');demoDrift(0)");
  assert.equal(run('S.pins[0].state'),'same');
  assert.equal(run('S.pins[0].sha===S.files[0].sha'),true);
  assert.match(node('inside').innerHTML,/模拟改动/);
  run('demoDrift(0)');
  assert.equal(run('S.events[0].rule'),'FIM-03');
  assert.equal(run('S.pins[0].state'),'changed');
  assert.equal(run('timeline(byEvent(S.events[0].id)).filter(p=>p.kind==="pin").length'),1);
});
test('create, replace and remove baselines preserve the real file entry',async()=>{
  const {run,node}=setup();
  run("navigate('files');askPin({index:0})");
  await run('savePin()');
  assert.equal(run('S.pins[0].state'),'same');
  assert.equal(run('S.pinLog[0].operation'),'replace');
  run("askPin({remove:0})");
  await run('savePin()');
  assert.equal(run('S.pins.length'),0);
  assert.equal(run('S.files.length'),24);
  run("askPin({index:1})");
  await run('savePin()');
  assert.equal(run('S.pins[0].name'),'settings.json');
  run('pinHistory()');
  assert.match(node('inside').innerHTML,/取消固定/);
});
test('case names, evidence and comments cannot inject raw HTML',()=>{
  const {run,node}=setup();
  run("S.events[0].object='<svg onload=x>';S.events[0].evidence['远端地址']='<img src=x>';S.events[0].history=[{note:'<script>test</script>',at:S.at,status:'false'}];caseDetails(S.events[0].id)");
  assert.doesNotMatch(node('inside').innerHTML,/<svg onload|<img src|<script>/);
  assert.match(node('inside').innerHTML,/&lt;script&gt;/);
});
test('unchanged history is combined with fresh assets only on a matching tag',()=>{
  const {run}=setup();
  assert.equal(run("withHistory({sameHistory:true,historyTag:'a',cpu:14},{historyTag:'a',events:[{id:7}],pinLog:[],cpu:8}).events[0].id"),7);
  assert.equal(run("withHistory({sameHistory:true,historyTag:'a',cpu:14},{historyTag:'a',events:[],pinLog:[],cpu:8}).cpu"),14);
  assert.throws(()=>run("withHistory({sameHistory:true,historyTag:'a'},{historyTag:'b'})"),/历史版本不一致/);
});

test('triage ranks independent pending rules and updates after review',async()=>{
  const {run,node}=setup();
  assert.match(node('content').innerHTML,/建议先复核 · 3 条规则/);
  assert.equal(run('investigations()[0].name'),'UpdateHelper.exe');
  assert.equal(run('investigations()[0].rank.score'),94);
  assert.equal(run("investigations().find(g=>g.type==='identity').rank.score"),82);
  run('caseDetails(S.events[0].id);batchForm(S.events[0].id)');
  node('batchNote').value='演示复核';
  await run("saveBatch('closed')");
  assert.equal(run('byEvent(S.events[0].id).rank.score'),0);
  assert.equal(run('investigations()[0].type'),'identity');
  assert.match(node('inside').innerHTML,/0 \/ 100/);
  assert.match(node('inside').innerHTML,/概率/);
});
test('one rule cannot inflate priority and proximity uses inclusive 300 seconds',()=>{
  const {run}=setup();
  run("const hit=(at,rule='A',status='open',level='high')=>({at,rule,status,level})");
  assert.equal(run("priority([hit(0),hit(1),hit(2,'B','false')]).score"),60);
  assert.equal(run("priority([hit(0),hit(301,'B')]).score"),72);
  assert.equal(run("priority([hit(300,'B'),hit(0)]).score"),82);
  assert.equal(run("priority('ABCDE'.split('').map((k,i)=>hit(i,k))).score"),100);
  assert.equal(run("priority([hit(2,'B','closed'),hit(4,'A','open','low')]).score"),15);
});
test('audit event projection, record lookup, search and identity timeline',async()=>{
  const {run,node}=setup();
  await run("action({act:'go',to:'audit'})");
  assert.equal(run('auditFiltered().length'),9);
  assert.match(node('auditHeader').innerHTML,/样例回放/);
  assert.doesNotMatch(node('gridBody').innerHTML,/ExampleMember|SampleStudent|192\.0\.2\.42|undefined/);
  assert.equal(run("kind='4625';auditFiltered().length"),6);
  assert.equal(run("selectedEvents().length"),1);
  assert.equal(run("kind='';query=S.auditRows.find(r=>r.eid===4720).subject;auditFiltered().length"),2);
  await run("action({act:'auditDetail',i:S.auditRows.findIndex(r=>r.eid===4732)})");
  assert.match(node('inside').innerHTML,/关联调查/);
  run("const creationGroup=byEvent(S.events.find(e=>e.rule==='WIN-02').id);caseDetails(creationGroup.id)");
  assert.match(node('inside').innerHTML,/4720/);
  assert.match(node('inside').innerHTML,/4732/);
  assert.match(node('inside').innerHTML,/82 \/ 100/);
  assert.equal(run("timeline(creationGroup).map(t=>t.e.rule).join(',')"),'WIN-02,WIN-03');
  run("delete S.events.find(e=>e.rule==='WIN-02').evidence['对象代号']");
  assert.equal(run("byEvent(creationGroup.id).events.length"),1);
});
test('filtered audit export carries scoped priority with no pseudonyms',async()=>{
  const {run,output}=setup();
  run("navigate('audit');kind='4732';exportOptions();download('json')");
  const data=JSON.parse(await output[0].text());
  assert.equal(data.events.length,1);
  assert.equal(data.events[0].priority,60);
  assert.equal(data.events[0].rule,'WIN-03');
  assert.doesNotMatch(JSON.stringify(data),/身份-|来源-|账号-|对象代号|7400/);
  for(const format of ['html','csv']){
    run("kind='';download('"+format+"')");
    const report=await output.at(-1).text();
    assert.match(report,/优先分/);assert.match(report,/82/);
    assert.doesNotMatch(report,/身份-|来源-|账号-|对象代号/);
  }
});
test('empty log and restricted acquisition remain visible, incremental state keeps rows',()=>{
  const {run,node}=setup();
  assert.equal(run("withHistory({historyTag:'a',sameHistory:true},{...S,historyTag:'a'}).auditRows.length"),9);
  run("S.auditRows=[];S.audit={code:'denied',message:'读取受限'};navigate('audit');render(true)");
  assert.match(node('gridBody').innerHTML,/读取受限/);
  assert.doesNotMatch(node('auditHeader').innerHTML,/undefined|NaN/);
  assert.equal(run("selectedEvents().length"),0);
});
test('process forest resolves parents, focuses a flagged subject and exposes active connections',async()=>{
  const {run,node}=setup();
  await run("action({act:'treeGo'})");
  assert.equal(run("treeFocus===instance(S.procs.find(p=>p.pid===6480))"),true);
  const html=node('gridBody').innerHTML;
  assert.match(html,/explorer.exe · 1024/);
  assert.match(html,/UpdateTray.exe/);
  assert.match(html,/当前 TCP 连接 · 2/);
  assert.match(html,/关联调查 · 3 条待处理 · 94 分/);
  assert.doesNotMatch(html,/undefined|NaN/);
  const id=run("S.events[0].id");
  run("caseDetails("+id+")");
  assert.match(node('inside').innerHTML,/定位到进程树/);
  await run("action({act:'treeGo',id:"+id+"})");
  run("S.procs.find(p=>p.pid===6480).born+=1;renderTree();caseDetails("+id+")");
  assert.doesNotMatch(node('inside').innerHTML,/定位到进程树/);
  assert.doesNotMatch(node('gridBody').innerHTML,/94 分/);
});
test('process forest handles cycles, self-parent, unknown birth and stale PID',()=>{
  const {run}=setup();
  const rows=[[1,2,45],[2,3,45],[3,1,45],[4,4,3],[5,6,0],[6,99,90],[7,6,80],[8,3,50]];
  const procs=rows.map(([pid,ppid,born])=>({pid,ppid,born}));
  run('const forest=processForest('+JSON.stringify(procs)+',[])');
  assert.equal(run("forest.roots.length"),7);
  assert.equal(run("forest.nodes[7].up.p.pid"),3);
  assert.equal(run("forest.nodes.slice(0,-1).every(n=>n.up===null)"),true);
});
test('tree supports folding, ancestor search, selecting connections and escaping text',async()=>{
  const {run,node}=setup();
  run("goTree({});const parentIndex=S.procs.findIndex(p=>p.pid===6480)");
  await run("action({act:'treeFold',i:parentIndex})");
  assert.equal(run("collapsed.has(treeFocus)"),true);
  run("query='updatetray';renderTree()");
  assert.match(node('gridBody').innerHTML,/命中 1 个进程/);
  assert.match(node('gridBody').innerHTML,/explorer.exe/);
  assert.match(node('gridBody').innerHTML,/UpdateHelper.exe/);
  await run("action({act:'treeSelect',i:parentIndex})");
  assert.equal(run("treeFocus===instance(S.procs[parentIndex])"),true);
  await run("action({act:'treeFind',i:parentIndex})");
  assert.equal(run("query"),'');
  assert.equal(run("collapsed.size"),0);
  run("S.procs[parentIndex].name='<img src=z>';kind='open';renderTree()");
  assert.match(node('gridBody').innerHTML,/&lt;img src=z&gt;/);
  assert.doesNotMatch(node('gridBody').innerHTML,/<img src=z>/);
  run("S.procs=[];render(true)");
  assert.match(node('gridBody').innerHTML,/没有匹配的进程/);
});

test('failure trace explains threshold and suppression using visible evidence only',async()=>{
  const {run,node}=setup();
  run("navigate('audit');const rowIndex=record=>S.auditRows.findIndex(r=>r.record===record)");
  for(const [record,count,label] of [[7404,4,'本条仅记录'],[7405,5,'本条触发告警'],[7406,6,'该窗口已有告警']]){
    await run("action({act:'auditDetail',i:rowIndex("+record+")})");
    const h=node('inside').innerHTML;
    assert.ok(h.includes('可见 '+count+' 次'));
    assert.ok(h.includes(label));
    assert.equal(h.includes('关联调查'),record===7405);
  }
  run("S.auditRows[rowIndex(7402)].source='other';auditDetails(rowIndex(7406))");
  assert.match(node('inside').innerHTML,/可见 5 次/);
  run("S.auditRows[rowIndex(7406)].subject='';auditDetails(rowIndex(7406))");
  assert.match(node('inside').innerHTML,/未参与窗口统计/);
});

test('replay shows the actual three samples, never the present-day descendant',async()=>{
  const {run,node}=setup();
  assert.match(node('content').innerHTML,/现场回放/);
  run("S.procs.find(p=>p.pid===6480).born++;S.conns=[];caseDetails(S.events[0].id)");
  assert.match(node('inside').innerHTML,/回放告警现场/);
  assert.doesNotMatch(node('inside').innerHTML,/定位到进程树/);
  await run("action({act:'scenes'})");
  assert.equal(run("reel.frames.length"),3);
  assert.match(node('sceneDisplay').innerHTML,/explorer.exe/);
  assert.match(node('sceneDisplay').innerHTML,/启动时间不同/);
  assert.doesNotMatch(node('sceneDisplay').innerHTML,/8080|1\.1\.1\.1|UpdateTray|undefined|NaN/);
  await run("action({act:'sceneMove',i:'1'})");
  assert.match(node('sceneDisplay').innerHTML,/0\.0\.0\.0:8080/);
  assert.doesNotMatch(node('sceneDisplay').innerHTML,/UpdateTray/);
  await run("action({act:'sceneMove',i:'2'})");
  assert.match(node('sceneDisplay').innerHTML,/UpdateTray\.exe/);
  assert.match(node('sceneDisplay').innerHTML,/1\.1\.1\.1:443/);
  assert.match(node('sceneDisplay').innerHTML,/上帧未见/);
  run('render(true)');
  assert.equal(run('reel.pos'),2);
  await run("action({act:'scenePlay'})");
  assert.equal(run('reel.pos'),0);
  await run("action({act:'scenePlay'})");
  assert.equal(run('sceneTimer'),null);
  run("navigate('home')");
  assert.equal(run('reel'),null);
});
test('focused playback, invalid evidence and legacy events',async()=>{
  const {run,node}=setup();
  await run("openScenes(S.events[1].id,true)");
  assert.equal(run('reel.pos'),1);
  run("S.frames[1].process.born+=1");
  await assert.rejects(run('openScenes()'),/不匹配/);
  run("S.events.forEach(e=>delete e.sceneCount);render(true)");
  assert.equal(run('reel'),null);
  assert.match(node('content').innerHTML,/暂无进程现场/);
  run('caseDetails(S.events[0].id)');
  assert.doesNotMatch(node('inside').innerHTML,/回放告警现场/);
});
test('replay reports are scoped, redacted by default and HTML-safe when expanded',async()=>{
  const {run,node,output}=setup();
  await run("openScenes()");
  for(const format of ['json','csv','html']){
    run("exportOptions();download('"+format+"')");
    const text=await output.at(-1).text();
    assert.doesNotMatch(text,/6480|UpdateHelper|UpdateTray|explorer|1\.1\.1\.1|8080|STUDY-PC|WIN-03/);
    if(format==='html')assert.match(text,/进程现场回放/);
    if(format==='json'){
      const {frames,events}=JSON.parse(text);
      assert.equal(events.length,3);
      assert.deepEqual(frames.map(f=>f.tcpCount),[0,1,2]);
      assert.ok(frames.every(f=>!f.process&&!f.connections&&!f.children));
    }
  }
  node('redact').checked=false;
  run("reel.frames[2].children[0].name='<img src=z>';stepScene(2);download('html')");
  const report=await output.at(-1).text();
  for(const html of [report,node('sceneDisplay').innerHTML]){
    assert.match(html,/&lt;img src=z&gt;/);
    assert.match(html,/1\.1\.1\.1:443/);
    assert.doesNotMatch(html,/<img src=z>/);
  }
  run("navigate('home');download('json')");
  assert.equal(JSON.parse(await output.at(-1).text()).frames,undefined);
});
test('login lab simulates the actual rules while preserving configuration and history',async()=>{
  const {run,node}=setup();
  const before=run('JSON.stringify(S)');
  await run("action({act:'lab'})");
  assert.equal(run("labN"),5);
  assert.equal(run('labRun(labN).tp'),4);
  assert.match(node('labResults').innerHTML,/80\.0%/);
  assert.match(node('labResults').innerHTML,/66\.7%/);
  assert.match(node('labResults').innerHTML,/0\.727/);
  await run("action({act:'labFilter',key:'fn'})");
  assert.match(node('labRows').innerHTML,/L07/);
  assert.match(node('labRows').innerHTML,/L10/);
  assert.doesNotMatch(node('labRows').innerHTML,/L01/);
  await run("action({act:'labSample',key:'L10'})");
  assert.match(node('inside').innerHTML,/301 秒/);
  run("closeModal();labSelect(3);render(true)");
  assert.match(node('labResults').innerHTML,/误报增加 3 个，漏报减少 2 个/);
  assert.match(node('labRows').innerHTML,/暂无样本/);
  assert.equal(run('JSON.stringify(S)'),before);
  assert.equal(run("ruleFor('WIN-01').threshold"),5);
});
test('lab keeps batch cases independent, including no predictions and individual sample evidence',async()=>{
  const {run,node}=setup();
  await run("openLab('FIM-02')");
  assert.equal(run('labN'),8);
  assert.equal(run('labRun(labN).tp'),3);
  assert.equal(run('labRun(labN).fp'),1);
  run("labSample('F10')");
  assert.match(node('inside').innerHTML,/第 1 轮 · 目录 2 · 9 个/);
  run("closeModal();labSelect(20)");
  assert.equal(run('labRun(labN).precision'),null);
  assert.doesNotMatch(node('labResults').innerHTML,/NaN|Infinity/);
  assert.doesNotMatch(node('labPlot').innerHTML,/undefined|NaN/);
  await run("action({act:'labStep',d:1})");
  assert.equal(run('labN'),20);
  await run("action({act:'labStep',d:-1})");
  assert.equal(run('labN'),19);
});
test('all 456 sample outcomes are reflected in the graph and counts', async()=>{
  const {run}=setup();
  for(const code of ['FIM-02','WIN-01']){
    await run("openLab('"+code+"')");
    assert.ok(run("labCache[labCode].thresholds.every(n=>{const r=labRun(n);return r.tp+r.fp+r.tn+r.fn===12&&r.tp+r.fn===6})"));
  }
});
test('lab-only HTML report uses the full fixture with no endpoint data',async()=>{
  const {run,output}=setup();
  await run("openLab('WIN-01')");
  run("labFilter='fp';labSelect(3);labExport()");
  const report=await output.at(-1).text();
  assert.match(report,/仅合成数据/);
  assert.match(report,/L01/);assert.match(report,/L12/);
  assert.match(report,/0\.750/);
  assert.doesNotMatch(report,/UpdateHelper|STUDY-PC|SAMPLE-PC|1\.1\.1\.1|<script/);
});

test('demonstration of PID reuse changes the live inventory only, and restores it',async()=>{
  const {run,node}=setup();
  const original=run("JSON.stringify([S.procs,S.conns])");
  const evidence=run("JSON.stringify([S.frames,S.events])");
  await run('openScenes()');
  run('stepScene(2)');
  assert.match(node('sceneDisplay').innerHTML,/模拟退出与 PID 复用/);
  await run("action({act:'simulateReuse'})");
  assert.match(node('sceneDisplay').innerHTML,/现为 Editor.exe/);
  assert.match(node('sceneDisplay').innerHTML,/UpdateTray.exe/);
  assert.match(node('sceneDisplay').innerHTML,/1\.1\.1\.1:443/);
  assert.equal(run("S.procs.filter(p=>p.pid===6480).length"),1);
  assert.equal(run("S.conns.some(c=>c.pid===6480)"),false);
  assert.equal(run("!!processForGroup(reel.g)"),false);
  assert.equal(run("JSON.stringify([S.frames,S.events])"),evidence);
  await run("action({act:'simulateReuse'})");
  assert.equal(run("JSON.stringify([S.procs,S.conns])"),original);
  assert.equal(run("JSON.stringify([S.frames,S.events])"),evidence);
});

test('folder tabs, paired path details, scope filters and repeated IDs',async()=>{
  const {run,node}=setup();
  run("navigate('files')");
  assert.match(node('content').innerHTML,/变更批次/);
  await run("action({act:'changes'})");
  assert.match(node('gridBody').innerHTML,/FIM-05/);
  assert.equal(run("kind='many';scanSubset().length"),1);
  assert.equal(run("query='draft.txt';scanSubset()[0].events.length"),5);
  assert.equal(run("query='not-here';scanSelection().length"),0);
  run("query='';const pack=scanSubset()[0];scanDetail(pack.id)");
  assert.match(node('inside').innerHTML,/draft\.txt.*notes\.txt/);
  assert.match(node('inside').innerHTML,/3 个文件从 3 种摘要变为同一摘要/);
  run("eventDetails(pack.events.find(e=>e.rule==='FIM-04').id)");
  assert.match(node('inside').innerHTML,/查看同批告警/);
  run("S.fileBatches.push({...pack,id:7777})");
  assert.equal(run('scanSelection().length'),5);
  assert.match(run("recentScanLink(pack.events[0])"),/共 2 批/);
});
test('folder batch rehearsal reviews just five linked events and remembers a single common note',async()=>{
  const {run,node}=setup();
  await run("action({act:'demoBatch'})");
  assert.equal(run('summary().length'),12);
  const key=run("S.fileBatches[0].id");
  await run(`action({act:'scanReview',id:${key}})`);
  assert.equal(run("pendingReview.items.length"),5);
  await assert.rejects(run("saveBatch('closed')"),/复核依据/);
  node('batchNote').value="authorized rollout";
  await run("saveBatch('closed')");
  assert.equal(run('summary().length'),7);
  assert.match(node('inside').innerHTML,/文件批次/);
  assert.equal(run('scanGroups()[0].events.every(e=>e.history[0].note==="authorized rollout")'),true);
  assert.equal(run('S.pins[0].state'),'changed');
  assert.equal(run('scanGroups()[0].open'),0);
  await run("action({act:'resetDemo'})");
  assert.equal(run("S.events.length"),66);
});
test('export one folder batch without paths, hashes, notes or host identity by default',async()=>{
  const {run,node,output}=setup();
  run("navigate('files','changes');const pack=scanGroups().find(b=>b.ids.length>1)");
  for(const fmt of ['html','json','csv']){
    run("openScanAction(pack.id,false);download('"+fmt+"')");
    const raw=await output.at(-1).text();
    assert.doesNotMatch(raw,/HostLens\\|draft\.txt|notes\.txt|\.ini|STUDY-PC|模板发布|[0-9a-f]{64}/);
    assert.match(raw,/FIM-05/);
    if(fmt==='json'){
      const data=JSON.parse(raw);
      assert.equal(data.events.length,5);
      assert.equal(data.batch.expected,5);
      assert.equal(data.batch.scope,undefined);
      assert.match(data.scope,/文件批次/);
    }
  }
  node('redact').checked=false;
  run("openScanAction(pack.id,false);download('json')");
  const full=JSON.parse(await output.at(-1).text());
  assert.match(full.batch.scope,/watch/);
  assert.match(JSON.stringify(full.events),/原位置/);
});
test('limited batches are labeled, discarded links do not invent evidence',async()=>{
  const {run,node,output}=setup();
  run("navigate('files','changes');const raw=S.fileBatches[0];raw.complete=false;raw.expected++;kind='limited';renderChanges();scanDetail(raw.id)");
  assert.match(node('inside').innerHTML,/快照完整性不足/);
  assert.match(node('inside').innerHTML,/仍保留 1 条/);
  run("openScanAction(raw.id,false);download('json')");
  assert.equal(JSON.parse(await output[0].text()).incomplete,true);
  assert.equal(run("withHistory({historyTag:'a',sameHistory:true},{...S,historyTag:'a'}).fileBatches[0].id===raw.id"),true);
  run("S.fileBatches=[];scanDetail(raw.id)");
  assert.equal(node('modal').open,false);
});
test('untrusted file names and old paths are escaped in list, batch and full report',async()=>{
  const {run,node,output}=setup();
  run(`const bad='<img onerror=x>';const batch=S.fileBatches.find(x=>x.ids.length>1);
       batch.scope=bad;S.events.find(e=>e.rule==='FIM-04').evidence['原位置']=bad;
       navigate('files','changes');scanDetail(batch.id)`);
  for(const el of ['gridBody','inside']){
    assert.doesNotMatch(node(el).innerHTML,/<img/);
    assert.match(node(el).innerHTML,/&lt;img/);
  }
  node('redact').checked=false;
  run("openScanAction(batch.id,false);download('html')");
  const raw=await output[0].text();
  assert.doesNotMatch(raw,/<img/);
  assert.match(raw,/&lt;img/);
});
test('file drill inspects all six steps and never edits retained alerts',async()=>{
  const {run,node}=setup();
  const before=run('JSON.stringify(S)');
  await run("action({act:'fileLab'})");
  assert.equal(run('drillStep'),4);
  assert.match(node('content').innerHTML,/预录样本/);
  assert.match(node('content').innerHTML,/FIM-05/);
  for(let i=0;i<6;i++){
    await run(`action({act:'drillStep',i:${i}})`);
    assert.match(node('content').innerHTML,/符合预期/);
    assert.doesNotMatch(node('content').innerHTML,/undefined|NaN/);
    if(i===3)assert.match(node('content').innerHTML,/draft\.txt → final\.txt/);
    if(i===5)assert.match(node('content').innerHTML,/无法唯一配对/);
  }
  await run("action({act:'drillStep',i:4});action({act:'drillEvidence',i:0})");
  assert.match(node('inside').innerHTML,/共同摘要/);
  assert.doesNotMatch(node('inside').innerHTML,/标记已处理/);
  assert.equal(before,run('JSON.stringify(S)'));
});
test('file drill export contains all steps but no live or unrelated fixture records',async()=>{
  const {run,output}=setup();
  await run("openFileLab()");
  run("S.host='very-private-name';S.events[0].object='secret-object';fileLabExport()");
  const report=await output.at(-1).text();
  assert.equal((report.match(/<section>/g)||[]).length,6);
  assert.match(report,/6 \/ 6 步/);
  assert.match(report,/重复副本/);
  assert.match(report,/FIM-05/);
  assert.doesNotMatch(report,/very-private-name|secret-object|UpdateHelper|WIN-01|<script|[0-9a-f]{64}/);
});
test('simulated baseline recovery and ordinary file alerts create independent batches',async()=>{
  const {run}=setup();
  run("navigate('files');demoDrift(0)");
  assert.equal(run("S.fileBatches[0].ids[0]===S.events[0].id"),true);
  run("replay('FIM-02')");
  assert.equal(run("scanGroups()[0].events[0].rule"),'FIM-02');
  assert.equal(run("scanGroups()[1].events[0].rule"),'FIM-01');
  assert.equal(run("scanGroups()[0].id>scanGroups()[1].id"),true);
});


test('latest observation and historical review are independent, including recovery and missing data',()=>{
  const {run,node}=setup();
  run("navigate('files');const oldId=S.fileBatches[0].id;scanDetail(oldId)");
  assert.match(node('inside').innerHTML,/与告警时的内容一致/);
  run("demoDrift(0);scanDetail(oldId)");
  assert.match(node('inside').innerHTML,/与告警时的固定基准一致/);
  assert.match(node('inside').innerHTML,/待处理/);
  run("S.files=[];scanDetail(oldId)");
  assert.match(node('inside').innerHTML,/未读到该路径/);
  run("offline='not available';scanDetail(oldId)");
  assert.match(node('inside').innerHTML,/暂不对照/);
});
test('only the latest thirty open records of a large folder batch are submitted',async()=>{
  const {run,node}=setup();
  run(`const originals=S.events.length,proto=S.events.find(e=>e.rule==='FIM-01');
    const many=Array.from({length:33},(_,i)=>({...proto,id:i+1000,at:S.at+i,status:'open',history:[],rev:1}));
    S.events.unshift(...many);
    const id=addDemoBatch(many);navigate('files','changes');openScanAction(id,true)`);
  assert.equal(run("pendingReview.items.length"),30);
  assert.equal(run("pendingReview.items[0].id"),1032);
  assert.match(node('inside').innerHTML,/仅含最近 30 条/);
  node('batchNote').value='test';
  await run("saveBatch('closed')");
  assert.equal(run("scanGroups()[0].open"),3);
  assert.equal(run("S.events.length"),99);
});


test('health matrix has six channels, 60 minutes and distinct blank and failed slots',async()=>{
  const {run,node}=setup();
  assert.match(node('content').innerHTML,/采集健康/);
  await run("action({act:'go',to:'health'})");
  assert.equal(run("healthData.occupied"),57);
  assert.equal(run("healthData.failures"),1);
  assert.equal((node('content').innerHTML.match(/data-act="healthPick"/g)||[]).length,60);
  assert.match(node('content').innerHTML,/57 \/ 60/);
  assert.match(node('content').innerHTML,/合成演示/);
  assert.doesNotMatch(node('content').innerHTML,/undefined|NaN/);
  await run("action({act:'healthIssue'})");
  assert.match(node('content').innerHTML,/最近一次查询结果/);
  await run("action({act:'healthPick',i:40})");
  assert.match(node('content').innerHTML,/时段没有记录/);
  await run("action({act:'healthPick',i:10})");
  assert.match(node('content').innerHTML,/存在整轮失败/);
});
test('hourly health view is resampled and not the current inventory',async()=>{
  const {run,node}=setup();
  await run("openHealth(1)");
  await run("action({act:'healthRange',hours:'24'})");
  assert.equal(run("healthData.slots.length"),24);
  assert.equal(run('healthIndex'),23);
  assert.match(node('content').innerHTML,/小时段/);
  assert.doesNotMatch(node('content').innerHTML,/UpdateHelper|policy\.txt|STUDY-PC/);
  await run("action({act:'go',to:'home'})");
  assert.match(node('content').innerHTML,/最新告警/);
});
test('health export explicitly projects anonymous fields and ignores extra metadata',async()=>{
  const {run,output}=setup();
  await run("openHealth(1)");
  run("healthData.slots[0].path='private-file';healthData.slots[0].status.extra='private-user';healthData.host='private-host';healthExport()");
  const data=await output[0].text();
  assert.doesNotMatch(data,/private-|UpdateHelper|STUDY-PC|事件 ID|review|historyTag|1\.1\.1\.1/);
  const body=JSON.parse(data);
  assert.equal(body.schema,1);
  assert.equal(body.source,'synthetic');
  assert.equal(body.slots.length,60);
  assert.equal(Object.keys(body.slots[0].status).length,6);
});
test('status indicator distinguishes unavailable, limited and disconnected sources',()=>{
  const {run}=setup();
  assert.doesNotMatch(run("S.health.audit='unsupported';healthButton()"),/受限/);
  assert.match(run("S.health.files='limited';healthButton()"),/1 路受限/);
  assert.match(run("offline='expired';healthButton()"),/待核实/);
});
test('empty health view does not fabricate a latency or lose previous choices on refresh',async()=>{
  const {run,node}=setup();
  await run("openHealth()");
  run("healthData.mean=null;healthData.peak=null;healthIndex=40;healthPage();render(true)");
  assert.equal(run("healthIndex"),40);
  assert.doesNotMatch(node('content').innerHTML,/null ms|NaN|undefined/);
  assert.match(node('content').innerHTML,/无记录/);
});

test('adjacent health observations form four actionable time ranges in the demo',async()=>{
  const {run,node}=setup();
  await run('openHealth()');
  const runs=JSON.parse(run('JSON.stringify(healthRuns(healthData.slots,1))'));
  assert.deepEqual(runs.map(r=>[r.kind,r.start,r.end,r.attempts,r.failures,r.constrained]),[
    ['limited',49,51,3,0,3],['empty',39,41,0,0,0],['limited',21,27,7,0,7],['failed',10,10,1,1,0]
  ]);
  assert.equal((node('content').innerHTML.match(/data-act="healthRun"/g)||[]).length,4);
  assert.match(node('content').innerHTML,/hc-empty/);
  assert.doesNotMatch(node('content').innerHTML,/class="hc empty"/);
});
test('a healthy interval, different sources or a missing sample boundary break a run',async()=>{
  const {run}=setup();
  await run('openHealth()');
  run(`const series=Array.from({length:6},(_,i)=>({...healthData.slots[21],at:i*60}));
       series[2].constrained=0;
       series[4].status={tcp:'limited'};
       series[5].status={tcp:'limited'};series[5].at+=60`);
  assert.equal(run("healthRuns(series,1).length"),4);
  assert.equal(run("healthRuns(series,1)[3].attempts"),2);
  assert.equal(run("healthRuns([series[2]],1).length"),0);
  assert.equal(run("healthRuns([],1).length"),0);
});
test('a grouped selection lands on the final affected bucket and survives an unrelated refresh',async()=>{
  const {run,node}=setup();
  await run('openHealth()');
  await run("action({act:'healthRun',i:'41'})");
  run('render(true);pickHealth(-1);pickHealth(60);pickHealth(0.25)');
  assert.equal(run('healthIndex'),41);
  assert.equal((node('content').innerHTML.match(/tabindex="0"/g)||[]).length,1);
  assert.match(node('content').innerHTML,/这个时段没有记录/);
  assert.match(node('content').innerHTML,/class="hRun current" data-act="healthRun" data-i="41"/);
});
test('hourly grouping counts attempts, keeps mixed outcomes and does not modify its input',async()=>{
  const {run}=setup();
  await run('openHealth(24)');
  run(`const rows=[0,3600].map(at=>({at,attempts:6,constrained:2,failures:1,status:{}}));
       const before=JSON.stringify(rows);const ranges=healthRuns(rows,24)`);
  assert.equal(run('ranges.length'),1);
  assert.equal(run('ranges[0].attempts'),12);
  assert.equal(run('ranges[0].failures'),2);
  assert.equal(run('ranges[0].constrained'),4);
  assert.equal(run('JSON.stringify(rows)===before'),true);
});
test('browser without modern array/string shortcuts can load the triage, file and lab views',async()=>{
  const {run,node}=setup();
  run("Array.prototype.at=undefined;String.prototype.replaceAll=undefined;Object.hasOwn=undefined");
  run("navigate('home')");
  await run("openFileLab()");
  assert.match(node('content').innerHTML,/模板同步/);
  await run("openLab('WIN-01')");
  assert.match(node('content').innerHTML,/规则实验室/);
  await run('openHealth()');
  run("healthExport();download('csv')");
  assert.doesNotMatch(script,/\|\|=|\?\?=|&&=/);
});
test('all seven compact navigation links keep their full accessible label',async()=>{
  const {run,node}=setup();
  await run('openHealth()');
  assert.equal((node('nav').innerHTML.match(/class="navShort"/g)||[]).length,8);
  assert.match(node('nav').innerHTML,/aria-label="采集健康" data-to="health" aria-current="page"/);
  assert.match(node('nav').innerHTML,/aria-label="告警中心，待处理 7 条"/);
});

test('Help separates offline checks from real monitoring',()=>{
  const {run,node}=setup();
  run('help()');
  assert.ok(node('modal').open);
  const text=node('inside').innerHTML;
  assert.match(text,/Test\.bat/);
  assert.match(text,/run\.py --check --report/);
  assert.match(text,/TestResults/);
  assert.match(text,/Start\.bat/);
});

test('no match in a nonempty TCP inventory offers a safe reset and accurate totals',async()=>{
  const {run,node}=setup();
  run("navigate('assets','conns');query='<img src=x onerror=bad>';kind='LISTEN';renderTable()");
  const box=node('gridBody');
  assert.match(box.innerHTML,/清除筛选，查看全部/);
  assert.match(box.innerHTML,/匹配 0 条/);
  assert.doesNotMatch(box.innerHTML,/<img/);
  await run("action({act:'reset'})");
  assert.equal(run("filtered().length===S.conns.length && kind==='' && query===''"),true);
  assert.match(box.innerHTML,/data-act="asset"/);
  run("S.conns=[];S.readErrors=['tcp'];render(true)");
  assert.match(box.innerHTML,/未能读取 TCP/);
  assert.equal(node('assetCount-conns').textContent,'受限');
  run("S.readErrors=[];S.conns=[seed.conns[0]];render(true)");
  assert.equal(node('assetCount-conns').textContent,'1');
});

test('connection opens the owning process, never a namesake',async()=>{
  const {run,node}=setup();
  run(`navigate('assets','conns');const base={...S.procs[0],pid:4201,name:'Example.exe',ppid:98002};
    S.procs=[{...base,pid:42010},base];S.conns=[{...S.conns[0],pid:4201},{...S.conns[0],pid:42010}];
    assetDetails(0)`);
  assert.match(node('inside').innerHTML,/查看所属进程 · PID 4201</);
  await run("action({act:'socketOwner'})");
  const html=node('inside').innerHTML;
  assert.match(html,/运行进程详情/);
  assert.match(html,/关联 TCP 连接 · 1/);
  assert.match(html,/当前快照无法核实父进程/);
  assert.doesNotMatch(html,/42010/);
  assert.equal(run('tab'),'conns');
  run("S.readErrors=['tcp'];assetDetails(1,'procs')");
  assert.match(node('inside').innerHTML,/本轮读取不完整/);
});
test('ambiguous, missing and replaced process identities cannot be followed',async()=>{
  const {run,node}=setup();
  run("navigate('assets','conns');S.conns[0].pid=S.procs[0].pid;assetDetails(0)");
  assert.match(node('inside').innerHTML,/查看所属进程/);
  run('S={...S,procs:[{...S.procs[0],born:S.at+1}]}');
  await assert.rejects(run("action({act:'socketOwner'})"),/快照已更新/);
  for(const command of ['S.procs.push({...S.procs[0]})','S.procs=[{...S.procs[0],born:null}]','S.procs=[]']){
    run(command+';assetDetails(0)');
    assert.doesNotMatch(node('inside').innerHTML,/查看所属进程/);
  }
});
test('blocked, unavailable and waiting log sources do not present zero as a measurement',async()=>{
  const {run,nodes}=await setupLive({auditRows:[]});
  for(const code of ['denied','error','unsupported','off','timeout','waiting']){
    run(`S.audit={code:'${code}',message:'未读取'};navigate('audit')`);
    assert.equal((nodes.auditHeader.innerHTML.match(/<strong>—<\/strong>/g)||[]).length,3);
    assert.match(nodes.auditHeader.innerHTML,/运行离线演练/);
    assert.doesNotMatch(nodes.gridBody.innerHTML,/共 0 条/);
  }
  run("S.audit={code:'ok',message:'ok'};renderAudit()");
  assert.equal((nodes.auditHeader.innerHTML.match(/<strong>0<\/strong>/g)||[]).length,3);
  assert.match(nodes.gridBody.innerHTML,/共 0 条/);
});
test('saved records on permission loss are explicitly historical and filterable',async()=>{
  const {run,nodes}=await setupLive({audit:{code:'denied',message:'权限受限'}});
  run("navigate('audit')");
  assert.match(nodes.auditHeader.innerHTML,/仅统计已保存的历史记录/);
  assert.match(nodes.auditHeader.innerHTML,/<strong>9<\/strong>/);
  run("query='no-match';renderAudit()");
  assert.match(nodes.gridBody.innerHTML,/没有匹配的记录/);
});
test('isolated replay visibly distinguishes synthetic hits without mutating live state',async()=>{
  const reply={source:'synthetic',records:9,first:4,second:0,rules:[{code:'WIN-01',title:'<sample>',eid:4625}]};
  const {run,calls,nodes}=await setupLive({auditRows:[],audit:{code:'denied',message:'无权限'}},{'/api/audit-replay':reply});
  run("navigate('audit')");
  const before=run("JSON.stringify(S)");
  await run("action({act:'auditTrial'})");
  assert.equal(run("JSON.stringify(S)"),before);
  assert.match(nodes.inside.innerHTML,/合成样本/);
  assert.match(nodes.inside.innerHTML,/再次回放新增/);
  assert.match(nodes.inside.innerHTML,/&lt;sample&gt;/);
  assert.equal(calls[1][0],'/api/audit-replay');
  assert.equal(calls[1][1].body,'{}');
});
test('verification folder uses a fixed route, never a submitted file path',async()=>{
  const {run,calls,nodes}=await setupLive({windows:true,sampleRoot:'C:\\Local <test>\\watch'});
  await run("action({act:'exercise'})");
  assert.match(nodes.inside.innerHTML,/打开测试目录/);
  assert.match(nodes.inside.innerHTML,/&lt;test&gt;/);
  await run("action({act:'openWatch',path:'elsewhere'})");
  assert.equal(calls[1][0],'/api/watch-folder');
  assert.equal(calls[1][1].body,'{}');
  assert.match(nodes.pathFeedback.textContent,/已请求/);
  await run("action({act:'copyWatch'})");
  assert.match(nodes.pathFeedback.textContent,/手动选中/);
  run("let copied='';const navigator={clipboard:{writeText:text=>{copied=text}}}");
  await run("action({act:'copyWatch'})");
  assert.equal(run("copied===S.sampleRoot"),true);
});
test('folder shortcut only appears for a test name under the configured watch folder',async()=>{
  const {run}=await setupLive({windows:true,sampleRoot:'C:\\Local\\watch'});
  run(`const testName='hostlens-test-0123456789.txt',e={rule:'FIM-01',object:testName,
       evidence:{'变化类型':'修改','位置':S.sampleRoot+'\\\\'+testName}}`);
  assert.match(run("watchGuide(e)"),/打开测试目录/);
  assert.equal(run("watchGuide({...e,object:'policy.txt'})"),'');
  assert.equal(run("watchGuide({...e,evidence:{'位置':'D:/somewhere/'+e.object}})"),'');
  assert.equal(run("S.canSample=false;watchGuide(e)"),'');
  assert.equal(setup().run("S.canSample=true;S.sampleRoot='test';watchTools()"),'');
});

test('defense demo simulates scanning, network mode and reversible TCP without a service',async()=>{
  const {run,node}=setup();
  await run("action({act:'go',to:'defense'})");
  assert.match(node('content').innerHTML,/合成演练/);
  assert.match(node('content').innerHTML,/仅审核/);
  for(const type of ['quick','network','outbound','undo']){
    await run(`action({act:'guardPlan',type:'${type}'})`);
    assert.match(node('inside').innerHTML,/确认演练/);
    await run(`action({act:'guardApply',type:'${type}',ticket:'demo'})`);
    if(type==='outbound')assert.match(node('content').innerHTML,/203\.0\.113\.18/);
  }
  assert.match(node('content').innerHTML,/已隔离/);
  assert.match(node('content').innerHTML,/阻止模式/);
  assert.equal(run('S.defense.rules.length'),0);
  assert.equal(run('S.defense.log.length'),4);
  await run("action({act:'guardReset'})");
  assert.equal(run('S.defense.log.length'),0);
  assert.equal(run('S.defense.status.threats.length'),0);
  await assert.rejects(run("guardRequest('refresh')"),/Windows/);
});

test('unavailable system never receives launch, read or sample status',async()=>{
  const {run,nodes,calls}=await setupLive();
  await run("action({act:'go',to:'defense'})");
  assert.match(nodes.content.innerHTML,/需要 Windows/);
  assert.doesNotMatch(nodes.content.innerHTML,/class="guardPage"|已隔离|guardPlan/);
  assert.equal(calls.length,1);
});

test('live quarantine requires status and success, names are escaped',async()=>{
  const defense={available:true,status:{engine:true,threats:[
    {name:'<script>fixture</script>',status:3,ok:false,at:123},
    {name:'Fixture 2',status:3,ok:null,at:123}]},rules:[],log:[{action:'quick',result:'scanned',at:123}]};
  const {run,nodes}=await setupLive({defense});
  run("navigate('defense')");
  assert.match(nodes.content.innerHTML,/扫描命令已返回/);
  assert.match(nodes.content.innerHTML,/处置未成功/);
  assert.match(nodes.content.innerHTML,/处置待核实/);
  assert.doesNotMatch(nodes.content.innerHTML,/<script>|已隔离/);
  run("S.defense.status.threats[1].ok=true;render()");
  assert.match(nodes.content.innerHTML,/已隔离/);
  run("S.defense.status.threats=null;render()");
  assert.match(nodes.content.innerHTML,/未读取到威胁历史/);
  assert.doesNotMatch(nodes.content.innerHTML,/查询未返回检测记录/);
});

test('live action sends a handle for review and only a ticket for execution',async()=>{
  const defense={available:true,status:{},rules:[],log:[]};
  const {run,nodes,calls}=await setupLive({defense},{'/api/defense':{ticket:'from-server',summary:'check <IP>'}});
  await run("action({act:'go',to:'defense'})");
  assert.deepEqual(JSON.parse(calls[1][1].body),{op:'refresh'});
  run("S.conns[0].guardId='handle';assetDetails(0,'conns')");
  assert.match(nodes.inside.innerHTML,/阻止出站 TCP/);
  await run("action({act:'guardPlan',type:'outbound',target:'handle'})");
  assert.deepEqual(JSON.parse(calls.at(-1)[1].body),{op:'plan',action:'outbound',target:'handle'});
  assert.match(nodes.inside.innerHTML,/check &lt;IP&gt;/);
  await run("action({act:'guardApply',ticket:'from-server',target:'ignored'})");
  assert.deepEqual(JSON.parse(calls.at(-2)[1].body),{op:'apply',ticket:'from-server'});
  assert.equal(calls.at(-1)[0],'/api/state');
  run("delete S.conns[0].guardId;assetDetails(0,'conns')");
  assert.doesNotMatch(nodes.inside.innerHTML,/阻止出站 TCP/);
});

test('busy protection page disables actions and exposes pending state',async()=>{
  const defense={available:true,busy:'full',status:{engine:true},rules:[],log:[]};
  const {run,nodes,calls}=await setupLive({defense});
  await run("action({act:'go',to:'defense'})");
  assert.equal(calls.length,1);
  assert.match(nodes.content.innerHTML,/全盘扫描 · 请核对/);
  assert.match(nodes.content.innerHTML,/data-type="quick" data-target="" disabled/);
  assert.match(nodes.top.innerHTML,/guardRefresh" disabled/);
});

test('same TCP and same process survive an in-flight state refresh',async()=>{
  const {run,node}=setup();
  run(`navigate('assets','conns');
    const subject={pid:42,born:1234,name:'Editor.exe',path:'Apps/Editor.exe',ppid:8,rss:2048};
    const conn={pid:42,local:'127.0.0.1:51000',remote:'127.0.0.1:7900',state:'ESTABLISHED'};
    S.procs=[subject];S.conns=[conn];assetDetails(0);
    S={...S,at:S.at+5,procs:[{...subject,pid:92},{...subject,rss:4096}],conns:[{...conn}]};`);
  await run("action({act:'socketOwner'})");
  assert.match(node('inside').innerHTML,/运行进程详情/);
  assert.match(node('inside').innerHTML,/4\.0 KB/);
});
test('changed endpoint, reused PID, identity ambiguity and failed reads still stop navigation',async()=>{
  const {run}=setup();
  run(`navigate('assets','conns');const ref=JSON.stringify({...S,
       procs:[{...S.procs[0],pid:42}],conns:[{...S.conns[0],pid:42}]})`);
  for(const change of ["S.conns[0].remote='other'","S.procs[0].born++","S.procs[0].path='other'",
      "S.procs.push({...S.procs[0]})","S.conns=[]","S.readErrors=['process']","S.failure='x'"]){
    run("S=JSON.parse(ref);assetDetails(0);"+change);
    await assert.rejects(run("action({act:'socketOwner'})"),/快照已更新/);
  }
});
test('loopback explains why and links to strictly read-only peer list',async()=>{
  const defense={available:true,peersFresh:true,status:{},log:[],rules:[]};
  const conns=[
    {pid:12,state:'ESTABLISHED',remote_ip:'127.0.0.1',remote:'127.0.0.1:7900',guardReason:'loopback',name:'Local.exe'},
    {pid:14,state:'ESTABLISHED',remote_ip:'1.1.1.1',remote:'1.1.1.1:443',guardId:'opaque-handle',name:'Sample.exe'}];
  const {run,nodes,calls}=await setupLive({defense,conns},{'/api/defense':{ip:'1.1.1.1',at:123}});
  run("navigate('assets','conns');assetDetails(0)");
  assert.match(nodes.inside.innerHTML,/本机回环/);
  assert.doesNotMatch(nodes.inside.innerHTML,/guardPlan/);
  await run("action({act:'guardTCP'})");
  assert.match(nodes.content.innerHTML,/value="preview" selected/);
  assert.match(nodes.gridBody.innerHTML,/Sample.exe/);
  assert.doesNotMatch(nodes.gridBody.innerHTML,/Local.exe|guardPlan/);
  assert.match(nodes.gridBody.innerHTML,/peerPreview/);
  await run("action({act:'peerPreview',target:'opaque-handle'})");
  assert.match(nodes.inside.innerHTML,/只读预览/);
  assert.match(nodes.inside.innerHTML,/关闭预览/);
  assert.doesNotMatch(nodes.inside.innerHTML,/guardApply|guardPlan|继续核对/);
  assert.equal(calls.length,2);
  assert.deepEqual(JSON.parse(calls[1][1].body),{op:'preview',target:'opaque-handle'});
  run("S.defense.peersFresh=false;render(true)");
  assert.match(nodes.gridBody.innerHTML,/暂无可预览/);
  await assert.rejects(run("action({act:'peerPreview',target:'opaque-handle'})"),/连接已变化/);
  assert.equal(calls.length,2);
});
test('preview does not display a mismatched address or offer an action',async()=>{
  const {run,calls}=await setupLive({
    defense:{available:true},conns:[{guardId:'h',remote_ip:'1.1.1.1'}]
  },{'/api/defense':{ip:'8.8.8.8',at:123}});
  await assert.rejects(run("previewPeer('h')"),/无法核对/);
  assert.equal(calls.length,2);
});

test('offline preview is explicitly synthetic and leaves rules and history unchanged',async()=>{
  const {run,node}=setup();
  run("navigate('defense')");
  const before=run("JSON.stringify(S.defense)");
  await run("action({act:'peerExample'})");
  assert.match(node('inside').innerHTML,/合成连接 · 只读预览/);
  assert.match(node('inside').innerHTML,/203\.0\.113\.18/);
  assert.doesNotMatch(node('inside').innerHTML,/guardApply|guardPlan/);
  assert.equal(run("JSON.stringify(S.defense)"),before);
});
