/* Group retained evidence by the original subject. Do not use current PID lookups
   to attach historical records to a process that may have exited. */
const pinStates = {same:'一致', changed:'内容偏离', missing:'文件缺失', unknown:'暂无法核实', outside:'未在监控范围'};
const pinActions = {pin:'首次固定', replace:'更新基准', remove:'取消固定'};
const caseTypes = {process:'进程实例',file:'文件路径',startup:'注册表值',identity:'账户身份',login:'登录失败',audit:'审计记录',single:'单条记录'};
let pendingReview=null, pinRequest=null, exportFocus=null;

function identify(e){
  const v=e.evidence, path=v['位置'], alias=v['对象代号'];
  if(['WIN-02','WIN-03'].includes(e.rule)&&alias)
    return {type:'identity',identity:[alias],caption:'按同一 SID 的本机代号关联'};
  if(e.rule==='WIN-01'&&alias)
    return {type:'login',identity:[alias,v['来源代号'],v['登录类型']],caption:'按相同账号、来源和登录类型关联'};
  if(e.rule.startsWith('WIN-'))
    return {type:'audit',identity:[e.id],caption:'Security · #'+v['记录编号']};
  if(['FIM-01','FIM-03','FIM-04','SYS-01'].includes(e.rule)&&path)
    return {type:'file',identity:[path],caption:path};
  if(e.rule==='RUN-01'&&path)
    return {type:'startup',identity:[path],caption:path};
  const born=v['进程启动时间'], program=v['进程路径'];
  if(['PROC-01','COR-01','NET-01'].includes(e.rule)&&Number.isInteger(v.PID)&&
       Number.isFinite(born)&&born>0&&program){
    return {type:'process',identity:[v.PID,born,program],
            caption:`PID ${v.PID} · 启动于 ${fmt(born,true)}`,program};
  }
  return {type:'single',identity:[e.id],caption:'未获得足够的同一对象证据，单独展示'};
}
function investigations(input=S.events){
  const map=new Map();
  for(const e of input){
    const data=identify(e), key=JSON.stringify([data.type,...data.identity]);
    if(!map.has(key))map.set(key,{...data,events:[],open:0,latest:e.at,first:e.first,id:e.id,name:e.object,level:'low'});
    const group=map.get(key);
    group.events.push(e);
    group.open+=Number(e.status==='open');
    if(e.at>group.latest){group.latest=e.at;group.id=e.id}
    group.first=Math.min(group.first,e.first);
    if(e.level==='high'||e.level==='medium'&&group.level==='low')group.level=e.level;
  }
  for(const g of map.values())g.rank=priority(g.events);
  return Array.from(map.values()).sort((a,b)=>b.rank.score-a.rank.score||b.latest-a.latest||b.id-a.id);
}
const byEvent=id=>investigations().find(g=>g.events.some(e=>e.id===id));
function visibleGroups(){
  const q=query.toLowerCase().trim();
  return investigations().filter(g=>{
    if(kind==='multi'&&g.events.length<2||kind==='open'&&!g.open||kind==='done'&&g.open)return false;
    if(!q)return true;
    return [g.name,g.caption,g.program,...g.events.flatMap(e=>[e.title,e.rule,...Object.values(e.evidence)])].join(' ').toLowerCase().includes(q);
  });
}
function eventTabs(){
  return `<div class="subtabs">${button('go','告警明细','',['cases','scenes'].includes(tab)?'':'active','data-to="events"')}
    ${button('cases','关联调查','trace',tab==='cases'?'active':'')}
    ${button('scenes','现场回放','play',tab==='scenes'?'active':'')}</div>`;
}
function casesPage(){
  $('content').innerHTML=`<section class="card">${eventTabs()}
    <div class="tools"><label class="search">${ico('search')}<input type="search" id="query" aria-label="搜索调查对象" placeholder="搜索名称、路径、PID 或证据" value="${esc(query)}"></label>
    ${select('kind','调查范围',{'':'全部对象',multi:'多条告警',open:'含待处理',done:'全部已复核'},kind)}
    ${button('reset','重置筛选','refresh','link')}</div>
    <div id="gridBody"></div></section>`;
  renderCases();
}
function renderCases(){
  const list=visibleGroups(),pages=Math.max(1,Math.ceil(list.length/perPage));
  pageNo=Math.max(1,Math.min(pageNo,pages));
  const rows=list.slice((pageNo-1)*perPage,pageNo*perPage).map(g=>{
    const codes=[...new Set(g.events.map(e=>e.rule))];
    const icon={file:'file',process:'cpu',startup:'bolt',identity:'journal',login:'lock',audit:'journal',single:'bell'}[g.type];
    const chips=codes.map(code=>`<span class="ruleId">${esc(code)}</span>`).join('');
    return `<button class="caseRow" data-act="case" data-id="${g.id}">
      ${lineIcon(icon)}
      <span class="caseMain"><span class="caseName">${esc(g.name)}</span>
      <span class="caseCaption">${caseTypes[g.type]} · ${esc(g.caption)}</span>
      <span class="caseChips">${chips}${hasScenes(g)?'<span class="hasScene">可回放</span>':''}</span></span>
      <span class="caseNumbers"><b>${g.events.length} 条告警</b><span class="${g.open?'open':'closed'}">${g.open?g.open+' 条待处理':'已复核'}</span></span>
      <span class="caseTime"><span class="rankBadge ${rankColor(g.rank.score)}">${g.rank.score} 分</span><small>${shortDate(g.latest)}</small></span>${ico('right')}</button>`;
  }).join('');
  const footer=`<div class="pagebar">共 ${list.length} 个对象<div class="actions">
    ${button('prev','','left','iconBtn','aria-label="上一页" '+(pageNo===1?'disabled':''))}${pageNo} / ${pages}
    ${button('next','','right','iconBtn','aria-label="下一页" '+(pageNo===pages?'disabled':''))}</div></div>`;
  $('gridBody').innerHTML=`<div class="caseLegend">${ico('info')} 按待处理告警的复核优先分排序。点击查看评分依据、时间线及历史最高等级。</div>`+
    (rows||empty('没有匹配的调查对象','可尝试清除搜索条件。'))+footer;
}
function timeline(g){
  const points=[];
  for(const e of g.events){
    points.push({at:e.first,id:e.id,e,kind:'event'});
    if(e.hits>1)points.push({at:e.at,id:e.id,e,kind:'merged'});
    for(const h of e.history)points.push({at:h.at,id:e.id,e,kind:'review',h});
  }
  if(g.type==='file'){
    for(const h of S.pinLog||[])if(h.path===g.caption)points.push({at:h.at,id:h.id,kind:'pin',h});
  }
  return points.sort((a,b)=>a.at-b.at||a.id-b.id||Number(a.kind==='review')-Number(b.kind==='review'));
}
function describe(e){
  const v=e.evidence;
  switch(e.rule){
    case 'WIN-01':return v['窗口秒数']+' 秒内失败 '+v['失败次数']+' 次 · '+v['来源代号']+' · 登录类型 '+v['登录类型'];
    case 'WIN-02':case 'WIN-03':case 'WIN-04':return 'Security · 事件 ID '+v['事件 ID']+' · 记录 #'+v['记录编号']+(v['目标组']?' · '+v['目标组']:'');
    case 'COR-01':return '远端 '+v['远端地址']+' · '+v['连接状态'];
    case 'NET-01':return '监听 '+v['监听地址']+' · TCP';
    case 'PROC-01':return '父进程 '+(v['父进程名称']||'不可见')+' · PID '+(v['父进程 PID']??'—');
    case 'FIM-04':return '原位置 '+v['原位置']+' → '+v['位置'];
    case 'FIM-05':return v['变化文件数']+' 个文件从 '+v['原摘要种数']+' 种摘要变为同一摘要';
    case 'FIM-02':return '目录变化 '+v['变化文件数']+' 个，阈值 '+v['触发阈值']+' 个';
    default:return (v['变化类型']||'变化')+' · '+(v['上次摘要']||'无').slice(0,12)+' → '+(v['本次摘要']||'无').slice(0,12);
  }
}
function caseDetails(id){
  const g=byEvent(id);
  if(!g)return toast('记录已更新，请重新打开');
  const hasProc=g.type==='process', matched=S.pins?.find(p=>p.path===g.caption);
  const points=timeline(g);
  const items=points.map(({e,at,h,kind:k})=>{
    let title,desc,tag='',attr='',shade='';
    if(k==='pin'){title=pinActions[h.operation];desc='基准版本 #'+h.id;shade='note'}
    else if(k==='review'){title='复核为'+states[h.status];desc=h.note||'无备注';shade='note';tag='#'+e.id}
    else{
      title=k==='merged'?'重复命中合并':e.title;
      desc=k==='merged'?'此条共命中 '+e.hits+' 次，显示最后一次命中时间。':describe(e);
      tag=e.rule+' · #'+e.id;shade=e.level;attr=`data-act="event" data-id="${e.id}"`;
    }
    const el=attr?'button':'div';
    return `<${el} class="point" ${attr}><i class="pointDot ${shade}"></i><span class="pointContent">
      <span class="pointTime">${fmt(at,true)}　${esc(tag)}</span>
      <b>${esc(title)}</b><span class="pointDesc">${esc(desc)}</span></span>${attr?ico('right'):''}</${el}>`;
  }).join('');
  let explanation=hasProc?'以路径、PID 和进程启动时间三项一致为依据，进程退出后仍可复核。':
    g.type==='identity'?'比较创建账户的 SID 与加入管理员组的成员 SID。代号相同表示指向同一个身份，仍需核对授权。':
    g.type==='login'?'按登录失败的目标、来源与登录类型关联。来源未知时可能合并不同设备的记录。':
    ['audit','single'].includes(g.type)?'此记录单独展示。':'按完整路径归组。相同路径下的多次变化可能来自不同程序。';
  if(matched)explanation+=' 当前固定基准状态为「'+pinStates[matched.state]+'」。';
  modal('关联调查',`<div class="caseHero"><div class="line">${badge(g.level)}<span>${caseTypes[g.type]}</span></div>
    <h2>${esc(g.name)}</h2><p>${esc(g.caption)}</p>${hasProc?'<p class="mono">'+esc(g.program)+'</p>':''}
    <div class="caseMeasures"><span><b>${g.events.length}</b>告警记录</span><span><b>${new Set(g.events.map(e=>e.rule)).size}</b>命中规则</span><span><b>${g.open}</b>待处理</span></div></div>
    ${hasScenes(g)?sceneButton(g.id,'回放告警现场'+ico('arrow'),'reelJump'):''}
    ${priorityCard(g)}
    <div class="actions">${g.open?button('batch','复核待处理项','shield','btn primary',`data-id="${id}"`):''}
      ${button('caseExport','导出本组','download','btn',`data-id="${id}"`)}
      ${processForGroup(g)?button('treeGo','定位到进程树','tree','btn',`data-id="${id}"`):''}
      ${['audit','login','identity'].includes(g.type)?button('go','安全日志','journal','btn','data-to="audit"'):''}
      ${button('cases','全部调查','','btn')}</div>
    <h3>时间线</h3><p class="explain">${esc(explanation)}</p>
    <div class="timeline">${items}</div>`);
}
function batchForm(id,scan=null){
  const g=scan||byEvent(id);
  if(!g||!g.open)return;
  const rows=g.events.filter(e=>e.status==='open').sort((a,b)=>b.at-a.at||b.id-a.id).slice(0,30);
  pendingReview={id,scan:Boolean(scan),items:rows.map(({id,rev})=>({id,rev}))};
  modal('复核待处理项',`<p>本次将一起更新 <b>${esc(g.name)}</b> 的 ${rows.length} 条待处理告警。${scan?esc(scanNotice(scan)):""}${g.open>30?'仅含最近 30 条。':''}复核不更改文件或固定基准。</p>
    <div class="evidence batchRows">${rows.map(e=>`<div class="batchLine">${badge(e.level)} <b>#${e.id}</b> ${esc(e.title)} <small>${shortDate(e.at)}</small></div>`).join('')}</div>
    <label for="batchNote">复核依据</label><textarea id="batchNote" rows="2" maxlength="300" placeholder="请填写共同的判断依据"></textarea>
    <div class="actions">${button('batchSave','全部标记已处理','','btn primary','data-status="closed"')}
    ${button('batchSave','全部标记误报','','btn','data-status="false"')}
    ${button(scan?'scanDetail':'case','返回','','btn',`data-id="${id}"`)}</div>`);
}
async function saveBatch(status){
  const {id,items,scan}=pendingReview;
  const note=$('batchNote').value.trim();
  if(!note)throw new Error('请先填写复核依据');
  if(demo){
    const rows=items.map(item=>S.events.find(e=>e.id===item.id&&e.rev===item.rev&&e.status==='open'));
    if(rows.some(r=>!r))throw new Error('记录已更新，请重新打开调查');
    S.at+=5;
    for(const e of rows){e.status=status;e.rev++;e.history.unshift({at:S.at,status,note})}
    render();
  }else{
    await api('review',{items,status,note});await refresh(true);
  }
  pendingReview=null;
  if(scan)scanDetail(id);else caseDetails(id);
}
function pinBadge(state){
  const type=state==='same'?'match':(['missing','changed'].includes(state)?'drift':'unclear');
  return `<span class="pinBadge ${type}"><i class="dot"></i>${pinStates[state]}</span>`;
}
function pinsPanel(){
  const records=S.pins||[];
  const differs=records.filter(p=>p.state==='changed'||p.state==='missing').length;
  const unknown=records.filter(p=>p.state==='unknown'||p.state==='outside').length;
  const priority={missing:0,changed:1,unknown:2,outside:3,same:4};
  const list=records.map((p,i)=>({p,i})).sort((a,b)=>priority[a.p.state]-priority[b.p.state]);
  const rows=list.map(({p,i})=>button('pinView',`<span class="pinFile">${ico('file')}<span title="${esc(p.path)}">${esc(p.name)}</span></span>${pinBadge(p.state)}${ico('right')}`,'','pinRow',`data-i="${i}"`)).join('');
  return `<section class="card pinPanel"><div class="panelHead"><div class="row">${ico('shield')}<h2>固定基准</h2><span class="sub">${records.length} / 100</span></div>${button('pinHistory','变更记录','clock','link')}</div>
    ${records.length?`<div class="pinSummary">${records.length-differs-unknown} 个一致　<b>${differs} 个偏离或缺失</b>　${unknown} 个未核实</div>
      <div class="pinRows">${rows}</div>`:'<p class="pinSummary">从下方打开一个文件，核对摘要后点击「固定基准」。后续采集不会自动接受新版本。</p>'}
    </section>`;
}
function pinHistory(){
  const log=S.pinLog||[];
  modal('基准变更记录',log.length?`<p>仅记录基准操作，最近 500 条。点击展开摘要。</p>`+log.map(h=>`<details class="pinEntry"><summary>${pinActions[h.operation]} · #${h.id} · ${fmt(h.at,true)}<small>${esc(h.path)}</small></summary>${detailBox({'原基准':h.before_sha||'无','新基准':h.after_sha||'无'})}</details>`).join(''):empty('暂无基准变更记录'));
}
function pinDetails(i){
  const p=S.pins[i];
  if(!p)return;
  const related=S.events.find(e=>e.evidence['位置']===p.path);
  const idx=S.files.findIndex(f=>f.path===p.path&&f.kind==='files');
  const allowDemo=demo&&idx>=0&&p.name==='policy.txt';
  modal('固定基准详情',`<div class="line">${pinBadge(p.state)}<span class="sub">基准版本 #${p.rev}</span></div><h2>${esc(p.name)}</h2>
    ${detailBox({'文件路径':p.path,'固定时间':fmt(p.at,true),'基准摘要':p.sha,'当前摘要':p.current||pinStates[p.state]})}
    <p>固定基准只保存摘要，无法恢复文件内容。原文件恢复后会自动显示一致，历史告警仍需复核。</p>
    <div class="actions">
    ${allowDemo?button('toggleDrift',p.state==='same'?'模拟改动':'模拟恢复','refresh','btn primary',`data-i="${i}"`):''}
    ${related?button('case','查看时间线','trace','btn',`data-id="${related.id}"`):''}
    ${idx>=0&&p.state==='changed'?button('pinAsk','更新基准','','btn',`data-index="${idx}"`):''}
    ${button('pinAsk','取消固定','','btn',`data-remove="${i}"`)}</div>`);
}
function askPin(b){
  const remove=b.remove!==undefined;
  const r=remove?S.pins[+b.remove]:S.files[+b.index];
  if(!r||!remove&&r.kind!=='files')throw new Error('请重新选择监控目录内的普通文件');
  const old=S.pins.find(p=>p.path===r.path);
  pinRequest={path:r.path,sha:r.sha,operation:remove?'remove':'pin',rev:old?.rev||0};
  const label=remove?'取消固定':old?'更新基准':'固定基准';
  modal(label,`<p>${remove?'只取消该文件的固定基准。原文件和历史告警将保留。':'请先通过可信来源核对文件内容。确认后，当前 SHA-256 将作为固定参考，普通扫描不会覆盖此值。'}</p>
    ${detailBox({'文件路径':r.path,...(old?{'原基准':old.sha}:{}),...(remove?{}:{'待确认摘要':r.sha})})}
    <div class="actions">${button('pinSave','确认'+label,'','btn primary')}${button('close','返回')}</div>`);
}
async function savePin(){
  if(!pinRequest)return;
  const data=pinRequest;
  if(demo){
    const old=S.pins.find(p=>p.path===data.path),remove=data.operation==='remove';
    const r=S.files.find(f=>f.path===data.path);
    const rev=(S.pinLog[0]?.id||0)+1;
    if(!remove&&!old&&S.pins.length>=100)throw new Error('最多固定 100 个文件');
    S.at+=5;
    S.pins=S.pins.filter(p=>p.path!==data.path);
    if(!remove)S.pins.unshift({path:data.path,sha:data.sha,name:r.name,rev,at:S.at,state:'same',current:data.sha});
    S.pinLog.unshift({id:rev,path:data.path,at:S.at,operation:remove?'remove':old?'replace':'pin',
      before_sha:old?.sha||null,after_sha:remove?null:data.sha});
    S.pinLog=S.pinLog.slice(0,500);
    render(true);
  }else{
    await api('pin',data);await refresh(true);
  }
  pinRequest=null;
  closeModal();toast(data.operation==='remove'?'已取消固定，原文件保留':'固定基准已保存');
}
function demoDrift(i){
  if(!demo)return;
  const p=S.pins[i],r=S.files.find(f=>f.path===p?.path);
  if(!p||!r||r.name!=='policy.txt')return;
  const drift=p.state==='same',prev=r.sha;
  const next=drift?S.testDigests.find(d=>d!==p.sha):p.sha;
  S.at+=10;
  p.state=drift?'changed':'same';p.current=next;r.sha=next;r.mtime=S.at;
  const evidence={'位置':p.path,'变化类型':drift?'偏离基准':'修改','上次摘要':prev,'本次摘要':next};
  if(drift){evidence['基准摘要']=p.sha;evidence['基准版本']=p.rev}
  const record={...S.scenarios[drift?'FIM-03':'FIM-01'],evidence,object:r.name,
    id:S.events.reduce((m,e)=>Math.max(m,e.id),0)+1,at:S.at,first:S.at,hits:1,history:[],status:'open',rev:1};
  S.events.unshift(record);addDemoBatch([record]);render(true);pinDetails(i);
}
