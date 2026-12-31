'use strict';
const $ = id => document.getElementById(id);
const esc = value => String(value ?? '—').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons = {
  play:'<circle cx="12" cy="12" r="9.5"/><path d="m10 8 6 4-6 4z" fill="currentColor"/>',
  pause:'<path d="M8 5v14M16 5v14" stroke-width="3"/>',
  journal:'<rect x="5" y="3" width="15" height="18" rx="2"/><path d="M3 7h4m-4 5h4m-4 5h4M10 8h6m-6 4h6m-6 4h3"/>',
  tree:'<rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="16" width="6" height="5" rx="1"/><rect x="16" y="16" width="6" height="5" rx="1"/><path d="M12 7v5m-7 4v-4h14v4"/>',
  trace:'<circle cx="6" cy="5" r="2.3"/><circle cx="18" cy="12" r="2.3"/><circle cx="6" cy="19" r="2.3"/><path d="M6 7.5v9M6 11h5a7 7 0 0 1 4.5 1"/>',
  home:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  bell:'<path d="M18 9a6 6 0 0 0-12 0c0 5-2 6-3 8h18c-1-2-3-3-3-8M10 21h4M12 2v1"/>',
  pulse:'<path d="M2 12h5l3-9 4 18 3-9h5"/>',
  folder:'<path d="M3 8V5a2 2 0 0 1 2-2h5l3 3h6a2 2 0 0 1 2 2v2M3 8h17a2 2 0 0 1 2 2l-1.5 9A2 2 0 0 1 18.5 21h-14A2 2 0 0 1 2.5 19L2 10a2 2 0 0 1 1-2Z"/>',
  shield:'<path d="M12 22C5 19 4 15 4 11V5l8-3 8 3v6c0 4-1 8-8 11ZM8.5 12l2.5 2.5 5-5"/>',
  demo:'<path d="M9 3h6M10 3v7l-6 9a1.4 1.4 0 0 0 1 2h14a1.4 1.4 0 0 0 1-2l-6-9V3M7 15h10"/>',
  help:'<circle cx="12" cy="12" r="9"/><path d="M9 9a3 3 0 1 1 4 2.8c-.9.4-1 .9-1 1.7M12 17h.01"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  download:'<path d="M12 3v12m-5-5 5 5 5-5M4 15v4c0 1 .5 2 2 2h12c1.5 0 2-1 2-2v-4"/>',
  add:'<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
  scan:'<path d="M3 9V5q0-2 2-2h4m6 0h4q2 0 2 2v4m0 6v4q0 2-2 2h-4m-6 0H5q-2 0-2-2v-4M2 12h20"/>',
  arrow:'<path d="M4 12h16m-6-6 6 6-6 6"/>',
  right:'<path d="m9 6 6 6-6 6"/>',left:'<path d="m15 6-6 6 6 6"/>',
  pc:'<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M12 17v4m-4 0h8"/>',
  cpu:'<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>',
  globe:'<circle cx="12" cy="12" r="9.3"/><ellipse cx="12" cy="12" rx="4" ry="9.3"/><path d="M2.7 12h18.6"/>',
  bolt:'<path d="M14 2 4 14h7l-1 8L20 10h-7Z"/>',
  trend:'<path d="M3 3v17h18M8 15V9m5 6V4m5 11v-4"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-9v.3"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.9"/><path d="m16 16 5 5"/>',
  close:'<path d="m6 6 12 12M6 18 18 6"/>',
  lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/>',
  list:'<path d="M9 5h12M9 12h12M9 19h12M3 5h1m-1 7h1m-1 7h1"/>',
  file:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8ZM14 2v6h6M8 13h8m-8 4h5"/>',
  refresh:'<path d="M20 9a8 8 0 1 0 .1 6M20 3v6h-6"/>'
};
function ico(k){return `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[k]}</svg>`}
const pages={home:['安全概览','home'],events:['告警中心','bell'],assets:['进程与网络','pulse'],files:['文件监控','folder'],audit:['安全日志','journal'],defense:['主动防护','lock'],rules:['检测规则','shield'],health:['采集健康','pulse']};
const levels={high:'高危',medium:'中危',low:'低危'}, colors={high:'#f36567',medium:'#ffb447',low:'#4b82f8'};
const states={open:'待处理',closed:'已处理',false:'误报'};
const resources={procs:['运行进程','cpu','#3069ed','#eaf1ff'],conns:['TCP 连接','globe','#00aa8b','#ddf8f1'],files:['监控文件','folder','#8761ee','#f1ebff'],startups:['启动项','bolt','#f09828','#fff2dc']};
const demo=!!seed, perPage=12;
const navLabels={home:'概览',events:'告警',assets:'进程',files:'文件',audit:'日志',defense:'防护',rules:'规则',health:'健康'};
// Older embedded Chromium understands grid gap but drops spacing on flex items.
function checkFlexGap(){
  if(!document.documentElement)return;
  const probe=document.createElement('div');
  probe.style.cssText='position:absolute;visibility:hidden;display:flex;flex-direction:column;row-gap:1px';
  probe.append(document.createElement('i'),document.createElement('i'));
  document.body.append(probe);
  if(probe.scrollHeight!==1)document.documentElement.classList.add('legacyFlex');
  probe.remove();
}
checkFlexGap();
let S=demo?JSON.parse(JSON.stringify(seed)):null;
let page='home', tab='procs', query='',statusFilter='',levelFilter='',dayFilter='',kind='',pageNo=1,days=7;
let desktopAlerts=false;
let token='',busy=false,waiting=false,toastTimer,offline='',requestNo=0,seen=0;
if(!demo){
  token=location.hash.slice(1);
  try{if(token) sessionStorage.setItem('hostlens',token);else token=sessionStorage.getItem('hostlens')||''}catch{}
  if(location.hash) history.replaceState(null,'',location.pathname);
}
function parts(t){
  const date=new Date(t*1000);
  const d=demo?new Date(date.getTime()+28800000):new Date(date.getTime()-date.getTimezoneOffset()*60000);
  return d.toISOString().slice(0,19).replace('T',' ');
}
const fmt=(t,full=false)=>t?(full?parts(t):parts(t).slice(11)):'—';
const shortDate=t=>t?parts(t).slice(5,16):'—';
const dateKey=t=>parts(t).slice(0,10);
const size=n=>n==null?'不可见':n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';
const uptime=()=>S.boot?`已运行 ${Math.max(0,Math.floor((S.at-S.boot)/3600))} 时 ${Math.floor((S.at-S.boot)/60)%60} 分`:'运行时长未知';
const badge=k=>`<span class="pill ${k}">${levels[k]}</span>`;
const statusTag=k=>`<span class="state ${k}"><i class="dot"></i>${states[k]}</span>`;
const summary=()=>S.events.filter(ev=>ev.status==='open');
const ruleFor=code=>S.rules.find(r=>r.code===code);
function toast(msg){
  const el=$('toast');el.textContent=msg;el.classList.add('show');
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.classList.remove('show'),3400);
}
function button(action,label,icon='',cls='btn',data=''){
  return `<button class="${cls}" data-act="${action}" ${data}>${icon?ico(icon):''}${label}</button>`;
}
function lineIcon(icon,color,tint){
  return `<span class="boxIcon" style="--color:${color||'var(--blue)'};--tint:${tint||'#edf3ff'}">${ico(icon)}</span>`;
}
function empty(title,sub=''){
  return `<div class="empty">${ico('shield')}<b>${esc(title)}</b><span>${esc(sub)}</span></div>`;
}
function options(items,value){
  return Object.entries(items).map(([key,label])=>`<option value="${esc(key)}" ${key===value?'selected':''}>${esc(label)}</option>`).join('');
}
function select(id,label,items,value){
  return `<select id="${id}" aria-label="${label}">${options(items,value)}</select>`;
}
function navigate(next,into='procs',filter='',level='',date='',selection=''){
  stopScene();exportFocus=null;exportBatch=null;
  if(next!=='events'||into!=='scenes')reel=null;
  page=next;tab=into;query='';kind=selection;pageNo=1;statusFilter=filter;levelFilter=level;dayFilter=date;
  closeModal();render();window.scrollTo(0,0);
}
function headers(){
  const pending=summary().length;
  document.title=(pending?'('+pending+') ':'')+'HostLens · '+pages[page][0]+(demo?' · 演示':'');
  $('nav').innerHTML=Object.entries(pages).map(([key,[label,icon]])=>button('go',`<span class="navFull">${label}</span><span class="navShort">${navLabels[key]}</span>`+(key==='events' &&pending?`<span class="count">${pending}</span>`:''),icon,page===key?'active':'',`aria-label="${label}${key==='events'&&pending?'，待处理 '+pending+' 条':''}" data-to="${key}" ${page===key?'aria-current="page"':''}`)).join('');
  $('zone').innerHTML=button('help',demo?'演示模式':'本机模式',demo?'demo':'lock',demo?'mode':'mode live')+'<span class="sep"></span>'+button('help','','help','iconBtn','aria-label="使用帮助" title="使用帮助"');
  if(!demo)$('zone').insertAdjacentHTML('afterbegin',button('notificationHelp','','bell','iconBtn'+(desktopAlerts?' notifyOn':''),'aria-label="桌面提醒" title="桌面提醒"'));
  const topActions=page==='defense'?guardTop():page==='health'?button('healthReload','刷新记录','refresh')+button('healthExport','导出统计','download','btn primary'):inFilesLab()?button('fileLabExport','导出演练报告','download','btn primary'):inLab()?button('labExport','导出实验报告','download','btn primary'):
    (viewingScenes()&&!reel?'':button('export',viewingScenes()?'导出现场':inChanges()?'导出筛选':'导出报告','download'))+
    (demo?button('simulate','模拟事件','add','btn primary'):button('collect','立即采集','scan','btn primary'));
  $('top').innerHTML=`<div class="row"><h1>${pages[page][0]}</h1><span class="stamp">${ico('clock')}${demo?'样例快照':page==='health'?'记录截至':'更新于'} ${fmt(page==='defense'?guardData().checked:page==='health'&&healthData?healthData.at:S.at)}</span></div>
    <div class="actions">${topActions}</div>`;
  $('footer').innerHTML=`<span class="footStatus">${ico(demo?'demo':'lock')}${demo?'模拟数据 · 未连接本机采集器':'数据仅保存在本机 · 每 '+S.interval+' 秒采集一次'}</span><span>HostLens 2.3.1　·　个人电脑安全监控</span>`;
  const errors=[offline,S.failure,...S.issues].filter(Boolean);
  $('problem').innerHTML=errors.length?`<div class="notice">${errors.map(i=>'<p>'+esc(i)+'</p>').join('')}</div>`:'';
}
function render(keep=false){
  if(!S) return;
  headers();
  if(page==='defense'){defensePage();return}
  if(page==='health'){if(!keep)healthPage();return}
  if(inLab()){if(!keep)labPage();return}
  if(inFilesLab()){if(!keep)drillPage();return}
  if(inChanges()){if(keep&&$('gridBody'))renderChanges();else changeList();return}
  if(viewingScenes()){
    if(keep&&reel){
      const group=byEvent(reel.selected);
      if(!group||!hasScenes(group)||!reel.events.every(old=>group.events.some(e=>e.id===old.id&&e.sceneCount))){
        stopScene();reel=null;scenePage();return;
      }
      reel.events=group.events.filter(e=>reel.events.some(old=>old.id===e.id));
      reel.g=group;renderScene();
    }else scenePage();
    return;
  }
  if(keep&&['assets','files','events','audit'].includes(page)&&$('gridBody')){renderTable();return}
  if(page==='home') overview();
  else if(page==='rules') rulesPage();
  else if(page==='audit')auditPage();
  else if(page==='assets'&&tab==='tree')treePage();
  else if(page==='events'&&tab==='cases')casesPage();
  else listPage();
}
function spark(index,color){
  const a=S.samples.map(s=>s.counts[index]), min=Math.min(...a), high=Math.max(...a);
  const pts=a.map((n,i)=>[a.length>1?i*100/(a.length-1):96, high===min?19:31-(n-min)*25/(high-min)]);
  const path=pts.map(([x,y],i)=>`${i?'L':'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 100 40" aria-hidden="true"><defs><linearGradient id="sp${index}" x1="0" x2="0" y1="0" y2="1"><stop stop-color="${color}" stop-opacity=".21"/><stop offset="1" stop-color="${color}" stop-opacity=".01"/></linearGradient></defs><path d="${path}L100 40H0Z" fill="url(#sp${index})"/><path d="${path}" stroke="${color}" stroke-width="2" fill="none" stroke-linejoin="round" stroke-linecap="round"/><circle cx="${pts[pts.length-1][0]}" cy="${pts[pts.length-1][1]}" r="2.2" fill="${color}"/></svg>`;
}
function overview(){
  const pending=summary(), enabled=S.rules.filter(r=>r.state==='已启用').length;
  const risk=Object.entries(levels).map(([k,name])=>button('pending',`<i class="dot ${k}"></i>${name} <b>${pending.filter(e=>e.level===k).length}</b>`,'','',`data-level="${k}"`)).join('<i class="sep"></i>');
  const bars=[['CPU',S.cpu,'#356cf1'],['内存',S.mem,'#15b7a1'],['磁盘',S.disk,'#8767ef']].map(([label,n,color])=>`<div class="resource"><span>${label}</span><div class="track" style="--value:${n||0}%;--color:${color}"><i></i></div><b>${n==null?'—':n.toFixed(1)+'%'}</b></div>`).join('');
  const stats=Object.entries(resources).map(([key,[name,icon,color,tint]],i)=>{
    const hidden=key==='startups'&&!S.windows;
    return button('metric',`${lineIcon(icon,color,tint)}<span><span class="sub">${name}</span><b class="num">${hidden?'—':S[key].length}</b></span>${hidden?'':spark(i,color)}`,'','card stat',`data-key="${key}" title="${name} · ${hidden?'仅 Windows':'最近 '+S.samples.length+' 次快照'}"`);
  }).join('');
  const errors=offline||S.failure||S.issues.length||Object.values(S.health||{}).some(s=>s==='failed'||s==='limited');
  $('content').innerHTML=`<div class="duo">
    <section class="card banner">${$('art').innerHTML}
      <div class="bannerStatus"><i class="dot good" ${errors?'style="background:#ffb544"':''}></i>${demo?'模拟监控':offline?'连接中断':errors?'采集受限':'监控运行中'}　·　${enabled} 条规则已启用</div>
      <h2><strong>${pending.length}</strong>条告警待处理</h2><div class="strip">${risk}</div>
      <div class="heroLinks">${button('cases','关联调查'+ico('arrow'),'','ghost lead')}${button(pending.length?'pending':'go' ,(pending.length?'查看待处理':'查看告警中心'),'','ghost','data-to="events"')}</div>
    </section>
    <section class="card host"><div class="hostTitle">${lineIcon('pc')}<div><h2>${esc(S.host)}</h2><div class="sub">${esc(S.os)} · ${uptime()}</div></div>${button('host','','info','iconBtn','title="主机详情" aria-label="主机详情"')}</div>${bars}</section></div>
    <div class="stats">${stats}</div>
    ${priorityStrip()}
    <div class="duo"><section class="card">
    <div class="panelHead"><div class="row">${ico('bell')}<h2>最新告警</h2></div>${button('go','查看全部'+ico('arrow'),'','link','data-to="events"')}</div>
    ${S.events.length?eventTable(S.events.slice(0,5),true):empty('尚无告警',S.canSample?'在文件监控中点击「验证告警」，或编辑 watch 里的文本文件。':'发现规则命中时会在此显示。')}
    </section><section class="card trend" id="trend"></section></div>`;
  chart();
}
function chart(){
  const today=new Date(dateKey(S.at)+'T00:00:00Z').getTime();
  const groups=Array.from({length:days},(_,i)=>{
    const day=new Date(today-(days-i-1)*86400000).toISOString().slice(0,10);
    const items=S.events.filter(e=>dateKey(e.at)===day);
    return {day,items,nums:Object.keys(levels).map(k=>items.filter(e=>e.level===k).length)};
  });
  const step=Math.max(1,Math.ceil(Math.max(...groups.map(g=>g.items.length))/4));
  const legend=Object.keys(levels).map((k,i)=>`<span class="key"><i style="background:${colors[k]}"></i>${levels[k]} <b>${groups.reduce((a,g)=>a+g.nums[i],0)}</b></span>`).join('');
  const axis=Array.from({length:5},(_,i)=>`<div class="axis" style="bottom:${i*25}%"><span>${i*step}</span></div>`).join('');
  const bars=groups.map(({day,items,nums},i)=>{
    const parts=Object.keys(levels).map((k,j)=>nums[j]?`<span class="barPart" style="height:${nums[j]*25/step}%;background:${colors[k]}"></span>`:'').join('');
    const label=day.slice(5).replace('-','/');
    return `<button class="barGroup" data-act="date" data-date="${day}" aria-label="${day} 共 ${items.length} 条"><span class="tip">${label} · ${items.length} 条<br>高 ${nums[0]}　中 ${nums[1]}　低 ${nums[2]}</span>${parts}<small class="xlab">${days===7||i%2===1?label:''}</small></button>`;
  }).join('');
  $('trend').innerHTML=`<div class="panelHead"><div class="row">${ico('trend')}<h2>告警趋势</h2></div>${select('days','趋势范围',{7:'近 7 天',14:'近 14 天'},String(days))}</div><div class="legend">${legend}</div><div class="chart"><div class="plot">${axis+bars}</div></div>`;
}

function table(head,body,cls=''){
  return `<div class="tablebox"><table class="${cls}"><thead><tr>${head.map((h,i)=>`<th class="${cls==='recent'&&i===2?'objectCol':''}">${h}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
}
const clip=(v,cls='')=>`<span class="clip ${cls}" title="${esc(v)}">${esc(v)}</span>`;
function eventTable(events,recent=false){
  const head=['等级','告警名称','关联对象',...(recent?[]:['规则','次数']),'触发时间','状态',''];
  return table(head,events.map(e=>`<tr data-act="event" data-id="${e.id}">
    <td>${badge(e.level)}</td><td>${button('event',esc(e.title),'','eventName',`data-id="${e.id}"`)}</td>
    <td class="objectCol">${clip(e.object,'dim')}</td>
    ${recent?'':`<td class="mono dim">${esc(e.rule)}</td><td>${e.hits}</td>`}
    <td class="dim" title="${fmt(e.at,true)}">${recent&&dateKey(e.at)===dateKey(S.at)?fmt(e.at):shortDate(e.at)}</td>
    <td>${statusTag(e.status)}</td><td>${ico('right')}</td></tr>`).join(''),recent?'recent':'eventList');
}
function listPage(){
  const events=page==='events',files=page==='files';
  let note='',tabs='',filters='';
  if(events){
    tabs=eventTabs();
    filters=select('status','处理状态',{'':'全部状态',...states},statusFilter)+select('level','风险等级',{'':'全部等级',...levels},levelFilter);
    if(dayFilter) note=`<div class="info">${ico('clock')}<div>触发日期　${esc(dayFilter)}</div>${button('reset','清除日期','','link')}</div>`;
  }else if(files){
    const path=S.roots.map(esc).join('、')||'未配置额外目录';
    note=`<div class="info">${ico('shield')}<div><b>文件完整性监控 · SHA-256</b>监控范围包含 ${path} 和系统 hosts 文件。点击普通文件可固定摘要。</div>${(S.canSample||demo)?button(demo?'fileDemo':'exercise','验证告警','add','btn'):''}${button('fileInfo','范围设置','','link')}</div>`;
    filters=select('kind','文件类型',{'':'全部范围',files:'监控目录',hosts:'系统文件'},kind);
  }else{
    tabs=assetTabs();
    if(tab==='conns'){
      const choices={'':'全部状态',ESTABLISHED:'已建立',LISTEN:'监听中'};
      if(!demo&&S.defense?.available)choices.preview='只读预览';
      filters=select('kind','连接筛选',choices,kind);
    }
    if(tab==='procs') filters=select('kind','路径类别',{'':'全部路径',temp:'临时目录',hidden:'路径不可见'},kind);
    if(tab==='procs'&&S.partial)note=`<div class="info">${ico('info')}<div>有 ${S.partial} 个进程未返回路径，相关路径规则无法覆盖这些进程。</div></div>`;
  }
  if(files)note=fileTabs()+note+'<div id="pinBoard">'+pinsPanel()+'</div>';
  $('content').innerHTML=note+`<section class="card">${tabs}
    <div class="tools"><label class="search">${ico('search')}<input type="search" aria-label="搜索" id="query" placeholder="${events?'搜索告警、对象、规则编号或证据':files?'搜索文件、路径或摘要':tab==='startups'?'搜索名称、注册表项或摘要':'搜索进程、PID、路径或地址'}" value="${esc(query)}"></label>${filters}
    ${button('reset','重置筛选','refresh','link')}</div><div id="gridBody"></div></section>`;
  renderTable();
}
function filtered(){
  const source=page==='assets'?tab:page;
  const q=query.toLowerCase().trim();
  return S[source].map((row,index)=>({row,index})).filter(({row:r})=>{
    if(source==='events'){
      if(statusFilter&&r.status!==statusFilter || levelFilter&&r.level!==levelFilter || dayFilter&&dateKey(r.at)!==dayFilter)return false;
    }else if(kind){
      if(source==='conns'&&(kind==='preview'?!canInspectPeer(r):r.state!==kind))return false;
      if(source==='files'&&r.kind!==kind)return false;
      if(source==='procs'&&(kind==='temp'?!r.temp:!!r.path))return false;
    }
    if(!q)return true;
    const text=source==='events'?[r.title,r.object,r.rule,...Object.values(r.evidence),...r.history.map(h=>h.note)]:source==='conns'?[r.name,r.pid,r.state,r.local,r.remote,socketOwner(r)?.path]:Object.values(r);
    return text.join(' ').toLowerCase().includes(q);
  });
}
function assetTable(list){
  const key=page==='files'?'files':tab;
  const cols={
    procs:['进程名称','PID','父进程 PID','内存占用','启动时间','可执行文件'],
    conns:['所属进程','PID','状态','本地地址','远端地址','协议'],
    files:['文件名称','固定基准','范围','大小','修改时间','SHA-256 摘要'],
    startups:['启动项','注册表位置','值摘要 · SHA-256']
  }[key];
  return table([...cols,''],list.map(({row:r,index})=>{
    let cells;
    if(key==='files'){
      const pin=S.pins.find(p=>p.path===r.path);
      cells=[pin?pinBadge(pin.state):r.kind==='hosts'?'—':
        button('pinAsk','固定基准','','link',`data-index="${index}"`),r.kind==='hosts'?'系统文件':'监控目录',size(r.size),shortDate(r.mtime),clip(r.sha,'mono')];
    }
    if(key==='startups')cells=[clip(r.path),clip(r.sha,'mono')];
    if(key==='procs')cells=[r.pid,r.ppid??'—',size(r.rss),shortDate(r.born),clip(r.path||'不可见','dim')];
    if(key==='conns')cells=[r.pid??'—',r.state==='LISTEN'?'<span class="pill low">监听中</span>':'<span class="state closed"><i class="dot"></i>已建立</span>',clip(r.local,'mono'),clip(r.remote,'mono'),'TCP'];
    const preview=key==='conns'&&kind==='preview';
    const act=preview?'peerPreview':'asset';
    const attrs=preview?`data-target="${esc(r.guardId)}"`:`data-i="${index}"`;
    return `<tr data-act="${act}" ${attrs}><td>${button(act,clip(r.name),'','eventName',attrs)}</td>${cells.map(cell=>`<td>${cell}</td>`).join('')}<td>${ico('right')}</td></tr>`;
  }).join(''));
}
function renderTable(){
  if(page==='assets')updateAssetCounts();
  if(inChanges())return renderChanges();
  if(page==='audit')return renderAudit();
  if(page==='assets'&&tab==='tree')return renderTree();
  if(page==='events'&&tab==='cases'){renderCases();return}
  if(page==='files'&&$('pinBoard'))$('pinBoard').innerHTML=pinsPanel();
  const rows=filtered(),max=Math.max(1,Math.ceil(rows.length/perPage));
  pageNo=Math.min(pageNo,max);
  const slice=rows.slice((pageNo-1)*perPage,pageNo*perPage);
  const prev=button('prev','','left','iconBtn','aria-label="上一页" '+(pageNo===1?'disabled':''));
  const next=button('next','','right','iconBtn','aria-label="下一页" '+(pageNo===max?'disabled':''));
  const screening=page==='assets'&&tab==='conns'&&kind==='preview';
  const screen=page==='assets'&&(query.trim()||kind);
  const count=screen?'匹配 '+rows.length+' 条 / 共 '+S[tab].length+' 条':'共 '+rows.length+' 条';
  const pag=`<div class="pagebar">${count}<div class="actions">${prev}${pageNo} / ${max}${next}</div></div>`;
  const missing=tab==='startups'&&page==='assets'&&!S.windows;
  const old=$('gridBody').querySelector('.tablebox')?.scrollLeft||0;
  let blank='';
  if(!rows.length){
    if(missing)blank=empty('当前为非 Windows 环境','启动项采集仅支持 Windows 的 Run 和 RunOnce。');
    else if(screening&&!S.conns.some(canInspectPeer)){
      const partial=offline||S.failure||S.readErrors?.some(k=>k==='tcp'||k==='process');
      blank=empty(partial?'本轮采集不完整':'暂无可预览的公网连接',partial?'请在采集恢复后重试。':'本机回环、内网、监听以及归属不明的连接都已排除。可等待下一轮采集，或在离线演示页模拟阻断。');
    }else if(screen&&S[tab].length){
      blank=`<div class="empty filterMiss">${ico('search')}<b>当前筛选没有匹配项</b>
        <span>${query.trim()?'关键词「'+esc(query.trim())+'」 · ':''}本轮共有 ${S[tab].length} 条${resources[tab][0]}记录</span>
        ${button('reset','清除筛选，查看全部','refresh','btn')}</div>`;
    }else if(page==='assets'&&tab==='conns'&&S.readErrors?.includes('tcp')){
      blank=empty('本轮未能读取 TCP 连接','请在采集健康中查看 TCP 来源状态。');
    }else blank=empty('没有匹配的记录','尝试重置筛选或等待下一次采集。');
  }
  const hint=screening?`<div class="guardNote previewNote">${ico('lock')}<span><b>只读预览</b>　选择一行查看规则影响范围。这里不会弹出系统授权或创建规则。可预览不代表连接有风险。</span></div>`:'';
  $('gridBody').innerHTML=hint+(rows.length?(page==='events'?eventTable(slice.map(m=>m.row)):assetTable(slice)):blank)+pag;
  const box=$('gridBody').querySelector('.tablebox');
  if(box)box.scrollLeft=old;
}
function rulesPage(){
  $('content').innerHTML=`<div class="card tabBar">${ruleTabs()}</div><div class="info">${ico('info')}<div><b>检测策略</b>命中规则表示值得复核。这些监控规则只记录与提示。请在「主动防护」中核对系统处置。</div>${button('fileInfo','配置说明','','link')}</div><div class="ruleGrid">${S.rules.map(r=>`<button class="rule card" data-act="rule" data-code="${r.code}"><div class="line"><div class="row">${badge(r.level)}<span class="mono dim">${r.code}</span></div><span class="state ${r.state==='已启用'?'enabled':'off'}"><i class="dot"></i>${r.state}</span></div><h3>${esc(r.title)}</h3><p class="desc">${esc(r.desc)}${r.code==='FIM-02'?' 当前阈值为 '+r.threshold+' 个。':''}</p></button>`).join('')}</div>`;
}
function modal(title,html){
  if(sceneTimer!==null){stopScene();renderScene()}
  $('inside').innerHTML=`<div class="dlgHead"><h2 id="dlgTitle">${esc(title)}</h2>${button('close','','close','iconBtn','aria-label="关闭"')}</div><div class="dlgBody">${html}<div id="dlgErr" role="alert"></div></div>`;
  if(!$('modal').open)$('modal').showModal();
  $('modal').scrollTop=0;
}
function closeModal(){inspectedOwner=null;if($('modal').open)$('modal').close()}
function detailBox(info){
  return `<div class="evidence">${Object.entries(info).map(([k,v])=>`<div class="kv"><span>${esc(k)}</span><span class="${String(v).length===64?'mono':''}">${esc(v)}</span></div>`).join('')}</div>`;
}
const recommendation=r=>`<div class="suggest"><b>复核建议</b><p>${esc(r.tip)}</p></div>`;
function watchTools(){
  if(demo||!S.canSample||!S.sampleRoot)return '';
  return `<div class="watchTools"><span class="watchPath">${esc(S.sampleRoot)}</span><div class="actions">
    ${S.windows?button('openWatch','打开测试目录','folder','btn'):''}${button('copyWatch','复制目录路径','','btn')}
    </div><p id="pathFeedback" role="status">${S.windows?'也可在文件资源管理器按 Alt+D，粘贴目录路径并回车。':'在文件管理器中打开此路径。'}</p></div>`;
}
function watchGuide(e){
  if(demo||e.rule!=='FIM-01'||!S.sampleRoot||!S.canSample||!/^hostlens-test-[a-f0-9]{10}\.txt$/.test(e.object))return '';
  if(e.evidence['位置']!==S.sampleRoot+(S.windows?'\\':'/')+e.object)return '';
  const hint={'新增':'可用文本编辑器修改这份测试文件，保存后等待下一轮采集。',
    '修改':'上次与本次摘要可用于核对内容变化。移出监控目录后，原路径会记录为删除。',
    '删除':'上次观察到的路径已消失。文件移出监控范围也会产生这条记录。'};
  return `<div class="watchGuide"><strong>文件验证</strong><p>${esc(e.object)} · ${esc(hint[e.evidence['变化类型']]||'请核对文件路径和变更。')}</p>${watchTools()}</div>`;
}
async function useWatchFolder(open){
  if(demo||!S.canSample||!S.sampleRoot)return;
  const feedback=$('pathFeedback');
  if(!feedback)return;
  if(open&&S.windows){
    try{await api('watch-folder',{});feedback.textContent='已请求打开本机 watch 目录。'}
    catch{feedback.textContent='打开失败。请核实原始 watch 目录是否存在且可访问。'}
  }else{
    try{
      await navigator.clipboard.writeText(S.sampleRoot);
      feedback.textContent=S.windows?'已复制。按 Win+E 打开资源管理器，按 Alt+D，再按 Ctrl+V 并回车。':'已复制。请在文件管理器中粘贴目录路径。';
    }catch{feedback.textContent='浏览器未允许复制，请手动选中上方路径复制。'}
  }
}
function eventDetails(id){
  const e=S.events.find(ev=>ev.id===id);
  if(!e)return toast('事件已更新，请刷新列表');
  const r=ruleFor(e.rule);
  const original={...e.evidence};
  for(const key of ['进程启动时间','日志时间','窗口起点'])if(original[key])original[key]=fmt(original[key],true);
  const count=byEvent(e.id)?.events.length||1;
  const log=e.history.map(item=>`<div class="history">${statusTag(item.status)}<span class="dim">${fmt(item.at,true)}</span><p>${esc(item.note||'未填写备注')}</p></div>`).join('');
  const act=(status,label,cls)=>button('review',label,'',cls,`data-id="${e.id}" data-rev="${e.rev}" data-status="${status}"`);
  modal('告警详情 · #'+String(e.id).padStart(4,'0'),`<div class="line"><div class="row">${badge(e.level)}<span class="mono dim">${e.rule}</span></div>${statusTag(e.status)}</div>
    <h2>${esc(e.title)}</h2><div class="meta">${fmt(e.at,true)} · ${e.hits} 次命中${demo?' · 模拟数据':''}</div>
    <div class="actions">${button('case','关联调查 · '+count+' 条告警'+ico('right'),'trace','link',`data-id="${e.id}"`)}
      ${e.sceneCount?sceneButton(e.id,'查看命中现场','link',true):''}${recentScanLink(e)}</div>
    ${watchGuide(e)}<h3>触发原因</h3><p>${esc(e.rule==='WIN-01'?r.desc.replace(/至少 \d+ 条/,'至少 '+(original['触发阈值']||5)+' 条'):r.desc)}</p>${detailBox({'关联对象':e.object,...original,...(e.hits>1?{'首次命中':fmt(e.first,true)}:{})})}
    ${recommendation(r)}${log?'<h3>处理记录</h3>'+log:''}
    <label for="note"><b>研判备注</b><span class="dim small">　选填，最多 300 字</span></label>
    <textarea id="note" rows="2" maxlength="300" placeholder="记录复核依据与处理结果"></textarea>
    <div class="actions">${e.status==='open'?act('closed','标记已处理','btn primary')+act('false','标记为误报','btn'):act('open','重新打开','btn primary')}${button('related','同类告警','','btn',`data-code="${e.rule}"`)}</div>`);
}
function socketOwner(r){
  if(!r||!Number.isInteger(r.pid)||r.pid<=0)return null;
  const matches=S.procs.filter(p=>p.pid===r.pid);
  return matches.length===1?matches[0]:null;
}
function processSockets(p){
  const known=socketOwner(p)===p;
  const sockets=known?S.conns.filter(c=>c.pid===p.pid):[];
  const label=S.readErrors?.includes('tcp')?'本轮读取不完整':known?sockets.length:'无法确认归属';
  return {sockets,label};
}
// Match the same socket and process instance even if polling replaced the objects.
function socketKey(c){
  return JSON.stringify([c.pid,c.state,c.local,c.remote,c.local_ip,c.remote_ip,c.guardId]);
}
function ownerKey(p){
  return JSON.stringify([p.pid,p.born,p.name,p.path,S.historyTag?.split('-')[0]]);
}
let inspectedOwner=null;
function assetDetails(index,key=page==='files'?'files':tab){
  const r=S[key][index];if(!r)return;
  inspectedOwner=null;
  let info={},extra='';
  if(key==='files')info={'文件路径':r.path,'文件大小':size(r.size),'最后修改':fmt(r.mtime,true),'SHA-256':r.sha};
  if(key==='files'&&r.kind==='files'){
    const pin=S.pins.findIndex(p=>p.path===r.path);
    extra='<div class="actions">'+(pin>=0?button('pinView','查看固定基准','shield','btn primary',`data-i="${pin}"`):
      button('pinAsk','固定基准','shield','btn primary',`data-index="${index}"`))+'</div>';
  }
  if(key==='startups')info={'注册表路径':r.path,'值摘要':r.sha,'摘要范围':'注册表值类型与内容，未展示原始命令行'};
  if(key==='conns'){
    const p=socketOwner(r);
    info={'所属 PID':r.pid,'连接状态':r.state,'本地地址':r.local,'远端地址':r.remote,'程序路径':p?.path||'不可见'};
    if(p&&p.born>0){
      inspectedOwner={owner:ownerKey(p),socket:socketKey(r)};
      extra=`<div class="actions">${button('socketOwner','查看所属进程 · PID '+p.pid,'cpu','btn primary')}</div>`;
    }else extra='<p>本轮无法确认唯一的进程实例，暂不跳转。</p>';
    extra+=guardPeer(r);
  }
  if(key==='procs'){
    const parent=processForest(S.procs,[]).nodes[index].up?.p;
    info={'PID':r.pid,'父进程':(parent?.name||'未能确认')+' · '+(r.ppid??'—'),'启动时间':fmt(r.born,true),'驻留内存':size(r.rss),'程序路径':r.path||'不可见'};
    const {sockets,label:net}=processSockets(r);
    const parentNote=parent?'':'<p>当前快照无法核实父进程。父进程已退出或启动时间不可见时会出现这种情况。</p>';
    extra=parentNote+button('treeGo','定位到进程树','tree','btn',`data-i="${index}"`)+`<h3>关联 TCP 连接 · ${net}</h3>`+sockets.map(c=>`<p class="mono">${esc(c.local)}　${c.state==='LISTEN'?'LISTEN':'↔ '+esc(c.remote)}</p>`).join('');
  }
  modal(resources[key][0]+'详情',`<h2>${esc(r.name)}</h2>${detailBox(info)}${extra}<div class="actions">${button('related','搜索相关告警','search','btn',`data-code="${esc(r.name)}"`)}</div>`);
}

function choice(action,title,text,icon,attrs=''){
  return button(action,`${lineIcon(icon)}<span><b>${esc(title)}</b><small>${esc(text)}</small></span>${ico('right')}`,'','choice',attrs);
}
function help(){
  modal(demo?'离线演示说明':'本机使用说明',demo?
    `<p>此页面使用合成的 Windows 样例，并未采集你的电脑。所有时间为示例中的北京时间，刷新页面即可重置。</p>
    <h3>从证据到复核</h3><p>从首页进入「关联调查」，选择 UpdateHelper.exe 查看三条告警的时间线。点击「定位到进程树」核对父子关系与连接。打开「安全日志」查看 4720 和 4732 如何关联。再到「文件监控」打开 policy.txt 的固定基准，模拟恢复和再次改变。</p>
    <h3>复现实验</h3><p>在「文件监控 → 隔离演练」对照 6 轮样本摘要。到「变更批次」模拟一次模板同步并批量复核。首页的「现场回放」可播放进程的 3 次告警观察。「规则实验室」可对 24 个手工标注的合成样本调整阈值，只影响试算。</p>
    <h3>试一遍告警研判</h3><p>点击「模拟事件」选择场景，查看证据和复核建议，再写下判断依据，标记为已处理或误报。你可以重新打开告警，也可以导出报告。</p>
    <h3>先做离线验收</h3><p>电脑上解压完整项目，运行 <code>Test.bat</code> 或 <code>python run.py --check --report</code>。使用 Python 3.10+ 的标准库，结果写入 TestResults。该模式不会读取真实进程、网络连接或安全日志。</p><h3>切换到真实采集</h3><p>将完整项目解压到自己的 Windows 电脑，安装 Python 3.10 或以上版本后双击 <code>Start.bat</code>，使用自动打开的本机页面。</p>
    <div class="actions">${button('simulate','模拟事件','add','btn primary')}${button('resetDemo','重置演示','refresh')}</div>`:
    `<p>当前仅连接本机。关闭浏览器不会结束采集，请在启动终端按 Ctrl+C 停止。不要分享带会话密钥的启动链接。</p>
    <h3>首次采集</h3><p>文件和启动项以第一次有效快照为基线。进程与监听基线只保留在当前会话，临时目录程序关联公网连接的规则在首轮也会运行。</p>
    <h3>验证完整流程</h3><p>「文件监控 → 隔离演练」只在独立临时目录创建样本，不会更新监控基线。要查看真实告警，打开「文件监控」并点击「验证告警」，或修改 watch 中的 policy.txt。采集完成后，在告警中心打开 FIM-01 并填写复核结果。</p>
    <h3>范围与限制</h3><p>安全日志取决于 Windows 权限和审计配置。进程树与 TCP 信息来自当前可见的快照。短暂活动、权限受限的进程和未配置目录可能被漏掉。请结合系统防护工具与人工判断。</p>
    <div class="actions">${button('fileInfo','配置说明','info')}${button('go','文件监控','folder','btn primary','data-to="files"')}</div>`);
}
function fileInfo(){
  modal('监控范围与配置',`<p>${demo?'当前为演示模式。下面的配置仅适用于完整项目。':'停止本机程序后编辑项目中的 config.json，再重新启动。'}</p>
    ${detailBox({'监控目录':S.roots.join('\n')||'未配置','系统文件':'hosts','采集间隔':S.interval+' 秒','批量变化阈值':ruleFor('FIM-02').threshold+' 个文件','登录失败阈值':ruleFor('WIN-01').threshold+' 次','保存进程现场':S.captureScenes?'已开启':'已关闭','限制':'每目录 500 个文件，单文件 4 MiB，总计 64 MiB'})}
    <h3>添加关注目录</h3><p>Windows 可先停止采集，双击 <code>ChooseFolder.bat</code> 添加本地目录。也可在 <code>watch_dirs</code> 数组内添加本地目录，例如 <code>["watch", "D:/Study"]</code>。不要选整个磁盘或含数据库的目录。跳过链接和重解析点。</p>
    <h3>调整检测策略</h3><p><code>interval</code> 控制间隔，<code>burst_threshold</code> 控制批量阈值，<code>disabled_rules</code> 接受需要停用的规则编号。停用告警时仍会更新基线。</p>
    <h3>告警现场</h3><p><code>capture_scenes</code> 开启后，记录触发进程的内存、有限的上级和子进程、相关 TCP 端点。只在有完整进程标识的告警命中时写入，采集时清理 7 天前或超过 300 份的现场。</p>
    <h3>Windows 安全日志</h3><p>用 <code>login_threshold</code> 调整 5 分钟失败阈值，范围 2 至 20 次。设置 <code>windows_audit</code> 为 true 后按当前账户权限只读查询，不自动提权。相关账号和来源只存为本机代号，其他采集模块仍可能显示原始路径和 TCP 地址。</p>
    <h3>本地记录</h3><p>基线和告警保存在项目的 <code>.hostlens</code> 目录，无内置加密。不要将该目录提交到代码仓库或上传到网盘。</p>`);
}
function hostDetails(){
  modal('主机与采集状态',detailBox({'主机名':S.host,'系统':S.os,'开机时间':fmt(S.boot,true),'最近快照':fmt(S.at,true),'资源占用':'CPU '+(S.cpu??'—')+'% · 内存 '+(S.mem??'—')+'% · 磁盘 '+(S.disk??'—')+'%','采集耗时':demo?'模拟数据':S.duration+' ms','路径不可见':S.partial+' 个进程','采集提示':S.issues.join('\n')||'无额外提示'})+
  '<p>磁盘指标对应用户主目录所在卷。TCP 统计包括 LISTEN 和 ESTABLISHED 两种状态，连接方向未知。首页折线展示本次会话中各指标的数量变化。</p>');
}
function notificationHelp(){
  const supported='Notification' in window && window.isSecureContext;
  const denied=supported&&Notification.permission==='denied';
  const tip=!supported?'当前浏览器不支持桌面提醒。':denied?'浏览器已拒绝通知权限，可在网站权限中调整。':'开启后仅提醒新建告警的数量，不显示主机名、进程或文件路径。';
  modal('桌面提醒','<p>'+tip+'</p><h3>提醒范围</h3><p>仅对当前标签页有效。请保持页面打开，后台计时限制或系统免打扰可能延迟或隐藏通知。终端会持续显示每轮新增的规则命中数。</p>'+
    (supported&&!denied?'<div class="actions">'+button('notifications',desktopAlerts?'关闭提醒':'允许本次提醒','bell','btn primary')+'</div>':''));
}
function notify(count){
  if(!desktopAlerts||!count)return;
  try{
    const alert=new Notification('HostLens · 新增 '+count+' 条告警',{body:'请进入本机告警中心复核',tag:'hostlens-alert'});
    alert.onclick=()=>{window.focus();alert.close();if(!$('modal').open)navigate('events')};
  }catch{
    desktopAlerts=false;
    toast('当前系统无法发送通知，请查看告警中心。');
  }
}
function simulate(){
  modal('模拟安全事件',`<p>单条回放只增加样例告警。固定基准演示可切换文件摘要，所有操作仅影响当前页面。</p>`+
    choice('fileLab','文件完整性演练','对照 6 轮样本，解释路径变更与模板同步','folder')+
    choice('demoBatch','模拟同步与改名','一起复核三份配置的同步和笔记改名，导出脱敏报告','journal')+
    choice('scenes','回放告警现场','按时间查看同一进程的内存、关系和 TCP 连接变化','play')+
    choice('lab','规则实验室','改动阈值，对照误报、漏报与标注依据','demo')+
    choice('treeGo','浏览进程树','查看 UpdateHelper.exe 的上级、子进程与当前连接','tree')+
    choice('go','安全日志演练','从 9 条合成事件核对检测依据与处置记录','journal','data-to="audit"')+
    choice('cases','查看关联调查','按发生顺序检查进程、监听和连接证据','trace')+
    choice('go','固定基准实验','在 policy.txt 上体验内容偏离和恢复','shield','data-to="files"')+
    [['COR-01','临时程序与公网连接关联','pulse'],['NET-01','新增 TCP 监听端口','globe'],
     ['RUN-01','登录启动项新增','bolt'],['FIM-01','文件摘要变化','folder'],['FIM-02','同目录多文件变化','file']].map(([k,title,i])=>choice('replay',title,levels[ruleFor(k).level]+' · '+k+' · '+S.scenarios[k].object,i,`data-code="${k}"`)).join(''));
}
function replay(code){
  if(!demo||!S.scenarios[code])return;
  S.at+=12;
  const e={...S.scenarios[code],id:Math.max(...S.events.map(v=>v.id))+1,at:S.at,first:S.at,hits:1,history:[],status:'open',rev:1};
  S.events.unshift(e);if(code.startsWith('FIM-'))addDemoBatch([e]);navigate('events');eventDetails(e.id);
}
function selectedEvents(){
  if(exportFocus)return exportFocus;
  if(inChanges())return scanSelection();
  if(viewingScenes())return reel?.events||[];
  if(page==='audit')return auditFiltered().map(auditLink).filter(Boolean);
  if(page!=='events')return S.events;
  return tab==='cases'?visibleGroups().flatMap(g=>g.events):filtered().map(x=>x.row);
}
function exportOptions(group=null,scan=null){
  exportBatch=scan;
  exportFocus=group?group.events:null;
  const n=selectedEvents().length;
  modal('导出报告',`<p>将导出${scan?'该文件批次关联的':group?'本组关联的':inChanges()?'筛选批次去重后的':viewingScenes()?'回放关联的':page==='audit'?'筛选日志直接触发的':page==='events'?'当前筛选的':'全部'} ${n} 条告警。${demo?'报告将标注模拟数据。':''}${viewingScenes()&&!group?'HTML 和 JSON 附本次加载的现场，默认只含时间、告警编号与数量。CSV 仅含告警。':''}</p>
    <label class="check"><input type="checkbox" id="redact" checked>隐藏主机名、关联对象、原始证据与研判备注</label>
    ${choice('save','HTML 安全报告','可离线打开，支持浏览器打印为 PDF','file','data-format="html"')}
    ${choice('save','CSV 告警清单','适合使用电子表格筛选','list','data-format="csv"')}
    ${choice('save','JSON 结构化数据','含规则编号、事件状态与处理时间线','download','data-format="json"')}`);
}
function csvCell(v){
  let s=String(v??'');
  if(/^[\s\u0000-\u001f\ufeff]*[=+\-@＝＋－＠]/u.test(s)||/^[\t\r\n]/.test(s))s="'"+s;
  return '"'+s.replace(/"/g,'""')+'"';
}
function report(data){
  const pending=data.events.filter(e=>e.status==='open').length;
  const head=['时间','等级','告警 / 规则','对象','命中','优先分','状态'];
  const rows=data.events.map(e=>`<tr><td>${fmt(e.at,true)}</td><td>${levels[e.level]}</td><td>${esc(e.title)}<small>${e.rule}</small></td><td>${esc(e.object||'已隐藏')}</td><td>${e.hits}</td><td>${e.priority}</td><td>${states[e.status]}</td></tr>`).join('');
  const details=data.redacted?'':data.events.map(e=>`<section><h3>#${e.id}　${esc(e.title)} · ${esc(e.object)}</h3><p>${Object.entries(e.evidence).map(([k,v])=>esc(k)+'　'+esc(v)).join('<br>')}</p>${e.history.map(h=>`<p>${fmt(h.at,true)}　${states[h.status]}　${esc(h.note)}</p>`).join('')}</section>`).join('');
  return `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>HostLens 安全报告</title>
    <style>body{font:14px/1.65 "Segoe UI","Microsoft YaHei",sans-serif;max-width:980px;margin:40px auto;padding:0 18px;color:#193453}h1{border-top:5px solid #295def;padding-top:18px}p,small{color:#506581;display:block}b{color:#275ede}table{width:100%;text-align:left;border-collapse:collapse;font-size:13px}td,th{padding:10px 7px;border-bottom:1px solid #e1e6ee}th{background:#eff4ff}section,tr{break-inside:avoid}section{border-bottom:1px solid #e1e6ee}*{overflow-wrap:anywhere}@media print{body{margin:0;font-size:10pt}}</style>
    <h1>HostLens　主机安全报告</h1><p>${esc(data.source)}　·　快照 ${fmt(S.at,true)}　·　${esc(data.host||'主机已隐藏')}　·　${data.redacted?'精简版':'含本地证据，请妥善保管'}</p>
    <b>告警 ${data.events.length} 条　·　待处理 ${pending} 条　·　${Object.keys(levels).map(k=>levels[k]+' '+data.events.filter(e=>e.level===k).length).join('　')}</b>
    <p>${esc(data.scope)}。优先分按导出范围内同组待处理记录计算，仅供排序。规则命中需要人工复核。快照采集可能错过短时活动或不可见进程。${data.incomplete?'本次存在采集限制或连接问题。':''}</p>
    ${table(head,rows)}${sceneReport(data)}${details}<p>HostLens 2.3.1 · ${demo?'本报告使用合成数据，不能代表实际电脑状态。':'仅供本机安全复核。'}</p></html>`;
}
function download(format){
  const redact=$('redact').checked;
  const selected=selectedEvents();
  const scores=new Map(investigations(selected).flatMap(g=>g.events.map(e=>[e.id,g.rank.score])));
  const events=selected.map(e=>{
    const priority=scores.get(e.id);
    if(!redact)return {...e,priority};
    const {id,at,first,hits,level,title,rule,status,rev,history}=e;
    return {id,at,first,hits,level,title,rule,status,rev,priority,history:history.map(({at,status})=>({at,status}))};
  });
  const data={source:demo?'模拟数据 · 北京时间':'本机监控 · 本地时间',at:S.at,redacted:redact,
    host:redact?null:S.host,scope:exportBatch?`文件批次 #${exportBatch.id} · ${fmt(exportBatch.at,true)} · ${scanQuality(exportBatch)} · 已保留 ${exportBatch.events.length} / ${exportBatch.expected} 条${scanNotice(exportBatch)?'。'+scanNotice(exportBatch):''}`:exportFocus?'单一调查对象的关联告警':inChanges()?'当前筛选的文件批次，重复命中按告警编号去重':viewingScenes()?'本次现场回放关联的告警':page==='audit'?'筛选日志直接触发的告警':page==='events'?'告警中心当前筛选结果':'数据库中保留的全部告警',
    incomplete:Boolean(offline||S.failure||S.issues.length||S.partial),events};
  if(exportBatch){
    const {id,at,complete,previousComplete,expected}=exportBatch;
    data.batch={id,at,complete,previousComplete,expected};
    data.incomplete=data.incomplete||!complete||!previousComplete||expected!==events.length;
    if(!redact)data.batch.scope=exportBatch.scope;
  }
  if(viewingScenes()&&!exportFocus&&reel&&format!=='csv')data.frames=sceneData(redact);
  let content,mime;
  if(format==='csv'){
    const cols=['来源','编号','触发时间','规则','等级','告警','对象','命中次数','优先分','状态','最近备注'];
    const rows=events.map(e=>[data.source,e.id,fmt(e.at,true),e.rule,levels[e.level],e.title,e.object||'',e.hits,e.priority,states[e.status],e.history[0]?.note||'']);
    content='\ufeff'+[cols,...rows].map(r=>r.map(csvCell).join(',')).join('\r\n');mime='text/csv';
  }else if(format==='json'){content=JSON.stringify(data,null,2);mime='application/json'}
  else{content=report(data);mime='text/html'}
  saveText(content,mime,'HostLens-'+(demo?'Demo-':'')+dateKey(S.at)+'.'+format);
  exportFocus=null;exportBatch=null;closeModal();
}
function saveText(content,mime,name){
  const url=URL.createObjectURL(new Blob([content],{type:mime+';charset=utf-8'}));
  const link=document.createElement('a');link.href=url;
  link.download=name;
  document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
  toast('已生成 '+name.split('.').pop().toUpperCase()+' 文件');
}
async function api(path,data){
  const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),25000);
  try{
    const headers={'X-HostLens':token,'Content-Type':'application/json'};
    if(path==='state'&&S?.historyTag)headers['X-HostLens-History']=S.historyTag;
    const res=await fetch('/api/'+path,{method:data?'POST':'GET',cache:'no-store',signal:controller.signal,
      headers,body:data?JSON.stringify(data):undefined});
    const result=await res.json();
    if(!res.ok)throw new Error(result.error||'请求失败');
    return result;
  }catch(err){
    if(err.name==='AbortError'||err.name==='TypeError')throw new Error('暂时无法连接本机服务，请查看启动终端。');
    throw err;
  }finally{clearTimeout(timeout)}
}
function withHistory(result,previous){
  if(!result.sameHistory)return result;
  if(!previous||!previous.historyTag||result.historyTag!==previous.historyTag)
    throw new Error('历史版本不一致，请重新加载页面');
  return {...result,events:previous.events,pinLog:previous.pinLog,auditRows:previous.auditRows,fileBatches:previous.fileBatches||[]};
}
async function refresh(force=false){
  const seq=++requestNo;
  try{
    const response=await api('state');
    if(seq!==requestNo)return;
    const result=withHistory(response,S);
    const newId=result.events.reduce((max,e)=>Math.max(e.id,max),0);
    if(S&&newId>seen&&!force){
      toast('新增告警 · '+result.events.find(e=>e.id===newId).title);
      notify(result.events.filter(e=>e.id>seen).length);
    }
    seen=newId;offline='';S=result;render(true);
  }catch(err){
    if(seq!==requestNo)return;
    offline=err.message;
    if(S)render(true);
    else $('content').innerHTML=empty('未连接本机采集器',offline);
    if(force)throw err;
  }
}
async function review(b){
  const data={status:b.status,id:+b.id,rev:+b.rev,note:$('note').value.trim()};
  if(demo){
    const e=S.events.find(x=>x.id===data.id);
    S.at+=5;e.status=data.status;e.rev++;e.history.unshift({status:e.status,note:data.note,at:S.at});
    render(true);
  }else{
    await api('review',data);await refresh(true);
  }
  closeModal();toast('告警已更新为「'+states[data.status]+'」');
}
async function action(b){
  switch(b.act){
    case 'go':
      if(b.to==='health')await openHealth();
      else {
        navigate(b.to);
        if(b.to==='defense'&&!demo&&guardData().available&&!guardData().busy)await guardRequest('refresh');
      }
      break;
    case 'guardGuide':guardGuide();break;
    case 'guardPlan':await guardPlan(b);break;
    case 'guardApply':await guardApply(b);break;
    case 'guardCenter':closeModal();await guardRequest('security');break;
    case 'guardRefresh':await guardRequest('refresh');break;
    case 'guardReset':if(demo){S.defense=demoDefense();render()}break;
    case 'guardScroll':$('guardRules').scrollIntoView();break;
    case 'guardTCP':navigate('assets','conns','','','','preview');break;
    case 'peerPreview':await previewPeer(b.target);break;
    case 'peerExample':
      if(demo)showPeerPreview({name:'示例应用 · Demo.exe',pid:4200},{ip:'203.0.113.18',at:S.at});
      break;
    case 'healthRange':await openHealth(+b.hours);break;
    case 'healthReload':await openHealth(healthData.hours);break;
    case 'healthPick':case 'healthRun':pickHealth(+b.i,b.act==='healthRun');break;
    case 'healthIssue':nextConcern();break;
    case 'healthExport':healthExport();break;
    case 'auditDetail':auditDetails(+b.i);break;
    case 'auditTrial':await showAuditTrial();break;
    case 'openWatch':case 'copyWatch':await useWatchFolder(b.act==='openWatch');break;
    case 'socketOwner':{
      const link=inspectedOwner;
      const matches=link?S.conns.filter(c=>socketKey(c)===link.socket):[];
      const current=matches.length===1?socketOwner(matches[0]):null;
      if(offline||S.failure||S.readErrors?.some(k=>k==='tcp'||k==='process')||
         !current||current.born<=0||ownerKey(current)!==link.owner)
        throw new Error('采集快照已更新，无法核实原连接和所属进程。请关闭弹窗并重新选择连接。');
      assetDetails(S.procs.indexOf(current),'procs');break;
    }
    case 'treeGo':case 'treeFind':goTree(b);break;
    case 'treeFold':case 'treeSelect':treeAction(b);break;
    case 'cases':navigate('events','cases');break;
    case 'changes':navigate('files','changes');break;
    case 'scanDetail':scanDetail(+b.id);break;
    case 'scanExport':case 'scanReview':openScanAction(+b.id,b.act==='scanReview');break;
    case 'demoBatch':demoBatch();break;
    case 'fileLab':await openFileLab();break;
    case 'drillStep':if(drill?.steps[+b.i]){drillStep=+b.i;drillPage()}break;
    case 'drillEvidence':drillEvidence(+b.i);break;
    case 'fileLabExport':fileLabExport();break;
    case 'simulateReuse':simulateReuse();break;
    case 'scenes':await openScenes(+b.id||0,!!b.focus);break;
    case 'sceneMove':stepScene(+b.i);break;
    case 'scenePlay':{
      const start=sceneTimer===null;
      stepScene(start&&reel.pos===reel.frames.length-1?0:reel.pos,start);break;
    }
    case 'lab':await openLab(b.code);break;
    case 'labSet':labSelect(+b.n);break;
    case 'labStep':{
      const steps=labCache[labCode].thresholds;
      labSelect(steps[steps.indexOf(labN)+Number(b.d)]);break;
    }
    case 'labFilter':labFilter=labFilter===b.key?'':b.key;paintLab();break;
    case 'labSample':labSample(b.key);break;
    case 'labInfo':labInfo();break;
    case 'labExport':labExport();break;
    case 'case':caseDetails(+b.id);break;
    case 'caseExport':{
      const g=byEvent(+b.id);
      if(!g)throw new Error('当前调查记录已更新，请重试');
      exportOptions(g);break;
    }
    case 'batch':batchForm(+b.id);break;
    case 'batchSave':await saveBatch(b.status);break;
    case 'pinView':pinDetails(+b.i);break;
    case 'pinAsk':askPin(b);break;
    case 'pinSave':await savePin();break;
    case 'pinHistory':pinHistory();break;
    case 'toggleDrift':demoDrift(+b.i);break;
    case 'pending':navigate('events','procs','open',b.level||'');break;
    case 'date':navigate('events','procs','','',b.date);break;
    case 'metric':navigate(b.key==='files'?'files':'assets',b.key);break;
    case 'tab':navigate('assets',b.tab);break;
    case 'reset':navigate(page,tab);break;
    case 'next':pageNo++;renderTable();break;
    case 'prev':pageNo=Math.max(1,pageNo-1);renderTable();break;
    case 'event':eventDetails(+b.id);break;
    case 'asset':assetDetails(+b.i);break;
    case 'related':navigate('events');query=b.code;listPage();break;
    case 'review':await review(b);break;
    case 'rule':{
      const r=ruleFor(b.code);
      modal('规则详情 · '+r.code,`<div class="line">${badge(r.level)}<span class="dim">${esc(r.state)}</span></div><h2>${esc(r.title)}</h2><p>${esc(r.desc)}</p>${recommendation(r)}
        <div class="actions">${button('related','查看关联告警','search','btn primary',`data-code="${r.code}"`)}${r.threshold?button('lab','试算阈值','demo','btn',`data-code="${r.code}"`):''}${button('fileInfo','配置说明')}</div>`);break;
    }
    case 'help':help();break;
    case 'notificationHelp':notificationHelp();break;
    case 'notifications':{
      if(desktopAlerts)desktopAlerts=false;
      else{
        const permission=await Notification.requestPermission();
        if(permission!=='granted')throw new Error('未获得通知权限，仍可在页面内查看告警。');
        desktopAlerts=true;
      }
      closeModal();headers();toast(desktopAlerts?'本次桌面提醒已启用':'已关闭桌面提醒');break;
    }
    case 'host':hostDetails();break;
    case 'close':closeModal();break;
    case 'fileInfo':fileInfo();break;
    case 'export':exportOptions();break;
    case 'save':download(b.format);break;
    case 'simulate':simulate();break;
    case 'replay':replay(b.code);break;
    case 'fileDemo':replay('FIM-01');break;
    case 'resetDemo':if(demo){S=JSON.parse(JSON.stringify(seed));days=7;treeFocus='';treeFilterKey='';collapsed.clear();navigate('home');toast('演示已重置')}break;
    case 'collect':{
      const r=await api('collect',{});await refresh(true);
      toast('采集完成 · 本轮命中 '+r.hits+' 条');break;
    }
    case 'exercise':modal('验证文件告警',`<p>程序将在下方目录新建一个 hostlens-test-*.txt 文本文件并立即采集。移出目录也会记录为删除。</p>${watchTools()}<div class="actions">${button('verify','创建并验证','add','btn primary')}${button('close','取消')}</div>`);break;
    case 'verify':{
      const {name}=await api('exercise',{});await refresh(true);
      const event=S.events.find(e=>e.rule==='FIM-01'&&e.object===name);
      if(event){navigate('events');eventDetails(event.id)}
      else throw new Error('文件已创建，暂未找到告警。请检查目录限制及采集提示。');
      break;
    }
  }
}
document.addEventListener('click',async ev=>{
  const target=ev.target.closest('[data-act]');
  if(!target||target.disabled||busy)return;
  busy=true;
  try{await action(target.dataset)}
  catch(err){
    if($('modal').open&&$('dlgErr'))$('dlgErr').innerHTML=`<div class="notice">${esc(err.message)}</div>`;
    else toast(err.message);
  }finally{busy=false}
});
$('modal').addEventListener('click',e=>{if(e.target===$('modal'))closeModal()});
$('modal').addEventListener('close',()=>{if(!$('modal').open)inspectedOwner=null});
document.addEventListener('keydown',e=>{
  if(page!=='health'||e.altKey||e.ctrlKey||e.metaKey||e.shiftKey)return;
  const target=e.target.closest('[data-act="healthPick"]');
  if(!target)return;
  const i=Number(target.dataset.i),last=healthData.slots.length-1;
  const step={ArrowLeft:Math.max(0,i-1),ArrowRight:Math.min(last,i+1),Home:0,End:last}[e.key];
  if(!Number.isInteger(step))return;
  e.preventDefault();pickHealth(step);
});
document.addEventListener('change',e=>{
  const {id,value}=e.target;
  if(id==='scenePick'){
    if(!busy){
      busy=true;
      openScenes(Number(value)).catch(err=>{toast(err.message);scenePage()}).finally(()=>{busy=false});
    }
    return;
  }
  if(id==='days'){days=Number(value);chart();return}
  if(id==='status')statusFilter=value;else if(id==='level')levelFilter=value;else if(id==='kind')kind=value;else return;
  pageNo=1;renderTable();
});
document.addEventListener('input',e=>{
  if(e.target.id==='labRange'){labSelect(labCache[labCode].thresholds[Number(e.target.value)]);return}
  if(e.target.id==='query'){query=e.target.value;pageNo=1;renderTable()}});
if(demo)render();
else{
  const tick=async()=>{
    if((!document.hidden||desktopAlerts)&&!waiting&&!busy&&!$('modal').open){
      waiting=true;try{await refresh()}finally{waiting=false}
    }
    setTimeout(tick,Math.max(2000,Math.min(5000,(S?.interval||4)*1000)));
  };
  tick();
}
