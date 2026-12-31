/* Saved observations never borrow process or TCP data from a live snapshot. */
let reel=null, sceneTimer=null;
const hasScenes=g=>g.type==='process'&&g.events.some(e=>e.sceneCount>0);
const sceneGroups=()=>investigations().filter(hasScenes);
const viewingScenes=()=>page==='events'&&tab==='scenes';
const sceneButton=(id,label='现场回放',cls='btn',focus=false)=>button('scenes',label,'play',cls,`data-id="${id}"${focus?' data-focus="1"':''}`);
function stopScene(){
  clearTimeout(sceneTimer);sceneTimer=null;
}
async function openScenes(id=0,focus=false){
  stopScene();
  const groups=sceneGroups();
  const g=id?groups.find(group=>group.events.some(e=>e.id===id)):groups[0];
  if(!g){
    if(id)throw new Error('这组告警的现场可能已过期，请刷新后重试。');
    reel=null;navigate('events','scenes');return;
  }
  const all=g.events.filter(e=>e.sceneCount).map(e=>e.id);
  const ids=all.slice(0,200);
  if(focus&&all.includes(id)&&!ids.includes(id))ids[ids.length-1]=id;
  let result;
  if(demo){
    const frames=S.frames.filter(f=>f.eventIds.some(i=>ids.includes(i)));
    result={total:frames.length,frames};
  }else result=await api('scenes',{ids});
  if(!result.frames.length)throw new Error('现场已清理，请重新打开告警中心。');
  if(!result.frames.every(f=>f.process.pid===g.identity[0]&&f.process.born===g.identity[1]&&
     f.eventIds.length&&f.eventIds.every(key=>ids.includes(key))))throw new Error('进程证据不匹配，已停止回放。');
  const pos=focus?result.frames.map(f=>f.eventIds.includes(id)).lastIndexOf(true):0;
  const shown=new Set(result.frames.flatMap(f=>f.eventIds));
  reel={...result,selected:g.id,g,ids,limited:all.length>ids.length||result.total>result.frames.length,
        events:g.events.filter(e=>shown.has(e.id)),pos:Math.max(0,pos)};
  navigate('events','scenes');
}
function stepScene(pos,play=false){
  stopScene();
  if(!viewingScenes()||!reel)return;
  reel.pos=Math.max(0,Math.min(reel.frames.length-1,pos));
  if(play&&reel.pos<reel.frames.length-1)sceneTimer=setTimeout(()=>{
    if($('modal').open||document.hidden){stopScene();return}
    stepScene(reel.pos+1,true);
  },2200);
  renderScene();
}
function scenePage(){
  const groups=sceneGroups();
  if(!reel){
    $('content').innerHTML=`<section class="card">${eventTabs()}${empty('暂无进程现场',S.captureScenes?
      '在进程、监听或关联连接告警命中且实例可核实时保存。既往告警不回填现场。':'尚未开启现场保存。可在本地设置里勾选，重启后生效。')}
      <div class="reelEmpty">${button('fileInfo','采集设置','info')}${button('scenes','重新读取','refresh')}</div></section>`;
    return;
  }
  const pick=groups.map(g=>`<option value="${g.id}" ${g.id===reel.selected?'selected':''}>${esc(g.name)} · ${g.identity[0]} · ${fmt(g.identity[1],true)}</option>`).join('');
  $('content').innerHTML=`<section class="card">${eventTabs()}
    <div class="reelToolbar"><label>进程实例 <select id="scenePick" aria-label="切换进程现场">${pick}</select></label>
      <div class="actions">${button('scenes','重新读取','refresh','link',`data-id="${reel.selected}"`)}
      ${button('case','关联调查','trace','btn',`data-id="${reel.selected}"`)}</div></div>
    <div id="sceneDisplay"></div></section>`;
  renderScene();
}
function renderScene(){
  if(!reel||!viewingScenes())return;
  const {frames,pos,events,g,limited}=reel, f=frames[pos], prev=frames[pos-1];
  const signals=f.eventIds.map(id=>events.find(e=>e.id===id)).filter(Boolean);
  const active=processForGroup(g), play=sceneTimer!==null;
  const controls=`<div class="sceneControls">
    ${button('sceneMove','','left','darkKey',`data-i="${pos-1}" aria-label="上一帧" ${pos?'':'disabled'}`)}
    ${button('scenePlay',play?'暂停':pos===frames.length-1?'重播':'播放',play?'pause':'play','startReel',frames.length===1?'disabled':'')}
    ${button('sceneMove','','right','darkKey',`data-i="${pos+1}" aria-label="下一帧" ${pos===frames.length-1?'disabled':''}`)}</div>`;
  const head=`<section class="reelHead"><div class="reelTitle"><div><span class="sceneMicro">${demo?'合成现场':'历史现场'}　/　${fmt(f.at,true)}　/　第 ${pos+1} 帧，共 ${frames.length} 帧</span>
    <h2>${esc(g.name)}<small>PID ${g.identity[0]}</small></h2><span class="reelPath">${esc(g.program)}</span></div>${controls}</div>
    <div class="sceneRail">${frames.map((s,i)=>{
      const item=events.find(e=>s.eventIds.includes(e.id));
      return button('sceneMove',`<i></i><span>+${s.at-frames[0].at} 秒</span><b>${esc(item?.rule||'告警')}${s.eventIds.length>1?' 等 '+s.eventIds.length+' 条':''}</b>`,'',
        'railStep'+(i===pos?' active':''),`data-i="${i}" aria-current="${i===pos?'step':'false'}"`);
    }).join('')}</div></section>`;
  const chips=signals.map(e=>button('event',badge(e.level)+esc(e.title)+ico('right'),'','frameAlert',`data-id="${e.id}"`)).join('');
  const change=(a,b)=>!prev?'首帧':a===b?'持平':(a>b?'+':'')+String(a-b);
  const metric=(title,n,delta)=>`<div><span>${title}</span><strong>${n}</strong><small>${delta}</small></div>`;
  const rss=f.process.rss,before=prev?.process.rss;
  const memory=!prev?'首帧':rss==null||before==null?'未知':rss===before?'持平':(rss>before?'+':'−')+size(Math.abs(rss-before));
  const node=(p,label,primary=false)=>`<div class="savedProc${primary?' focus':''}"><i>${ico('cpu')}</i>
    <div><b>${esc(p.name)}</b><small>PID ${p.pid} · ${fmt(p.born,true)} 启动</small></div><span>${label}</span></div>`;
  const tree=f.ancestors.map((p,i)=>node(p,i===f.ancestors.length-1?'父进程':'上级')).join('')+
    node(f.process,'告警进程',true)+f.children.map(p=>node(p,'直接子进程')).join('');
  const tcpKey=c=>JSON.stringify([c.state,c.local,c.remote]);
  const known=new Set((prev?.connections||[]).map(tcpKey));
  const conns=f.connections.map(c=>`<div class="savedTcp"><span class="state ${c.state==='LISTEN'?'open':'closed'}">
    <i class="dot"></i>${c.state==='LISTEN'?'监听中':'已建立'}</span>
    <span class="mono">${esc(c.local)}${c.state==='LISTEN'?'':' ↔ '+esc(c.remote)}</span>
    ${prev&&!known.has(tcpKey(c))&&prev.tcpCount===prev.connections.length?'<small>上帧未见</small>':''}</div>`).join('');
  const other=!active&&S.procs.find(p=>p.pid===f.process.pid);
  const changeDemo=demo&&f.process.pid===S.replacement?.pid&&(active||S.reused)?
    button('simulateReuse',S.reused?'还原演示进程':'模拟退出与 PID 复用','refresh','btn'):'';
  const live=active?button('treeGo','查看当前进程','tree','link',`data-id="${g.id}"`):'<span>当前快照未匹配到此实例</span>';
  $('sceneDisplay').innerHTML=head+`<div class="frameAlerts">${chips}</div>
    <div class="frameBody"><div class="frameTree"><h3>当时的进程关系</h3>
    <div class="savedNodes">${tree}</div>
    <span class="micro">${f.ancestors.length?'':'没有可核实的父进程。'}${f.childCount>f.children.length?'仅列出前 '+f.children.length+' 个直接子进程。':'同一缩进的子进程并列显示。'}</span></div>
    <div class="frameRight"><h3>${prev?'与上一帧比较':'首帧观测值'}</h3>
      <div class="frameStats">${metric('驻留内存',size(rss),memory)}${metric('直接子进程',f.childCount,change(f.childCount,prev?.childCount))}
      ${metric('TCP 连接',f.tcpCount,change(f.tcpCount,prev?.tcpCount))}</div>
      <h3>当时的 TCP 连接</h3>${conns||'<p class="micro">此帧未观察到可见的监听或已建立连接。</p>'}
      ${f.tcpCount>f.connections.length?`<p class="micro">仅列出 ${f.connections.length} 条，优先保留触发告警的端点。</p>`:''}</div></div>
    <div class="currentCheck"><div><b>当前快照对照</b>　${other&&other.born&&other.born!==f.process.born?
      `<span>PID ${f.process.pid} 现为 ${esc(other.name)}，启动时间不同，未关联历史告警。</span>`:live}</div>${changeDemo}</div>
    <div class="reelFoot"><span>${limited?'显示所选告警中最近的部分现场。':''}只在告警命中时记录，帧间活动未知。时间间隔按实际记录标注，播放速度固定。</span></div>`;
  const rail=$('sceneDisplay').querySelector('.sceneRail');
  if(rail){
    const now=rail.querySelector('.active');
    rail.scrollLeft=Math.max(0,now.offsetLeft-(rail.clientWidth-now.offsetWidth)/2);
  }
}
function simulateReuse(){
  if(!demo||!viewingScenes()||!reel||reel.g.identity[0]!==S.replacement.pid)return;
  stopScene();
  S.at+=10;
  if(S.reused){
    S.procs=seed.procs.map(p=>({...p}));
    S.conns=seed.conns.map(c=>({...c}));
  }else{
    const old=processForGroup(reel.g);
    if(!old)return;
    const removed=new Set([old.pid,...S.procs.filter(p=>p.ppid===old.pid).map(p=>p.pid)]);
    S.procs=S.procs.filter(p=>!removed.has(p.pid));
    S.procs.push({...S.replacement,born:S.at});
    S.procs.sort((a,b)=>b.rss-a.rss);
    S.conns=S.conns.filter(c=>!removed.has(c.pid));
  }
  S.reused=!S.reused;
  S.samples.push({at:S.at,counts:[S.procs.length,S.conns.length,S.files.length,S.startups.length]});
  S.samples=S.samples.slice(-30);
  render(true);
  toast(S.reused?'演示快照已切换，原有告警现场不变。':'演示进程快照已还原。');
}
function sceneData(redact){
  return reel.frames.map(f=>redact?{at:f.at,eventIds:f.eventIds,childCount:f.childCount,tcpCount:f.tcpCount,
    ancestorCount:f.ancestors.length}:f);
}
function sceneReport(data){
  if(!data.frames)return '';
  const rows=data.frames.map(f=>{
    const label=f.eventIds.map(id=>'#'+id).join('、');
    const line=`<tr><td>${fmt(f.at,true)}</td><td>${label}</td><td>${f.childCount}</td><td>${f.tcpCount}</td></tr>`;
    if(data.redacted)return line;
    const processName=p=>esc(p.name)+' (PID '+p.pid+')';
    const chain=[...f.ancestors,f.process].map(processName).join(' → ');
    const children=f.children.map(processName).join('、')||'未观察到';
    const tcp=f.connections.map(c=>esc(c.state)+'  '+esc(c.local)+(c.state==='LISTEN'?'':' ↔ '+esc(c.remote))).join('<br>')||'未观察到';
    return line+`<tr><td colspan="4">进程链　${chain}　·　驻留内存 ${size(f.process.rss)}<br>直接子进程　${children}<br>TCP　${tcp}</td></tr>`;
  }).join('');
  return `<h2>进程现场回放</h2><p>仅含本次加载的告警现场，帧间情况未知。每帧最多列出 3 级上级进程、6 个子进程和 12 条 TCP 记录。</p>
     ${table(['采集时间','告警编号','直接子进程','TCP 记录'],rows)}`;
}
