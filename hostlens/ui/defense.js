'use strict';
// Offline actions live only in this page. The live page never falls back to sample data.
const defenseNames={quick:'快速扫描',full:'全盘扫描',network:'启用网络阻止',realtime:'开启实时防护',
  inbound:'阻止入站 TCP',outbound:'阻止出站 TCP',undo:'撤销阻断',refresh:'读取系统状态'};
const defenseResults={
  pending:'等待本机确认或系统返回',scanned:'扫描命令已返回，请核对保护历史记录',enabled:'已回读开启状态',
  installed:'已在活动策略中查到规则',removed:'已移除本地规则',absent:'未找到该本地规则，已清理记录',
  changed:'规则不匹配，已停止操作',unverified:'规则状态待核实，请刷新或在系统中检查',
  inactive:'Defender 未处于主防病毒模式',unknown:'结果未知，请在系统中核实',
  cancelled:'已取消',prerequisite:'未满足网络保护的前提条件',stale:'连接或规则已变化，请重新选择',
  policy:'防火墙未启用或策略限制本地规则',failed:'系统未执行成功，请检查权限与管理策略',
  verify:'设置尚未生效，请在系统中检查',unavailable:'无法启动 Windows 授权操作',module:'系统组件或权限不可用',
  simulated:'演练完成 · 未操作系统'
};
function demoDefense(){
  return {available:true,busy:'',checked:S.at,error:'',status:{engine:true,realtime:true,firewall:true,
    mode:'Normal',prereq:true,network:2,signature:'演示数据',threats:[]},rules:[],log:[]};
}
function guardData(){
  if(demo&&!S.defense)S.defense=demoDefense();
  return S.defense||{available:false,status:{},rules:[],log:[]};
}
function guardButton(type,target='',primary=false,disabled=false,label=''){
  return button('guardPlan',esc(label||defenseNames[type]),type==='quick'?'scan':type==='undo'?'refresh':'',
    primary?'btn primary':'btn',`data-type="${type}" data-target="${esc(target)}" ${disabled?'disabled':''}`);
}
function guardTop(){
  const g=guardData();
  if(demo)return button('guardReset','重置演练','refresh');
  if(!g.available)return '';
  return button('guardCenter','Windows 安全中心','shield','btn',g.busy?'disabled':'')+
    button('guardRefresh','刷新状态','refresh','btn primary',g.busy?'disabled':'');
}
function canInspectPeer(c){
  return !demo&&S.defense?.available&&!offline&&!S.failure&&S.defense.peersFresh!==false&&
    !S.readErrors?.some(k=>k==='tcp'||k==='process')&&!!c.guardId;
}
async function previewPeer(target){
  const row=S.conns.find(c=>c.guardId===target&&canInspectPeer(c));
  if(!row)throw new Error('连接已变化，请重新选择。');
  const peer=await api('defense',{op:'preview',target});
  if(!peer.ip||peer.ip!==row.remote_ip)throw new Error('本轮无法核对对端，请重新选择。');
  showPeerPreview(row,peer);
}
function showPeerPreview(row,peer){
  modal(demo?'合成连接 · 只读预览':'TCP 阻断 · 只读预览',`<h2>${esc(row.name)}</h2>
    <p>以下内容仅说明规则范围。未写入防火墙，也没有发起系统授权。</p>
    ${detailBox({'采集时间':fmt(peer.at,true),'所属 PID':row.pid,'远端 IP':peer.ip,'适用范围':'本机所有应用、全部 TCP 端口及网络配置'})}
    <h3>出站方向</h3><p>限制本机向该地址发起 TCP 连接。</p>
    <h3>入站方向</h3><p>限制从该地址到本机的入站 TCP 连接。</p>
    <p>两种方向分别设置。实际规则会持续保留，共享 IP 可能影响其他应用。本页不会执行阻断。</p>
    <div class="actions">${button('close','关闭预览','','btn primary')}</div>`);
}
function guardPeer(c){
  if(demo||!S.defense?.available)return '';
  if(!canInspectPeer(c)){
    const reason={
      loopback:'本机回环连接。两端都在这台电脑上，无需公网 IP 阻断。',
      listen:'这是监听端口，尚无可核对的远端连接。',
      local:'对端与已观察到的本机地址相同，已排除。',
      nonpublic:'对端为内网、特殊用途或无法核实的地址，已排除。',
      partial:'本轮进程或 TCP 采集不完整，请等待下一轮。',
      owner:'无法核实唯一的进程和启动时间，已排除。'
    }[c.guardReason]||'连接暂不可核实，请重新采集并选择。';
    return `<div class="guardReason"><p>${esc(reason)}</p>${button('guardTCP','查看可预览的公网连接','right','link')}</div>`;
  }
  return `<h3>本机防火墙</h3><p>只在确认风险后操作。对端可能由多项服务共享，规则会影响本机所有应用。</p>
    <div class="actions">${guardButton('outbound',c.guardId)}${guardButton('inbound',c.guardId)}</div>`;
}
function guardTag(text,tone=''){
  return `<span class="guardTag ${tone}"><i class="dot"></i>${esc(text)}</span>`;
}
function guardThreat(t){
  const states={1:'已检测',2:'已清理',3:'已隔离',4:'已移除',5:'已允许',6:'已阻止'};
  if(t.status===1)return guardTag('已检测 · 请复核','warn');
  if(t.ok===false||t.status>=102)return guardTag('处置未成功','warn');
  if([2,3,4,6].includes(t.status)&&t.ok!==true)return guardTag('处置待核实');
  return guardTag(states[t.status]||'状态未知',[2,3,4,6].includes(t.status)?'ok':t.status===1?'warn':'');
}
function guardSection(title,subtitle,body,link=''){
  return `<section class="card guardSection"><div class="guardHead"><div><h2>${title}</h2><p>${subtitle}</p></div>${link}</div><div class="guardRecords">${body}</div></section>`;
}
function guardRow(name,meta,widget){
  return `<div class="guardRow"><div><b>${esc(name)}</b><p>${esc(meta)}</p></div>${widget}</div>`;
}
function guardCard(icon,name,tag,desc,actions){
  return `<article class="card guardCard"><div class="guardHead">${lineIcon(icon)}${tag}</div>
    <h2>${name}</h2><p>${desc}</p><div class="actions">${actions}</div></article>`;
}
function guardToggle(v,on='已开启',off='未开启'){
  return v===true?guardTag(on,'ok'):v===false?guardTag(off,'warn'):guardTag('未核实');
}
function defensePage(){
  const g=guardData(),s=g.status,blocked=!!g.busy,ready=s.engine===true;
  if(!g.available){
    $('content').innerHTML=`<section class="card">${empty('需要 Windows 本机环境','使用 64 位 Python 启动 Windows 版，或打开 HostLens-Demo.html 体验合成演练。')}</section>`;
    return;
  }
  const last=g.log[0],outcome=last&&!demo&&!blocked?
    `<div class="guardOutcome" role="status"><b>${esc(defenseNames[last.action])}</b><span>${esc(defenseResults[last.result]||defenseResults.unknown)}</span><small>${fmt(last.at,true)}</small></div>`:'';
  const banner=demo?'合成演练 · 所有变更只留在本页，不会运行命令、扫描电脑或修改系统。':
    blocked?(g.busy==='refresh'?'正在查询 Windows 防护状态…':`${defenseNames[g.busy]} · 请核对本机确认窗口，授权后等待系统返回。可继续使用其他监控页面。`):
    g.error||'防护状态按需读取。系统持续执行已启用的保护策略，HostLens 告警不会直接触发删除或封锁。';
  const netTag=s.network===2?guardTag('仅审核','warn'):s.network===1?(s.prereq===true?guardTag('阻止模式','ok'):guardTag('配置阻止 · 待核实','warn')):guardToggle(s.network===0?false:null);
  const launch=ready?'由 Defender 识别并按系统策略处理威胁。全盘扫描可能耗时数小时。':
    s.engine===false?'Defender 当前未处于主防病毒模式。请在 Windows 安全中心查看现用防护提供程序。':'请刷新以核对系统防病毒状态。';
  const preview=button(demo?'peerExample':'guardTCP','只读预览','right','link');
  const tcpLink=demo?`<div class="actions">${preview}${g.rules.length?button('guardScroll','查看演练规则','right','link'):guardButton('outbound','demo',false,false,'模拟阻断')}</div>`:preview;
  const cards=guardCard('scan','病毒扫描',guardToggle(s.engine,'引擎就绪','非主动模式'),launch,
    guardButton('quick','',true,blocked||!ready)+guardButton('full','',false,blocked||!ready))+
    guardCard('shield','Defender 实时防护',guardToggle(s.realtime),s.realtime===true?'系统实时检查文件活动。隔离、清理或等待复核由 Defender 决定。':ready?'启用后由 Defender 自动检查文件活动。':'这里只显示 Defender 状态。火绒等其他防病毒软件的状态请在 Windows 安全中心核对。',
    s.realtime===true?button('guardGuide','如何核实隔离','right','link'):guardButton('realtime','',false,blocked||!ready||s.realtime!==false))+
    guardCard('globe','Defender 网络保护',netTag,s.prereq===true?'阻止模式可拦截系统判定的恶意站点。审核模式只记录风险。':'需系统支持并已开启 Defender 实时防护、行为监视和云保护。',
    s.network===1?button('guardGuide','查看防护范围','right','link'):guardButton('network','',false,blocked||s.prereq!==true||s.network==null));
  const threats=s.threats?.map(t=>guardRow(t.name||('威胁编号 '+(t.id||'未知')),fmt(t.at,true)+' · Defender',guardThreat(t))).join('');
  const emptyThreat=Array.isArray(s.threats)?(demo?'点击「快速扫描」演练检测和隔离。':'本次查询未返回检测记录。请结合系统保护历史判断。'):
    '未读取到威胁历史。请刷新状态或在 Windows 安全中心核对。';
  const ruleRows=g.rules.map(r=>guardRow(r.ip+' · '+defenseNames[r.direction],fmt(r.at,true)+(demo?'':' · '+r.name),
    `<div class="actions">${r.verified===true?guardTag('策略已列出','ok'):guardTag(r.verified===false?'未匹配':'未核实','warn')}${guardButton('undo',r.name,false,blocked,'撤销')}</div>`)).join('');
  const actionRows=g.log.map(a=>guardRow((defenseNames[a.action]||'本机操作')+(a.target?' · '+a.target:''),fmt(a.at,true),
    `<span class="guardResult">${esc(defenseResults[a.result]||defenseResults.unknown)}</span>`)).join('');
  const blank=t=>`<div class="guardEmpty">${esc(t)}</div>`;
  $('content').innerHTML=`<div class="guardPage">
    <div class="guardNote ${g.error?'warning':''}" role="status">${ico(demo?'demo':blocked?'clock':'info')}<span>${esc(banner)}</span></div>
    ${outcome}<div class="guardCards">${cards}</div>
    <div class="guardMeta"><span>Microsoft Defender　·　病毒库 ${esc(s.signature||'未读取')}</span>
      <span>本地防火墙　${guardToggle(s.firewall,'允许本地规则','策略受限')}</span></div>
    <div class="guardPair">
      ${guardSection('威胁与隔离','最近 25 条 Defender 检测记录，可能包含历史处置。',threats||blank(emptyThreat),button('guardGuide','隔离指引','help','link'))}
      <div id="guardRules">${guardSection('TCP 阻断规则','规则按公网 IP 和方向生效，重启后保留。',ruleRows||blank('当前项目没有保存阻断规则。'),tcpLink)}</div>
    </div>
    ${guardSection('操作记录',demo?'仅显示本次演练的操作。':'本机最近 20 次请求。扫描命令返回后，请核对系统中的实际处置。',actionRows||blank('尚未发起防护操作。'))}
  </div>`;
}
function guardGuide(){
  modal('隔离与防护范围',`<h3>确认威胁处置</h3><p>进入 Windows 安全中心 → 病毒和威胁防护 → 保护历史记录。核对威胁名称和时间。如果系统显示需要操作，可展开条目，在可用操作中选「隔离」。</p>
    <p>隔离和恢复均由 Windows 管理。遇到未知文件，请勿直接允许或恢复。部分记录可能需要管理员权限查看。</p>
    <h3>网络保护</h3><p>自动阻止依赖 Defender 的信誉判断和本机策略。手动 TCP 规则只限定地址和方向，无法覆盖 UDP、所有代理流量或所有攻击。共享地址可能影响其他服务。</p>
    <div class="actions">${demo?button('close','知道了','','btn primary'):button('guardCenter','打开 Windows 安全中心','shield','btn primary')}</div>`);
}
async function guardRequest(op){
  if(demo||!guardData().available)throw new Error('只能在 Windows 本机版中发起操作');
  await api('defense',{op});await refresh(true);
}
async function guardPlan(b){
  let plan;
  if(demo){
    plan={ticket:'demo',summary:'用合成数据演示「'+defenseNames[b.type]+'」。仅修改本页样例。'};
  }else{
    plan=await api('defense',{op:'plan',action:b.type,target:b.target||''});
  }
  modal(demo?'确认演练':'确认本机操作',`<h2>${esc(defenseNames[b.type])}</h2><p>${esc(plan.summary)}</p>
    ${demo?'':'<p>本次确认 60 秒内有效，只可使用一次。随后请在本机弹窗核对操作和授权。</p>'}
    <div class="actions">${button('close','取消')}${button('guardApply',demo?'开始演练':'继续核对','shield','btn primary',`data-ticket="${esc(plan.ticket)}" data-type="${esc(b.type)}"`)}</div>`);
}
async function guardApply(b){
  if(demo){
    const g=guardData(),s=g.status;
    S.at+=3;g.checked=S.at;
    if(b.type==='quick'||b.type==='full')s.threats=[{name:'演练样本 · Demo.TestFile',status:3,ok:true,at:S.at}];
    if(b.type==='network')s.network=1;
    if(b.type==='outbound')g.rules=[{ip:'203.0.113.18',name:'demo',at:S.at,direction:'outbound',verified:true}];
    if(b.type==='undo')g.rules=[];
    g.log.unshift({at:S.at,action:b.type,result:'simulated'});g.log=g.log.slice(0,20);
  }else{
    await api('defense',{op:'apply',ticket:b.ticket});
  }
  navigate('defense');
  if(!demo)await refresh(true);
  toast(demo?'演练已完成，未更改系统':'请求已提交，请核对本机窗口与操作记录');
}
