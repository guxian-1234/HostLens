/* Explainable triage order. We score pending observations, not the machine. */
const windowsLabels={4625:'登录失败',4720:'创建账户',4732:'管理员组新增成员',1102:'安全日志已清空'};
const auditStates={ok:'采集正常',denied:'权限受限',error:'读取失败',partial:'部分记录',off:'未开启',unsupported:'仅 Windows',timeout:'查询超时',waiting:'等待采集'};

function priority(events){
  const open=events.filter(e=>e.status==='open').sort((a,b)=>a.at-b.at);
  let base=0, near=0;
  const rules=new Set();
  for(let i=0;i<open.length;i++){
    const e=open[i];
    base=Math.max(base,({high:60,medium:35,low:15})[e.level]||0);
    rules.add(e.rule);
    if(i&&open[i-1].rule!==e.rule&&e.at-open[i-1].at<=300)near=10;
  }
  const breadth=Math.min(3,Math.max(0,rules.size-1))*12;
  return {score:Math.min(100,base+breadth+near),base,breadth,near};
}
const rankColor=n=>n>=80?'hot':n>=50?'warm':n?'cool':'quiet';
function priorityCard(group){
  const {score,base,breadth,near}=group.rank;
  return `<details class="rankBox" open><summary><span class="rankLabel">复核优先分</span><strong class="rankBadge ${rankColor(score)}">${score} / 100</strong></summary>
    <div class="rankBar"><i style="width:${base}%"></i><i style="width:${breadth}%"></i><i style="width:${near}%"></i></div>
    <div class="rankKeys"><span>最高等级 <b>${base}</b></span><span>不同规则 <b>+${breadth}</b></span><span>5 分钟内关联 <b>+${near}</b></span></div>
    <p>仅计算待处理记录。高、中、低危分别取 60、35、15 分中的最高值，每多一种规则加 12 分，最多 36 分。不同规则相隔不超过 5 分钟加 10 分。总分上限 100，仅供排序，不表示入侵概率。</p></details>`;
}
function priorityStrip(){
  const top=investigations().find(g=>g.open>0);
  const active=top?.events.filter(e=>e.status==='open')||[];
  const distinct=new Set(active.map(e=>e.rule)).size;
  const score=top?.rank.score||0;
  const auditCode=S.audit?.code||'waiting';
  const unresolved=(S.pins||[]).filter(p=>p.state==='changed'||p.state==='missing').length;
  return `<div class="card triage"><button class="topCase" data-act="${top?'case':'cases'}" ${top?'data-id="'+top.id+'"':''}>
    <span class="rankBadge ${rankColor(score)}">${score}</span><span class="topText"><span class="micro">${top?'优先分 · 建议先复核 · '+distinct+' 条规则':'复核优先分'}</span><b>${top?esc(top.name):'暂无待处理告警'}</b></span>${ico('right')}</button>
    <div class="jumpGroup">
      ${button('scenes','现场回放','play','jump')}
      ${button('lab','规则实验室','demo','jump')}
      ${button('treeGo','进程树','tree','jump')}
      ${healthButton()}
      ${button('go','安全日志 <small>'+esc(demo?'演示':auditStates[auditCode])+'</small>','journal','jump','data-to="audit"')}
      ${button('go','基准偏离 <small>'+unresolved+'</small>','shield','jump','data-to="files"')}
    </div></div>`;
}
function auditLink(row){
  return S.events.find(e=>e.evidence['记录编号']===row.record&&e.evidence['日志时间']===row.at&&e.evidence['事件 ID']===row.eid);
}
function auditPage(){
  $('content').innerHTML=`<div id="auditHeader"></div><section class="card"><div class="tools">
    <label class="search">${ico('search')}<input type="search" aria-label="搜索安全日志" id="query" placeholder="搜索事件 ID、记录编号或对象代号" value="${esc(query)}"></label>
    ${select('kind','事件类型',{'':'全部事件','4625':'4625 · 登录失败','4720':'4720 · 创建账户','4732':'4732 · 管理员组','1102':'1102 · 日志清空'},kind)}
    ${button('reset','重置筛选','refresh','link')}</div><div id="gridBody"></div></section>`;
  renderAudit();
}
function auditFiltered(){
  const q=query.trim().toLowerCase();
  return (S.auditRows||[]).filter(r=>(!kind||String(r.eid)===kind)&&(!q||
    [windowsLabels[r.eid],r.eid,r.record,r.subject,r.source,r.logon].join(' ').toLowerCase().includes(q)));
}
async function showAuditTrial(){
  if(demo)return;
  const data=await api('audit-replay',{});
  if(data.source!=='synthetic'||!Array.isArray(data.rules))throw new Error('未能确认样本来源，请重新运行演练');
  const facts=[['合成事件',data.records],['首次告警',data.first],['再次回放新增',data.second]];
  const lines=data.rules.map(r=>`<li><code>${esc(r.code)}</code><b>${esc(r.title)}</b><span>事件 ${esc(r.eid)}</span></li>`).join('');
  modal('安全日志 · 离线演练',`<div class="trialTag">${ico('demo')}合成样本 · 独立内存数据库</div>
    <div class="trialCounts">${facts.map(([label,n])=>`<div><strong>${esc(n)}</strong>${label}</div>`).join('')}</div>
    <h3>本次命中的规则</h3><ul class="trialRules">${lines}</ul>
    <p>演练使用同一批内置样本执行两次，采用默认阈值。结果仅在此处显示，未读取或写入本机日志，也无法验证 Windows 读取权限。</p>
    <div class="actions">${button('close','返回安全日志','','btn primary')}</div>`);
}
function renderAudit(){
  const a=S.audit||{code:'waiting',message:'等待采集。'};
  const rows=S.auditRows||[];
  const status=demo?'样例回放':auditStates[a.code];
  const unavailable=!['ok','partial'].includes(a.code);
  const noReading=unavailable&&!rows.length;
  const fact=(name,n)=>`<div class="auditFact"><strong>${noReading?'—':n}</strong><span>${name}</span></div>`;
  const info=unavailable&&rows.length?'暂时无法读取新日志，下列数字仅统计已保存的历史记录。':
    noReading?'未获得本机日志，无法判断是否发生过相关事件。':
    a.code==='partial'?'仅统计已读取的部分记录。':'';
  $('auditHeader').innerHTML=`<div class="card auditStatus"><div class="auditAbout"><div class="row">
    ${lineIcon('journal')}<div><h2>Windows Security</h2><span class="state ${a.code==='ok'?'closed':'open'}"><i class="dot"></i>${esc(status)}</span></div></div>
    <p>${esc(a.message)} ${info}${a.success?' 最近成功读取 '+fmt(a.success,true):''}</p>
    <span class="micro">${demo?'仅模拟数据 · 原始样例存放在 samples/security.xml':'只读 · 账号和来源使用本机代号 · 展示最近 24 小时内最多 200 条'}</span>
    ${demo?'':`<div class="replayLink">${button('auditTrial','运行离线演练','play','btn')}<span>使用合成样本，无需日志权限</span></div>`}</div>
    <div class="auditMetrics">${fact(unavailable&&rows.length?'历史记录':'展示记录',rows.length)}${fact('登录失败',rows.filter(r=>r.eid===4625).length)}${fact('触发告警',rows.filter(r=>r.signaled).length)}</div></div>`;
  const all=auditFiltered(),max=Math.max(1,Math.ceil(all.length/perPage));
  pageNo=Math.max(1,Math.min(max,pageNo));
  const subset=all.slice((pageNo-1)*perPage,pageNo*perPage);
  const body=subset.map(r=>{
    const idx=rows.indexOf(r),event=auditLink(r);
    return `<tr data-act="auditDetail" data-i="${idx}"><td class="mono">${r.eid}</td>
      <td>${button('auditDetail',esc(windowsLabels[r.eid]),'','eventName',`data-i="${idx}"`)}</td>
      <td>${event?statusTag(event.status):r.signaled?'历史已清理':'仅记录'}</td>
      <td class="dim">${shortDate(r.at)}</td><td class="mono">${esc(r.subject||'—')}</td><td>#${esc(r.record)}</td><td>${ico('right')}</td></tr>`;
  }).join('');
  const pg=`<div class="pagebar">共 ${all.length} 条<div class="actions">
    ${button('prev','','left','iconBtn','aria-label="上一页" '+(pageNo===1?'disabled':''))}${pageNo} / ${max}
    ${button('next','','right','iconBtn','aria-label="下一页" '+(pageNo===max?'disabled':''))}</div></div>`;
  const msg=noReading?'当前无法统计本机安全事件':rows.length?'没有匹配的记录':'当前没有可显示的安全日志';
  $('gridBody').innerHTML=(all.length?table(['事件 ID','事件名称','处理状态','发生时间','对象代号','记录编号',''],body,'auditList'):
    empty(msg,noReading?a.message:rows.length?'请重置筛选条件后重试。':'等待新记录。没有记录不代表没有安全事件。'))+(noReading?'':pg);
}
function auditDetails(index){
  const r=S.auditRows[index];if(!r)return;
  const e=auditLink(r);
  const info={'事件 ID':r.eid,'记录编号':r.record,'发生时间':fmt(r.at,true),'对象代号':r.subject||'未提供'};
  if(r.eid===4625){info['来源代号']=r.source||'未提供';info['登录类型']=r.logon||'未知'}
  const extra=r.eid===4625?'相同账号、来源和登录类型在 5 分钟内失败达到 '+(e?(e.evidence['触发阈值']||5):ruleFor('WIN-01').threshold)+' 次才告警，同组已有告警时 300 秒内不再重复提示。缺少账号时不汇总，缺少来源时按未知来源归组。':
    '通过事件 ID、时间和记录编号与本机事件查看器核对。不同项目中的代号不可直接比较。';
  modal('安全日志 · '+windowsLabels[r.eid],detailBox(info)+failureTrace(r)+`<p>${extra}</p>
    <div class="actions">${e?button('case','关联调查','trace','btn primary',`data-id="${e.id}"`)+button('event','查看告警','bell','btn',`data-id="${e.id}"`):''}
    ${button('go','查看检测规则','','btn','data-to="rules"')}</div>`);
}

/* A visible subset explains the decision. Only a stored alert proves a trigger. */
function failureTrace(r){
  if(r.eid!==4625)return '';
  if(!r.subject)return '<p class="micro">这条记录缺少目标账号，未参与窗口统计。</p>';
  const rows=S.auditRows.filter(t=>t.eid===r.eid&&t.subject===r.subject&&t.source===r.source&&
    t.logon===r.logon&&t.at>=r.at-300&&(t.at<r.at||t.at===r.at&&t.record<=r.record))
    .sort((a,b)=>a.at-b.at||a.record-b.record);
  const triggered=rows.find(t=>t.signaled);
  const label=r.signaled?'本条触发告警':triggered?'该窗口已有告警':'本条仅记录';
  const bars=rows.map(t=>`<i style="left:${((t.at-r.at+300)/3).toFixed(2)}%" class="${t.signaled?'reached':''}" title="${fmt(t.at)} · #${t.record}"></i>`).join('');
  const tags=rows.slice(-10).map(t=>button('auditDetail',`<b>${fmt(t.at)}</b> #${t.record}${t.signaled?' · 触发':''}`,'',
    'traceJump'+(t.signaled?' hit':'')+(t.uid===r.uid?' current':''),`data-i="${S.auditRows.indexOf(t)}"`)).join('');
  return `<div class="windowTrace"><div class="line"><b>前 5 分钟 · 可见 ${rows.length} 次</b><span>${label}</span></div>
    <div class="failureTrack">${bars}</div><div class="line micro"><span>−300 秒</span><span>当前记录</span></div>
    <div class="windowTags">${tags}</div>
    <p>仅从页面保留的日志中匹配，列出最近 10 次，点击可查看对应记录。实际触发次数以告警证据为准。</p></div>`;
}
