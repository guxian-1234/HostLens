/* A folder scan has its own identity, even if an alert was merged within 60 s. */
const inFilesLab=()=>page==='files'&&tab==='filelab';
const inChanges=()=>page==='files'&&tab==='changes';
let drill=null, drillStep=0, exportBatch=null;

function fileTabs(){
  return `<div class="card tabBar"><div class="subtabs fileTabs">
    ${button('go','文件清单','folder',inFilesLab()||inChanges()?'':'active','data-to="files"')}
    ${button('changes','变更批次','journal',inChanges()?'active':'')}
    ${button('fileLab','隔离演练','demo',inFilesLab()?'active':'')}</div></div>`;
}
function scanGroups(){
  const byId=new Map(S.events.map(e=>[e.id,e]));
  return (S.fileBatches||[]).map(raw=>{
    const events=raw.ids.map(id=>byId.get(id)).filter(Boolean);
    return {...raw,name:'文件批次 #'+raw.id,events,open:events.filter(e=>e.status==='open').length};
  });
}
function scanSubset(){
  const text=query.trim().toLowerCase();
  return scanGroups().filter(b=>{
    if(kind==='open'&&!b.open||kind==='many'&&b.events.length<2||
      kind==='limited'&&b.complete&&b.previousComplete&&b.expected===b.events.length)return false;
    return !text||[b.scope,'#'+b.id,...b.events.flatMap(e=>[e.title,e.rule,e.object,...Object.values(e.evidence)])]
      .join(' ').toLowerCase().includes(text);
  });
}
function scanSelection(){
  return Array.from(new Map(scanSubset().flatMap(b=>b.events.map(e=>[e.id,e]))).values());
}
function scanQuality(b){
  if(!b.complete)return '本轮受限';
  if(!b.previousComplete)return '前次完整性未知或受限';
  return '两轮完整';
}
function scanNotice(b){
  const parts=[];
  if(!b.complete||!b.previousComplete)parts.push('快照完整性不足，本轮不做跨路径配对或内容趋同分析。');
  if(b.expected!==b.events.length)parts.push(`原有 ${b.expected} 条关联告警，仍保留 ${b.events.length} 条。`);
  if(b.events.some(e=>e.hits>1))parts.push('部分告警在多轮采集中重复命中。复核会更新同一告警在所有批次中的状态。');
  return parts.join(' ');
}
function changeList(){
  $('content').innerHTML=fileTabs()+`<div class="info">${ico('journal')}<div><b>按监控目录和采集轮次查看</b>只列出触发过文件告警的批次。最多保留 7 天、100 批或 5,000 条关联。告警数可能与变化文件数不同。</div>
    ${demo?button('demoBatch','模拟同步与改名','add','btn'):button('fileLab','运行隔离演练','demo','btn')}</div>
    <section class="card"><div class="tools"><label class="search">${ico('search')}<input id="query" type="search" aria-label="搜索变更批次" placeholder="搜索文件、目录、规则或摘要" value="${esc(query)}"></label>
    ${select('kind','变更范围',{'':'全部批次',open:'含待处理',many:'多条告警',limited:'记录受限'},kind)}
    ${button('reset','重置筛选','refresh','link')}</div><div id="gridBody"></div></section>`;
  renderChanges();
}
function renderChanges(){
  const all=scanSubset(),last=Math.max(1,Math.ceil(all.length/perPage));
  pageNo=Math.min(last,Math.max(1,pageNo));
  const rows=all.slice((pageNo-1)*perPage,pageNo*perPage).map(b=>{
    const codes=Array.from(new Set(b.events.map(e=>e.rule))).sort();
    return `<button class="caseRow scanRow" data-act="scanDetail" data-id="${b.id}">
      ${lineIcon('folder','#6848da','#f1edff')}<span class="caseMain"><span class="caseName">#${b.id}　${esc(b.scope)}</span>
      <span class="caseCaption">${esc(b.events.find(e=>e.level==='high')?.title||b.events[0]?.title||'历史记录')} · ${scanQuality(b)}${b.expected!==b.events.length?' · 部分已清理':''}</span>
      <span class="caseChips">${codes.map(c=>`<span class="ruleId">${esc(c)}</span>`).join('')}</span></span>
      <span class="caseNumbers"><b>${b.events.length} 条告警</b><span class="${b.open?'open':'closed'}">${b.open?b.open+' 条待处理':'已复核'}</span></span>
      <span class="caseTime"><small>${shortDate(b.at)}</small></span>${ico('right')}</button>`;
  }).join('');
  $('gridBody').innerHTML=(rows||empty('暂无匹配的文件批次','可清除筛选，或通过隔离演练观察各类变化。'))+
    `<div class="pagebar">共 ${all.length} 批<div class="actions">${button('prev','','left','iconBtn','aria-label="上一页" '+(pageNo===1?'disabled':''))}${pageNo} / ${last}${button('next','','right','iconBtn','aria-label="下一页" '+(pageNo===last?'disabled':''))}</div></div>`;
}
function recentScanLink(e){
  if(!e.rule.startsWith('FIM-'))return '';
  const matches=(S.fileBatches||[]).filter(b=>b.ids.includes(e.id));
  return matches.length?button('scanDetail',matches.length>1?'最近批次 · 共 '+matches.length+' 批':'查看同批告警','journal','link',`data-id="${matches[0].id}"`):'';
}
function digestChip(value){
  return value&&value!=='无'?`<span class="digest" title="${esc(value)}">${esc(value.slice(0,12))}…</span>`:'<span class="dim">无</span>';
}
// Compare only what the latest successful snapshot actually contains.
function compareNow(e, observed){
  const v=e.evidence,path=v['位置'];
  if(!path)return '';
  if(offline||S.failure)return '采集或连接异常，暂不对照';
  const sha=observed.get(path);
  if(!sha)return '最近快照未读到该路径';
  if(v['基准摘要']===sha)return '与告警时的固定基准一致';
  if(v['本次摘要']===sha)return e.rule==='FIM-04'?'新路径摘要仍一致':'与告警时的内容一致';
  if(v['上次摘要']===sha)return '与变化前的摘要一致';
  return '与告警时的摘要不同';
}
function scanDetail(id){
  const b=scanGroups().find(x=>x.id===id);
  if(!b){closeModal();return toast('这批记录已清理，请刷新列表')}
  const info=scanNotice(b);
  const observed=new Map(S.files.filter(f=>f.kind==='files').map(f=>[f.path,f.sha]));
  const lines=b.events.map(e=>{
    const v=e.evidence;
    const delta=v['位置']?`<span>${v['原位置']?esc(v['原位置'])+' → ':''}${esc(v['位置'])}</span>
      <span class="hashPair">${digestChip(v['上次摘要'])} ${ico('arrow')} ${digestChip(v['本次摘要'])}</span><span class="scanNow">${esc(compareNow(e,observed))}</span>`:
      `<span>${esc(describe(e))} ${v['共同摘要']?digestChip(v['共同摘要']):''}</span>`;
    return `<button class="scanEvidence" data-act="event" data-id="${e.id}"><span><b>${esc(e.rule)} · ${esc(e.title)}</b> ${statusTag(e.status)}</span>${delta}</button>`;
  }).join('');
  modal(b.name,`<div class="meta">${fmt(b.at,true)} · ${scanQuality(b)} · ${b.events.length} 条告警</div>
    <h3 class="scanScope">${esc(b.scope)}</h3>${info?'<p class="notice">'+esc(info)+'</p>':''}
    <p>显示 SHA-256 前 12 位，点击查看完整证据。逐条对照最近快照（${fmt(S.at,true)}），复核状态单独记录。</p>
    <div class="actions">${b.open?button('scanReview','复核待处理项','shield','btn primary',`data-id="${id}"`):''}
    ${button('scanExport','导出本批','download','btn',`data-id="${id}"`)}${button('changes','全部批次','','link')}</div>
    <div class="scanLines">${lines}</div>`);
}
function openScanAction(id,review){
  const b=scanGroups().find(x=>x.id===id);
  if(!b||!b.events.length)throw new Error('该批次已清理');
  if(review)batchForm(b.id,b);
  else exportOptions(b,b);
}
function addDemoBatch(events,scope=S.roots[0]){
  if(!demo||!events.length)return;
  const id=(S.fileBatches[0]?.id||0)+1;
  S.fileBatches.unshift({id,scope,at:S.at,complete:true,previousComplete:true,
                        ids:events.map(e=>e.id),expected:events.length});
  S.fileBatches=S.fileBatches.slice(0,100).filter(b=>S.at-b.at<=7*86400);
  return id;
}
function demoBatch(){
  if(!demo)return;
  const source=seed.fileBatches.find(b=>b.ids.length>1);
  let index=Math.max(...S.events.map(e=>e.id));
  S.at+=10;
  const records=source.ids.map(id=>({...seed.events.find(e=>e.id===id),id:++index,
    at:S.at,first:S.at,history:[],rev:1,status:'open',hits:1}));
  S.events.unshift(...records);
  const id=addDemoBatch(records,source.scope);
  navigate('files','changes');scanDetail(id);
}


async function openFileLab(){
  const data=demo?S.fileLab:await api('filelab',{});
  drill=data;drillStep=4;
  navigate('files','filelab');
}
function stepFiles(index){
  const step=drill.steps[index],now=step.items,old=drill.steps[index-1]?.items||{};
  const moved=new Map(step.events.filter(e=>e.rule==='FIM-04').map(e=>[e.evidence['位置'],e.evidence['原位置']]));
  const sources=new Set(moved.values());
  const rows=[];
  for(const path of [...new Set([...Object.keys(now),...Object.keys(old)])].sort()){
    if(sources.has(path))continue;
    const from=moved.get(path)||path,before=old[from],after=now[path];
    const action=!index?'基线':from!==path?'路径变更':!before?'新增':!after?'删除':before===after?'未变':'修改';
    const file=p=>p.split('/').pop();
    rows.push({name:from===path?file(path):file(from)+' → '+file(path),before,after,action});
  }
  return rows.sort((a,b)=>Number(a.action==='未变')-Number(b.action==='未变'));
}
function thumbprint(value){
  if(!value)return '<span class="dim">—</span>';
  const swatches=value.slice(0,8).split('').map(c=>`<i style="background:hsl(${parseInt(c,16)*19+18} 62% 53%)"></i>`).join('');
  return `<span class="finger"><span aria-hidden="true">${swatches}</span>${digestChip(value)}</span>`;
}
function drillPage(){
  const s=drill.steps[drillStep];
  const picks=drill.steps.map((item,i)=>button('drillStep',`<span>0${i+1}</span>${esc(item.title)}`,'',
    i===drillStep?'picked':'',`data-i="${i}" aria-pressed="${i===drillStep}"`)).join('');
  const rows=stepFiles(drillStep).map(r=>`<div class="lessonRow ${['未变','基线'].includes(r.action)?'':'highlight'}">
    <span class="sampleName">${esc(r.name)}</span>${thumbprint(r.before)}${ico('arrow')}${thumbprint(r.after)}
    <b>${r.action}</b></div>`).join('');
  const detected=s.events.map((e,i)=>button('drillEvidence',`<b>${esc(e.rule)}</b>
    <span>${esc(e.evidence['位置']?e.object:e.title)}</span>${ico('right')}`,'','lessonHit',`data-i="${i}"`)).join('');
  const count=s.actual.length;
  $('content').innerHTML=fileTabs()+`<section class="card fileLesson">
    <div class="lessonLead"><div><span>FILE INTEGRITY　/　${demo?'预录样本':'临时样本实测'}</span>
      <h2>文件完整性演练</h2><p>${demo?'回放构建时对临时文件的采集结果。':'已在独立临时目录采集，样本已清理。'}演练使用内存数据库，不写入本机告警。</p></div>
      <div class="lessonScore"><strong>${drill.passed}<small> / ${drill.steps.length}</small></strong>步骤通过　·　${drill.hits} 条命中</div></div>
    <div class="lessonSteps">${picks}</div>
    <div class="lessonBody">
      <div><div class="lessonCaption"><h2>0${drillStep+1}　${esc(s.title)}</h2><span class="${s.passed?'lessonOk':'lessonFail'}">${s.passed?'符合预期':'结果待核实'}</span></div>
        <p>${esc(s.action)}</p><div class="lessonMatrix">
        <div class="lessonRow legendRow"><span>文件</span><span>上次摘要</span><span></span><span>本次摘要</span><span>变化</span></div>${rows}</div>
        <p class="hashNote">色带取自摘要前 8 位，文字显示前 12 位。规则比较完整 SHA-256。点击命中项核对证据。</p>
      </div>
      <aside><div class="lessonCaption"><h3>本轮命中　${count} 条</h3>${pinBadge(s.pin)}</div>
        <p>预期　${esc(s.expected.join(' · ')||'不触发告警')}</p>
        <div class="lessonHits">${detected||'<p>首轮只建立基线。</p>'}</div>
        <p><b>如何解释</b>　${esc(s.reason)}</p>
        <div class="lessonThreshold">演练阈值 ${drill.threshold} 个文件　·　固定基准 policy.txt</div>
      </aside></div>
    <div class="lessonFooter">${button('drillStep','上一步','left','btn',`data-i="${drillStep-1}" ${!drillStep?'disabled':''}`)}
    <span>${drillStep+1} / ${drill.steps.length}</span>
    ${button('drillStep',drillStep===drill.steps.length-1?'回到第一步':'下一步','right','btn primary',`data-i="${(drillStep+1)%drill.steps.length}"`)}
    ${demo?'':button('fileLab','重新实测','refresh','link')}</div></section>`;
}
function drillEvidence(i){
  const e=drill.steps[drillStep].events[i];
  if(!e)return;
  modal('隔离演练 · '+e.rule,`<div class="row">${badge(e.level)}<b>${esc(e.title)}</b></div>
    <p>仅来自演练样本。此处的 FIM-02 阈值固定为 ${drill.threshold} 个文件。</p>
    ${detailBox(e.evidence)}${recommendation(ruleFor(e.rule))}
    <div class="actions">${button('close','返回演练','','btn primary')}</div>`);
}
function fileLabExport(){
  const lines=drill.steps.map((s,i)=>{
    const rows=stepFiles(i).filter(r=>r.action!=='未变').map(r=>`<tr><td>${esc(r.name)}</td><td>${r.action}</td>
      <td>${esc(r.before?.slice(0,12))}</td><td>${esc(r.after?.slice(0,12))}</td></tr>`).join('');
    return `<section><h2>0${i+1}　${esc(s.title)}　·　${s.passed?'通过':'需核对'}</h2><p>${esc(s.action)}</p>
      <p>预期　${esc(s.expected.join(' / ')||'无')}<br>实测　${esc(s.actual.join(' / ')||'无')}　·　基准${esc(pinStates[s.pin])}</p>
      <table><thead><tr><th>样本</th><th>变化</th><th>上次摘要</th><th>本次摘要</th></tr></thead><tbody>${rows}</tbody></table>
      <p>${esc(s.reason)}</p></section>`;
  }).join('');
  const text=`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>HostLens 文件演练报告</title>
    <style>body{max-width:820px;margin:34px auto;padding:0 16px;color:#193662;font:14px/1.6 "Segoe UI","Microsoft YaHei",sans-serif}
    h1{border-top:5px solid #295de9;padding-top:15px}h2{font-size:17px;color:#255ccb}
    section{padding:5px 0 12px;border-top:1px solid #c6d5f0;break-inside:avoid}table{width:100%;border-collapse:collapse;text-align:left}
    th,td{padding:6px 9px;overflow-wrap:anywhere}th{background:#eef4ff}td{border-bottom:1px solid #e3ebf7}
    @media(max-width:520px){td,th{padding:4px;font-size:11px}table{table-layout:fixed}}@media print{body{margin:0;font-size:10pt}}</style>
    <body><p>HostLens 2.3.1　/　${demo?'离线演示 · 构建时采集':'本轮临时样本实测'}</p>
    <h1>文件完整性演练</h1><p>通过 ${drill.passed} / ${drill.steps.length} 步，累计命中 ${drill.hits} 条。演练批量阈值为 ${drill.threshold}。
    每步新建独立样本目录，映射到统一逻辑路径。表中仅列出基线或变化项的 SHA-256 前 12 位。结果仅适用于这组预设输入。</p>${lines}</body></html>`;
  saveText(text,'text/html','HostLens-FileLab.html');
}
