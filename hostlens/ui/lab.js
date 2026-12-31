/* Compare precomputed runs of the same Python rules. Nothing on this page edits config. */
let labCache=null, labCode='WIN-01', labN=5, labFilter='';
const labNames={'WIN-01':'连续登录失败','FIM-02':'目录批量变化'};
const labLabels={tp:'命中',fp:'误报',fn:'漏报',tn:'正确忽略'};
const labUnit=()=>labCode==='WIN-01'?'次':'个';
const labValue=n=>n==null?'—':(n*100).toFixed(1)+'%';
const inLab=()=>page==='rules'&&tab==='lab';
function ruleTabs(){
  return `<div class="subtabs">${button('go','检测策略','shield',inLab()?'':'active','data-to="rules"')}
    ${button('lab','规则实验室','demo',inLab()?'active':'')}</div>`;
}
async function openLab(code){
  if(!labCache)labCache=demo?S.lab:await api('lab',{});
  labCode=Object.prototype.hasOwnProperty.call(labNames,code)?code:'WIN-01';
  labN=ruleFor(labCode).threshold;labFilter='';
  navigate('rules','lab');
}
function labRun(n){
  const {thresholds,rows}=labCache[labCode];
  const idx=thresholds.indexOf(n);
  if(idx<0)throw new Error('该阈值没有对应的实验数据');
  const stats={tp:0,fp:0,fn:0,tn:0};
  const samples=rows.map(r=>{
    const marks=r.results[idx];
    const outcome=r.expected?(marks.length?'tp':'fn'):(marks.length?'fp':'tn');
    stats[outcome]++;
    return {...r,marks,outcome};
  });
  const {tp,fp,fn}=stats;
  const ratio=(a,b)=>b?a/b:null;
  return {...stats,n,samples,precision:ratio(tp,tp+fp),recall:ratio(tp,tp+fn),f1:ratio(2*tp,2*tp+fp+fn)};
}
function labGraph(){
  const series=labCache[labCode].thresholds.map(labRun);
  const width=480,height=106;
  const x=i=>28+width*i/(series.length-1),y=v=>12+height*(1-v);
  const grid=[0,.5,1].map(v=>`<line x1="28" y1="${y(v)}" x2="508" y2="${y(v)}" stroke="#dfe7f5" stroke-dasharray="4 4"/>
      <text x="20" y="${y(v)+4}" text-anchor="end">${v*100}</text>`).join('');
  const paths=[['precision','#3265e9'],['recall','#059d8e']].map(([key,color])=>{
    const line=series.map((s,i)=>s[key]==null?'':(i&&series[i-1][key]!=null?'L':'M')+x(i)+' '+y(s[key])).join(' ');
    return `<path d="${line}" fill="none" stroke="${color}" stroke-width="2.7" stroke-linejoin="round"/>`+
      series.map((s,i)=>s[key]==null?'':`<circle cx="${x(i)}" cy="${y(s[key])}" r="${s.n===labN?5:2.3}" fill="${color}" stroke="white" stroke-width="1.1"/>`).join('');
  }).join('');
  const labels=series.map((s,i)=>`<g data-act="labSet" data-n="${s.n}" style="cursor:pointer">
    <title>阈值 ${s.n} · 精确率 ${labValue(s.precision)} · 召回率 ${labValue(s.recall)}</title>
    <rect x="${x(i)-12}" y="0" width="24" height="140" fill="transparent"/>
    ${(i%3===0&&i<series.length-2)||i===series.length-1?`<text x="${x(i)}" y="137" text-anchor="middle">${s.n}</text>`:''}</g>`).join('');
  return `<svg class="labGraph" viewBox="0 0 532 145" role="img" aria-label="横轴为候选阈值，纵轴为百分比。蓝色精确率、绿色召回率。">
    ${grid}<rect x="${x(series.findIndex(s=>s.n===labN))-9}" y="3" width="18" height="120" fill="#dbe7ff" rx="6"/>${paths}${labels}</svg>`;
}
function labPage(){
  const current=ruleFor(labCode).threshold;
  const title=labCode==='WIN-01'?'同组在 300 秒内的失败次数':'单个目录在一轮采样中的变化文件数';
  const values=labCache[labCode].thresholds;
  $('content').innerHTML=`<section class="card labIntro">${ruleTabs()}<div class="labLead"><div>
    <span class="micro">离线实验　/　手工标注的合成样本</span><h2>调整阈值，观察哪些样本改变了判断</h2></div>
    <div class="labSwitch">${Object.entries(labNames).map(([code,label])=>button('lab',label,'',code===labCode?'active':'',`data-code="${code}" aria-pressed="${code===labCode}"`)).join('')}</div></div>
    <div class="labBody"><div class="labControls">
      <div class="labKicker">${labCode}　·　${title}</div>
      <div class="labNumber"><b id="chosenN">${labN}</b><span>${labUnit()}</span>${button('labSet','还原到 '+current+labUnit(),'refresh','link',`data-n="${current}"`)}</div>
      <div class="labSlide">${button('labStep','−','','btn','data-d="-1" aria-label="降低阈值"')}
      <input id="labRange" type="range" min="0" max="${values.length-1}" step="1" value="${values.indexOf(labN)}" aria-label="实验阈值" aria-valuetext="${labN}${labUnit()}">
      ${button('labStep','+','','btn','data-d="1" aria-label="提高阈值"')}</div>
      <p class="micro">${values.length>19?'可选 2–20 和当前配置值。图中横轴按候选值等距显示。':'实验范围 2–20。'}拖动仅改变样本结果，不会修改本机策略。</p>
      <div class="labLegend"><span>精确率</span><span>召回率</span></div><div id="labPlot"></div>
    </div><div class="labResults" id="labResults" aria-live="polite"></div></div>
    </section><section class="card labData"><div id="labRows"></div></section>`;
  paintLab();
}
function labSelect(n){
  const values=labCache[labCode].thresholds;
  const pos=values.indexOf(n);
  if(pos<0)return;
  labN=n;$('labRange').value=String(pos);$('labRange').setAttribute?.('aria-valuetext',n+labUnit());
  $('chosenN').textContent=n;
  paintLab();
}
function labDelta(diff){
  return diff>0?'增加 '+diff+' 个':diff<0?'减少 '+(-diff)+' 个':'不变';
}
function labComparison(s,base){
  return `与配置值 ${base.n}${labUnit()} 相比，误报${labDelta(s.fp-base.fp)}，漏报${labDelta(s.fn-base.fn)}。`;
}
function paintLab(){
  const s=labRun(labN), base=labRun(ruleFor(labCode).threshold);
  const cell=key=>button('labFilter',`<span>${labLabels[key]} · ${key.toUpperCase()}</span><b>${s[key]}</b>`,'',
    'labCell '+key+(key===labFilter?' selected':''),`data-key="${key}" aria-pressed="${key===labFilter}"`);
  $('labPlot').innerHTML=labGraph();
  $('labResults').innerHTML=`<div class="labMetrics">${[['精确率',s.precision],['召回率',s.recall],['F1 分数',s.f1]].map(([label,value])=>
    `<div><span>${label}</span><strong>${label==='F1 分数'?(value==null?'—':value.toFixed(3)):labValue(value)}</strong></div>`).join('')}</div>
    <div class="labMatrix">${['tp','fp','fn','tn'].map(cell).join('')}</div>
    <div class="labInsight">${ico('info')}<div>${labComparison(s,base)}<small>${s.samples.length} 个合成样本中，每个样本至多计一次。未触发任何告警时，精确率显示为「—」。</small></div></div>
    <p class="micro">人工标签表示情境是否需要复核。点击上方格子筛选样本。结果不能用于推断真实设备的检测效果。</p>`;
  paintSamples(s);
}
function labMarks(r){
  if(!r.marks.length)return '未触发';
  return r.marks.map(m=>labCode==='WIN-01'?`第 ${m[0]} 秒 · 窗口内 ${m[1]} 次`:`第 ${m[0]} 轮 · 目录 ${m[1]} · ${m[2]} 个`).join('，');
}
function paintSamples(s){
  const rows=s.samples.filter(r=>!labFilter||r.outcome===labFilter);
  const list=rows.map(r=>`<button class="labRow" data-act="labSample" data-key="${r.id}">
    <span class="ruleId">${r.id}</span><span><b>${esc(r.name)}</b><small>${esc(r.inputs)}</small></span>
    <span class="labExpected">${r.expected?'应复核':'可忽略'}</span><span class="labTag ${r.outcome}">${labLabels[r.outcome]}</span>${ico('right')}</button>`).join('');
  $('labRows').innerHTML=`<div class="panelHead"><div class="row"><h2>${labLabels[labFilter]||'全部'}样本</h2><span class="sub">${rows.length} / ${s.samples.length}</span></div>
    <div class="actions">${labFilter?button('labFilter','全部样本','','link','data-key=""'):''}${button('labInfo','计算说明','info','link')}</div></div>
    ${list||empty('该分组暂无样本','可切换筛选或调整阈值。')}`;
}
function labSample(key){
  const s=labRun(labN).samples.find(row=>row.id===key);
  if(!s)return;
  const base=labRun(ruleFor(labCode).threshold).samples.find(row=>row.id===key);
  modal('合成样本 · '+key,`<div class="line"><h2>${esc(s.name)}</h2><span class="labTag ${s.outcome}">${labLabels[s.outcome]}</span></div>
    ${detailBox({'样本输入':s.inputs,'人工标签':s.expected?'应复核':'可忽略','原配置结果':labMarks(base),'试算结果':labMarks(s),'试算阈值':labN+labUnit()})}
    <div class="suggest"><b>标注依据</b><p>${esc(s.why)}</p></div>
    <p>${labCode==='WIN-01'?'同一账号、来源和登录类型分别统计，缺少目标账号不汇总，窗口包含边界。':'一次只比较一个目录的一轮变化，不把多个目录或多轮相加。'}</p>`);
}
function labInfo(){
  modal('如何读这组实验',`<p>样本标签由虚构情境中的授权和复核需求预先指定。规则只看到合成事件字段，看不到标签。</p>
    ${detailBox({'TP 命中':'应复核，且触发','FP 误报':'可忽略，但触发','FN 漏报':'应复核，但未触发','TN 正确忽略':'可忽略，且未触发','精确率':'TP / (TP + FP)','召回率':'TP / (TP + FN)','F1':'2 × TP / (2 × TP + FP + FN)'})}
    <p>分母为零时不定义。每个样本单独运行，同一情境多次触发只计一次。实验固定启用所测规则，独立于当前平台、权限与启停设置。图表与指标来自 Python 规则运行结果。</p>
    <p>可双击 RunLab.bat 复现部分阈值。要改本机策略，请在采集停止后通过 ChooseFolder.bat 核对并保存。</p>`);
}
function labExport(){
  const s=labRun(labN),base=labRun(ruleFor(labCode).threshold);
  const data=s.samples.map(r=>`<tr><td>${r.id}</td><td>${esc(r.name)}<small>${esc(r.inputs)}</small></td><td>${r.expected?'应复核':'可忽略'}</td><td>${labLabels[r.outcome]}<small>${esc(labMarks(r))}</small></td><td>${esc(r.why)}</td></tr>`).join('');
  const rows=[base,s].map((v,i)=>`<tr><td>${i?'试算':'配置'}　${v.n}${labUnit()}</td><td>${v.tp}</td><td>${v.fp}</td><td>${v.fn}</td><td>${v.tn}</td><td>${labValue(v.precision)}</td><td>${labValue(v.recall)}</td><td>${v.f1==null?'—':v.f1.toFixed(3)}</td></tr>`).join('');
  const doc=`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
  <title>HostLens · 合成数据实验</title><style>body{max-width:1000px;margin:3rem auto;padding:0 20px;font:14px/1.75 "Segoe UI","Microsoft YaHei",sans-serif;color:#193453}h1{border-top:5px solid #295de9;padding-top:12px}table{border-collapse:collapse;width:100%;text-align:left;font-size:13px}td,th{padding:10px;border-bottom:1px solid #d9e3f3}th{background:#edf3ff}small{display:block;color:#576b8d}tr{break-inside:avoid}.tablebox{overflow:auto}@media print{.tablebox{overflow:visible}}</style>
  <p>HostLens 2.3.1　/　规则实验室　/　仅合成数据</p><h1>${labCode} · ${labNames[labCode]}</h1><p>${labComparison(s,base)}本报告包含全部 ${s.samples.length} 个预先标注的虚构情境，不能推断真实检测率。</p>
  ${table(['阈值','TP','FP','FN','TN','精确率','召回率','F1'],rows)}
  <p>按是否需要复核标注，每个样本只计一次。精确率为 TP / (TP + FP)，召回率为 TP / (TP + FN)，F1 为 2 × TP / (2 × TP + FP + FN)。分母为零显示「—」。</p>
  <h2>逐条核对</h2>${table(['编号','场景与输入','标签','试算结果','标注依据'],data)}
  <p>用项目内的 samples/lab.json 和 run_lab.py 复现。实验只改变阈值，未修改本机配置。</p></html>`;
  saveText(doc,'text/html',`HostLens-Lab-${labCode}-${labN}.html`);
}
