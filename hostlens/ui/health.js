/* The health view is a snapshot of aggregate diagnostics. It never exports live inventory. */
const channelNames={process:'进程',tcp:'TCP 连接',files:'监控目录',hosts:'hosts',startup:'启动项',audit:'安全日志'};
const statusNames={ok:'正常',limited:'受限',failed:'失败',empty:'无记录',off:'未启用',unsupported:'不适用'};
const channelTips={
  process:'检查进程列表和路径可见性。若只有 TCP 查询失败，可见的临时目录进程仍能单独告警。',
  tcp:'TCP 与进程清单都可用时才判断新增监听与公网关联。TCP 读取失败时不清空上次网络基线。',
  files:'检查监控目录权限、大小上限与跳过的链接。快照不完整时暂停缺失判断。',
  hosts:'核对系统 hosts 文件的只读访问情况。文件内容不会写入数据库。',
  startup:'启动项检查只覆盖 Windows 的 Run 与 RunOnce，取决于当前账户可见范围。',
  audit:'Security 使用最近一次查询结果。权限、日志配置与返回数量上限都会影响覆盖范围。'
};
let healthData=null,healthIndex=-1;
function healthButton(){
  const now=Object.values(S.health||{});
  const trouble=now.filter(v=>v==='limited'||v==='failed').length;
  const label=offline||S.failure?'待核实':trouble?trouble+' 路受限':now.length?'查看':'历史';
  return button('go','采集健康 <small>'+label+'</small>','pulse','jump','data-to="health"');
}
async function openHealth(hours=1){
  const data=demo?S.healthDemo[String(hours)]:await api('health',{hours});
  healthData=data;
  healthIndex=data.slots.length-1;
  navigate('health');
}
function healthTime(t){
  const label=fmt(t,true);
  return healthData.hours===1?label.slice(11,16):label.slice(5,16);
}
// A run is a consecutive sequence of equal symptoms, not a claim about downtime.
function healthRuns(slots,hours){
  const runs=[];
  for(let i=0;i<slots.length;i++){
    const b=slots[i];
    const kind=!b.attempts?'empty':b.failures?'failed':b.constrained?'limited':'';
    if(!kind)continue;
    const affected=kind==='limited'?Object.keys(channelNames).filter(k=>['limited','failed'].includes(b.status[k])):[];
    const key=kind+'|'+affected.map(k=>k+'='+b.status[k]).join(',');
    let r=runs[runs.length-1];
    if(!r||r.key!==key||r.end!==i-1||slots[i-1].at+(hours===1?60:3600)!==b.at){
      r={key,kind,affected,start:i,end:i,attempts:0,constrained:0,failures:0};
      runs.push(r);
    }
    r.end=i;r.attempts+=b.attempts;r.constrained+=b.constrained;r.failures+=b.failures;
  }
  return runs.reverse();
}
function runList(h){
  const runs=healthRuns(h.slots,h.hours);
  if(!runs.length)return '<div class="clearHealth">这个范围内没有受限、失败或空白记录。</div>';
  const items=runs.map(r=>{
    const first=healthTime(h.slots[r.start].at),last=healthTime(h.slots[r.end].at);
    const name=r.kind==='empty'?'无记录':r.kind==='failed'?'整轮失败':r.affected.map(k=>channelNames[k]).join('、')||'部分来源受限';
    const count=r.end-r.start+1;
    const extra=r.kind==='empty'?'未观察到采集':r.kind==='failed'?r.failures+' 次失败':'受限 '+r.constrained+' 次';
    return `<button class="hRun ${r.start<=healthIndex&&healthIndex<=r.end?'current':''}" data-act="healthRun" data-i="${r.end}">
      <i class="hc hc-${r.kind}"></i><b>${name}</b><span>${first}${count>1?' – '+last:''}</span>
      <small>${count} 个${h.hours===1?'分钟':'小时'}段 · ${extra}</small>${ico('right')}</button>`;
  }).join('');
  return `<section class="card hRuns"><h2>异常与空白时段 <small>${runs.length} 组</small></h2>
    <p class="healthHint">相邻且异常类型相同的时段合并显示。点击定位到每组最后一列。时段数不能用作停机时长。</p>
    <div class="hRunList">${items}</div></section>`;
}
function pickHealth(index,scroll=false){
  if(!healthData||!Number.isInteger(index)||!healthData.slots[index])return;
  healthIndex=index;healthPage();
  const current=$('content').querySelector('.column.marked');
  if(current)current.focus({preventScroll:true});
  if(scroll)$('content').querySelector('.healthDetail')?.scrollIntoView({block:'nearest'});
}
function nextConcern(){
  const {slots}=healthData;
  for(let i=1;i<=slots.length;i++){
    const n=(healthIndex-i+slots.length)%slots.length,b=slots[n];
    if(b.failures||b.constrained||!b.attempts){pickHealth(n);return}
  }
  toast('当前范围内没有受限、失败或空白时段');
}
function healthPage(){
  const h=healthData;
  if(!h){$('content').innerHTML=empty('请重新加载健康记录');return}
  const channels=Object.keys(channelNames), selected=h.slots[healthIndex],length=h.slots.length;
  const metrics=[['有记录时段',h.occupied+' / '+length,'含失败的采集尝试'],['采集尝试',h.attempts,'整轮失败 '+h.failures+' 次'],
    ['受限轮次',h.constrained,'成功提交但部分来源异常'],['平均耗时',h.mean==null?'—':h.mean+' ms','峰值 '+(h.peak==null?'—':h.peak+' ms')]];
  const keys=Object.keys(statusNames).map(k=>`<span><i class="hc hc-${k}"></i>${statusNames[k]}</span>`).join('');
  const cells=h.slots.map((slot,i)=>{
    const label=healthTime(slot.at)+' · '+channels.map(k=>channelNames[k]+' '+statusNames[slot.status[k]]).join('，');
    return `<button class="column ${i===healthIndex?'marked':''}" data-act="healthPick" data-i="${i}" title="${esc(label)}"
      tabindex="${i===healthIndex?0:-1}" aria-label="${esc(label)}" aria-pressed="${i===healthIndex}">${channels.map(k=>`<i class="hc hc-${slot.status[k]}"></i>`).join('')}</button>`;
  }).join('');
  const stats=metrics.map(([label,total,note])=>`<div><span>${label}</span><strong>${total}</strong><small>${note}</small></div>`).join('');
  const pills=channels.map(k=>{
    const code=selected.status[k];
    return `<div><b>${channelNames[k]}</b><span><i class="hc hc-${code}"></i>${statusNames[code]}</span></div>`;
  }).join('');
  const alerts=channels.filter(k=>['limited','failed'].includes(selected.status[k]));
  const note=!selected.attempts?'这个时段没有记录。首次运行、程序休眠、采集间隔较长或存储不可用，都可能出现空白。':
    selected.failures?'这个时段存在整轮失败，失败轮次没有提交告警或更新基线。查看采集终端中的错误。':
    alerts.length?alerts.map(k=>channelTips[k]).join(' '):'此时段没有记录到采集异常。未启用和不适用的数据源不参与判断。轮询仍可能遗漏短时活动。';
  const control=(n,label)=>button('healthRange',label,'',h.hours===n?'active':'',`data-hours="${n}" aria-pressed="${h.hours===n}"`);
  $('content').innerHTML=`<section class="card healthPanel">
    <div class="healthHeader"><div><h2>采集覆盖记录</h2><p>${demo?'合成演示':'记录快照'} · 截至 ${fmt(h.at,true)} · 仅统计采集尝试</p></div>
      <div class="healthRanges">${control(1,'60 分钟')}${control(24,'24 小时')}</div></div>
    <div class="healthMetrics">${stats}</div>
    <div class="healthBody"><div class="hLegend">${keys}</div>
      <div class="healthScroll" id="healthScroll"><div class="healthGrid ${h.hours===1?'minuteGrid':''}"><div class="hLabels">${Object.values(channelNames).map(k=>'<span>'+k+'</span>').join('')}</div>
        <div class="hColumns" style="--cols:${length}">${cells}</div>
        <div class="hAxis">${[0,1,2,3,4].map(i=>'<span>'+healthTime(h.slots[Math.round(i*(length-1)/4)].at)+'</span>').join('')}</div>
      </div></div>
      <p class="healthHint">每列代表一个${h.hours===1?'分钟':'小时'}段，显示各来源最严重的状态。点击列查看详情。空白不等于安全或故障。</p>
    </div></section>
    <section class="card healthDetail" aria-live="polite">
      <div class="hFocus"><div><span>选中时段 · 起始时间</span><h2>${fmt(selected.at,true)}</h2>
      <p>${selected.attempts} 次尝试　·　${selected.constrained} 次受限　·　${selected.failures} 次整轮失败</p></div>
      ${button('healthIssue','上一处异常或空白','left','btn')}</div>
      <div class="hStates">${pills}</div><p class="hAdvice">${esc(note)}</p>
      <p class="healthHint">日志沿用最近查询的状态。耗时覆盖采集与日志读取，成功轮次不计数据库提交。健康记录不含文件名、主机名或地址。</p>
    </section>${runList(h)}`;
  const el=$('healthScroll');
  if(el&&el.scrollWidth>el.clientWidth){
    const col=el.querySelector('.marked'),labels=el.querySelector('.hLabels');
    const center=col.getBoundingClientRect().left-el.getBoundingClientRect().left+col.offsetWidth/2;
    el.scrollLeft+=center-(el.clientWidth+labels.offsetWidth)/2;
  }
}
function healthExport(){
  if(!healthData)return;
  const {hours,at,attempts,failures,constrained,occupied,mean,peak,slots}=healthData;
  const rows=slots.map(({at,attempts,failures,constrained,peak,status})=>({
    at,attempts,failures,constrained,peak,
    status:Object.fromEntries(Object.keys(channelNames).map(k=>[k,Object.prototype.hasOwnProperty.call(statusNames,status[k])?status[k]:'empty']))
  }));
  const data={schema:1,source:demo?'synthetic':'local',hours,at,attempts,failures,constrained,occupied,mean,peak,slots:rows};
  saveText(JSON.stringify(data,null,2),'application/json','HostLens-Health-'+dateKey(at)+'.json');
}
