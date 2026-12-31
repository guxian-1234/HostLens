/* A live process forest. Historical associations require complete instance evidence. */
let treeFocus='', treeFilterKey='', collapsed=new Set();
const instance=p=>JSON.stringify([p.pid,p.born,p.path]);
const processForGroup=g=>g?.type==='process'&&S.procs.find(p=>instance(p)===JSON.stringify(g.identity));
function assetCount(key){
  if(key==='startups'&&!S.windows)return '—';
  if((key==='conns'&&S.readErrors?.includes('tcp'))||(key==='procs'&&S.readErrors?.includes('process')))return '受限';
  return String(S[key].length);
}
function updateAssetCounts(){
  for(const key of ['procs','conns','startups']){
    const span=$('assetCount-'+key);
    if(span)span.textContent=assetCount(key);
  }
}
function assetTabs(){
  const tabs=['procs','tree','conns','startups'];
  return `<div class="subtabs">${tabs.map(key=>{
    const title=key==='tree'?'进程树':resources[key][0]+`<span class="count" id="assetCount-${key}">${assetCount(key)}</span>`;
    return button('tab',title,key==='tree'?'tree':'',key===tab?'active':'',`data-tab="${key}"`);
  }).join('')}</div>`;
}
function processForest(procs,groups){
  const cases=new Map(groups.filter(g=>g.type==='process').map(g=>[JSON.stringify(g.identity),g]));
  const nodes=procs.map((p,i)=>{
    const key=instance(p),g=cases.get(key);
    return {key,p,i,g,up:null,kids:[],score:g?.rank.score||0};
  });
  const index=new Map();
  for(const n of nodes)index.set(n.p.pid,index.has(n.p.pid)?null:n);
  for(const n of nodes){
    const m=index.get(n.p.ppid);
    if(m&&m!==n&&m.p.born>0&&n.p.born>0&&m.p.born<=n.p.born)n.up=m;
  }
  // A corrupt snapshot can contain cycles even after checking birth times.
  const checked=new Set();
  for(const n of nodes){
    if(checked.has(n))continue;
    const path=new Set();
    let cur=n;
    while(cur&&!checked.has(cur)){
      if(path.has(cur)){
        const start=cur;
        do{const next=cur.up;cur.up=null;cur=next}while(cur!==start);
        break;
      }
      path.add(cur);cur=cur.up;
    }
    for(const t of path)checked.add(t);
  }
  const roots=[];
  for(const n of nodes)(n.up?n.up.kids:roots).push(n);
  const all=[...roots];
  for(let i=0;i<all.length;i++)for(const child of all[i].kids)all.push(child);
  const compare=(a,b)=>b.score-a.score||(b.p.rss||0)-(a.p.rss||0)||a.p.pid-b.p.pid;
  for(const n of all.reverse()){
    if(n.up)n.up.score=Math.max(n.up.score,n.score);
    n.kids.sort(compare);
  }
  return {roots:roots.sort(compare),nodes};
}
function treePage(){
  $('content').innerHTML=`<section class="card">${assetTabs()}
    <div class="tools"><label class="search">${ico('search')}<input type="search" id="query" aria-label="搜索进程树" placeholder="进程名、PID 或路径" value="${esc(query)}"></label>
    ${select('kind','告警范围',{'':'全部进程',open:'含待处理告警'},kind)}
    ${button('reset','重置筛选','refresh','link')}</div>
    <div id="gridBody"></div></section>`;
  renderTree(true);
}
function treeInfo(n){
  const {p,up,kids,g}=n,{sockets:conns,label}=processSockets(p);
  const ref=m=>button('treeFind',esc(m.p.name)+' · '+m.p.pid,'','treeRef',`data-i="${m.i}"`);
  const rows=conns.map(c=>`<div class="socket"><b>${c.state==='LISTEN'?'监听':'已建立'}</b><span class="mono">${esc(c.local)}${c.state==='LISTEN'?'':' ↔ '+esc(c.remote)}</span></div>`).join('');
  return `<section class="treeInfo"><div class="row">${lineIcon('cpu')}<div><h2>${esc(p.name)}</h2><span class="micro">PID ${p.pid} · ${size(p.rss)} · ${shortDate(p.born)} 启动</span></div></div>
    <p class="mono treePath">${esc(p.path||'路径不可见')}</p>
    ${g?button('case',`关联调查 · ${g.open} 条待处理 · ${g.rank.score} 分`,'trace','btn primary',`data-id="${g.id}"`):'<div class="micro">未匹配到此实例的历史告警</div>'}
    <h3>父进程</h3>${up?ref(up):`<span class="micro">无法核实 · 记录的父 PID 为 ${esc(p.ppid)}</span>`}
    <h3>直接子进程 · ${kids.length}</h3><div class="childRefs">${kids.map(ref).join('')||'<span class="micro">当前未观察到</span>'}</div>
    <h3>当前 TCP 连接 · ${label}</h3>${rows||'<span class="micro">暂无可见连接</span>'}
    </section>`;
}
function renderTree(reveal=false){
  const {roots,nodes}=processForest(S.procs,investigations());
  const q=query.trim().toLowerCase(), filtering=q||kind;
  const filterKey=JSON.stringify([q,kind]);
  const changed=filterKey!==treeFilterKey;
  treeFilterKey=filterKey;
  const matches=nodes.filter(n=>(!kind||n.g?.open)&&(!q||[n.p.pid,n.p.name,n.p.path].join(' ').toLowerCase().includes(q)));
  const keep=new Set(),keys=new Set(nodes.map(n=>n.key));
  collapsed=new Set([...collapsed].filter(key=>keys.has(key)));
  for(let m of matches)while(m&&!keep.has(m)){keep.add(m);m=m.up}
  const area=$('gridBody');
  if(!matches.length){
    area.innerHTML=empty('没有匹配的进程','尝试重置筛选，或等待下一次采集。');return;
  }
  const entries=[],stack=roots.map(n=>[n,0]).reverse();
  while(stack.length){
    const [n,depth]=stack.pop();
    if(!keep.has(n))continue;
    entries.push({n,depth});
    if(filtering||!collapsed.has(n.key)){
      for(let i=n.kids.length-1;i>=0;i--)stack.push([n.kids[i],depth+1]);
    }
  }
  const visible=new Set(entries.map(t=>t.n));
  const previous=nodes.find(n=>n.key===treeFocus);
  const selected=(previous&&visible.has(previous)&&(!changed||matches.includes(previous)))?previous:
    matches.filter(n=>visible.has(n)).sort((a,b)=>(b.g?.rank.score||0)-(a.g?.rank.score||0))[0]||entries[0].n;
  reveal=reveal||treeFocus!==selected.key;
  treeFocus=selected.key;
  const rows=entries.map(({n,depth})=>{
    const {p,i,g}=n, folded=collapsed.has(n.key);
    const toggle=n.kids.length&&!filtering?button('treeFold','', 'right', 'twist'+(folded?'':' expanded'),
      `data-i="${i}" aria-label="${folded?'展开':'折叠'} ${esc(p.name)}" aria-expanded="${!folded}"`):'<span class="twist"></span>';
    return `<div class="treeLine${n===selected?' chosen':''}${depth?' nested':''}" style="--indent:${Math.min(10,depth)}">
      ${toggle}${button('treeSelect',`<b>${esc(p.name)}</b><small>${p.pid}</small>${g?.open?`<span class="count">${g.open} 待处理</span>`:''}`,'cpu','treeName',
        `data-i="${i}" aria-pressed="${n===selected}" title="${esc(p.path||p.name)}"`)}</div>`;
  }).join('');
  const old=area.querySelector('.processTree')?.scrollTop||0;
  const oldDetails=area.querySelector('.treeInfo')?.scrollTop||0;
  area.innerHTML=`<div class="caseLegend">${ico('info')} 命中 ${matches.length} 个进程，保留可核对的上级。父进程缺失、时间不符或关系成环时独立展示。</div>
    <div class="treeLayout"><div class="processTree">${rows}</div>${treeInfo(selected)}</div>`;
  const tree=area.querySelector('.processTree'), info=area.querySelector('.treeInfo');
  if(tree){
    const chosen=tree.querySelector('.chosen');
    tree.scrollTop=reveal&&chosen?Math.max(0,chosen.offsetTop-tree.clientHeight/3):old;
    if(info&&!reveal)info.scrollTop=oldDetails;
  }
}
function goTree(b){
  const p=b.id?processForGroup(byEvent(+b.id)):b.i!==undefined?S.procs[+b.i]:null;
  if((b.id||b.i!==undefined)&&!p)return toast('此进程已退出或无法核实');
  treeFocus=p?instance(p):'';
  collapsed.clear();
  navigate('assets','tree');
}
function treeAction(b){
  const p=S.procs[+b.i];if(!p)return;
  const key=instance(p);
  if(b.act==='treeFold'){
    if(collapsed.has(key))collapsed.delete(key);else collapsed.add(key);
  }else treeFocus=key;
  renderTree(b.act==='treeSelect');
}
