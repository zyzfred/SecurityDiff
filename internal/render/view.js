'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const {r,project,packages,tasks,header,archived=false,version} = JSON.parse($('data').textContent);
  document.documentElement.dataset.reportId = r.id;
  const native = window.securityDiffBridge || window.webkit?.messageHandlers?.securityDiff;
  const live = !!native && !archived && r.scope !== 'demo';
  const scope = {project:'本地项目',workspace:'工作区变更',range:'对比基线',staged:'暂存区',turn:'本轮变更',demo:'相册分享示例'};
  const states = {ok:'完成',partial:'部分覆盖',unavailable:'不可用',error:'出错'};
  const levels = {high:'高',medium:'中',low:'低'};
  const confidence = {version:'版本匹配',pattern:'模式匹配',engine:'工具报告',config:'配置变更',review:'待核实'};
  const symbols = {
    file:'M5 2h9l5 5v15H5z M14 2v6h5 M8 12h8M8 16h6',
    down:'M5 9l7 7 7-7', up:'M5 15l7-7 7 7', left:'M15 5l-7 7 7 7', right:'M9 5l7 7-7 7',
    refresh:'M4 11a8 8 0 1 1 2 6M4 5v6h6', shield:'M12 2l9 3v6c0 5-4 9-9 11-5-2-9-6-9-11V5z M12 7v5m0 4h.01',
    eye:'M2 12s3-7 10-7 10 7 10 7-3 7-10 7S2 12 2 12zm13 0a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
    download:'M12 3v12M7 10l5 5 5-5M4 15v5h16v-5',check:'M4 13l5 5L20 6',close:'M5 5l14 14M5 19L19 5',
    who:'M16 21v-2a5 5 0 0 0-5-5H8a5 5 0 0 0-5 5v2M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M16 5q5 2 0 6M18 15q4 1 3 6',
    copy:'M9 9h12v12H9zM15 5V3H3v12h2',send:'M3 3l19 9-19 9 3-9-3-9zm3 9h15',
    checkList:'M9 6h12M9 12h12M9 18h12M3 5l1 1 2-2M3 11l1 1 2-2M3 17l1 1 2-2',
    mark:'M4 3h16v13H9l-5 5zM12 6v4m0 3h.01', arrow:'M3 12h17m-6-6 6 6-6 6',
    clock:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 6v6l4 2'
  };
  function icon(name) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('class','ico');svg.setAttribute('aria-hidden','true');
    const p=document.createElementNS(svg.namespaceURI,'path');p.setAttribute('d',symbols[name]);svg.append(p);
    return svg;
  }
  const make=(tag,text,cls)=>{
    const el=document.createElement(tag);
    if(text!==undefined)el.textContent=text;
    if(cls)el.className=cls;
    return el;
  };
  const button=(text,cls,fn,symbol)=>{
    const b=make('button',text,cls);b.type='button';b.onclick=fn;
    if(symbol)b.prepend(icon(symbol));return b;
  };
  const choices=new Map(),delivered=new Set(),folded=new Set(),notes=new Set(),simulated=new Set();
  const narrow=window.matchMedia('(max-width: 780px)');
  const partial=r.partial||r.statuses.some(s=>s.state!=='ok');
  let current=0,toastTimer,queueAllowed=false,busy=false,stale=false;
  const impact=f=>f.impact?.effect||f.title;
  const rowsOf=f=>f.impact?.rows||[];
  const total=r.findings.length;
  function dismissToast(){
    clearTimeout(toastTimer);$('toast').hidden=true;
  }
  function toast(message){
    if(!$('newVersion').hidden)return;
    dismissToast();$('toast').textContent=message;$('toast').hidden=false;
    toastTimer=setTimeout(()=>$('toast').hidden=true,3700);
  }
  function changed(){
    if(!live)return;
    stale=true;dismissToast();
    $('liveMessage').hidden=true;
    $('newVersion').querySelector('span').textContent=selected().length?
      '有新结果。草稿仍在，切换后会清空。':'已有新的检查结果。';
    $('newVersion').hidden=false;
    // Keep an edited draft in place when another check finishes.
    if(!$('empty').hidden)$('summary').textContent='版本已变化';
    $('rescan').hidden=true;
    document.querySelectorAll('[data-write]').forEach(button=>button.disabled=true);
    draft();
  }
  $('latest').onclick=()=>native?.showLatest?native.showLatest():location.reload();
  if(live)window.addEventListener('securitydiff:changed',changed);
  function error(message){
    if(message==='已取消发送'){toast('已取消发送，草稿仍在。');return}
    if(!native?.showLatest&&/报告.*(已更新|过期|已失效)|已有更新的报告/.test(message)){changed();return}
    dismissToast();$('liveMessage').hidden=false;$('liveMessage').textContent=message;
    if(/已改变|已变化|已变更|过期|已更新|已失效/.test(message)){
      stale=true;
      $('liveMessage').append(button('重新检查','link',()=>call('rescan'),'refresh'));
    }
    $('liveMessage').scrollIntoView({block:'nearest'});
  }
  function decision(f){return choices.get(f.id)||{id:f.id,choice:'',tests:true}}
  function selected(){return r.findings.map(decision).filter(d=>d.choice&&d.choice!=='skip'&&tasks[d.id]?.[d.choice]?.[Number(d.tests)])}
  function select(f,choice){
    dismissToast();choices.set(f.id,{...decision(f),choice});refresh();
    const tray=$('composer');
    if(choice && !tray.hidden && !tray.classList.contains('expanded') && tray.getBoundingClientRect().bottom>innerHeight)
      tray.scrollIntoView({block:'nearest'});
  }
  function checkbox(value,text,fn){
    const l=make('label');const input=make('input');input.type='checkbox';input.checked=value;
    input.onchange=()=>fn(input.checked);l.append(input,text);return l;
  }
  function lock(on){
    busy=on;
    for(const el of document.querySelectorAll('button,input')){if(on)el.dataset.savedDisabled=String(el.disabled);el.disabled=on||el.dataset.savedDisabled==='true'}
    $('review').setAttribute('aria-busy',String(on));
    if(on)$('sendState').textContent='正在核对…';
    else {
      if(stale)document.querySelectorAll('[data-write]').forEach(b=>b.disabled=true);
      draft();
    }
  }
  async function call(action,items=[]){
    if(!live||busy||(stale&&(action!=='rescan'||!$('newVersion').hidden)))return;
    lock(true);$('liveMessage').hidden=true;
    try{
      const request={action,items,reportId:r.id};
      if(action==='copy')request.text=$('task').textContent;
      const result=await native.postMessage(request);
      if(!result.ok){error(result.message||'本地操作未完成，请重新检查。');return}
      if(result.reload){location.reload();return}
      if(action==='queue')delivered.add(JSON.stringify(items));
      toast(action==='copy'?'已复制，可粘贴到当前 AI 会话。':result.message||'已完成');
    }catch{error('无法完成本地操作，请重新打开报告。')}
    finally{lock(false)}
  }

  // Everything from the repository is text. No HTML injection, links to
  // workspace commands, or outbound requests are permitted.
  if(r.scope==='demo'){
    document.title='Tiny432 · 小小 | 代码安全差异演示';
    // Only the public synthetic demo gets an exit to the repository.
    // Offline reports and host panels never render external links.
    if(!native && location.origin==='https://zyzfred.github.io' && location.pathname.startsWith('/SecurityDiff/')){
      const projectLink=make('a','获取插件 ↗','get-plugin');
      projectLink.href='https://github.com/zyzfred/SecurityDiff#readme';
      projectLink.rel='noopener noreferrer';projectLink.target='_blank';
      projectLink.setAttribute('aria-label','在 GitHub 查看 Tiny432 的安装说明（新标签页）');
      $('mode').after(projectLink);
    }
  }
  $('project').textContent=project;
  $('mode').textContent=archived?'历史快照':r.scope==='demo'?'交互示例':live?'本机检查':'离线报告';
  $('scope').textContent=scope[r.scope]+' · '+r.files+' 个文件';
  if(r.scope!=='demo'){
    $('scope').replaceChildren(make('span',$('scope').textContent+' · '),'#'+r.id.slice(0,8));
  }
  $('coverage').textContent=partial?'检查不完整':'检查范围';
  $('coverage').prepend(icon('down'));
  if(partial)$('coverage').parentNode.classList.add('partial');
  for(const s of r.statuses)$('statusList').append(make('li',s.tool+' · '+(states[s.state]||s.state)+'　'+s.detail));
  for(const gap of r.gaps||[]){
    const row=make('li',undefined,'gap');
    if(gap.path)row.append(make('code',gap.path),' · ');
    row.append(gap.reason);$('statusList').append(row);
  }
  if(r.skipped&&!r.gaps?.length)$('statusList').append(make('li','这份旧记录没有保存跳过项的具体路径。'));
  const when=r.scope==='demo'?'示例数据':new Date(r.created).toLocaleString('zh-CN',{hour12:false});
  $('stamp').textContent=r.files+' 个文件 · '+packages+' 个组件 · '+r.elapsedMs+' ms · '+when;
  $('foot').textContent=archived?'这是历史记录，不能向原会话提交。': r.scope==='demo'?'模拟配置 · 不改文件，不发送任务':when+' · 本地检查';
  $('version').textContent='Tiny432 · v'+version;
  $('rescan').prepend(icon('refresh'));$('copy').prepend(icon('copy'));$('queue').prepend(icon('send'));
  if(archived)document.body.classList.add('archived');
  if(!live&&!archived&&r.scope!=='demo'){
    $('statusList').append(make('li','离线快照只供预览和复制。请在宿主内打开最新结果，核对文件后再交给原会话。'));
    $('foot').textContent=when+' · 静态快照，复制前请核对最新文件';
  }
  if(r.resolved?.length){
    $('resolved').hidden=false;
    for(const f of r.resolved)$('resolved').querySelector('ul').append(make('li',f.path+' · '+f.title));
  }
  if(live){
    $('rescan').hidden=false;$('rescan').onclick=()=>call('rescan');
    native.postMessage({action:'capabilities'}).then(s=>{
      queueAllowed=!!s.codex;
      if(queueAllowed)$('mode').textContent='Codex · 本机';
      if(total)draft();
    }).catch(()=>{});
  }
  if(!total){
    $('review').hidden=true;$('empty').hidden=false;
    $('summary').textContent=partial?'覆盖不完整':'检查完成';
    $('emptyIcon').append(icon(partial?'shield':'check'));
    $('empty').classList.toggle('partial',partial);
    $('empty').querySelector('h2').textContent=partial?'检查不完整，0 项命中':'未命中当前规则';
    $('empty').querySelector('p').textContent=partial?'本次没有定位到风险行。请核对上方未检查的范围。':'仅覆盖列出的文件和已运行规则。';
    if(partial)$('coverage').parentElement.open=true;
    return;
  }
  if(total===1){$('review').classList.add('single');$('rail').hidden=true;}
  function summary(has,sent){
    const left=total-r.findings.filter(f=>decision(f).choice).length;
    const label=archived?'历史记录':stale?'版本已变化':left?left+' 项待确认':sent?'已交给原会话':has?'草稿待确认':'本次不发送';
    const symbol=archived?'clock':stale||left?'shield':sent?'send':has?'file':'close';
    if($('summary').textContent!==label)$('summary').replaceChildren(icon(symbol),label);
    $('summary').classList.toggle('made',!left&&!stale&&!archived);
  }
  function list(){
    $('progress').textContent='本次发现 · '+total;
    $('all').hidden=archived;
    $('position').textContent=(current+1)+' / '+total;
    const nav=$('list'),top=nav.scrollTop,items=document.createDocumentFragment();
    r.findings.forEach((f,i)=>{
      const d=decision(f);
      const btn=button('', 'issue',()=>focusFinding(i));
      btn.setAttribute('aria-current',String(i===current));
      const label=d.choice==='skip'?'已忽略':d.choice==='both'?'保留授权':d.choice?'已选择':levels[f.severity]+'优先级';
      const dot=make('span',label,d.choice?'chosen':'risk-text '+f.severity);
      btn.append(dot,make('span',impact(f),'name'),make('small',f.path+':'+f.line));
      items.append(btn);
    });
    nav.replaceChildren(items);nav.scrollTop=top;
  }
  function pick(open){
    $('rail').classList.toggle('expanded',open);
    $('pick').setAttribute('aria-expanded',String(open));
    $('pick').textContent=open?'收起列表':'查看列表';
  }
  function focusFinding(i){
    dismissToast();current=(i+total)%total;pick(false);refresh();
    if(narrow.matches)$('pick').focus({preventScroll:true});
    else {
      const active=$('list').children[current];
      active?.focus({preventScroll:true});
      active?.scrollIntoView({block:'nearest'});
    }
    if($('detail').getBoundingClientRect().top<0)window.scrollTo(0,0);
  }
  $('next').append(icon('right'));$('prev').append(icon('left'));
  $('next').onclick=()=>focusFinding(current+1);$('prev').onclick=()=>focusFinding(current-1);
  $('pick').onclick=()=>pick(!$('rail').classList.contains('expanded'));
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&$('rail').classList.contains('expanded')){pick(false);$('pick').focus()}
    if(!busy&&e.altKey&&!e.metaKey&&!e.ctrlKey&&total>1&&['ArrowDown','ArrowUp'].includes(e.key)){
      e.preventDefault();focusFinding(current+(e.key==='ArrowDown'?1:-1));
    }
  });

  async function copyLocation(path){
    const message=archived||stale?'已复制检查时的位置，请核对当前行号。':'已复制相对路径和行号。';
    try{await navigator.clipboard.writeText(path.textContent);toast(message)}
    catch{
      if(!path.isConnected)return;
      const range=document.createRange();range.selectNodeContents(path);
      const selection=window.getSelection();selection.removeAllRanges();selection.addRange(range);
      let done=false;try{done=document.execCommand('copy')}catch{}
      toast(done?message:'已选中位置，请用系统复制快捷键。');
    }
  }

  function renderEvidence(el,f){
    const fh=make('div',undefined,'file-head');
    const path=make('b',undefined,'path');
    const idx=f.path.lastIndexOf('/');
    path.setAttribute('title', f.path+':'+f.line);
    if(idx!==-1)path.append(make('span',f.path.slice(0,idx+1)));
    path.append(f.path.slice(idx+1),make('strong',':'+f.line,'loc'));
    const copy=button('复制位置','link copy-location',()=>copyLocation(path),'copy');
    copy.title='复制项目相对路径和检查时的行号';
    fh.append(icon('file'),path,copy);
    const entries=f.evidence?.length?f.evidence:[{kind:'same',line:f.line,text:f.title}];
    const diff=make('div',undefined,'diff');diff.id='evidence';diff.hidden=folded.has(f.id);
    const toggle=button('','link',()=>{
      diff.hidden=!diff.hidden;
      if(diff.hidden)folded.add(f.id);else folded.delete(f.id);
      drawToggle();
    });
    function drawToggle(){
      toggle.setAttribute('aria-expanded',String(!diff.hidden));toggle.setAttribute('aria-controls',diff.id);
      toggle.replaceChildren(diff.hidden?'展开':'收起',icon(diff.hidden?'down':'up'));
    }
    drawToggle();fh.append(toggle);el.append(fh);
    const hit=entries.findLastIndex(row=>row.kind!=='del'&&row.line===f.line);
    entries.forEach((row,i)=>{
      const tone=r.scope==='project'&&row.kind==='add'?'same':row.kind;
      const line=make('div',undefined,'code '+tone);
      const code=make('code',row.text);
      if(row.kind==='add'&&row.text.includes('"link"')){
        const [a,b]=row.text.split('"link"');code.replaceChildren(a,make('mark','"link"'),b)
      }
      line.append(make('b',String(row.line)),make('span',tone==='add'?'+':tone==='del'?'−':' '),code);
      if(i===(hit<0?entries.length-1:hit)){
        line.classList.add('flagged');
        const tag=button('', 'hit',()=>{
          const target=el.querySelector('.options button')||$('notes').querySelector('summary');
          if(target)target.focus({preventScroll:true});
          el.querySelector('.comment')?.scrollIntoView({block:'nearest'});
        });
        tag.setAttribute('aria-label','定位第 '+f.line+' 行的'+(archived?'判断依据':'处理选项'));
        const label=f.preview?'访客可下载':f.change==='removed'?'校验减少':'复核此处';
        tag.append(icon('mark'),make('span',label,'long'),make('span',f.preview?'可下载':'复核','short'));
        line.append(tag)
      }
      diff.append(line);
    });
    el.append(diff);
  }

  function access(body,f,d){
    const rows=rowsOf(f);if(!rows.length)return;
    const preview=d.choice==='preview',chosen=preview||d.choice==='both';
    const card=make('section',undefined,'access');

    const grid=make('table');grid.setAttribute('aria-label','不同版本的访问权限');
    const head=grid.createTHead().insertRow();
    for(const label of [f.impact.actor,'改动前','当前',...(chosen?['拟调整为']:[])]){
      const th=make('th',label);th.scope='col';if(label===f.impact.actor)th.prepend(icon('who'));head.append(th)
    }
    const tbody=grid.createTBody();
    const state=(td,value,cls)=>{
      const label=value==='allow'?'允许':value==='deny'?'不允许':'未知';
      const symbol=value==='allow'?'check':'close';
      const tag=make('span',undefined,'cell '+cls);
      if(value!=='unknown')tag.append(icon(symbol));
      tag.append(label);td.append(tag);
    };
    for(const row of rows){
      const tr=tbody.insertRow(),th=make('th');th.scope='row';
      th.append(icon(row.key==='download'?'download':'eye'),row.label);
      tr.append(th);state(tr.insertCell(),row.before,'before');
      state(tr.insertCell(),row.after,row.key==='download'&&row.after==='allow'?'extra':'now');
      if(chosen)state(tr.insertCell(),preview&&row.key==='download'?'deny':row.after,'proposed');
    }
    card.append(grid);
    const download=rows.find(row=>row.key==='download');
    if(download){
      const test=make('div',undefined,'trial');
      const note=make('span',undefined,'result');note.setAttribute('role','status');
      const btn=button('模拟下载原件','link',()=>{
        simulated.add(f.id);evaluate()
      },'download');
      const evaluate=()=>{
        const run=simulated.has(f.id);
        const now=download.after==='allow'?'允许':download.after==='deny'?'拒绝':'未知';
        const before=download.before==='deny'?'原来拒绝，':download.before==='allow'?'原来允许，':'';
        note.textContent=run?(chosen?'当前'+now+(preview?'，按方案将拒绝。':'，按方案仍允许。'):before+'现在'+now+'下载。'):'按配置模拟，不下载文件';
        test.classList.toggle('tried',run);
      };
      evaluate();test.append(btn,note);card.append(test);
    }
    body.append(card);
  }

  function writeButton(label,action,f){
    const b=button(label,'link',()=>call(action,[decision(f)]));
    b.dataset.write=action;b.disabled=stale||busy;
    return b;
  }
  function detail(){
    const f=r.findings[current],d=decision(f),el=$('detail');
    el.replaceChildren();renderEvidence(el,f);
    const body=make('div',undefined,'thread');const copy=make('div',undefined,'comment');
    const risk=make('div',undefined,'annotation');
    const expanded=rowsOf(f).some(row=>row.key==='download'&&row.before==='deny'&&row.after==='allow');
    const riskLabel=expanded?'权限扩大':f.preview?'链接权限':f.change==='removed'?'保护减少':levels[f.severity]+'优先级';
    risk.append(icon('shield'),make('strong',riskLabel),make('span',confidence[f.confidence]||'待核实'),'·',make('span','第 '+f.line+' 行'));
    copy.append(risk,make('h2',impact(f)));
    if(f.impact?.hint)copy.append(make('p',f.impact.hint,'hint'));
    else if(f.detail)copy.append(make('p',f.detail,'hint'));
    access(copy,f,d);
    if(f.decision){
      const memory=make('div',undefined,'memory');
      memory.append(make('span','本地约定 · '+(f.decision==='preview'?'仅预览':'预览和下载')));
      if(live)memory.append(writeButton('忘记约定','forget',f));
      copy.append(memory);
    }
    if(!archived){
      const options=make('div',undefined,'options');
      options.setAttribute('role','group');options.setAttribute('aria-label','处理方式');
      if(f.preview)copy.append(make('h3','这条链接应该允许什么？'));
      const actions=f.preview?[['preview','仅预览','eye'],['both','预览和下载','download']]:[['fix','加入修复草稿','checkList']];
      actions.push(['skip','本次忽略','']);
      for(const [id,label,symbol] of actions){
        const b=button(label,id==='skip'?'skip':'',()=>{
          select(f,d.choice===id?'':id);
          $('detail').querySelector('[data-choice="'+id+'"]').focus({preventScroll:true});
        },d.choice===id?'check':symbol);
        b.dataset.choice=id;b.setAttribute('aria-pressed',String(d.choice===id));options.append(b);
      }
      copy.append(options);
      const outcome=make('div',undefined,'outcome');
      outcome.setAttribute('aria-live','polite');
      const explain=()=>{
        const x=decision(f);
        outcome.textContent=x.choice==='preview'?'保留预览，收回访客下载。成员仍可下载。':
         x.choice==='both'?x.tests?'保留当前权限，只补测试。':'保留当前权限，无需修改。':
         x.choice==='skip'?'这次不处理，后续变更仍会检查。':
         x.choice==='fix'?'已加入草稿，等待你的确认。':'';
        outcome.hidden=!outcome.textContent;
      };
      explain();copy.append(outcome);
      if(d.choice&&d.choice!=='skip'){
        const checks=make('div',undefined,'checks');
        checks.append(checkbox(d.tests,'让 AI 补充回归测试',enabled=>{choices.set(f.id,{...decision(f),tests:enabled});draft();explain()}));
        if(f.preview&&live&&d.choice!==f.decision)checks.append(writeButton('记住本项目的选择','memory',f));
        copy.append(checks);
      }
    }
    const info=make('details',undefined,'info');
    info.open=notes.has(f.id);
    info.ontoggle=()=>{if(!info.isConnected)return;if(info.open)notes.add(f.id);else notes.delete(f.id)};
    const summary=make('summary','判断依据与验收条件');summary.prepend(icon('down'));
    summary.append(make('code',f.rule));info.append(summary);
    if(f.detail&&f.impact?.hint)info.append(make('p',f.detail));
    info.append(make('p',f.fix),make('p',f.check));
    if(f.change==='observed')info.append(make('p','本次为文件级检查，命中可能早于本轮改动。'));
    body.append(copy);el.append(body);
    // Keep the primary action in the same reading flow, above optional
    // evidence. A floating footer can cover the very choice that created it.
    $('notes').replaceChildren(info);
  }
  function taskOpen(value){
    $('task').hidden=!value;
    $('composer').classList.toggle('expanded',value);
    $('expand').setAttribute('aria-expanded',String(value));
    $('expand').replaceChildren(value?'收起草稿':'查看草稿',icon(value?'down':'up'));
  }
  function draft(){
    if(!total)return;
    const items=selected(),has=items.length>0;
    const sent=delivered.has(JSON.stringify(items));
    const allow=has&&!busy&&!stale;
    $('composer').hidden=archived||(!has&&!choices.size);
    $('composer').classList.toggle('none',!has);
    summary(has,sent);
    $('composer').classList.toggle('ready',has);
    $('taskCount').textContent=has&&items.length>1?items.length+' 项':'';
    $('task').textContent=has?[header,...items.map(d=>tasks[d.id][d.choice][Number(d.tests)])].join('\n\n'):'';
    if(!has)taskOpen(false);
    $('sendState').textContent=busy?'正在核对…':sent?'已交给 Codex':stale?'版本已变化':has?'未发送':'';
    $('expand').hidden=!has;$('clear').hidden=!choices.size;
    $('copy').hidden=!has;$('queue').hidden=!queueAllowed||!has;
    $('copy').className=queueAllowed?'sub':'primary';
    $('queue').disabled=sent||!allow;$('copy').disabled=!allow;
    $('queue').replaceChildren(icon('send'),sent?'已交给原会话':'交给原会话');
    $('nextStep').textContent=stale?'版本已变化，需先核对最新结果':sent?'等待 Codex 处理，完成后请复查':has?(queueAllowed?'确认后提交到原会话':live?'复制到正在使用的助手':'复制到 AI 会话后再发送'):
     choices.size?'当前无需发送任务。':live?'选择处理方式后生成草稿，不会自动修改。':'选择处理方式，预览给 AI 的修复要求。';
  }
  function refresh(){list();detail();draft()}
  $('expand').onclick=()=>{
    taskOpen($('task').hidden);
    if(!$('task').hidden)$('composer').scrollIntoView({block:'nearest'});
  };
  $('all').onclick=()=>{
    let first=-1;
    r.findings.forEach((f,i)=>{
      if(decision(f).choice)return;
      if(f.preview){if(first===-1)first=i;return}
      choices.set(f.id,{id:f.id,choice:'fix',tests:true});
    });
    if(first!==-1){current=first;toast('权限变化需要你亲自选择。')}
    pick(false);refresh();
  };
  $('clear').onclick=()=>{choices.clear();refresh()};
  $('queue').onclick=()=>call('queue',selected());
  $('copy').onclick=async()=>{
    if(live){await call('copy',selected());return}
    const text=$('task').textContent;
    try{await navigator.clipboard.writeText(text);toast('已复制，可粘贴到当前 AI 会话。')}
    catch{
      taskOpen(true);
      const range=document.createRange();range.selectNodeContents($('task'));
      const selection=window.getSelection();selection.removeAllRanges();selection.addRange(range);
      let done=false;try{done=document.execCommand('copy')}catch{}
      toast(done?'已复制草稿。':'已选中草稿，请用系统复制快捷键。');
    }
  };
  refresh();
})();
