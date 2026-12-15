const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const html=fs.readFileSync(path.join(__dirname,'../src/security_runtime/assets/risk_dashboard.html'),'utf8');
class Element {
 constructor(tag='div'){this.tag=tag;this.value='';this.textContent='';this.children=[];this.style={};this.dataset={};this.checked=false;this.classList={add:()=>{},remove:()=>{},toggle:()=>{}}}
 setAttribute(name,value){this[name]=value} removeAttribute(name){delete this[name]}
 append(...v){this.children.push(...v)} replaceChildren(...v){this.children=v} focus(){} scrollIntoView(){} showModal(){this.open=true} close(){this.open=false} addEventListener(n,fn){this['on'+n]=fn}
 querySelectorAll(selector){return this.children.flatMap(c=>[...((c.tag==='input'||c.tag==='select')?[c]:[]),...c.querySelectorAll(selector)])}
}
const row={id:'risk1',title:'<script>unsafe</script>',editor:'codex',editor_label:'Codex',project:'project',location:'query.py:2',severity:'高',status:'待处理',editable:true,revision:'revision',description:'description'};
async function page({search='',pathname='/risks',result,post,get,session={csrf:'fixture-token'}}={}){
 const els=Object.fromEntries([...html.matchAll(/id="([^"]+)"/g)].map(m=>[m[1],new Element()]));
 els.archived.value='false';const requests=[],timers=new Map();
 let timerId=0;
 const location={pathname,search,assign:url=>requests.push(url)};
 const navigate=path=>{const url=new URL(path,'http://localhost');location.pathname=url.pathname;location.search=url.search};

 const document={getElementById:id=>els[id],createElement:tag=>new Element(tag),querySelectorAll:()=>[],addEventListener(){}};
 const ctx=vm.createContext({document,URLSearchParams,Date,Set,crypto:{randomUUID:()=> 'request-0001'},structuredClone,
   window:{location},history:{replaceState:(_,__,path)=>navigate(path),pushState:(_,__,path)=>navigate(path)},
   setTimeout:fn=>{timers.set(++timerId,fn);return timerId},clearTimeout:id=>timers.delete(id),
   fetch:async(url,options)=>{requests.push({url,options});return {ok:true,json:async()=>url==='/api/session'?session:url==='/api/session/authorize'?{csrf:'approved-token'}:options?.method==='POST'?(post||{results:[]}):(get?.(url)||result||{status:'AVAILABLE',risks:[row],total:5000,partial:false,note:'fixture',statistics:{status:{待处理:5000},editor:{codex:5000}}})}}});
 vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1],ctx);
 await new Promise(resolve=>setImmediate(resolve));return {els,requests,ctx,timers,location};
}
test('direct dashboard explains missing write access and retains the form after approval',async()=>{
 const values={agent:{audit_business_logic:false}};
 const {els,requests}=await page({session:{csrf:null,browser_write_prompt:true},
   get:url=>url==='/api/config'?{values,revision:'v1'}:null,post:{values,revision:'v2'}});
 await els.settingsOpen.onclick();
 const [setting]=els.configFields.querySelectorAll('input,select');
 setting.checked=true;
 assert.equal(els.authorizeWrite.hidden,false);
 await els.configSave.onclick();
 assert.match(els.message.textContent,/启用写入/);
 assert.ok(!requests.some(r=>r.url==='/api/config'&&r.options.method==='POST'));
 await els.authorizeWrite.onclick();
 assert.equal(els.authorizeWrite.hidden,true);
 await els.configSave.onclick();
 const save=requests.find(r=>r.url==='/api/config'&&r.options.method==='POST');
 assert.equal(save.options.headers['X-CSRF-Token'],'approved-token');
 assert.equal(JSON.parse(save.options.body).values.agent.audit_business_logic,true);
});
test('session/worktree links survive in server-side filters and counts use all matching rows',async()=>{
 const {els,requests}=await page({search:'?project=project&workspace=work&session=chat&editor=codex'});
 const url=new URL(requests[1].url,'http://localhost');assert.equal(url.searchParams.get('workspace'),'work');assert.equal(url.searchParams.get('session'),'chat');
 assert.equal(els.pending.textContent,5000);assert.equal(els.rows.children.length,1);assert.match(els.count.textContent,/5000/);
 assert.equal(els.rows.children[0].children[1].children[0].textContent,'<script>unsafe</script>');
});
test('batch updates use expected revision, anti-CSRF and show partial failures',async()=>{
 const {els,requests}=await page({post:{results:[{id:'risk1',saved:false,error:'VERSION_CONFLICT'}]}});
 els.rows.children[0].children[0].children[0].checked=true;els.rows.children[0].children[0].children[0].onchange();
 els.batchAction.value='DEFER';els.batchReason.value='Later';els.batchSave.onclick();await new Promise(resolve=>setImmediate(resolve));
 const request=requests.find(r=>r.url==='/api/actions');assert.equal(request.options.headers['X-CSRF-Token'],'fixture-token');
 const body=JSON.parse(request.options.body);assert.equal(body.items[0].request.expected_revision,'revision');assert.equal(body.items[0].request.reason,'Later');
 assert.match(els.message.textContent,/1 项未保存/);
});
test('unavailable index never displays a complete empty result',async()=>{
 const {els}=await page({result:{status:'UNAVAILABLE',risks:[],partial:true,note:'Cannot load'}});
 assert.equal(els.count.textContent,'数据不可用');assert.match(els.banner.textContent,/统计不完整/);
});
test('dashboard separates confirmed counts and renders category share rings',async()=>{
 const {els}=await page({result:{status:'AVAILABLE',risks:[row],total:3,note:'fixture',statistics:{},finding_metrics:{scanner:{total:3,categories:{sql:2,secret:1}},confirmed:{total:1,categories:{sql:1}}}}});
 assert.equal(els.scannerTotal.textContent,3);assert.equal(els.confirmedTotal.textContent,1);
 const scan=els.categoryMetrics.children[0];const real=els.categoryMetrics.children[1];
 assert.match(scan.children[1].style.background,/conic-gradient/);
 assert.equal(scan.children[2].children[1].textContent,'2 · 66.7%');
 assert.equal(real.children[2].children[1].textContent,'1 · 100.0%');
 assert.equal(els.check,undefined);
});
test('history diagnostics expose the affected scope and distinguish indexing from failure',async()=>{
 const {els}=await page({result:{status:'AVAILABLE',risks:[],total:0,partial:true,note:'签名校验失败',diagnostics:[{message:'签名校验失败',editor:'codex',workspace_id:'fixture-workspace',database:'development-records'}]}});
 assert.equal(els.historyDiagnostics.hidden,false);
 assert.match(els.historyIssues.children[0].textContent,/fixture-workspace/);
 const building=await page({result:{status:'BUILDING',partial:true,note:'正在载入已保存记录'}});
 assert.match(building.els.banner.textContent,/历史索引尚未完成/);
 assert.doesNotMatch(building.els.banner.textContent,/统计不完整/);
 const missingRoot=await page({result:{status:'AVAILABLE',risks:[],total:0,partial:false,note:'原项目目录已不存在；历史记录已载入'}});
 assert.doesNotMatch(missingRoot.els.banner.textContent,/统计不完整/);
});

const tick=()=>new Promise(resolve=>setImmediate(resolve));
test('current check shows remaining evidence capacity',async()=>{
 const graph={asset_graph:{nodes:[],edges:[]},audit_graph:{tasks:[],gaps:[]},
   evidence_quota:{used:224,limit:256,ordinary_remaining:0}};
 const {ctx,els}=await page({search:'?editor=codex&workspace=work&check=check1&seq=2',
   get:url=>url.startsWith('/api/audit-graphs?')?graph:null});
 vm.runInContext('auditGraphButton.onclick()',ctx);
 await tick();
 assert.equal(els.auditGraphBody.children[1].children[1].textContent,'本轮取证 224/256，普通可用 0 条，静态复核可用 32 条');
});
test('local audit tasks open their asset and request scoped evidence code',async()=>{
 const asset={id:'asset1',kind:'ENTRY',name:'refund',file_path:'Refund.java',line_start:104,evidence_ref:'ref1'};
 const task={id:'w1-t1',title:'归属',state:'VERIFIED',question:'退款是否检查归属？',asset_ids:['asset1'],
   conclusion:'观察到归属校验',hypotheses:[],depends_on:[],evidence_refs:['ref1'],gaps:[]};
 const graph={asset_graph:{nodes:[asset],edges:[]},audit_graph:{tasks:[task],gaps:[]}};
 const code={absolute_path:'/fixture/Refund.java',line_start:104,line_end:104,
   current:{matches_record:true,lines:[{number:104,text:'verifyOwner(caller);',highlight:true}]}};
 const {ctx,els,requests}=await page({search:'?editor=codex&workspace=work&check=check1&seq=2',
   get:url=>url.startsWith('/api/audit-graphs?')?(url.includes('evidence=')?code:graph):null});
 vm.runInContext('auditGraphButton.onclick()',ctx);
 await tick();
 const [assets,audit,output]=els.auditGraphBody.children;
 audit.children[1].children.find(b=>b.tag==='button'&&b.textContent==='refund').onclick();
 assert.equal(assets.children[1].open,true);
 await assets.children[1].children.find(b=>b.tag==='button').onclick();
 const evidenceRequest=requests.at(-1).url;
 assert.match(evidenceRequest,/seq=2/);
 assert.match(evidenceRequest,/evidence=ref1&asset=asset1/);
 assert.equal(output.children[0].textContent,'/fixture/Refund.java:104');
});
test('project to worktree to session navigation isolates siblings and risk filters',async()=>{
 const parent=(p,w,editor='codex')=>({project_id:p,workspace_id:w,editor,workspace:'/'+w});
 const entity=(kind,id,scope,parents)=>({kind,id,name:id,scope,parents,risk_count:1,session_count:1,workspace_count:2});
 const project=entity('project','project-p',{project_id:'p'},[parent('p','w1'),parent('p','w2')]);
 const ws=[entity('workspace','w1',{workspace_id:'w1',editor:'codex'},[parent('p','w1')]),entity('workspace','w2',{workspace_id:'w2',editor:'codex'},[parent('p','w2')]),entity('workspace','other',{workspace_id:'w3',editor:'codex'},[parent('other','w3')])];
 const chats=ws.map(w=>entity('session','session-'+w.id,{...w.scope,session_id:'shared-session'},w.parents));
 const {ctx,els,requests}=await page({get:url=>url.includes('/api/entities?kind=')?{items:({project:[project],workspace:ws,session:chats})[url.split('=').pop()]}:null});
 vm.runInContext("resourceNavigate('project')",ctx);await tick();
 els.entityRows.children[0].children[0].children[0].onclick();await tick();
 assert.equal(els.pageTitle.textContent,'工作区管理');assert.equal(els.entityRows.children.length,2);assert.equal(els.entityProject.value,'p');
 els.entityRows.children[0].children[0].children[0].onclick();await tick();
 assert.equal(els.pageTitle.textContent,'开发会话管理');assert.equal(els.entityRows.children.length,1);
 els.entityRows.children[0].children[3].children[0].children.find(b=>b.textContent==='查看风险').onclick();await tick();
 const query=new URL(requests.filter(r=>r.url?.startsWith('/api/risks?')).at(-1).url,'http://localhost').searchParams;
 assert.equal(query.get('project'),'p');assert.equal(query.get('workspace'),'w1');assert.equal(query.get('editor'),'codex');assert.equal(query.get('session'),'shared-session');
 vm.runInContext("resourceNavigate('workspace')",ctx);await tick();assert.equal(els.entityRows.children.length,2);
 els.entityProject.value='other';els.entityProject.onchange();assert.equal(els.entityRows.children.length,1);
 vm.runInContext("resourceNavigate('project')",ctx);await tick();assert.equal(els.entityContext.hidden,true);
});
test('collapsible functional settings preserve all values and save nested typed changes',async()=>{
 const values={schema_version:1,agent:{review_scanner_findings:true,audit_business_logic:false},development:{business_audit_delivery:'fast',stop_fallback:{enabled:true,wait_timeout_seconds:120}},scan:{execution:{sast_timeout_seconds:45},dataflow:{max_steps:100}},rules:{sast:{mode:'builtin',paths:[],exclude_ids:[]}},vulnerability_data:{trivy:{update_mode:'auto'}},storage:{development_max_records:1024}};
 const {els,requests}=await page({get:url=>url==='/api/config'?{values,revision:'settings-v1'}:null,post:{values,revision:'settings-v2'}});
 await els.settingsOpen.onclick();
 assert.equal(els.configFields.children.length,6);assert.ok(els.configFields.children.every(e=>e.tag==='details'&&!e.open));
 const fields=els.configFields.querySelectorAll('input,select');assert.equal(new Set(fields.map(e=>e.dataset.path)).size,fields.length);
 fields.find(e=>e.dataset.path==='agent.audit_business_logic').checked=true;
 fields.find(e=>e.dataset.path==='scan.execution.sast_timeout_seconds').value='60';
 fields.find(e=>e.dataset.path==='development.business_audit_delivery').value='wait';
 await els.configSave.onclick();
 const saved=JSON.parse(requests.find(r=>r.url==='/api/config'&&r.options?.method==='POST').options.body);
 assert.equal(saved.expected_revision,'settings-v1');assert.equal(saved.values.agent.audit_business_logic,true);assert.equal(saved.values.scan.execution.sast_timeout_seconds,60);assert.equal(saved.values.development.business_audit_delivery,'wait');assert.equal(saved.values.storage.development_max_records,1024);assert.deepEqual(saved.values.rules.sast.paths,[]);
});
test('detail loads code only on open and exposes four report sections before folded metadata',async()=>{
 const saved={...row,decision:'CONFIRMED',report_text:'**SQL injection**\n评级：高\n**问题**\nUnsafe SQL\n**可能影响**\nRead data\n**建议修复**\nBind parameters\n**尚未确认**\nDeployment',management:{},presentation:{title_zh:'SQL 注入风险',technical_explanation_zh:'参数进入 SQL 拼接。',plain_impact_zh:'可能读取其他账户数据。',advice_zh:'使用参数绑定。',unknowns_zh:'部署条件尚未确认。'}};
 const code={absolute_path:'/fixture/query.py',line_start:2,function:'query',historical:null,current:{matches_record:true,label:'当前代码（与记录版本一致）',lines:[{number:2,text:'<img onerror=alert(1)>',highlight:true}]}};
 const {ctx,els,requests}=await page({get:url=>url.startsWith('/api/detail?')?code:null});
 assert.ok(!requests.some(r=>r.url?.startsWith('/api/detail?')));
 ctx.risk=saved;await vm.runInContext('detail(risk)',ctx);
 assert.equal(els.detailTitle.textContent,'SQL 注入风险');
 assert.equal(els.detailBody.children[1].children[1].textContent,'参数进入 SQL 拼接。');
 assert.equal(els.detailBody.children.at(-1).tag,'details');
 assert.equal(els.detailBody.children[0].children[3].children[0].children[1].textContent,'<img onerror=alert(1)>');
 assert.equal(els.repair.disabled,false);assert.equal(els.repair.textContent,'交给原会话修复');
 assert.match(requests.find(r=>r.url?.startsWith('/api/detail?')).url,/revision=revision/);
});
test('repair controls show actual ownership and prohibit duplicate or resolved handoffs',async()=>{
 const {ctx,els}=await page();
 for(const [state,label,disabled] of [['AWAITING_HOST','等待原会话继续',true],['PREPARED','修复处理中',true],['FAILED','重试交接',false],['NEEDS_REVIEW','重试交接',false],['CANCELLED','重试交接',false]]){
  ctx.risk={...row,decision:'CONFIRMED',management:{repair_request:{status:state}}};vm.runInContext('repairControls(risk)',ctx);
  assert.equal(els.repair.textContent,label);assert.equal(els.repair.disabled,disabled);assert.equal(els.cancelRepair.hidden,state!=='AWAITING_HOST');
 }
 ctx.risk={...row,decision:'CONFIRMED',status:'CODE_REVIEWED_RESOLVED'};vm.runInContext('repairControls(risk)',ctx);assert.equal(els.repair.disabled,true);assert.match(els.repairState.textContent,/不代表扫描器验证/);
 ctx.risk={...row,decision:'DISMISSED'};vm.runInContext('repairControls(risk)',ctx);assert.equal(els.repair.disabled,true);
});

test('review response budget belongs to product settings and preserves its numeric value',async()=>{
 const {ctx,els}=await page();
 vm.runInContext("configForm({development:{review_response_bytes:65536}})",ctx);
 const input=els.configFields.querySelectorAll('input').find(i=>i.dataset.path==='development.review_response_bytes');
 assert.equal(input.value,65536);assert.equal(input.dataset.kind,'number');
 assert.equal(input.min,'16384');assert.equal(input.max,'262144');
});

test('normal overview removes legacy explanatory banner while failures remain visible',async()=>{
 const {els}=await page({result:{status:'AVAILABLE',risks:[],total:0,partial:false,note:'汇总当前本机用户数据目录中的 Codex、Cursor、WorkBuddy 开发风险',updated_at:100}});
 assert.equal(els.banner.textContent,'');
});
test('health is demand-only and distinguishes registered MCP from tested operations',async()=>{
 const data={checked_at:100,elapsed_seconds:.2,product:{status:'ATTENTION',version:'fixture',web:'READY',path:'/runtime'},components:[{name:'<script>tool</script>',status:'MISSING',path:'/missing',rules:[]}],databases:[{name:'DB',status:'READY',freshness:'STALE',metadata:{Version:2}}],mcp:{status:'READY',interfaces:[{name:'development_review',status:'REGISTERED',operations:['submit']}]},history:[],connections:[]};
 const {els,ctx,requests}=await page({get:url=>url==='/api/monitor'?data:null});
 assert.ok(!requests.some(r=>r.url==='/api/monitor'));
 vm.runInContext("showView('health')",ctx);await tick();
 assert.equal(els.pageTitle.textContent,'健康监控');assert.equal(els.healthView.hidden,false);assert.equal(els.riskView.hidden,true);
 assert.equal(els.healthTools.children[0].children[0].textContent,'<script>tool</script>');
 assert.match(els.healthMcp.children[0].children[1].children[0].textContent,/未执行业务调用/);
 assert.equal(requests.filter(r=>r.url==='/api/monitor').length,1);
 vm.runInContext("showView('overview')",ctx);await tick();assert.equal(els.healthView.hidden,true);
});

test('Chinese projection and named chat render as text while filter retains the ID',async()=>{
 const named={...row,session_id:'stable-id',session_name:'登录接口 <script>',presentation:{title_zh:'中文漏洞标题'}};
 const {els}=await page({result:{status:'AVAILABLE',risks:[named],sessions:[],total:1,note:'',statistics:{},session_names:{'stable-id':named.session_name}}});
 assert.equal(els.rows.children[0].children[1].children[0].textContent,'中文漏洞标题');
 assert.equal(els.session.children[1].value,'stable-id');
 assert.equal(els.session.children[1].textContent,'登录接口 <script>');
});

test('session alias uses stable ID and optimistic alias conflict guard',async()=>{
 const {ctx,els,requests}=await page({post:{saved:true},get:url=>url.includes('/api/entities?')?{items:[]}:null});
 ctx.entity={id:'stable-entity',session_alias:'原别名'};vm.runInContext('openSessionAlias(entity)',ctx);
 assert.equal(els.sessionAliasDialog.open,true);els.sessionAlias.value='新别名';await els.sessionAliasSave.onclick();
 const req=requests.find(r=>r.url==='/api/session-alias');
 assert.deepEqual(JSON.parse(req.options.body),{id:'stable-entity',alias:'新别名',expected_alias:'原别名'});
 assert.equal(req.options.headers['X-CSRF-Token'],'fixture-token');
});

test('retired dataflow settings are hidden and preserved only for compatibility',async()=>{
 const {ctx,els}=await page();ctx.values={scan:{dataflow:{max_files:256},execution:{sast_timeout_seconds:45}}};
 vm.runInContext("configForm(values)",ctx);
 const controls=els.configFields.querySelectorAll('input');
 assert.ok(!controls.some(e=>e.dataset.path?.startsWith('scan.dataflow')));
 assert.ok(controls.some(e=>e.dataset.path==='scan.execution.sast_timeout_seconds'));
 assert.equal(vm.runInContext("healthLabels.DISABLED",ctx),'已停用（不参与扫描）');
});

test('Stop waiting mode shows the host limit and round-trips without changing scanner timeouts',async()=>{
 const values={schema_version:1,development:{stop_fallback:{wait_mode:'bounded',native_wait_seconds:18}},scan:{execution:{sast_timeout_seconds:45}}};
 const {els,requests}=await page({get:url=>url==='/api/config'?{values,revision:'wait-v1',stop_wait_support:{message:'当前宿主最多 590 秒，不支持无限等待'}}:null,post:{values,revision:'wait-v2'}});
 await els.settingsOpen.onclick();
 const fields=els.configFields.querySelectorAll('input,select');
 fields.find(e=>e.dataset.path==='development.stop_fallback.wait_mode').value='wait_for_result';
 await els.configSave.onclick();
 const saved=JSON.parse(requests.find(r=>r.url==='/api/config'&&r.options?.method==='POST').options.body);
 assert.equal(saved.values.development.stop_fallback.wait_mode,'wait_for_result');
 assert.equal(saved.values.scan.execution.sast_timeout_seconds,45);
 assert.ok(JSON.stringify(els.configFields.children).includes('不支持无限等待'));
});

test('direct update links use the dashboard and resume an active install without a new submission',async()=>{
 let update={active_version:'0.3.15',job:{status:'ACTIVATING'},release_check:'FRESH'};
 const {els,requests,ctx,timers}=await page({pathname:'/updates',get:url=>url==='/api/updates'?update:null});
 assert.equal(els.pageTitle.textContent,'工具更新');
 assert.equal(els.updatesOpen['aria-current'],'page');
 assert.equal(els.riskView.hidden,true);
 assert.equal(els.updateView.hidden,false);
 assert.match(els.updateState.textContent,/正在试启动/);
 assert.ok(!requests.some(r=>r.url.startsWith('/api/risks')));
 assert.equal(timers.size,1);
 vm.runInContext("showView('risks')",ctx);
 assert.equal(timers.size,0);
 update={active_version:'0.3.16',job:{status:'INSTALLED_AWAITING_CONNECTION'},release_check:'FRESH'};
 els.updatesOpen.onclick();
 await tick();
 assert.equal(els.updateActive.textContent,'0.3.16');
 assert.match(els.updateState.textContent,/重启 Codex/);
 assert.ok(!requests.some(r=>r.options?.method==='POST'));
});
test('update navigation preserves risk filters when returning to the list',async()=>{
 const {els,ctx,requests,location}=await page({search:'?workspace=work&session=chat',
   get:url=>url==='/api/updates'?{active_version:'0.3.16',release_check:'STALE'}:null});
 els.updatesOpen.onclick();
 await tick();
 assert.equal(location.pathname,'/updates');
 assert.equal(els.updateCheck.hidden,false);
 assert.equal(els.updateApply.hidden,true);
 vm.runInContext("showView('risks')",ctx);
 await tick();
 assert.equal(location.pathname,'/risks');
 assert.equal(location.search,'?workspace=work&session=chat');
 assert.match(requests.at(-1).url,/workspace=work&session=chat/);
});
