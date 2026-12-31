// Dependency-free UI event-wiring test with a small fake DOM and mocked API.
// Actual HTTP and filesystems are exercised separately in test_core.py.
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
class Element{
 constructor(tag='div'){this.tag=tag;this.children=[];this.textContent='';this.value='';this.disabled=false;this.checked=false;this.style={};this.listeners={};this.attrs={};this.open=false}
 append(e){this.children.push(e)} replaceChildren(){this.children=[]} addEventListener(n,f){this.listeners[n]=f} setAttribute(k,v){this.attrs[k]=v} showModal(){this.open=true} close(){this.open=false} click(){return this.onclick?.()}
}
const elements={};const element=id=>elements[id]??(elements[id]=new Element());
element('filter').value='all';
let requests=[],cleanupCalls=0;
const state={phase:'ready',message:'Read-only audit finished',cleanup_enabled:true,scan_id:'fixture',
 rows:[{id:'a',label:'A',path:'fixture/a',mode:'auto',status:'complete',bytes:100,files:1,eligible_bytes:100,eligible_files:1,note:'fixture',action:'',errors:0,skipped:0},
 {id:'b',label:'B',path:'fixture/b',mode:'auto',status:'complete',bytes:200,files:1,eligible_bytes:200,eligible_files:1,note:'fixture',action:'',errors:0,skipped:0},
 {id:'manual',label:'Manual',path:'fixture/m',mode:'manual',status:'complete',bytes:100,files:1,eligible_bytes:0,eligible_files:0,note:'manual',action:'test',errors:0,skipped:0}],drives:[],discovery:[]};
const context={document:{getElementById:element,createElement:t=>new Element(t),querySelectorAll:()=>[]},location:{hash:'#test-token'},
 fetch:async(url,opts)=>{const body=JSON.parse(opts.body);requests.push({url,body,headers:opts.headers});let data={ok:true};
  if(url==='/api/state')data=state;
  if(url==='/api/history')data={history:[]};
  if(url==='/api/plan'){assert.deepEqual(body.ids,['a']);data={token:'preview-only',rejected:0,remaining:0,expires_seconds:300,files:[{id:'file-a',path:'fixture/a/a.zip',bytes:100,modified:'old',created_or_changed:'old',links:1,min_age_days:1,created:'old'}],rows:[{label:'A',path:'fixture/a',files:1,bytes:100}]}}
  if(url==='/api/cleanup'){cleanupCalls++;assert.deepEqual(body,{token:'preview-only',phrase:'CLEAN SELECTED',file_ids:['file-a']})}
  return {ok:true,json:async()=>data}},
 confirm:()=>true,setInterval:()=>{},setTimeout,URL,Blob,console};
vm.createContext(context);
vm.runInContext(fs.readFileSync('ui.js','utf8'),context);
(async()=>{
 await new Promise(r=>setTimeout(r,10));
 assert.equal(element('preview').disabled,true);
 const all=element('rows').children.flatMap(tr=>tr.children.flatMap(td=>td.children));
 const a=all.find(x=>x.attrs?.['aria-label']==='Select A');
 const b=all.find(x=>x.attrs?.['aria-label']==='Select B');
 const m=all.find(x=>x.attrs?.['aria-label']==='Select Manual');
 assert(a&&b&&m);assert.equal(m.disabled,true);assert.equal(b.checked,false);
 assert.match(m.title,/Manual action only/);
 assert.match(a.title,/Selectable/);
 state.cleanup_enabled=false;vm.runInContext('drawRows()',context);
 assert.equal(element('rows').children[0].children[0].children[0].disabled,true);
 assert.match(vm.runInContext('decisionReason(state.rows[0])',context),/RUN_TESTS/);
 state.cleanup_enabled=true;
 assert.match(vm.runInContext("decisionReason({...state.rows[0],eligible_files:0})",context),/No eligible/);
 assert.match(vm.runInContext("reasonSummary({...state.rows[0],eligibility_reasons:{age:2,extension:4}})",context),/Too recent.*2.*Extension not allowed: 4/);
 vm.runInContext('drawRows()',context);
 const a2=element('rows').children.flatMap(tr=>tr.children.flatMap(td=>td.children)).find(x=>x.attrs?.['aria-label']==='Select A');
 a2.checked=true;a2.listeners.change();
 assert.equal(element('preview').disabled,false);
 await element('preview').onclick();assert.equal(element('confirm').open,true);assert.equal(element('execute').disabled,true);
 element('abort').onclick();assert.equal(cleanupCalls,0);
 await element('preview').onclick();
 element('phrase').value='WRONG';element('phrase').oninput();assert.equal(element('execute').disabled,true);
 element('phrase').value='CLEAN SELECTED';element('phrase').oninput();assert.equal(element('execute').disabled,true);
 const file=element('plan-files').children[0].children[0].children[0];assert.equal(file.checked,false);element('select-preview-all').onclick();assert.equal(file.checked,true);element('clear-preview-all').onclick();assert.equal(file.checked,false);assert.equal(element('execute').disabled,true);file.checked=true;file.listeners.change();assert.equal(element('execute').disabled,false);
 await element('execute').onclick();assert.equal(cleanupCalls,1);
 const tree={path:'fixture',bytes:23,files:2,direct_bytes:0,hidden_bytes:0,large_files:0,excluded:1,errors:0,allocated_bytes:24,allocation_unknown:0,duplicate_links:0,children_count:1,children:[{path:'fixture/sub',bytes:23,files:2,direct_bytes:23,hidden_bytes:0,large_files:0,excluded:0,errors:0,children_count:0,children:[]}]};
 context.treeFixture={drive:'fixture',tree,logical_bytes:23,files:2,entries:3,elapsed_s:1,hidden_bytes:0,excluded_entries:1,errors:0,depth_limited:0,status:'complete within allowed scope',allocation_requested:false,largest_folders:[]};
 vm.runInContext("drawHierarchy('hierarchy',[treeFixture])",context);
 const card=element('hierarchy').children[0];const outer=card.children.find(x=>x.tag==='details');const inner=outer.children.find(x=>x.tag==='details');
 const inspect=inner.children.find(x=>x.tag==='button');inspect.onclick();
 assert.equal(element('custom-paths').value,'fixture/sub');
 assert.equal(cleanupCalls,1);
 assert.match(vm.runInContext("reasonSummary({...state.rows[0],eligibility_reasons:{hard_link:2,identity_unavailable:1}})",context),/Multiple hard links: 2.*Actual file ID unavailable: 1/);
 assert(requests.every(r=>r.headers['X-Local-Token']==='test-token'));
 console.log('PASS: UI mock DOM/API — initial unselected, manual row disabled, exact checkbox plan, cancelled preview, typed confirmation, cleanup token and local auth header.');
})().catch(e=>{console.error(e);process.exitCode=1});
