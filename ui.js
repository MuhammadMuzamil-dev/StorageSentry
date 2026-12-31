'use strict';
const token=location.hash.slice(1);
const $=id=>document.getElementById(id);
let state={phase:'idle',rows:[],drives:[],discovery:[]}, selected=new Set(), plan=null, lastScan=null;
let polling=false, ended=false, lastRendered='', lastHistoryEvent='';
const fmt=n=>{n=Number(n)||0;return n>=1073741824?(n/1073741824).toFixed(2)+' GiB':n>=1048576?(n/1048576).toFixed(1)+' MiB':n>=1024?(n/1024).toFixed(1)+' KiB':n+' B'};
function node(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
function clear(id){$(id).replaceChildren()}
function td(tr,text,cls){const e=node('td',text,cls);tr.append(e);return e}
function add(parent,tag,text,cls){const el=node(tag,text,cls);parent.append(el);return el}
async function api(path,data={}){const r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-Local-Token':token},body:JSON.stringify(data),cache:'no-store'});let d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
function message(t,error=false){$('job-message').textContent=t;$('job-message').className=error?'error':''}
function eligible(r){return state.cleanup_enabled===true && state.phase==='ready' && r.mode==='auto' && r.status==='complete' && r.eligible_files>0}
function decisionReason(r){
 if(r.status!=='complete')return 'Unavailable: '+r.status+' (no automatic cleanup).';
 if(r.mode==='manual')return 'Manual action only: use the supported command or settings below.';
 if(r.mode!=='auto')return 'Read-only: not approved for automatic deletion.';
 if(!r.eligible_files)return 'No eligible files matched the automatic cleanup policy.';
 if(!state.cleanup_enabled)return 'Locked: run RUN_TESTS.cmd, then restart.';
 if(state.phase!=='ready')return 'Wait for a finished scan.';
 return 'Selectable: review and preview before confirming.';
}
const reasonLabels={manual:'Manual action',read_only:'Read-only',link_or_identity:'Multiple links or unknown identity',age:'Too recent (mtime/ctime)',extension:'Extension not allowed',readonly_attribute:'Read-only attribute',candidate:'Matched file policy'};
function reasonSummary(r){
 if(r.mode!=='auto')return '';
 return Object.entries(r.eligibility_reasons||{}).filter(([,n])=>n>0).map(([key,n])=>(reasonLabels[key]||key)+': '+n.toLocaleString()).join(' · ');
}
function chosen(){return state.rows.filter(r=>selected.has(r.id)&&eligible(r))}
function updateSelection(){
 const rows=chosen();$('selected-summary').textContent=rows.length+' selected categories · '+rows.reduce((n,r)=>n+r.eligible_files,0).toLocaleString()+' eligible files · '+fmt(rows.reduce((n,r)=>n+r.eligible_bytes,0));
 $('preview').disabled=!rows.length;
}
function openRow(r,parent){if(['not present','protected','protected or inaccessible'].includes(r.status))return;const b=node('button','Open folder','small');b.addEventListener('click',async()=>{try{await api('open',{id:r.id})}catch(e){message(e.message,true)}});parent.append(b)}
function drawRows(){
 const filter=$('filter').value;clear('rows');
 let rows=state.rows.filter(r=>filter==='all'||filter==='eligible'&&eligible(r)||filter==='manual'&&r.mode==='manual'||filter==='present'&&r.status!=='not present');
 if(!rows.length){td(add($('rows'),'tr'),'No matching locations.').colSpan=5;updateSelection();return}
 rows.sort((a,b)=>b.bytes-a.bytes);
 for(const r of rows){
  const tr=add($('rows'),'tr');const c=td(tr);const input=node('input');input.type='checkbox';input.disabled=!eligible(r);input.checked=selected.has(r.id)&&eligible(r);input.setAttribute('aria-label','Select '+r.label);input.title=decisionReason(r);input.addEventListener('change',()=>{input.checked?selected.add(r.id):selected.delete(r.id);updateSelection()});c.append(input);
  const name=td(tr);add(name,'strong',r.label);add(name,'span',r.path,'path');openRow(r,name);
  td(tr,fmt(r.bytes)+' · '+r.files.toLocaleString()+' files','num');
  td(tr,fmt(r.eligible_bytes)+' · '+r.eligible_files.toLocaleString(),'num');
  const decision=td(tr);add(decision,'span',r.mode.toUpperCase()+' · '+r.status,'tag '+r.mode);add(decision,'p',decisionReason(r),'small');add(decision,'p',r.note,'small');
  const reasons=reasonSummary(r);if(reasons)add(decision,'p',reasons,'small');if(r.withheld_candidates)add(decision,'p',r.withheld_candidates+' matched files withheld because scan coverage was incomplete.','small');
  if(r.action)add(decision,'code',r.action,'path');if(r.errors||r.skipped)add(decision,'p',r.errors+' errors; '+r.skipped+' skipped entries','small');
 }
 updateSelection();
}
function render(){
 $('status-pill').textContent=state.phase;$('gate').textContent=state.cleanup_enabled?'Cleanup gate: Windows fixture QA passed.':'Cleanup gate: locked. Run RUN_TESTS.cmd on Windows, then restart. Audit remains available.';message(state.message||'Ready',state.phase==='error');
 const busy=['scanning','cleaning'].includes(state.phase);
 $('scan').disabled=busy;$('deep').disabled=busy;$('cancel').disabled=!busy;$('exit').disabled=busy;$('report').disabled=busy||!state.scan_id;
 if(state.scan_id!==lastScan){selected.clear();lastScan=state.scan_id}
 if(state.phase!=='ready')selected.clear();
 clear('drives');
 for(const d of state.drives||[]){const box=add($('drives'),'div',undefined,'drive');add(box,'span',d.drive);add(box,'strong',fmt(d.free)+' free');add(box,'span',fmt(d.total)+' total','meta');const bar=add(box,'div',undefined,'bar'+(d.free/d.total<.1?' low':''));const span=add(bar,'span');span.style.width=(d.total?Math.min(100,Math.max(0,d.used/d.total*100)):0)+'%'}
 if(!state.drives?.length)add($('drives'),'p','No fixed-drive data available.');
 const m=state.metrics||{};$('metrics').textContent=m.ram_total?'RAM free: '+fmt(m.ram_free)+' / '+fmt(m.ram_total)+' · Pagefile allocated: '+fmt(m.pagefile_allocated)+' · Used: '+fmt(m.pagefile_used):m.status||'';
 drawRows();
 const completeEvent=state.scan_id&&['ready','cleaned','cancelled'].includes(state.phase)?state.scan_id+':'+state.phase:'';
 if(completeEvent&&completeEvent!==lastHistoryEvent){lastHistoryEvent=completeEvent;history()}
 clear('discovery');
 for(const r of state.discovery||[]){const tr=add($('discovery'),'tr');const cell=td(tr,r.path,'path');openRow(r,cell);td(tr,fmt(r.bytes),'num');td(tr,r.files.toLocaleString());td(tr,r.status+'; '+r.skipped+' skipped; '+r.errors+' errors')}
 if(!state.discovery?.length)td(add($('discovery'),'tr'),'No discovery results.').colSpan=4;
 const dis=state.discovery_status;$('discovery-note').textContent=dis?'Coverage: '+(dis.partial?'Partial/budget limited':'Completed within scope')+'; '+dis.skipped_roots+' skipped root entries.':'';
 clear('results');
 if(state.cleanup){const c=state.cleanup;for(const r of c.rows){add($('results'),'strong',r.label);add($('results'),'p',r.deleted+' confirmed removed · '+fmt(r.logical_bytes)+' logical · '+r.changed+' changed · '+r.blocked+' blocked · '+r.locked_or_denied+' locked/denied · '+r.not_confirmed+' not confirmed · '+r.cancelled+' cancelled')}
 for(const a of c.after||[]){const b=(c.before||[]).find(d=>d.drive===a.drive);if(b)add($('results'),'p',a.drive+' actual net free-space change: '+(a.free-b.free>=0?'+':'−')+fmt(Math.abs(a.free-b.free))+' (includes other system activity)')}
 }else add($('results'),'p','No cleanup performed.');
 if(state.log_warning)add($('results'),'p',state.log_warning,'error');
}
async function poll(){if(ended||polling)return;polling=true;try{state=await api('state');const serial=JSON.stringify(state);if(serial!==lastRendered){lastRendered=serial;render()}}catch(e){message(e.message,true)}finally{polling=false}}
async function runScan(deep){try{if(deep&&!confirm('Deep discovery scans metadata of non-protected top-level folders on fixed local drives. It excludes personal and system trees, is bounded, and cannot delete anything. Continue?'))return;selected.clear();const custom_paths=$('custom-paths').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);if(custom_paths.length&&!confirm('Inspect only the selected folder metadata? These folders cannot be cleaned automatically.'))return;await api('scan',{deep,exclusions:$('exclusions').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),custom_paths});await poll()}catch(e){message(e.message,true)}}
$('scan').onclick=()=>runScan(false);$('deep').onclick=()=>runScan(true);
$('cancel').onclick=async()=>{try{await api('cancel')}catch(e){message(e.message,true)}};
$('settings').onclick=async()=>{try{await api('settings')}catch(e){message(e.message,true)}};
$('filter').onchange=drawRows;$('clear').onclick=()=>{selected.clear();drawRows()};
$('preview').onclick=async()=>{try{plan=await api('plan',{scan_id:state.scan_id,ids:chosen().map(r=>r.id)});clear('plan-rows');for(const r of plan.rows){add($('plan-rows'),'strong',r.label+' — '+r.files+' files, '+fmt(r.bytes));add($('plan-rows'),'p',r.path,'path')}$('phrase').value='';$('execute').disabled=true;$('confirm').showModal()}catch(e){message(e.message,true)}};
$('phrase').oninput=()=>$('execute').disabled=$('phrase').value!=='CLEAN SELECTED';
$('abort').onclick=()=>{$('confirm').close();plan=null};
$('confirm').addEventListener('cancel',()=>{plan=null});
$('execute').onclick=async()=>{if(!plan)return;$('execute').disabled=true;try{await api('cleanup',{token:plan.token,phrase:$('phrase').value});plan=null;$('confirm').close();await poll()}catch(e){$('confirm').close();plan=null;message(e.message,true)}};
$('report').onclick=()=>{const data=JSON.stringify(state,null,2);const url=URL.createObjectURL(new Blob([data],{type:'application/json'}));const a=node('a');a.href=url;a.download='StorageSentry-report-'+new Date().toISOString().slice(0,10)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
async function history(){try{const d=await api('history');clear('history');for(const h of d.history){const tr=add($('history'),'tr');td(tr,h.time||'');td(tr,h.event||'');td(tr,h.drives.map(x=>x.drive+' '+fmt(x.free)).join(' · '));td(tr,fmt(h.cache_bytes))}if(!d.history.length)td(add($('history'),'tr'),'No local history yet.').colSpan=4}catch(e){message(e.message,true)}}
$('history-refresh').onclick=history;
$('exit').onclick=async()=>{try{await api('exit');ended=true;message('Local server stopped. You can close this browser tab.');for(const b of document.querySelectorAll('button'))b.disabled=true}catch(e){message(e.message,true)}};
if(!token){message('Session token missing. Open the URL displayed by START.cmd.',true);for(const b of document.querySelectorAll('button'))b.disabled=true}else{poll();history();setInterval(poll,1100)}
