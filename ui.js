'use strict';
const token=location.hash.slice(1);
for(const b of document.querySelectorAll('nav button[data-target]'))b.onclick=()=>document.getElementById(b.dataset.target).scrollIntoView({block:'start',behavior:'smooth'});
const $=id=>document.getElementById(id);
let state={phase:'idle',rows:[],drives:[],discovery:[]}, selected=new Set(), plan=null, pickedFiles=new Set(), previewInputs=[], lastScan=null;
let planning=false, submitting=false, expiresAt=0, requestError='', scrollResult=false;
let polling=false, ended=false, lastRendered='', lastHistoryEvent='', lastHierarchy='', lastCustom='', lastManaged='';
const fmt=n=>{n=Number(n)||0;return n>=1073741824?(n/1073741824).toFixed(2)+' GiB':n>=1048576?(n/1048576).toFixed(1)+' MiB':n>=1024?(n/1024).toFixed(1)+' KiB':n+' B'};
function node(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
function clear(id){$(id).replaceChildren()}
function td(tr,text,cls){const e=node('td',text,cls);tr.append(e);return e}
function add(parent,tag,text,cls){const el=node(tag,text,cls);parent.append(el);return el}
async function api(path,data={}){const r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-Local-Token':token},body:JSON.stringify(data),cache:'no-store'});let d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
function message(t,error=false){if(error){requestError=t;$('request-status').textContent=t;$('request-status').className='error'}else{$('job-message').textContent=t;$('job-message').className=''}}
function clearRequest(){requestError='';$('request-status').textContent=''}
function eligible(r){return state.cleanup_enabled===true && state.phase==='ready' && r.mode==='auto' && r.status==='complete' && r.eligible_files>0}
function decisionReason(r){
 if(r.status!=='complete')return 'Unavailable: '+r.status+' (no automatic cleanup).';
 if(r.mode==='manual')return 'Manual action only: use the supported command or settings below.';
 if(r.mode!=='auto')return 'Read-only: not approved for automatic deletion.';
 if(!r.eligible_files)return 'No eligible files passed both the automatic cleanup policy and native verification.';
 if(!state.cleanup_enabled)return 'Locked: launch START.cmd (automatic QA; RUN_TESTS.cmd is optional).';
 if(state.phase!=='ready')return 'Wait for a finished scan.';
 return 'Selectable: review and preview before confirming.';
}
const reasonLabels={manual:'Manual action',read_only:'Read-only',link_or_identity:'Old combined identity check',hard_link:'Multiple hard links',identity_unavailable:'Actual file ID unavailable',protected_attribute:'Protected / hidden / offline attribute',changed_during_scan:'Changed during scan',age:'Too recent (mtime/ctime)',extension:'Extension not allowed',readonly_attribute:'Read-only attribute',candidate:'Native-verified candidate',native_locked_or_denied:'In use or access denied',native_changed:'Changed before native verification',native_blocked:'Native safety check blocked',probe_budget:'Not verified within probe budget'};
function reasonSummary(r){
 if(r.mode!=='auto')return '';
 return Object.entries(r.eligibility_reasons||{}).filter(([,n])=>n>0).map(([key,n])=>(reasonLabels[key]||key)+': '+n.toLocaleString()).join(' · ');
}
function chosen(){return state.rows.filter(r=>selected.has(r.id)&&eligible(r))}
function updateSelection(){
 const candidates=state.rows.filter(r=>r.mode==='auto'&&r.status==='complete'&&r.eligible_files>0);const manual=state.rows.filter(r=>r.mode==='manual'&&r.status==='complete');$('candidate-summary').textContent=fmt(candidates.reduce((n,r)=>n+r.eligible_bytes,0))+' native-verified automatic candidates · '+fmt(manual.reduce((n,r)=>n+r.bytes,0))+' measured in manual-action locations (not guaranteed reclaimable)'+(state.cleanup_enabled?'':' · cleanup locked');
 const rows=chosen();$('selected-summary').textContent=rows.length+' selected categories · '+rows.reduce((n,r)=>n+r.eligible_files,0).toLocaleString()+' eligible files · '+fmt(rows.reduce((n,r)=>n+r.eligible_bytes,0));
 $('preview').disabled=!rows.length||planning||submitting;
}
function openRow(r,parent){if(['not present','protected','protected or inaccessible'].includes(r.status))return;const b=node('button','Open folder','small');b.addEventListener('click',async()=>{try{await api('open',{id:r.id})}catch(e){message(e.message,true)}});parent.append(b)}
function drawRows(){
 const filter=$('filter').value;clear('rows');
 let rows=state.rows.filter(r=>filter==='all'||filter==='eligible'&&r.mode==='auto'&&r.eligible_files>0||filter==='manual'&&r.mode==='manual'||filter==='present'&&r.status!=='not present');
 if(!rows.length){td(add($('rows'),'tr'),'No matching locations.').colSpan=5;updateSelection();return}
 rows.sort((a,b)=>b.bytes-a.bytes);
 for(const r of rows){
  const tr=add($('rows'),'tr');const c=td(tr);const input=node('input');input.type='checkbox';input.disabled=!eligible(r);input.checked=selected.has(r.id)&&eligible(r);input.setAttribute('aria-label','Select '+r.label);input.title=decisionReason(r);input.addEventListener('change',()=>{input.checked?selected.add(r.id):selected.delete(r.id);updateSelection()});c.append(input);
  const name=td(tr);add(name,'strong',r.label);add(name,'span',r.path,'path');openRow(r,name);
  td(tr,fmt(r.bytes)+' · '+r.files.toLocaleString()+' files','num');
  td(tr,fmt(r.eligible_bytes)+' · '+r.eligible_files.toLocaleString(),'num');
  const decision=td(tr);add(decision,'span',r.mode.toUpperCase()+' · '+r.status,'tag '+r.mode);add(decision,'p',decisionReason(r),'small');add(decision,'p',r.note,'small');
  const reasons=reasonSummary(r);if(reasons)add(decision,'p',reasons,'small');if(r.policy_matched_files!==undefined)add(decision,'p','Policy matches: '+r.policy_matched_files+' / '+fmt(r.policy_matched_bytes)+'; verified: '+r.eligible_files,'small');if(r.withheld_candidates)add(decision,'p',r.withheld_candidates+' matched files withheld because scan coverage was incomplete.','small');
  if(r.action){add(decision,'code',r.action,'path');
   if(r.action==='Windows Storage settings'){const b=add(decision,'button','Open Windows Storage','small');b.onclick=async()=>{try{await api('settings')}catch(e){message(e.message,true)}}}
   else {const b=add(decision,'button','Copy instruction','small');b.onclick=async()=>{try{await navigator.clipboard.writeText(r.action);message('Instruction copied; review before running.')}catch(e){message('Copy manually from the displayed instruction.',true)}}}
  }if(r.errors||r.skipped)add(decision,'p',r.errors+' errors; '+r.skipped+' skipped entries','small');
 }
 updateSelection();
}
function drawTree(parent,n,alloc,depth=0){
 const branch=add(parent,'details',undefined,'tree-node');if(depth===0)branch.open=true;
 const summary=add(branch,'summary',undefined,'tree-summary');
 const full=String(n.path), name=depth===0?full:full.split(/[\\/]/).filter(Boolean).pop()||full;
 const title=add(summary,'span',name,'tree-name');title.title=full;
 add(summary,'span',fmt(n.bytes)+' · '+n.files.toLocaleString()+' files','tree-size');
 if(depth>0)add(branch,'p',full,'path tree-path');
 if(alloc)add(branch,'p','Allocated measured: '+fmt(n.allocated_bytes)+' · '+n.allocation_unknown+' unmeasured · '+n.duplicate_links+' repeated hard-link paths','small');
 add(branch,'p','Direct files: '+fmt(n.direct_bytes)+' · Hidden: '+fmt(n.hidden_bytes)+' · Large (≥100 MiB): '+n.large_files+' · Excluded: '+n.excluded+' · Errors: '+n.errors,'small');
 if(depth>0){const drill=add(branch,'button','Inspect this folder','small');drill.onclick=()=>{$('custom-paths').value=n.path;message('Folder selected for a new read-only inspection. Click Scan safe caches or Deep local-drive audit.');$('audit').scrollIntoView?.({block:'start'});}}
 for(const child of n.children||[])drawTree(branch,child,alloc,depth+1);
 if(n.children_count>(n.children||[]).length)add(branch,'p',(n.children_count-(n.children||[]).length)+' additional child folders included in totals, not displayed here.','small');
}
function drawHierarchy(target,items){
 clear(target);
 for(const d of items||[]){
  const card=add($(target),'div',undefined,'drive');add(card,'strong',d.drive);
  if(!d.tree){add(card,'p',d.status);continue}
  add(card,'p',d.status+(d.stop_reason?' — '+d.stop_reason:'')+' · '+d.entries.toLocaleString()+' entries · '+d.elapsed_s+' s');
  add(card,'p','Logical measured: '+fmt(d.logical_bytes)+' · Hidden: '+fmt(d.hidden_bytes)+' · Exclusions: '+d.excluded_entries+' · Errors: '+d.errors+' · Depth-limited: '+d.depth_limited,'small');
  if(d.os_used_bytes!==null&&d.os_used_bytes!==undefined)add(card,'p','OS volume used: '+fmt(d.os_used_bytes)+' (not directly comparable to scanned logical size)','small');
  if(d.allocation_requested)add(card,'p','Allocated measured (deduplicated observed hard links): '+fmt(d.allocated_bytes)+' · '+d.allocation_unknown+' unavailable. Not total disk allocation or freeable space.','small');
  const types=(d.largest_types||[]).map(x=>x.name+': '+fmt(x.bytes)).join(' · ');if(types)add(card,'p',types,'small');
  drawTree(card,d.tree,d.allocation_requested);
  if(d.largest_folders?.length){const top=add(card,'details');add(top,'summary','Largest folders at any scanned depth (up to 50)');add(top,'p','Parent and child sizes overlap; do not add them.','small');for(const f of d.largest_folders){const row=add(top,'div',undefined,'tree-node');add(row,'p',f.path+' — '+fmt(f.bytes)+' · '+f.files.toLocaleString()+' files','small');const b=add(row,'button','Set as selected inspection','small');b.onclick=()=>{$('custom-paths').value=f.path;message('Selected for a read-only inspection. Run a scan.')}}}

 }
 if(!items?.length)add($(target),'p',target==='hierarchy'?'No deep results yet.':'No selected inspection.');
}
function drawManaged(){
 clear('managed-areas');for(const a of state.managed_areas||[])add($('managed-areas'),'p',a.label+' ('+a.path+') — '+(a.bytes===null?'Unavailable':fmt(a.bytes))+' · '+a.status+' · '+a.errors+' errors · '+a.skipped+' excluded','small');
 if(!state.managed_areas?.length)add($('managed-areas'),'p','No Windows-managed area measurements yet.');
}
function render(){
 $('status-pill').textContent=state.phase;$('gate').textContent=state.cleanup_enabled?'Startup integrity + Windows fixture QA passed. Cleanup requires explicit per-file selection.':'Cleanup locked: launch START.cmd on Windows to run automatic QA. Audit remains available.';message(state.message||'Ready',state.phase==='error');
 const busy=['scanning','cleaning'].includes(state.phase);
 $('rescan').disabled=busy; $('scan').disabled=busy;$('deep').disabled=busy;$('cancel').disabled=!busy;$('exit').disabled=busy;$('report').disabled=busy||!state.scan_id;
 const progress=state.cleanup_progress||{};$('job-progress').hidden=state.phase!=='cleaning';$('job-progress').max=progress.total||1;$('job-progress').value=progress.done||0;
 if(requestError)$('request-status').textContent=requestError;
 if(state.scan_id!==lastScan){selected.clear();lastScan=state.scan_id}
 if(state.phase!=='ready')selected.clear();
 clear('drives');
 for(const d of state.drives||[]){const box=add($('drives'),'div',undefined,'drive');add(box,'span',d.drive+(d.drive_type?' · '+d.drive_type:''));add(box,'strong',fmt(d.free)+' free');add(box,'span',fmt(d.total)+' total','meta');if(d.free<1073741824||d.free/d.total<.01)add(box,'p','Critical low space. Inspect largest folders; do not delete unknown files.','error');const bar=add(box,'div',undefined,'bar'+(d.free/d.total<.1?' low':''));const span=add(bar,'span');span.style.width=(d.total?Math.min(100,Math.max(0,d.used/d.total*100)):0)+'%'}
 if(!state.drives?.length)add($('drives'),'p','No local-drive data available.');
 const m=state.metrics||{};$('metrics').textContent=m.ram_total?'RAM free: '+fmt(m.ram_free)+' / '+fmt(m.ram_total)+' · Pagefile allocated: '+fmt(m.pagefile_allocated)+' · Used: '+fmt(m.pagefile_used):m.status||'';
 drawRows();
 const h=JSON.stringify(state.hierarchy||[]),c=JSON.stringify(state.custom_hierarchy||[]),mkey=JSON.stringify(state.managed_areas||[]);
 if(h!==lastHierarchy){lastHierarchy=h;drawHierarchy('hierarchy',state.hierarchy)}
 if(c!==lastCustom){lastCustom=c;drawHierarchy('custom-hierarchy',state.custom_hierarchy)}
 if(mkey!==lastManaged){lastManaged=mkey;drawManaged()}
 $('deep-coverage').textContent=state.deep_status==='running'?'Deep audit in progress; completed drives appear below.':state.deep_status?'Deep audit '+state.deep_status+'. Complete means within allowed scope only; see exclusions and errors for each drive.':'';
 const completeEvent=state.scan_id&&['ready','cleaned','cancelled'].includes(state.phase)?state.scan_id+':'+state.phase:'';
 if(completeEvent&&completeEvent!==lastHistoryEvent){lastHistoryEvent=completeEvent;history()}
 clear('results');
 if(state.cleanup){
  const c=state.cleanup;const removed=c.removed??c.rows.reduce((n,r)=>n+r.deleted,0);
  const headline=add($('results'),'div',removed?'Cleanup completed: '+removed+' confirmed removed':'No files removed','result-head '+(removed?'success':'warning'));
  add($('results'),'p',(c.selected??c.rows.reduce((n,r)=>n+(r.selected||0),0))+' selected · '+fmt(c.rows.reduce((n,r)=>n+r.logical_bytes,0))+' confirmed logical bytes removed.');
  for(const r of c.rows){add($('results'),'strong',r.label);add($('results'),'p',r.deleted+' removed · '+r.changed+' changed · '+r.blocked+' blocked · '+r.locked_or_denied+' locked/denied · '+r.not_confirmed+' unconfirmed · '+(r.recreated||0)+' recreated · '+(r.error||0)+' errors · '+r.cancelled+' cancelled','small')}
  for(const a of c.after||[]){const b=(c.before||[]).find(d=>d.drive===a.drive);if(b)add($('results'),'p',a.drive+' actual net free-space change: '+(a.free-b.free>=0?'+':'−')+fmt(Math.abs(a.free-b.free))+' (includes other system activity)')}
  if(c.file_results?.length){
   const wrap=add($('results'),'div',undefined,'table-wrap');const t=add(wrap,'table');const head=add(t,'thead');const hr=add(head,'tr');for(const h of ['Outcome','Exact file (local session)','Detail'])add(hr,'th',h);
   const body=add(t,'tbody');
   const descriptions={deleted:'Confirmed removed',changed:'Changed since preview',blocked:'Protected or policy blocked',locked_or_denied:'In use or permission denied',not_confirmed:'Deletion not confirmed',recreated:'Path now contains a new file; retained',cancelled:'Cancelled',error:'Operation error'};
   for(const f of c.file_results){const tr=add(body,'tr');add(td(tr),'span',descriptions[f.outcome]||f.outcome,'tag '+(f.outcome==='deleted'?'auto':'manual'));add(td(tr),'span',f.path,'path');td(tr,f.stage+(f.winerror?' · Windows error '+f.winerror:'')+' · '+fmt(f.bytes),'small')}
  }
  if(scrollResult){scrollResult=false;$('request-status').textContent=removed?removed+' files confirmed removed.':'No files removed. See results.';$('request-status').className=removed?'success':'error';$('cleanup-result').scrollIntoView?.({block:'start',behavior:'smooth'})}
 }else if(state.phase==='cleaning')add($('results'),'p','Cleanup request accepted. Validating selected files…');
 else add($('results'),'p','No cleanup performed in this scan.');
 if(state.log_warning)add($('results'),'p',state.log_warning,'error');
}
async function poll(){if(ended||polling)return;polling=true;try{state=await api('state');const serial=JSON.stringify(state);if(serial!==lastRendered){lastRendered=serial;render()}}catch(e){message(e.message,true)}finally{polling=false}}
async function runScan(deep){try{clearRequest();if(deep&&!confirm('Deep audit recursively measures allowed local-drive folders, including ordinary hidden entries. Private/system stores and reparse/cloud entries remain excluded. It can take minutes and cannot delete anything. Continue?'))return;selected.clear();const custom_paths=$('custom-paths').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);if(custom_paths.length&&!confirm('Inspect only the selected folder metadata? These folders cannot be cleaned automatically.'))return;await api('scan',{deep,exclusions:$('exclusions').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),custom_paths,deep_budget:$('deep-budget').value||'standard',include_removable:$('include-removable').checked,allocation:$('allocation').checked});await poll()}catch(e){message(e.message,true)}}
$('scan').onclick=()=>runScan(false);$('rescan').onclick=()=>runScan(false);$('deep').onclick=()=>runScan(true);
$('cancel').onclick=async()=>{try{await api('cancel')}catch(e){message(e.message,true)}};
$('settings').onclick=async()=>{try{await api('settings')}catch(e){message(e.message,true)}};
$('filter').onchange=drawRows;$('clear').onclick=()=>{selected.clear();drawRows()};
function updatePlanSelection(){
 const files=(plan?.files||[]).filter(f=>pickedFiles.has(f.id));
 $('plan-summary').textContent=files.length+' files selected · '+fmt(files.reduce((n,f)=>n+f.bytes,0));
 const left=Math.max(0,Math.ceil((expiresAt-Date.now())/1000));$('plan-expiry').textContent=left?'Preview valid for '+left+' s':'Preview expired; close and preview again.';
 $('execute').disabled=submitting||!left||!files.length||$('phrase').value.trim()!=='CLEAN SELECTED';
}
$('preview').onclick=async()=>{if(planning||submitting)return;planning=true;clearRequest();try{
 $('preview').disabled=true;
 plan=await api('plan',{scan_id:state.scan_id,ids:chosen().map(r=>r.id)});expiresAt=Date.now()+1000*plan.expires_seconds;$('plan-error').textContent='';
 clear('plan-rows');clear('plan-files');pickedFiles=new Set();previewInputs=[];
 for(const r of plan.rows){add($('plan-rows'),'strong',r.label+' — '+r.files+' files, '+fmt(r.bytes));add($('plan-rows'),'p',r.path,'path')}
 add($('plan-rows'),'p','Recheck rejected: '+plan.rejected+' · Outside this batch: '+plan.remaining+' · Preview expires in '+plan.expires_seconds+' seconds. Only displayed and checked files can be removed.','small');
 for(const f of plan.files){
  const row=add($('plan-files'),'div',undefined,'candidate-file');
  const label=add(row,'label',undefined,'check');const input=node('input');input.type='checkbox';input.checked=false;previewInputs.push([input,f.id]);input.setAttribute('aria-label','Select exact file '+f.id);label.append(input);add(label,'strong',fmt(f.bytes));
  input.addEventListener('change',()=>{input.checked?pickedFiles.add(f.id):pickedFiles.delete(f.id);updatePlanSelection()});
  add(row,'p',f.path,'path');add(row,'p','Modified: '+f.modified+' · Created: '+(f.created||'unavailable')+' · Creation/change: '+f.created_or_changed+' · Links: '+f.links+' · Minimum timestamp age: '+f.min_age_days+' days','small');
 }
 $('phrase').value='';updatePlanSelection();$('confirm').showModal()
 }catch(e){message(e.message,true)}finally{planning=false;updateSelection()}};
$('select-preview-all').onclick=()=>{if(!plan)return;for(const [input,id] of previewInputs){input.checked=true;pickedFiles.add(id)}updatePlanSelection()};
$('clear-preview-all').onclick=()=>{for(const [input] of previewInputs)input.checked=false;pickedFiles.clear();updatePlanSelection()};
$('phrase').oninput=updatePlanSelection;
$('abort').onclick=()=>{if(submitting)return;$('confirm').close();plan=null;pickedFiles.clear()};
$('confirm').addEventListener('cancel',e=>{if(submitting){e.preventDefault();return}plan=null;pickedFiles.clear()});
$('execute').onclick=async()=>{
 if(!plan||!pickedFiles.size||submitting||Date.now()>=expiresAt||$('phrase').value.trim()!=='CLEAN SELECTED')return;
 submitting=true;$('execute').disabled=true;$('abort').disabled=true;$('plan-error').textContent='Submitting exact file selection…';
 try{
  await api('cleanup',{token:plan.token,phrase:'CLEAN SELECTED',file_ids:[...pickedFiles]});
  plan=null;pickedFiles.clear();$('confirm').close();clearRequest();
  $('request-status').textContent='Cleanup accepted. Waiting for verified results.';$('request-status').className='success';
  scrollResult=true;await poll();
 }catch(e){
  // Preserve the reason until the user dismisses; a polling update cannot hide it.
  $('plan-error').textContent='Cleanup not accepted: '+e.message+' Review the error, close and preview again.';
  message('Cleanup not accepted: '+e.message,true);expiresAt=0;
 }finally{submitting=false;$('abort').disabled=false;updatePlanSelection()}
};
$('report').onclick=()=>{const safe=JSON.parse(JSON.stringify(state));if(safe.cleanup)delete safe.cleanup.file_results;const data=JSON.stringify(safe,null,2);const url=URL.createObjectURL(new Blob([data],{type:'application/json'}));const a=node('a');a.href=url;a.download='StorageSentry-report-'+new Date().toISOString().slice(0,10)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
async function history(){try{const d=await api('history');clear('history');for(const h of d.history){const tr=add($('history'),'tr');td(tr,h.time||'');td(tr,h.event||'');td(tr,h.drives.map(x=>x.drive+' '+fmt(x.free)).join(' · '));td(tr,fmt(h.cache_bytes))}if(!d.history.length)td(add($('history'),'tr'),'No local history yet.').colSpan=4;clear('growth');
 const g=d.growth;if(!g){add($('growth'),'p','Two audit snapshots are needed.')}else{add($('growth'),'p',g.from+' → '+g.to,'small');const delta=n=>(n>0?'+':n<0?'−':'')+fmt(Math.abs(n));for(const v of g.drives)add($('growth'),'p',v.drive+' net used change: '+delta(v.used_delta));for(const v of g.caches)add($('growth'),'p',v.label+': '+delta(v.delta),'small');if(!g.caches.length)add($('growth'),'p','No comparable cache-size change detected.','small')}}catch(e){message(e.message,true)}}
$('history-refresh').onclick=history;
$('exit').onclick=async()=>{try{await api('exit');ended=true;message('Local server stopped. You can close this browser tab.');for(const b of document.querySelectorAll('button'))b.disabled=true}catch(e){message(e.message,true)}};
if(!token){message('Session token missing. Open the URL displayed by START.cmd.',true);for(const b of document.querySelectorAll('button'))b.disabled=true}else{poll();history();setInterval(poll,1100);setInterval(()=>{if(plan&&!submitting)updatePlanSelection()},1000)}
