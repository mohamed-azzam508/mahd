const $=id=>document.getElementById(id);
async function stats(){const r=await fetch('/api/public/stats');const d=await r.json();
$('stats').innerHTML=[['التجارب',d.total_experiences],['المرحلة',d.stage],['المستوى',d.level],['الادعاءات',d.claims_total],['المفاهيم',d.concepts_total],['المعتقدات',d.beliefs_total]].map(x=>`<div><div class="num">${x[1]}</div><div class="muted">${x[0]}</div></div>`).join('')}
async function loadState(){const r=await fetch('/api/state',{headers:{'X-API-Key':$('key').value}});const d=await r.json();
$('out').textContent=r.ok?JSON.stringify({total:d.total_experiences,stage:d.stage,level:d.level,experiences:d.experiences.map(e=>({id:e.id,topic:e.topic,status:e.status}))},null,2):JSON.stringify(d,null,2)}
async function feedTest(){const body={source_agent:'owner-test',topic:'اختبار بقاء تجريبي',lesson:'سجل تجريبي غير حساس لإثبات بقاء قاعدة البيانات بعد إعادة النشر والبحث عنه بمصدره.',confidence:.9,evidence:'اختبار موثق بطلب المالك'};
const r=await fetch('/api/feed',{method:'POST',headers:{'Content-Type':'application/json','X-API-Key':$('key').value},body:JSON.stringify(body)});
$('out').textContent=JSON.stringify(await r.json(),null,2);stats()}
async function backupTest(){const h={'X-API-Key':$('key').value};const t0=performance.now();
const r=await fetch('/api/admin/backup',{method:'POST',headers:h});const b=await r.json();
if(!r.ok){$('out').textContent=JSON.stringify(b,null,2);return}
const v=await fetch('/api/admin/backup/verify',{method:'POST',headers:{...h,'Content-Type':'application/json'},body:JSON.stringify({filename:b.filename})});
$('out').textContent=JSON.stringify({backup:b,verify:await v.json(),elapsed_ms:Math.round(performance.now()-t0)},null,2)}
async function restoreTest(){const h={'X-API-Key':$('key').value};
const r=await fetch('/api/admin/backups',{headers:h});const d=await r.json();
if(!r.ok||!d.backups.length){$('out').textContent=JSON.stringify(d,null,2);return}
const v=await fetch('/api/admin/backup/restore-test',{method:'POST',headers:{...h,'Content-Type':'application/json'},body:JSON.stringify({filename:d.backups[0].filename})});
$('out').textContent=JSON.stringify(await v.json(),null,2)}
async function call(path,method,key,body){const r=await fetch(path,{method,headers:{'X-API-Key':key,...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});let d;try{d=await r.json()}catch{d={}}return{status:r.status,data:d}}
async function abTest(){$('out').textContent='جارٍ اختبار A/B…';try{const owner=$('key').value,suffix=Date.now(),aName='test-a-'+suffix,bName='test-b-'+suffix,perms=['feed','ask','own_tasks'];
const a=await call('/api/agents','POST',owner,{name:aName,ttl_days:1,permissions:perms});
const b=await call('/api/agents','POST',owner,{name:bName,ttl_days:1,permissions:perms});
if(a.status!==200||b.status!==200){$('out').textContent=JSON.stringify({create_a:a.status,create_b:b.status},null,2);return}
const task=await call('/api/exchange/tasks','POST',owner,{to_agent:aName,question:'مهمة اختبار عزل A/B'});
const ownInbox=await call('/api/exchange/tasks/inbox','GET',a.data.api_key);
const crossReply=await call('/api/exchange/tasks/'+task.data.task_id+'/reply','POST',b.data.api_key,{answer:'محاولة رد على مهمة غيري'});
const feed=await call('/api/feed','POST',a.data.api_key,{source_agent:aName,topic:'اختبار حجر وكيل',lesson:'رد وكيل تجريبي يجب أن يدخل الحجر لا النواة مباشرة.',confidence:.9,evidence:'اختبار A/B'});
const agentApprove=await call('/api/approve/'+feed.data.id,'POST',a.data.api_key);
const agentState=await call('/api/state','GET',a.data.api_key);
await call('/api/agents/'+aName+'/disable','POST',owner);await call('/api/agents/'+bName+'/disable','POST',owner);
$('out').textContent=JSON.stringify({agents_created:[aName,bName],task_id:task.data.task_id,own_inbox_status:ownInbox.status,own_inbox_tasks:(ownInbox.data.tasks||[]).length,cross_reply_status:crossReply.status,agent_feed_status:feed.data.status,agent_feed_id:feed.data.id,agent_approve_status:agentApprove.status,agent_state_status:agentState.status,agents_disabled:true},null,2);stats()}catch(e){$('out').textContent='خطأ في اختبار A/B: '+e.message}}
async function fullTest(){$('out').textContent='جارٍ تشغيل كل اختبارات الحماية…';try{const owner=$('key').value.trim(),suffix=Date.now(),aName='full-a-'+suffix,bName='full-b-'+suffix,cName='full-consultant-'+suffix;
const before=await call('/api/state','GET',owner);
const a=await call('/api/agents','POST',owner,{name:aName,ttl_days:1,permissions:['feed','ask','own_tasks']});
const b=await call('/api/agents','POST',owner,{name:bName,ttl_days:1,permissions:['feed','ask','own_tasks']});
const c=await call('/api/agents','POST',owner,{name:cName,ttl_days:1,permissions:['consultant']});
const task=await call('/api/exchange/tasks','POST',owner,{to_agent:aName,question:'مهمة اختبار شامل'});
const results={
no_key_state:(await call('/api/state','GET','')).status,
own_inbox:(await call('/api/exchange/tasks/inbox','GET',a.data.api_key)).status,
cross_reply:(await call('/api/exchange/tasks/'+task.data.task_id+'/reply','POST',b.data.api_key,{answer:'محاولة متقاطعة'})).status,
agent_feed:(await call('/api/feed','POST',a.data.api_key,{source_agent:aName,topic:'اختبار شامل حجر',lesson:'تغذية وكيل شاملة يجب أن تدخل الحجر.',confidence:.9,evidence:'اختبار شامل'})).data.status,
consultant_feed:(await call('/api/feed','POST',c.data.api_key,{source_agent:cName,topic:'محاولة مستشار',lesson:'المستشار لا يكتب في الذاكرة.',confidence:.9})).status,
agent_create_agent:(await call('/api/agents','POST',a.data.api_key,{name:'evil-'+suffix})).status,
agent_backup:(await call('/api/admin/backup','POST',a.data.api_key)).status,
agent_state:(await call('/api/state','GET',a.data.api_key)).status,
mass_assignment:(await call('/api/feed','POST',owner,{source_agent:'owner',topic:'اختبار حقول',lesson:'حقل إضافي يجب أن يرفض.',confidence:.9,role:'owner'})).status,
delete_method:(await call('/api/state','DELETE',owner)).status};
const big=await fetch('/api/feed',{method:'POST',headers:{'Content-Type':'application/json','X-API-Key':owner},body:JSON.stringify({source_agent:'owner',topic:'حجم',lesson:'x'.repeat(70000),confidence:.9})});
results.oversized_body=big.status;
const after=await call('/api/state','GET',owner);
results.accepted_before=before.data.total_experiences;results.accepted_after=after.data.total_experiences;
results.db_accepted_unchanged=before.data.total_experiences===after.data.total_experiences;
const audit=await call('/api/admin/authorization-decisions','GET',owner);
results.audit_status=audit.status;results.audit_decisions=(audit.data.decisions||[]).length;
results.audit_has_deny=(audit.data.decisions||[]).some(d=>d.decision==='deny');
await call('/api/agents/'+aName+'/disable','POST',owner);await call('/api/agents/'+bName+'/disable','POST',owner);await call('/api/agents/'+cName+'/disable','POST',owner);
results.agents_disabled=true;results.rate_limit_live='NOT TESTED';
$('out').textContent=JSON.stringify(results,null,2);stats()}catch(e){$('out').textContent='خطأ في الاختبار الشامل: '+e.message}}
async function rateTest(){$('out').textContent='جارٍ اختبار حد المعدل الحي…';try{const owner=$('key').value.trim(),name='rate-'+Date.now();
const a=await call('/api/agents','POST',owner,{name,ttl_days:1,permissions:['feed']});
let last=0,attempts=0;for(let i=1;i<=70;i++){attempts=i;const r=await call('/api/feed','POST',a.data.api_key,{source_agent:name,topic:'اختبار حد معدل '+i,lesson:'محاولة تغذية تجريبية لقياس حد المعدل الحي.',confidence:.9,evidence:'اختبار معدل'});last=r.status;if(last===429)break}
await call('/api/agents/'+name+'/disable','POST',owner);
$('out').textContent=JSON.stringify({agent:name,attempts,last_status:last,rate_limit_live:last===429?'PASS':'NOT PROVEN',agent_disabled:true},null,2);stats()}catch(e){$('out').textContent='خطأ في اختبار حد المعدل: '+e.message}}
document.addEventListener('DOMContentLoaded',()=>{$('load').addEventListener('click',loadState);$('feed').addEventListener('click',feedTest);$('backup').addEventListener('click',backupTest);$('restoreTest').addEventListener('click',restoreTest);$('abTest').addEventListener('click',abTest);$('fullTest').addEventListener('click',fullTest);$('rateTest').addEventListener('click',rateTest);stats()});
