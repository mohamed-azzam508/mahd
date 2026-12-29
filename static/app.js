const $=id=>document.getElementById(id);
async function stats(){const r=await fetch('/api/public/stats');const d=await r.json();
$('stats').innerHTML=[['التجارب',d.total_experiences],['المرحلة',d.stage],['المستوى',d.level],['الادعاءات',d.claims_total],['المفاهيم',d.concepts_total],['المعتقدات',d.beliefs_total]].map(x=>`<div><div class="num">${x[1]}</div><div class="muted">${x[0]}</div></div>`).join('')}
async function loadState(){const r=await fetch('/api/state',{headers:{'X-API-Key':$('key').value}});const d=await r.json();
$('out').textContent=r.ok?JSON.stringify({total:d.total_experiences,stage:d.stage,level:d.level,experiences:d.experiences.map(e=>({id:e.id,topic:e.topic,status:e.status}))},null,2):JSON.stringify(d,null,2)}
async function feedTest(){const body={source_agent:'owner-test',topic:'اختبار بقاء تجريبي',lesson:'سجل تجريبي غير حساس لإثبات بقاء قاعدة البيانات بعد إعادة النشر والبحث عنه بمصدره.',confidence:.9,evidence:'اختبار موثق بطلب المالك'};
const r=await fetch('/api/feed',{method:'POST',headers:{'Content-Type':'application/json','X-API-Key':$('key').value},body:JSON.stringify(body)});
$('out').textContent=JSON.stringify(await r.json(),null,2);stats()}
document.addEventListener('DOMContentLoaded',()=>{$('load').addEventListener('click',loadState);$('feed').addEventListener('click',feedTest);stats()});
