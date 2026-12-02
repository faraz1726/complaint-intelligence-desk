'use strict';
/* Complaint Intelligence Desk - rule-based, runs fully in the browser. Synthetic data only. */
const LOCS={"Connaught Place":[28.632,77.219],"Karol Bagh":[28.651,77.19],"Laxmi Nagar":[28.63,77.277],"Dwarka":[28.592,77.046],"Rohini":[28.738,77.082],"Saket":[28.522,77.21],"Janakpuri":[28.621,77.082],"Pitampura":[28.703,77.131],"Lajpat Nagar":[28.57,77.243],"Mayur Vihar":[28.608,77.295],"Nehru Place":[28.549,77.253],"Chandni Chowk":[28.656,77.23],"Vasant Kunj":[28.52,77.158],"Okhla":[28.545,77.275],"Shahdara":[28.673,77.289],"Uttam Nagar":[28.62,77.055],"Narela":[28.853,77.092],"Mehrauli":[28.52,77.185],"Preet Vihar":[28.641,77.295],"Paschim Vihar":[28.67,77.1]};
const TYPES={phone:{l:'Phone',c:'#36d1e8'},upi:{l:'UPI ID',c:'#b9a4ff'},url:{l:'Website',c:'#f9a8d4'},email:{l:'Email',c:'#fdba74'},account:{l:'Bank account',c:'#fde047'},amount:{l:'Amount',c:'#86efac'},date:{l:'Date',c:'#cbd5e1'},person:{l:'Person',c:'#93c5fd'},loc:{l:'Location',c:'#fca5a5'}};
const LINK=['phone','upi','url','email','account'];
const LV=[[75,'Critical','#ef4444'],[55,'High','#f97316'],[35,'Medium','#eab308'],[0,'Low','#22c55e']];
const CATS={
'UPI / Payment Fraud':{b:38,k:['upi','phonepe','gpay','google pay','paytm','debited','transferred','collect request','qr code','refund','cashback','scan','advance'],a:['Report on the NCRP portal / helpline 1930 so the bank can place a hold','Write to the beneficiary bank to freeze the credited account','Collect UPI transaction IDs, screenshots and call logs from the complainant']},
'Phishing / Fake Link':{b:35,k:['link','otp','click','kyc','website','apk','password','verify','sms','login'],a:['Request takedown of the reported website / link','Ask the bank to block the compromised card or account','Preserve the SMS, link and device details as evidence']},
'Loan App Harassment':{b:45,k:['loan app','loan','recovery','morphed','contacts','harass','repay','abusing','photos','agents'],a:['Identify the app and developer and request its removal','Preserve call recordings and morphed images','Trace the recovery-agent numbers and linked payment accounts']},
'Job / Investment Scam':{b:42,k:['job','work from home','part time','task','invest','trading','crypto','returns','telegram','whatsapp group','profit','commission'],a:['Freeze the accounts that received the deposits','Trace the Telegram / WhatsApp handles and the website host','Check whether the same account is used in other tasks-scam complaints']},
'Sextortion / Blackmail':{b:62,k:['video call','nude','blackmail','viral','threaten','extort','objectionable','recorded'],a:['Treat as urgent and advise the complainant not to pay','Preserve chat and call evidence, then block the accounts','Request account details and takedown from the platform']},
'Impersonation / Digital Arrest':{b:55,k:['police officer','cbi','customs','digital arrest','parcel','narcotics','arrest','courier','sim'],a:['Treat as urgent: ask the bank to hold the latest transfers','Record the caller numbers and video-call platform IDs','Advise the complainant that no agency arrests people over video call']},
'Theft / Snatching':{b:28,k:['stolen','snatched','theft','robbed','bike','chain','pickpocket','mobile phone'],a:['Register the offence with the local police station','Block the SIM and trace the IMEI of the device','Check nearby CCTV footage']}};
const MON='Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec';
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt=n=>'₹'+Math.round(n).toLocaleString('en-IN');
const lvl=s=>LV.find(x=>s>=x[0]);

function extract(text){
  const sp=[];
  const add=(t,s,e,v,key,num)=>{if(e<=s||sp.some(x=>s<x.e&&e>x.s))return;sp.push({t,s,e,v,key:key||v.toLowerCase(),num});};
  const scan=(t,re,f)=>{re.lastIndex=0;let m;while((m=re.exec(text))){const r=f(m);if(r)add(t,r.s,r.e,r.v,r.key,r.num);}};
  scan('email',/[\w.\-]+@[\w\-]+\.[a-z]{2,}(?:\.[a-z]{2,})?/gi,m=>({s:m.index,e:m.index+m[0].length,v:m[0]}));
  scan('url',/\b(?:https?:\/\/)?(?:[a-z0-9\-]+\.)+(?:com|in|net|org|co|xyz|link|app|info|online|site|top|club)\b(?:\/[^\s,;)]*)?/gi,m=>{const v=m[0].replace(/[.,;:)]+$/,'');return{s:m.index,e:m.index+v.length,v,key:v.toLowerCase().replace(/^https?:\/\//,'').replace(/\/$/,'')};});
  scan('upi',/(?<![\w.])[\w.\-]{2,}@[a-z]{2,}(?![\w\-])/gi,m=>({s:m.index,e:m.index+m[0].length,v:m[0]}));
  scan('account',/(?:a\/c|account)(?:\s*(?:no\.?|number))?\s*:?\s*(\d{9,18})/gi,m=>{const o=m.index+m[0].indexOf(m[1]);return{s:o,e:o+m[1].length,v:m[1],key:m[1]};});
  scan('phone',/(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)/g,m=>({s:m.index,e:m.index+m[0].length,v:m[0].trim(),key:m[0].replace(/\D/g,'').slice(-10)}));
  scan('amount',/(?:₹|Rs\.?|INR)\s?[\d,]+(?:\.\d+)?(?:\s?(?:lakhs?|crores?))?/gi,m=>{const v=m[0].replace(/,+$/,'');let n=parseFloat(v.replace(/^(?:₹|Rs\.?|INR)/i,'').replace(/[^\d.]/g,''))||0;if(/lakh/i.test(v))n*=1e5;if(/crore/i.test(v))n*=1e7;return{s:m.index,e:m.index+v.length,v,num:n};});
  scan('date',new RegExp('\\b\\d{1,2}[\\/-]\\d{1,2}[\\/-]\\d{2,4}\\b|\\b\\d{1,2}\\s(?:'+MON+')[a-z]*\\.?\\s\\d{4}\\b','gi'),m=>({s:m.index,e:m.index+m[0].length,v:m[0]}));
  scan('person',/\b(?:Mr|Mrs|Ms|Shri|Smt|Dr)\.?\s+[A-Z][a-z]+(?:\s[A-Z][a-z]+)?/g,m=>({s:m.index,e:m.index+m[0].length,v:m[0]}));
  scan('loc',new RegExp('\\b('+Object.keys(LOCS).join('|')+')\\b','gi'),m=>({s:m.index,e:m.index+m[0].length,v:Object.keys(LOCS).find(k=>k.toLowerCase()===m[0].toLowerCase()),key:m[0].toLowerCase()}));
  return sp.sort((a,b)=>a.s-b.s);
}
function classify(text){
  const t=text.toLowerCase();let best=null,bs=0;
  for(const [n,c] of Object.entries(CATS)){const h=c.k.filter(k=>t.includes(k)).length;if(h>bs){bs=h;best=n;}}
  return best?{cat:best,hits:bs}:{cat:'General / Other',hits:0};
}
function findLinks(ents,exclude){
  const out=[];
  REG.forEach(r=>{if(r.id===exclude)return;const sh=r.a.ents.filter(x=>LINK.includes(x.t)&&ents.some(e=>e.t===x.t&&e.key===x.key));if(sh.length)out.push({c:r,shared:sh});});
  return out;
}
function analyse(text,exclude){
  const ents=extract(text),{cat,hits}=classify(text);
  const amount=Math.max(0,...ents.filter(e=>e.t==='amount').map(e=>e.num));
  const links=findLinks(ents,exclude);const t=text.toLowerCase();
  let s=(CATS[cat]?CATS[cat].b:15);
  s+=amount>=500000?30:amount>=100000?20:amount>=10000?10:0;
  if(/senior citizen|elderly|minor|student|widow/.test(t))s+=8;
  if(/threat|blackmail|viral|morphed|arrest/.test(t))s+=6;
  s+=Math.min(20,links.length*7);
  s=Math.min(100,s);
  return{ents,cat,conf:Math.min(97,45+hits*9),amount,links,score:s,level:lvl(s)};
}
function summarise(a){
  const g=t=>a.ents.find(e=>e.t===t),p=g('person'),d=g('date'),l=g('loc');
  const ids=a.ents.filter(e=>LINK.includes(e.t)).map(e=>e.v);
  let s=`${p?p.v:'The complainant'} reports a suspected ${a.cat.toLowerCase()} case`+(a.amount?` involving ${fmt(a.amount)}`:'')+(d?` on ${d.v}`:'')+(l?` in the ${l.v} area`:'')+'. ';
  s+=`Suspect identifiers noted: ${ids.length?ids.join(', '):'none found in the text'}. `;
  s+=a.links.length?`Some of these also appear in ${a.links.length} earlier complaint(s) (${a.links.map(x=>x.c.id).join(', ')}), pointing to a possible repeat offender or organised network. `:'No match with earlier registered complaints. ';
  return s+`Suggested priority: ${a.level[1]} (${a.score}/100).`;
}

/* ---------- synthetic seed data ---------- */
const SEED=[
"My name is Mr. Rajesh Kumar from Laxmi Nagar. On 12/11/2026 I got a call from 9810055501 saying my electricity refund of Rs. 4,850 was pending. He sent a collect request on PhonePe from quickrefund@okaxis and Rs. 48,500 was debited from my account.",
"Ms. Anita Sharma, Janakpuri. A caller (+91 98100 55501) promised cashback and asked me to scan a QR code. I paid Rs. 12,000 via Google Pay to quickrefund@okaxis on 14/11/2026. No refund came.",
"Mr. Imran Qureshi of Okhla reports that on 15-11-2026 he received a refund link, scanned the QR code and Rs. 76,000 was transferred to quickrefund@okaxis. Caller number 9810055501.",
"Shri Harbans Singh, a senior citizen from Rohini, was told by a caller on 9810055501 that his gas subsidy refund was stuck. He shared an OTP and lost Rs. 2,35,000 on 16/11/2026 through UPI.",
"Ms. Pooja Verma, Dwarka. I installed a loan app from instaloan-fast.in/apply and borrowed Rs. 5,000. Recovery agents from 9873300044 are harassing me and sending morphed photos to my contacts. Date 10/11/2026.",
"Mr. Vikas Mehta, Uttam Nagar. Took an instant loan via instaloan-fast.in/apply, repaid double, but recovery calls from +91 9873300044 keep abusing me and threaten to send morphed photos to my contacts. Lost Rs. 18,000.",
"Ms. Neha Gupta, Pitampura. Loan app agents (9873300044) threatened to circulate my photos to all contacts if I do not repay Rs. 9,500 immediately.",
"Mr. Arjun Nair, Saket. A part time job offer on Telegram from 9650011122 asked me to complete tasks and invest for commission. The site jobs-amazon-wfh.com showed profit but I lost Rs. 1,45,000 on 05/11/2026. Payments went to account 123456789012.",
"Ms. Kavita Joshi, Mayur Vihar. Work from home job on a WhatsApp group run by 9650011122. I invested Rs. 62,000 on jobs-amazon-wfh.com for task returns and withdrawals were blocked. Date 08-11-2026.",
"Dr. Suresh Rao, Vasant Kunj. A caller claiming to be a CBI officer said a parcel in my name had narcotics and kept me on a video call for two days, a digital arrest. I transferred Rs. 7,80,000 on 18/11/2026 to account 4455667788990.",
"Mr. Rohit Bansal, Narela. On 17/11/2026 a woman recorded our video call and now threatens to make the objectionable video viral unless I pay Rs. 25,000 to rohitfun@ybl. Contact 7011223344.",
"Mrs. Sunita Devi, Karol Bagh. I got an SMS asking for KYC update with link sbi-kyc-update.in, entered my OTP and password, and Rs. 31,200 was debited on 19/11/2026. Sender mobile 8800112233.",
"Ms. Meera Kapoor, Shahdara. I opened the link sbi-kyc-update.in, updated my KYC and lost Rs. 15,000 on 21/11/2026 through UPI.",
"Mr. Deepak Arora, Chandni Chowk. A seller asked me to pay advance via PhonePe to dealz.arora@paytm. Rs. 8,900 transferred on 21/11/2026 and phone 9911220033 is now switched off.",
"Mr. Gaurav Malhotra, Connaught Place. My mobile phone was snatched by two bike-borne men near Connaught Place on 20/11/2026 evening."
].map((text,i)=>({id:'CMP-2026-'+String(i+1).padStart(3,'0'),text,ts:'2026-11-'+String(10+Math.floor(i*1.2)).padStart(2,'0')}));

const KEY='cid_register_v1';let REG=[];
function load(){let raw=null;try{raw=JSON.parse(localStorage.getItem(KEY));}catch(e){}
  const base=Array.isArray(raw)&&raw.length?raw:SEED;REG=base.map(r=>({...r,a:null}));rebuild();}
function persist(){try{localStorage.setItem(KEY,JSON.stringify(REG.map(({id,text,ts})=>({id,text,ts}))));}catch(e){}}
function rebuild(){REG.forEach(r=>r.a={ents:extract(r.text),cat:'',links:[]});REG.forEach(r=>{r.a=analyse(r.text,r.id);});}
function nextId(){const n=Math.max(0,...REG.map(r=>parseInt(r.id.slice(-3),10)||0))+1;return 'CMP-2026-'+String(n).padStart(3,'0');}

/* ---------- aggregates ---------- */
function clusters(){
  const par={};const f=x=>par[x]===x?x:(par[x]=f(par[x]));REG.forEach(r=>par[r.id]=r.id);
  const idx={};REG.forEach(r=>r.a.ents.filter(e=>LINK.includes(e.t)).forEach(e=>{(idx[e.t+':'+e.key]=idx[e.t+':'+e.key]||{t:e.t,v:e.v,ids:[]}).ids.push(r.id);}));
  const shared=Object.values(idx).filter(x=>x.ids.length>1);
  shared.forEach(x=>x.ids.slice(1).forEach(i=>par[f(i)]=f(x.ids[0])));
  const comp={};REG.forEach(r=>(comp[f(r.id)]=comp[f(r.id)]||[]).push(r.id));
  return{shared:shared.sort((a,b)=>b.ids.length-a.ids.length),groups:Object.values(comp).filter(g=>g.length>1)};
}
const pill=l=>`<span class="pill" style="background:${l[2]}">${l[1]}</span>`;
const $=s=>document.querySelector(s);

/* ---------- views ---------- */
let cur=null,view='dash';
function toast(m){const t=document.createElement('div');t.className='toast';t.textContent=m;document.body.appendChild(t);setTimeout(()=>t.remove(),2200);}
function vDash(){
  const cl=clusters(),tot=REG.reduce((s,r)=>s+r.a.amount,0),crit=REG.filter(r=>r.a.level[1]==='Critical').length;
  const cats={};REG.forEach(r=>cats[r.a.cat]=(cats[r.a.cat]||0)+1);
  const rows=Object.entries(cats).sort((a,b)=>b[1]-a[1]),mx=rows[0]?rows[0][1]:1;
  const q=[...REG].sort((a,b)=>b.a.score-a.a.score).slice(0,7);
  return `<section class="hero"><div><h2>Turn a raw complaint into a reviewed case in seconds</h2>
  <p>Officers paste a complaint. The desk pulls out the phone numbers, UPI IDs, websites and amounts, sorts the complaint, scores its priority, writes a summary and shows which earlier complaints share the same identifiers.</p>
  <div class="steps"><span>Extract details</span><span>Classify</span><span>Score priority</span><span>Summarise</span><span>Link repeat offenders</span></div>
  <div class="row"><button class="btn" data-act="go" data-v="analyse">Analyse a complaint</button><button class="btn ghost" data-act="go" data-v="graph">See the link graph</button></div></div>
  <div class="card"><h3>Repeat identifiers across complaints</h3>${cl.shared.slice(0,5).map(x=>`<div class="link"><b style="color:${TYPES[x.t].c}">${TYPES[x.t].l}</b> ${esc(x.v)}<br><small>appears in ${x.ids.length} complaints: ${x.ids.join(', ')}</small></div>`).join('')||'<div class="empty">No shared identifiers yet.</div>'}</div></section>
  <div class="grid k4"><div class="card kpi"><b data-count="${REG.length}">0</b><span>complaints in register</span></div>
  <div class="card kpi"><b data-count="${tot}" data-money="1">0</b><span>total amount reported</span></div>
  <div class="card kpi"><b data-count="${cl.groups.length}">0</b><span>linked networks found</span></div>
  <div class="card kpi"><b data-count="${crit}">0</b><span>critical priority</span></div></div>
  <div class="grid g2" style="margin-top:16px"><div class="card"><h3>Complaints by category</h3>${rows.map(([n,c])=>`<div class="bar"><span>${n}</span><i style="width:${c/mx*100}%"></i><b>${c}</b></div>`).join('')}</div>
  <div class="card"><h3>Priority queue</h3><table><tr><th>Case</th><th>Category</th><th>Score</th></tr>${q.map(r=>`<tr class="click" data-act="open" data-id="${r.id}"><td>${r.id.slice(-3)}</td><td>${r.a.cat}</td><td>${pill(r.a.level)} ${r.a.score}</td></tr>`).join('')}</table></div></div>`;
}
const SAMPLES=['My name is Mr. Karan Malik from Rohini. On 22/11/2026 a caller from 9810055501 said I won cashback and sent a collect request from quickrefund@okaxis. Rs. 29,500 was debited via PhonePe.','Ms. Divya Rana, Dwarka. I got a part time job message on Telegram from 9650011122 and invested Rs. 40,000 on jobs-amazon-wfh.com. They stopped replying on 23/11/2026.','Mr. Sandeep Yadav, Mehrauli. A new number 9000011111 called, claimed to be from customs and said a parcel had drugs. I was told to transfer Rs. 3,20,000 to account 998877665544 to avoid arrest.'];
function vAnalyse(){
  return `<div class="grid g2"><div class="card"><h3>Paste a complaint</h3><textarea id="txt" placeholder="Paste the complaint text here (English)…" aria-label="Complaint text"></textarea>
  <div class="row"><button class="btn" data-act="run">Analyse complaint</button><button class="btn ghost" data-act="clear">Clear</button><span style="color:var(--mu);font-size:13px">Try a sample:</span>${SAMPLES.map((s,i)=>`<button class="chip" data-act="sample" data-i="${i}">Sample ${i+1}</button>`).join('')}</div></div>
  <div class="card"><h3>How to read the result</h3><p style="color:var(--mu)">Highlighted words show what was extracted. The priority ring combines the type of crime, the amount, vulnerable victims, threats and how many earlier complaints share the same identifiers. The officer decides what happens next.</p>
  <div class="legend">${Object.values(TYPES).map(t=>`<span><i style="background:${t.c}"></i>${t.l}</span>`).join('')}</div></div></div><div id="out" style="margin-top:16px"></div>`;
}
function renderResult(text){
  const a=analyse(text,null);cur={text,a};
  let h='',p=0;a.ents.forEach(e=>{h+=esc(text.slice(p,e.s))+`<mark style="background:${TYPES[e.t].c}" title="${TYPES[e.t].l}">${esc(text.slice(e.s,e.e))}</mark>`;p=e.e;});h+=esc(text.slice(p));
  const ids=a.ents.filter(e=>LINK.includes(e.t));
  $('#out').innerHTML=`<div class="grid g2"><div class="card"><h3>Extracted details</h3><div class="hl">${h}</div>
  <table style="margin-top:12px"><tr><th>Type</th><th>Value</th></tr>${a.ents.filter(e=>!['person'].includes(e.t)||1).map(e=>`<tr><td style="color:${TYPES[e.t].c}">${TYPES[e.t].l}</td><td>${esc(e.v)}</td></tr>`).join('')||'<tr><td colspan=2 class="empty">Nothing recognised.</td></tr>'}</table></div>
  <div class="card"><h3>Assessment</h3><div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div class="gauge" style="--p:${a.score};--c:${a.level[2]}"><div>${a.score}<small>${a.level[1]}</small></div></div>
  <div><b>${a.cat}</b><br><span style="color:var(--mu)">Match strength ${a.conf}%</span>${a.amount?`<br><span style="color:var(--mu)">Largest amount ${fmt(a.amount)}</span>`:''}</div></div>
  <h3 style="margin-top:16px">Suggested summary</h3><div class="sum" id="sumtxt">${esc(summarise(a))}</div>
  <h3 style="margin-top:16px">Suggested next steps</h3><ul class="act">${(CATS[a.cat]?CATS[a.cat].a:['Route to the concerned police station for review']).map(x=>`<li>${x}</li>`).join('')}</ul>
  <div class="row"><button class="btn" data-act="save">Add to register</button><button class="btn ghost" data-act="copy">Copy summary</button></div></div></div>
  <div class="card" style="margin-top:16px"><h3>Links to earlier complaints</h3>${a.links.length?a.links.map(l=>`<div class="link"><b>${l.c.id}</b> · ${l.c.a.cat} · ${l.c.a.level[1]}<br>Shares: ${l.shared.map(s=>`<span style="color:${TYPES[s.t].c}">${esc(s.v)}</span>`).join(', ')}</div>`).join(''):`<div class="ok">${ids.length?'No match with earlier complaints.':'No phone, UPI, website or account identifiers found to compare.'}</div>`}</div>`;
  $('#out').scrollIntoView({behavior:'smooth',block:'start'});
}
function vReg(q=''){
  const rs=REG.filter(r=>(r.id+r.text+r.a.cat).toLowerCase().includes(q.toLowerCase()));
  return `<div class="card"><h3>Complaint register (${REG.length})</h3><div class="row" style="margin:0 0 12px"><input type="search" id="q" placeholder="Search by ID, category, number, UPI ID…" value="${esc(q)}" aria-label="Search register" style="max-width:380px"><button class="btn ghost" data-act="csv">Export CSV</button><button class="btn ghost" data-act="reset">Reset demo data</button></div>
  <div style="overflow-x:auto"><table><tr><th>ID</th><th>Date</th><th>Category</th><th>Priority</th><th>Amount</th><th>Links</th><th>Complaint</th><th></th></tr>${rs.map(r=>`<tr><td>${r.id}</td><td>${r.ts}</td><td>${r.a.cat}</td><td>${pill(r.a.level)} ${r.a.score}</td><td>${r.a.amount?fmt(r.a.amount):'-'}</td><td>${r.a.links.length}</td><td style="max-width:360px;color:var(--mu)">${esc(r.text.slice(0,110))}…</td><td><button class="chip" data-act="del" data-id="${r.id}" aria-label="Delete ${r.id}">Delete</button></td></tr>`).join('')||'<tr><td colspan=8 class="empty">No complaints match your search.</td></tr>'}</table></div></div>`;
}
function vGraph(){
  return `<div class="grid g2"><div class="card"><h3>Who is connected to whom</h3><p style="color:var(--mu);margin-bottom:8px">Round dots are complaints (colour = priority). Squares are identifiers shared by two or more complaints. Click any dot for details.</p><svg id="svg" class="map" viewBox="0 0 900 540" role="img" aria-label="Complaint link graph"></svg></div>
  <div class="card"><h3>Details</h3><div id="gi" class="empty">Click a complaint or identifier.</div></div></div>`;
}
function drawGraph(){
  const W=900,H=540,cl=clusters(),ns=[],ed=[],seen={};
  cl.shared.forEach(x=>{const k=x.t+':'+x.v;ns.push({id:k,k:'e',x:0,y:0,t:x.t,v:x.v,n:x.ids.length});x.ids.forEach(i=>{if(!seen[i]){seen[i]=1;const r=REG.find(q=>q.id===i);ns.push({id:i,k:'c',r});}ed.push([k,i]);});});
  const by={};ns.forEach((n,i)=>{by[n.id]=n;const a=i/ns.length*6.283;n.x=W/2+Math.cos(a)*260;n.y=H/2+Math.sin(a)*190;n.vx=n.vy=0;});
  for(let it=0;it<320;it++){
    for(let i=0;i<ns.length;i++)for(let j=i+1;j<ns.length;j++){const a=ns[i],b=ns[j];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy+.1,f=3200/d2,d=Math.sqrt(d2);dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f;}
    ed.forEach(([u,v])=>{const a=by[u],b=by[v];const dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)+.1,f=(d-80)*.03;a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f;});
    ns.forEach(n=>{n.vx+=(W/2-n.x)*.004;n.vy+=(H/2-n.y)*.006;n.x=Math.max(40,Math.min(W-40,n.x+n.vx*.5));n.y=Math.max(40,Math.min(H-30,n.y+n.vy*.5));n.vx*=.8;n.vy*=.8;});
  }
  $('#svg').innerHTML=ed.map(([u,v])=>`<line x1="${by[u].x}" y1="${by[u].y}" x2="${by[v].x}" y2="${by[v].y}" stroke="#34457f" stroke-width="1.5"/>`).join('')+
  ns.map(n=>n.k==='e'?`<g data-act="node" data-id="${esc(n.id)}" style="cursor:pointer"><rect x="${n.x-13}" y="${n.y-13}" width="26" height="26" rx="5" fill="${TYPES[n.t].c}"/><text x="${n.x}" y="${n.y+4}" text-anchor="middle" font-size="11" font-weight="700" fill="#06101f">${n.n}</text><text x="${n.x}" y="${n.y+28}" text-anchor="middle" font-size="10.5" fill="#c9d3f2">${esc(n.v.length>22?n.v.slice(0,21)+'…':n.v)}</text></g>`:
  `<g data-act="node" data-id="${n.id}" style="cursor:pointer"><circle cx="${n.x}" cy="${n.y}" r="14" fill="${n.r.a.level[2]}" stroke="#0a1230" stroke-width="3"/><text x="${n.x}" y="${n.y+4}" text-anchor="middle" font-size="10" font-weight="700" fill="#06101f">${n.id.slice(-3)}</text></g>`).join('')+(ns.length?'':'<text x="450" y="270" text-anchor="middle" fill="#93a0c4">No shared identifiers yet</text>');
  window._gn=by;
}
function showNode(id){
  const r=REG.find(q=>q.id===id),box=$('#gi');box.className='';
  if(r){box.innerHTML=`<b>${r.id}</b> ${pill(r.a.level)}<p style="margin:8px 0;color:var(--mu)">${r.a.cat} · ${r.ts}</p><p>${esc(r.text)}</p>`;return;}
  const n=window._gn[id];if(n)box.innerHTML=`<b style="color:${TYPES[n.t].c}">${TYPES[n.t].l}</b> ${esc(n.v)}<p style="margin-top:8px;color:var(--mu)">Used in ${n.n} complaints. Possible repeat offender or network.</p>`;
}
function vMap(){
  const W=900,H=560,c={};REG.forEach(r=>{const l=r.a.ents.find(e=>e.t==='loc');if(l)(c[l.v]=c[l.v]||[]).push(r);});
  const X=g=>(g-76.95)/(77.35-76.95)*W,Y=g=>(28.9-g)/(28.9-28.45)*H,mx=Math.max(1,...Object.values(c).map(a=>a.length));
  const top=Object.entries(c).sort((a,b)=>b[1].length-a[1].length);
  return `<div class="grid g2"><div class="card"><h3>Where complaints come from</h3><svg class="map" viewBox="0 0 ${W} ${H}" role="img" aria-label="Schematic map of Delhi localities">
  ${[1,2,3,4,5].map(i=>`<line x1="${i*W/6}" y1="0" x2="${i*W/6}" y2="${H}" stroke="#16224f"/><line x1="0" y1="${i*H/6}" x2="${W}" y2="${i*H/6}" stroke="#16224f"/>`).join('')}
  <path d="M640 20 C610 120 690 170 650 260 S700 400 690 540" fill="none" stroke="#1d4e89" stroke-width="7" opacity=".6"/><text x="700" y="120" fill="#4b7bb5" font-size="12">Yamuna</text>
  ${Object.entries(LOCS).map(([n,g])=>{const k=(c[n]||[]).length,x=X(g[1]),y=Y(g[0]);return k?`<circle cx="${x}" cy="${y}" r="${12+k/mx*20}" fill="#ef4444" opacity=".35"/><circle cx="${x}" cy="${y}" r="7" fill="#ef4444"/><text x="${x}" y="${y-18-k/mx*14}" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">${n} (${k})</text>`:`<circle cx="${x}" cy="${y}" r="3.5" fill="#4a5a94"/><text x="${x+8}" y="${y+4}" fill="#6f7fb0" font-size="10.5">${n}</text>`;}).join('')}</svg>
  <p style="color:var(--mu);font-size:12.5px;margin-top:8px">Schematic placement from locality coordinates; works offline.</p></div>
  <div class="card"><h3>Busiest localities</h3>${top.map(([n,a])=>`<div class="bar"><span>${n}</span><i style="width:${a.length/mx*100}%"></i><b>${a.length}</b></div>`).join('')||'<div class="empty">No localities recognised.</div>'}<p style="color:var(--mu);margin-top:12px;font-size:13px">Suggested use: focus awareness drives and cyber-cell outreach on the top localities.</p></div></div>`;
}
const VIEWS={dash:vDash,analyse:vAnalyse,reg:()=>vReg(),graph:vGraph,map:vMap};
function show(v){
  view=v;document.querySelectorAll('#nav button').forEach(b=>b.classList.toggle('on',b.dataset.v===v));
  $('#view').innerHTML=VIEWS[v]();
  if(v==='graph')drawGraph();
  if(v==='reg')$('#q').addEventListener('input',e=>{const p=e.target.selectionStart;$('#view').innerHTML=vReg(e.target.value);const q=$('#q');q.focus();q.setSelectionRange(p,p);bindQ();});
  document.querySelectorAll('[data-count]').forEach(el=>{const to=+el.dataset.count,m=el.dataset.money,t0=performance.now();const f=t=>{const k=Math.min(1,(t-t0)/900);const n=Math.round(to*(1-Math.pow(1-k,3)));el.textContent=m?fmt(n):n;if(k<1)requestAnimationFrame(f);};requestAnimationFrame(f);});
  window.scrollTo(0,0);
}
function bindQ(){const q=$('#q');if(q)q.addEventListener('input',e=>{const p=e.target.selectionStart;$('#view').innerHTML=vReg(e.target.value);const n=$('#q');n.focus();n.setSelectionRange(p,p);bindQ();});}
function csv(){const rows=[['ID','Date','Category','Priority','Score','Amount','Links','Complaint']].concat(REG.map(r=>[r.id,r.ts,r.a.cat,r.a.level[1],r.a.score,r.a.amount,r.a.links.length,r.text]));
  const b=new Blob([rows.map(r=>r.map(c=>'"'+String(c).replace(/"/g,'""')+'"').join(',')).join('\n')],{type:'text/csv'});const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='complaint-register.csv';a.click();}
if(typeof document!=='undefined'){
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-act]');if(!b)return;const act=b.dataset.act,id=b.dataset.id;
    if(act==='go')show(b.dataset.v);
    else if(act==='open'){show('reg');$('#q').value=id;$('#view').innerHTML=vReg(id);bindQ();}
    else if(act==='sample'){$('#txt').value=SAMPLES[+b.dataset.i];renderResult($('#txt').value);}
    else if(act==='clear'){$('#txt').value='';$('#out').innerHTML='';cur=null;}
    else if(act==='run'){const t=$('#txt').value.trim();if(t.length<15){toast('Paste a complaint of at least a sentence');return;}renderResult(t);}
    else if(act==='save'&&cur){REG.push({id:nextId(),text:cur.text,ts:new Date().toISOString().slice(0,10),a:null});persist();rebuild();toast('Added to register');renderResult(cur.text);}
    else if(act==='copy'){const t=$('#sumtxt').textContent;(navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>toast('Summary copied'),()=>toast('Select the text and copy manually'));}
    else if(act==='del'){REG=REG.filter(r=>r.id!==id);persist();rebuild();$('#view').innerHTML=vReg();bindQ();}
    else if(act==='reset'){try{localStorage.removeItem(KEY);}catch(x){}load();show('reg');toast('Demo data restored');}
    else if(act==='csv')csv();
    else if(act==='node')showNode(id);
  });
  document.getElementById('nav').addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(b.dataset.v);});
  load();show('dash');
}
if(typeof module!=='undefined')module.exports={SEED,analyse,extract,summarise,set REG(v){REG=v;},get REG(){return REG;},load,clusters};
