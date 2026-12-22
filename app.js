'use strict';
const sample=`id,name,source,destination,protocol,port,action,enabled,logging
101,Public web,any,10.20.1.5,tcp,443,allow,yes,yes
102,Remote desktop,any,10.20.2.0/24,tcp,3389,allow,yes,no
103,Block guest RDP,10.30.0.0/16,10.20.2.4,tcp,3389,deny,yes,yes
104,Office DNS,10.10.0.0/16,10.20.0.2,udp,53,allow,yes,yes
105,Backup network,10.40.0.0/24,10.20.0.0/16,any,any,allow,yes,yes
106,Web copy,any,10.20.1.5,tcp,443,allow,yes,yes
107,Legacy mail,any,10.20.0.6,tcp,25,allow,no,no
108,Temporary access,any,any,any,any,allow,yes,no
109,Default block,any,any,any,any,deny,yes,yes`
const $=s=>document.querySelector(s)
const esc=v=>String(v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const badge=n=>'<i class="r'+n+'">'+levels[n]+'</i>'
let report
$('#level').innerHTML='<option value="">All severities</option>'+levels.map((v,i)=>'<option value="'+i+'">'+v+'</option>').reverse().join('')
function loadPolicy(data,label){
  check(new Blob([data]).size<=5000000,'Input exceeds 5 MB')
  report=review(data)
  const {format,total,rules,warnings,openPolicies}=report
  report.source=label
  report.scope='Ordered IPv4 rules only. Verify implicit defaults, routing, NAT, objects and omitted conditions separately.'
  $('#source').textContent=label+'  /  '+format+'  /  '+rules.length+' of '+total+' records analyzed'
  $('#status').textContent=warnings.length?'Incomplete review · '+warnings.length+' records skipped. Findings are provisional. See coverage below.':''
  $('#notes').open=!!warnings.length
  $('#checks').innerHTML='<p>'+esc(report.scope)+'</p><p>'+(openPolicies.length?'No reachable explicit catch-all deny found for '+esc(openPolicies.join(', '))+'. Verify the implicit action.':'Explicit catch-all deny found in each active policy or no active policies.')+'</p><p>Logging unknown for '+rules.filter(r=>r.logging==='unknown').length+' records.</p>'+warnings.map(w=>'<p>'+esc(w)+'</p>').join('')
  $('#cards').innerHTML=[['Analyzed rules',rules.length,''],['Critical',rules.filter(r=>r.rank===5).length,'r5'],['High',rules.filter(r=>r.rank===4).length,'r4'],['Order & overlap',rules.filter(r=>r.findings.some(f=>['Shadowed rule','Redundant rule','Duplicate match','Partial overlap'].includes(f.title))).length,'r2']].map(([title,n,c])=>'<div class="card '+c+'">'+title+'<b>'+n+'</b></div>').join('')
  $('#search').value=$('#action').value=$('#level').value=''
  render()
  $('dialog').close()
  $('textarea').value=$('[type=file]').value=$('#error').textContent=''
}
function render(){
  const q=$('#search').value.toLowerCase(),level=$('#level').value,action=$('#action').value
  const rows=report.rules.filter(r=>(!level||+level===r.rank)&&(!action||action===r.action)&&[r.id,r.name,r.policy,r.source,r.destination,r.from,r.to,r.port,r.protocol,...r.findings.map(f=>f.title)].join(' ').toLowerCase().includes(q))
  $('#count').textContent=rows.length+' shown'
  $('tbody').innerHTML=rows.map(r=>'<tr tabindex="0"><td>'+r.index+'</td><td>'+esc(r.name)+(r.enabled==='no'?' (off)':'')+'</td><td>'+esc(r.source)+'</td><td>'+esc(r.destination)+'</td><td>'+r.protocol.toUpperCase()+(r.protocol==='any'?'':' / '+r.port)+'</td><td><i class="'+(r.action==='Allow'?'r0':'r5')+'">'+r.action+'</i></td><td>'+badge(r.rank)+'</td></tr>').join('')
  $('aside').textContent='No matching rules'
  let selected
  function select(tr,i){
    selected?.classList.remove('on')
    selected=tr;tr.classList.add('on')
    const r=rows[i]
    $('aside').innerHTML='<small>RECORD '+r.index+' &nbsp; / &nbsp; ID '+esc(r.id)+'</small><h2>'+esc(r.name)+'</h2><p>'+esc(r.policy)+' · '+esc(r.from)+' → '+esc(r.to)+'</p><p>Logging '+r.logging+' · Enabled '+r.enabled+'</p><article>'+esc(r.source)+' → '+esc(r.destination)+'<p>'+r.action+' · '+r.protocol.toUpperCase()+' / '+r.port+'</p></article>'+(r.findings.map(f=>'<article>'+badge(f.rank)+' &nbsp;<b>'+esc(f.title)+'</b><p>'+esc(f.detail)+'</p></article>').join('')||'<article>No listed check fired.</article>')
  }
  const trs=$('tbody').rows
  for(let i=0;i<trs.length;i++){
    const tr=trs[i]
    tr.onclick=()=>select(tr,i)
    tr.onkeydown=e=>{if(e.key==='Enter')tr.click()}
  }
  if(rows.length)trs[rows.reduce((best,r,i)=>r.rank>rows[best].rank?i:best,0)].click()
}
for(const id of ['#search','#level','#action'])$(id).oninput=render
$('#import').onclick=()=>$('dialog').showModal()
$('#cancel').onclick=()=>$('dialog').close()
$('#sample').onclick=()=>loadPolicy(sample,'Sample policy')
$('#run').onclick=async()=>{
  try{
    const file=$('[type=file]').files[0],paste=$('textarea').value.trim()
    check(!file||!paste,'Choose a file or paste text, not both.')
    check(!file||file.size<=5000000,'File exceeds 5 MB')
    loadPolicy(file?await file.text():paste,file?.name||'Pasted policy')
  }catch(e){$('#error').textContent=e.message}
}
$('#export').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}))
  a.download='firewall-review.json';a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
loadPolicy(sample,'Sample policy')
