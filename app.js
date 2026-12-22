'use strict';
const sample=`id,name,source,destination,protocol,port,action,enabled,logging,hits,days,owner,expires
101,Public web,any,10.20.1.5,tcp,443,allow,yes,yes,21602,90,Web team,
102,Remote desktop,any,10.20.2.0/24,tcp,3389,allow,yes,no,0,120,Operations,2025-01-01
103,Block guest RDP,10.30.0.0/16,10.20.2.4,tcp,3389,deny,yes,yes,0,30,,
104,Office DNS,10.10.0.0/16,10.20.0.2,udp,53,allow,yes,yes,8091,180,Network,
105,Backup network,10.40.0.0/24,10.20.0.0/16,any,any,allow,yes,yes,0,180,Storage,
106,Web copy,any,10.20.1.5,tcp,443,allow,yes,yes,,,,
107,Legacy mail,any,10.20.0.6,tcp,25,allow,no,no,,,,
108,Temporary access,any,any,any,any,allow,yes,no,34,90,,
109,Default block,any,any,any,any,deny,yes,yes,,,,`
const $=s=>document.querySelector(s)
const esc=v=>String(v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const badge=n=>'<i class="r'+n+'">'+levels[n]+'</i>'
let report,focusRecords=null
$('#level').innerHTML='<option value="">All severities</option>'+levels.map((v,i)=>'<option value="'+i+'">'+v+'</option>').reverse().join('')
const MAX_CONFIG_BYTES=100000000
function analyzeInput(input,profile,signal){
  if(typeof input==='string'){
    check(new Blob([input]).size<=MAX_CONFIG_BYTES,'This configuration exceeds 100 MB.')
    // DOMParser is available only on the main thread.
    if(input.trimStart().startsWith('<'))input=parsePolicy(input)
  }
  const large=typeof input==='string'?input.length>150000:input.rules.length>1000
  if(!large||location.protocol==='file:'||!window.Worker){
    return assess(typeof input==='string'?parsePolicy(input):input,new Date().toISOString().slice(0,10),profile)
  }
  return new Promise((resolve,reject)=>{
    const worker=new Worker('analysis-worker.js')
    const stop=()=>{worker.terminate();signal?.removeEventListener('abort',abort)}
    const abort=()=>{stop();reject(new Error('Import cancelled.'))}
    signal?.addEventListener('abort',abort,{once:true})
    worker.onmessage=({data})=>{stop();if(data.error)reject(new Error(data.error));else resolve(data.result)}
    worker.onerror=()=>{stop();reject(new Error('Analysis worker stopped. Check available memory and browser settings.'))}
    try{worker.postMessage({input,profile})}catch(e){stop();reject(e)}
  })
}
async function loadPolicy(data,label,signal){
  const revision=library.revision
  const result=await analyzeInput(data,currentProfile(),signal)
  if(signal?.aborted)return
  result.revision=revision
  displayPolicy(result,label)
}
function displayPolicy(result,label){
  report=result
  const {format,total,rules,warnings,openPolicies}=report
  report.source=label
  report.scope='Ordered IPv4 rules only. Verify implicit defaults, routing, NAT, objects and omitted conditions separately.'
  $('#source').textContent=label+'  /  '+format+'  /  '+rules.length+' of '+total+' records analyzed'
  $('#status').textContent=warnings.length?'Incomplete review · '+warnings.length+' records skipped. Findings are provisional. See coverage below.':''
  $('#notes').open=!!warnings.length
  $('#checks').innerHTML='<p>'+esc(report.scope)+'</p><p>'+(openPolicies.length?'No reachable explicit catch-all deny found for '+esc(openPolicies.join(', '))+'. Verify the implicit action.':'Explicit catch-all deny found in each active policy or no active policies.')+'</p><p>Logging unknown for '+rules.filter(r=>r.logging==='unknown').length+' records.</p>'+warnings.map(w=>'<p>'+esc(w)+'</p>').join('')
  if(report.coverage?.outside.length){
    const lines=report.coverage.outside
    $('#status').textContent+=' '+lines.length+' non-policy or unsupported lines outside the model. See coverage.'
    $('#checks').insertAdjacentHTML('beforeend','<p>Outside analysis scope, line numbers '+esc(lines.slice(0,100).join(', '))+(lines.length>100?' … See JSON for full list.':'')+'</p>')
  }
  showProfile(report)
  $('#cards').innerHTML=[['Analyzed rules',rules.length,''],['Critical',rules.filter(r=>r.rank===5).length,'r5'],['High',rules.filter(r=>r.rank===4).length,'r4'],['Order & overlap',rules.filter(r=>r.findings.some(f=>['Shadowed rule','Redundant rule','Duplicate match','Partial overlap'].includes(f.title))).length,'r2']].map(([title,n,c])=>'<div class="card '+c+'">'+title+'<b>'+n+'</b></div>').join('')
  $('#search').value=$('#action').value=$('#level').value=''
  document.dispatchEvent(new Event('policyready'))
  resetViews()
  render()
  $('dialog').close()
  $('textarea').value=$('dialog [type=file]').value=$('#error').textContent=''
}
function render(page=0){
  if(!Number.isInteger(page))page=0
  const q=$('#search').value.toLowerCase(),level=$('#level').value,action=$('#action').value
  const matches=report.rules.filter(r=>(!focusRecords||focusRecords.has(r.index))&&(!level||+level===r.rank)&&(!action||action===r.action)&&(!q||[r.id,r.name,r.policy,r.owner,r.source,r.destination,r.from,r.to,r.port,r.protocol,r.serviceLabel,r.relation,...r.findings.map(f=>f.title+' '+(f.id||''))].join(' ').toLowerCase().includes(q)))
  const offset=page*200,rows=matches.slice(offset,offset+200)
  $('#count').textContent=matches.length<=200?matches.length+' shown':(offset+1)+'–'+(offset+rows.length)+' of '+matches.length
  $('#prevPage').hidden=$('#nextPage').hidden=matches.length<=200
  $('#prevPage').disabled=page===0
  $('#nextPage').disabled=offset+rows.length>=matches.length
  $('#prevPage').onclick=()=>render(page-1)
  $('#nextPage').onclick=()=>render(page+1)
  $('#explorer .scroll').scrollTop=0
  $('#explorer tbody').innerHTML=rows.map(r=>'<tr tabindex="0"><td>'+r.index+'</td><td>'+esc(r.name)+(r.enabled==='no'?' (off)':'')+'</td><td>'+esc(r.source)+'</td><td>'+esc(r.destination)+'</td><td>'+esc(serviceText(r))+'</td><td><i class="'+(r.action==='Allow'?'r0':'r5')+'">'+r.action+'</i></td><td>'+badge(r.rank)+'</td></tr>').join('')
  $('aside').textContent='No matching rules'
  let selected
  function select(tr,i){
    selected?.classList.remove('on')
    selected=tr;tr.classList.add('on')
    const r=rows[i]
    $('aside').innerHTML='<small>RECORD '+r.index+' &nbsp; / &nbsp; ID '+esc(r.id)+'</small><h2>'+esc(r.name)+'</h2><p>'+esc(r.policy)+' · '+esc(r.from)+' → '+esc(r.to)+'</p><p>Logging '+r.logging+' · Enabled '+r.enabled+'</p><p>Owner '+esc(r.owner||'unknown')+' · Expires '+esc(r.expires||'unspecified')+'</p><p>'+esc(typeof r.hits==='number'?r.hits+' hits over '+r.days+' days':'Usage unknown')+'</p><article>'+esc(r.source)+' → '+esc(r.destination)+'<p>'+r.action+' · '+esc(serviceText(r))+'</p></article>'+(r.findings.map(f=>'<article>'+badge(f.rank)+' &nbsp;<b>'+esc(f.title)+'</b><p>'+esc(f.id||'')+' '+esc(f.detail)+'</p></article>').join('')||'<article>No active findings.</article>')
    if(r.location){
      const evidence=[r.location,r.confidence,r.relation]
      if(r.objectLines?.length)evidence.push('Object lines '+r.objectLines.join(', '))
      if(r.blockers?.length)evidence.push('Earlier matches '+r.blockers.map(p=>'#'+p.index+' '+p.action+' ('+p.location+')').join(', '))
      $('aside').insertAdjacentHTML('beforeend','<article><b>Evidence</b><p>'+esc(evidence.join(' · '))+'</p></article>')
    }
    addExceptions(r)
  }
  const trs=$('#explorer tbody').rows
  for(let i=0;i<trs.length;i++){
    const tr=trs[i]
    tr.onclick=()=>select(tr,i)
    tr.onkeydown=e=>{if(e.key==='Enter')tr.click()}
  }
  if(rows.length)trs[rows.reduce((best,r,i)=>r.rank>rows[best].rank?i:best,0)].click()
}
for(const id of ['#search','#level','#action'])$(id).oninput=render
$('#import').onclick=()=>$('dialog').showModal()
let pendingImport
function cancelImport(){pendingImport?.abort();$('dialog').close()}
$('#cancel').onclick=cancelImport
$('dialog').oncancel=cancelImport
$('#sample').onclick=()=>loadPolicy(sample,'Sample policy')
$('#run').onclick=async()=>{
  const task=pendingImport=new AbortController()
  $('#error').textContent=''
  $('#run').disabled=$('#sample').disabled=true
  $('#run').textContent='Analyzing…'
  try{
    const file=$('dialog [type=file]').files[0],paste=$('textarea').value.trim()
    check(!file||!paste,'Choose a file or paste text, not both.')
    check(!file||file.size<=MAX_CONFIG_BYTES,'This configuration exceeds 100 MB.')
    const data=file?await file.text():paste
    if(!task.signal.aborted)await loadPolicy(data,file?.name||'Pasted policy',task.signal)
  }catch(e){if(!task.signal.aborted)$('#error').textContent=e.message}
  finally{
    pendingImport=null
    $('#run').disabled=$('#sample').disabled=false
    $('#run').textContent='Analyze rules'
  }
}
$('#export').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}))
  a.download='firewall-review.json';a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
