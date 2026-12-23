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
function analyzeInput(input,profile,signal,evidence,context){
  if(typeof input==='string'){
    check(new Blob([input]).size<=MAX_CONFIG_BYTES,'This configuration exceeds 100 MB.')
    // DOMParser is available only on the main thread.
    if(input.trimStart().startsWith('<'))input=parsePolicy(input,evidence,context)
  }
  const large=typeof input==='string'?input.length>150000:input.rules.length>1000
  if(!large||location.protocol==='file:'||!window.Worker){
    return assess(typeof input==='string'?parsePolicy(input,evidence,context):input,new Date().toISOString().slice(0,10),profile)
  }
  return new Promise((resolve,reject)=>{
    const worker=new Worker('analysis-worker.js')
    const stop=()=>{worker.terminate();signal?.removeEventListener('abort',abort)}
    const abort=()=>{stop();reject(new Error('Import cancelled.'))}
    signal?.addEventListener('abort',abort,{once:true})
    worker.onmessage=({data})=>{stop();if(data.error)reject(new Error(data.error));else resolve(data.result)}
    worker.onerror=()=>{stop();reject(new Error('Analysis worker stopped. Check available memory and browser settings.'))}
    try{worker.postMessage({input,profile,evidence,context})}catch(e){stop();reject(e)}
  })
}
async function loadPolicy(data,label,signal,evidence,context){
  const revision=library.revision
  const result=await analyzeInput(data,currentProfile(),signal,evidence,context)
  if(signal?.aborted)return
  result.revision=revision
  displayPolicy(result,label)
}
function coverageRows(data){
  const partial=data.coverage?.partial
  return partial?.length&&partial.every(p=>Array.isArray(p.notes))?partial:[]
}
function showCoverage({rules,total,warnings,coverage}){
  const active=rules.filter(r=>r.enabled==='yes')
  const metric=(label,n,base)=>'<div><small>'+label+'</small><b>'+n+' / '+base+'</b>'+
    (base?'<progress max="'+base+'" value="'+n+'"></progress>':'<small>No eligible rules</small>')+'</div>'
  const snapshot=coverage?.snapshot
  $('#quality').innerHTML=metric('Policies modeled',rules.length,total)+
    metric('Known logging',active.filter(r=>r.logging!=='unknown').length,active.length)+
    metric('Owners recorded',active.filter(r=>r.owner).length,active.length)+
    metric('Usage counters',active.filter(r=>typeof r.hits==='number').length,active.length)+
    '<button id="inspectCoverage">'+(warnings.length?'Review '+warnings.length+' exclusions':'Review scope')+'</button>'+
    '<p>Evidence counts cover enabled rules. Severity totals cover modeled policies only.'+
    (snapshot?' Snapshot '+esc(snapshot.time)+' · '+esc(snapshot.dns)+' DNS entries, '+esc(snapshot.usage)+' counter rows, '+esc(snapshot.schedule||0)+' schedules, '+esc(snapshot.isdb||0)+' internet services and '+esc(snapshot.feed||0)+' feeds.':'')+'</p>'
  $('#inspectCoverage').onclick=()=>{
    $('#notes').open=true
    $('#notes').scrollIntoView({behavior:'smooth'})
  }
}
function displayPolicy(result,label){
  report=result
  const {format,total,rules,warnings,openPolicies}=report
  report.source=label
  report.scope='Ordered IPv4 rules only. Verify implicit defaults, routing, NAT, objects and omitted conditions separately.'
  const device=report.coverage?.registration
  $('#source').textContent=(device?[device.name,device.domain,device.vendor].filter(Boolean).join(' · ')+'  /  ':'')+label+'  /  '+format+'  /  '+rules.length+' of '+total+' records analyzed'
  $('#status').textContent=warnings.length?'Incomplete review · '+warnings.length+' records skipped. Findings are provisional. See coverage below.':''
  $('#scopeDevice').value=$('#vdom').value=$('#wallTime').value=''
  const partial=coverageRows(report)
  if(partial.length)$('#status').textContent=rules.length+' policies modeled for traffic comparison. '+partial.length+' reviewed for settings only, including '+partial.filter(p=>p.status==='disable').length+' disabled. Traffic findings are provisional.'
  showCoverage(report)
  const grouped=format==='FortiGate'&&warnings.length&&report.coverage?.partial?.length===warnings.length
  $('#notes').open=!!warnings.length
  $('#checks').innerHTML='<p>'+esc(report.scope)+'</p><p>'+(report.profile?.checks?.find(c=>c.id==='PL-014')?.enabled===false?'Global deny check disabled in this profile.':openPolicies.length?'No reachable explicit catch-all deny found for '+esc(openPolicies.join(', '))+'. Verify the implicit action.':warnings.length?'Global deny coverage is incomplete.':'Explicit catch-all deny found in each active policy or no active policies.')+'</p><p>Logging unknown for '+rules.filter(r=>r.logging==='unknown').length+' records.</p>'+(grouped?[]:warnings).map(w=>'<p>'+esc(w)+'</p>').join('')
  if(grouped){
    const groups=new Map()
    warnings.forEach((warning,i)=>{
      const reason=warning.split(' — ').at(-1),key=reason.replace(/ at line \d+$/,'')
      if(!groups.has(key))groups.set(key,[])
      const p=report.coverage.partial[i]
      groups.get(key).push([p.id,p.name,p.line,p.status,p.action,p.notes?.join(' / '),p.needs?.join(', '),p.source,p.destination,p.service,p.schedule,p.logging,reason])
    })
    const pending=report.coverage.pending||[]
    if(pending.length){
      const impact=missingEvidenceImpact(report.coverage)
      $('#checks').insertAdjacentHTML('beforeend','<h3>Missing snapshot data</h3>'+
        table(['Evidence needed','Missing entries','Policies affected'],impact)+
        '<p>A policy can need several kinds of evidence. Providing one kind may still leave other conditions unresolved.</p><button id="pendingCSV">Download missing evidence CSV</button><p>Fill verified rows and reimport with the original configuration. Include earlier completed rows from the same snapshot. VIP mappings require a separate NAT review.</p>')
      $('#pendingCSV').onclick=()=>downloadCSV(toCSV([evidenceFields,...pending]),'missing-evidence')
    }
    $('#checks').insertAdjacentHTML('beforeend','<h3>Policies excluded from exact comparison</h3><p>Expand a reason to inspect settings and missing data. These observations do not establish reachability.</p>'+
      [...groups].sort((a,b)=>b[1].length-a[1].length).map(([reason,rows])=>
        '<details><summary>'+rows.length+' · '+esc(reason)+'</summary>'+
        table(['Policy ID','Name','Line','Status','Action','Settings and mappings','Evidence needed','Source','Destination','Service','Schedule','Logging','Reason'],rows)+'</details>').join(''))
  }
  if(report.coverage?.outside.length){
    const lines=report.coverage.outside
    $('#checks').insertAdjacentHTML('beforeend','<p>'+lines.length+' configuration lines outside the rule model. Counted separately from skipped policies.</p>')
    $('#checks').insertAdjacentHTML('beforeend','<p>Outside analysis scope, line numbers '+esc(lines.slice(0,100).join(', '))+(lines.length>100?' … See JSON for full list.':'')+'</p>')
  }
  showProfile(report)
  $('#cards').innerHTML=[['Analyzed rules',rules.length,''],['Critical',rules.filter(r=>r.rank===5).length,'r5'],['High',rules.filter(r=>r.rank===4).length,'r4'],['Order & overlap',rules.filter(r=>r.findings.some(f=>['Shadowed rule','Redundant rule','Duplicate match','Partial overlap'].includes(f.title))).length,'r2']].map(([title,n,c])=>'<div class="card '+c+'">'+title+'<b>'+n+'</b></div>').join('')
  $('#search').value=$('#action').value=$('#level').value=''
  document.dispatchEvent(new Event('policyready'))
  configureOverview(report)
  configureContext(report)
  if(!rules.length){
    for(const n of $('#cards').querySelectorAll('b'))n.textContent='N/A'
    $('#status').textContent='Settings only. No traffic comparison was possible. Inspect the inventory and missing evidence before using this report.'
  }
  configureTraffic(report)
  resetViews()
  render()
  $('dialog').close()
  $('#domainPreview').replaceChildren()
  $('#evidenceFile').value=''
  $('textarea').value=$('dialog [type=file]').value=$('#error').textContent=''
}
function render(page=0){
  if(!Number.isInteger(page))page=0
  const q=$('#search').value.toLowerCase(),level=$('#level').value,action=$('#action').value
  const matches=report.rules.filter(r=>(!focusRecords||focusRecords.has(r.index))&&(!level||+level===r.rank)&&(!action||action===r.action)&&(!q||[r.id,r.name,r.policy,r.owner,r.source,r.destination,r.from,r.to,r.port,r.protocol,r.serviceLabel,r.relation,r.sourceObjects,r.destinationObjects,r.inspection,r.application,r.serviceObjects,r.uuid,...r.findings.map(f=>f.title+' '+(f.id||''))].join(' ').toLowerCase().includes(q)))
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
      for(const key of ['uuid','sourceObjects','destinationObjects','serviceObjects','schedule','inspection','application','translation','logMode','modified','changedby','justification','criticality','firsthit','lasthit','reset']){
        if(r[key])evidence.push(key+' '+r[key])
      }
      if(r.dnsObjects?.length)evidence.push('DNS snapshot objects '+r.dnsObjects.join(', '))
      if(report.coverage?.snapshot&&(r.dnsObjects?.length||typeof r.hits==='number'))evidence.push('Observed '+report.coverage.snapshot.time)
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
let registeredDevices=new Map()
function updateDeviceChoices(items){
  registeredDevices=new Map(items.map(x=>[String(x.id),fleet.binding(x.id,x.data)]))
  const select=$('#registeredDevice')
  select.replaceChildren(new Option('One-time import',''))
  for(const d of registeredDevices.values())select.add(new Option(d.name+' · '+(d.domain||d.platform),String(d.id)))
  $('#deviceChoice').hidden=!registeredDevices.size
}
$('#policyFormat').add(new Option('Detect automatically',''))
for(const [key,info] of Object.entries(fleet.platforms))$('#policyFormat').add(new Option(info.label,key))
function formatControls(){
  const d=registeredDevices.get($('#registeredDevice').value)
  const format=$('#policyFormat').value
  const forti=!format||format==='FortiGate'
  $('#scopeDevice').parentElement.hidden=!!d
  $('#vdom').parentElement.hidden=!!d||!forti
  $('#wallTime').parentElement.hidden=!forti
  $('#supplement').hidden=!forti
  $('#readDomains').hidden=!forti||!!d?.domain
  $('#readIPv6').hidden=!forti
  $('#domainPreview').replaceChildren()
  $('#sample').hidden=!!d
  $('dialog a[download]').hidden=!!format&&format!=='CSV'
  $('#evidenceFile').value=$('#wallTime').value=''
  $('#error').textContent=''
  const hint=fleet.platforms[format]?.hint||'Choose a sanitized firewall export or paste your rules below.'
  $('#formatHint').textContent=(d?.domain?fleet.platforms[format].scope+' '+d.domain+' on '+d.parent+'. ':'')+hint+
    (d?' Verify the file belongs to '+d.name+' before importing.':'')
}
function selectImportDevice(){
  const d=registeredDevices.get($('#registeredDevice').value)
  $('#policyFormat').disabled=!!d
  $('#policyFormat').value=d?.platform||''
  $('#captureTime').value=''
  $('#scopeDevice').value=$('#vdom').value=$('#ruleFile').value=$('dialog textarea').value=''
  formatControls()
}
function openImport(id){
  $('#registeredDevice').value=id?String(id):''
  if(id)check(registeredDevices.has(String(id)),'Refresh the device inventory.')
  selectImportDevice()
  $('dialog').showModal()
}
$('#registeredDevice').onchange=selectImportDevice
$('#policyFormat').onchange=formatControls
$('#import').onclick=()=>openImport()
$('#readDomains').onclick=domainReports
let pendingImport
function beginImport(){
  const task=pendingImport=new AbortController()
  const controls=[...document.querySelectorAll('dialog :is(button,input,textarea,select):enabled:not(#cancel)')]
  for(const field of controls)field.disabled=true
  task.done=()=>{
    if(task!==pendingImport)return
    for(const field of controls)field.disabled=false
    pendingImport=null
  }
  return task
}
$('#readIPv6').onclick=async()=>{
  const task=beginImport(),root=$('#domainPreview')
  root.replaceChildren()
  $('#error').textContent=''
  try{
    const {data}=await importText()
    if(task.signal.aborted)return
    const domain=registeredDevices.get($('#registeredDevice').value)?.domain||$('#vdom').value.trim()
    const infra=fortiInfrastructure(selectVDOM(data.replace(/\r\n?/g,'\n').replace(/^\uFEFF/,''),domain))
    const count=infra.filter(x=>['firewall policy','firewall policy6'].includes(x.kind)).length
    check(count,'No FortiGate IPv6 policies found for this scope.')
    root.innerHTML='<h3>'+count+' IPv6 rules</h3><section></section><div></div>'
    ipv6Panel(root.querySelector('section'),root.lastElementChild,infra)
  }catch(e){if(!task.signal.aborted)$('#error').textContent=e.message}
  finally{task.done()}
}
for(const id of ['scopeDevice','vdom','wallTime','captureTime','evidenceFile'])$('#'+id).addEventListener('input',()=>$('#domainPreview').replaceChildren())
function cancelImport(){pendingImport?.abort();$('#evidenceFile').value='';$('#domainPreview').replaceChildren();$('dialog').close()}
$('#cancel').onclick=cancelImport
$('dialog').oncancel=cancelImport
$('#sample').onclick=()=>loadPolicy(sample,'Sample policy')
$('#clearEvidence').onclick=()=>$('#evidenceFile').value=''
$('dialog [type=file]').onchange=$('textarea').oninput=()=>{$('#evidenceFile').value='';$('#domainPreview').replaceChildren()}
async function importText(){
  const file=$('dialog [type=file]').files[0],paste=$('textarea').value.trim()
  check(!file||!paste,'Choose a file or paste text, not both.')
  check(!file||file.size<=MAX_CONFIG_BYTES,'This configuration exceeds 100 MB.')
  check(file||paste,'Choose a configuration or paste its contents first.')
  return {data:file?await file.text():paste,label:file?.name||'Pasted policy'}
}
$('#evidenceTemplate').onclick=async()=>{
  $('#error').textContent=''
  try{
    const {data}=await importText()
    const name=registeredDevices.get($('#registeredDevice').value)?.domain||$('#vdom').value.trim()
    const rows=forti(selectVDOM(data.replace(/\r\n?/g,'\n').replace(/^\uFEFF/,''),name),null,{})
    downloadCSV(toCSV(rows),'fortigate-evidence')
  }catch(e){$('#error').textContent=e.message}
}
$('#run').onclick=async()=>{
  const task=beginImport()
  $('#error').textContent=''
  $('#run').textContent='Analyzing…'
  try{
    const d=registeredDevices.get($('#registeredDevice').value)
    const context=d?fleet.context(d):{device:$('#scopeDevice').value.trim(),expected:$('#policyFormat').value,vdom:$('#supplement').hidden?'':$('#vdom').value.trim()}
    context.local=$('#wallTime').value
    context.collectedUTC=$('#captureTime').value?$('#captureTime').value+'Z':undefined
    const supplemental=$('#evidenceFile').files[0]
    check(!supplemental||supplemental.size<=MAX_CONFIG_BYTES,'Evidence exceeds 100 MB.')
    const {data,label}=await importText()
    const evidence=await supplemental?.text()
    if(!task.signal.aborted)await loadPolicy(data,label,task.signal,evidence,context)
  }catch(e){if(!task.signal.aborted)$('#error').textContent=e.message}
  finally{
    task.done()
    $('#run').textContent='Analyze rules'
  }
}
$('#export').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}))
  a.download='firewall-review.json';a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
