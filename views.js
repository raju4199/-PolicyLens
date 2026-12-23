'use strict'
const tabs=[...document.querySelectorAll('[data-view]')]
function openView(name){
  for(const tab of tabs){
    const selected=tab.dataset.view===name
    tab.setAttribute('aria-pressed',String(selected))
    $('#'+tab.dataset.view).hidden=!selected
  }
  document.getElementById(name).onopen?.()
  $('#focused').hidden=name!=='explorer'||!focusRecords
}
for(const tab of tabs)tab.onclick=()=>openView(tab.dataset.view)

let tableSerial=0
function table(headers,rows){
  const cells=(row,tag)=>'<tr>'+row.map(v=>'<'+tag+'>'+esc(v??'—')+'</'+tag+'>').join('')+'</tr>'
  if(!rows.length)return '<p>No matching records.</p>'
  const renderRows=start=>rows.slice(start,start+200).map(row=>cells(row,'td')).join('')
  const grid='<div class="scroll"><table><thead>'+cells(headers,'th')+'</thead><tbody>'+renderRows(0)+'</tbody></table></div>'
  if(rows.length<=200)return grid
  const id='pages'+(++tableSerial)
  queueMicrotask(()=>{
    const bar=$('#'+id)
    if(!bar)return
    const [prev,next]=bar.querySelectorAll('button'),grid=bar.nextElementSibling
    let at=0
    function move(delta){
      at+=delta
      prev.disabled=at===0;next.disabled=at+200>=rows.length
      bar.querySelector('span').textContent=(at+1)+'–'+Math.min(at+200,rows.length)+' of '+rows.length
      if(delta)grid.querySelector('tbody').innerHTML=renderRows(at)
      grid.scrollTop=0
    }
    prev.onclick=()=>move(-200);next.onclick=()=>move(200);move(0)
  })
  return '<div class="line" id="'+id+'"><button>Previous</button><span></span><button>Next</button></div>'+grid
}
function drill(check){
  focusRecords=check?new Set(check.records):null
  $('#focused').innerHTML=check?esc(check.label)+' &nbsp; <button>Show all rules</button>':''
  if(check)$('#focused button').onclick=()=>drill(null)
  $('#search').value=$('#action').value=$('#level').value=''
  openView('explorer')
  render()
}
function updateUsage(){
  const days=Number($('#days').value)
  const checks=controlSummary(report,days)
  const active=report.rules.filter(r=>r.enabled==='yes')
  const counters=active.filter(r=>typeof r.hits==='number')
  const eligible=counters.filter(r=>r.days>=days).length
  $('#usage p').textContent=counters.length?eligible+' of '+active.length+' enabled rules have at least '+days+' days of counters. Verify zero hits with the owner.':
    'No hit counts or observation periods for enabled rules in this import. Usage is unknown. Supply FortiGate evidence or import a policy CSV with hits and days.'
  $('#checklist').innerHTML=checks.map(c=>'<button '+(c.records.length?'':'disabled')+'>'+esc(c.label)+'<b>'+(c.unavailable?'N/A':c.records.length)+'</b></button>').join('')
  document.querySelectorAll('#checklist button').forEach((b,i)=>b.onclick=()=>drill(checks[i]))
  const rows=[]
  for(const r of report.rules){
    if(r.enabled==='no')continue
    const state=typeof r.hits!=='number'||r.days<days?'Insufficient data':r.hits===0?'Zero hits':'Recorded hits'
    if($('#usageFilter').value==='All enabled'||$('#usageFilter').value===state)
      rows.push([r.index,r.name,r.policy,r.owner||'Unknown',r.hits===''?null:r.hits,r.days||null,state,r.expires||null])
  }
  $('#activity').innerHTML=table(['#','Rule','Policy','Owner','Hits','Days','Activity','Expiry'],rows)
}
$('#days').onchange=$('#usageFilter').onchange=updateUsage
function resetViews(){
  focusRecords=null
  renderGovernance()
  openView('explorer')
  $('#deviceTab').hidden=!report.device?.controls.length
  $('#benchmark').textContent=report.device?report.device.baseline+' · Firmware '+report.device.version:''
  $('#deviceResults').innerHTML=report.device?table(['ID','Check','Result','Evidence','Local criterion'],report.device.controls.map(c=>[c.id,c.title,c.result,c.evidence,c.expected])):''
  $('#flow').reset()
  $('#policy').innerHTML=[...new Set(report.rules.map(r=>r.policy))].map(p=>'<option>'+esc(p)+'</option>').join('')
  $('#usageFilter').selectedIndex=0
  $('#trace').textContent=''
  $('#baseline').value=''
  clearChanges()
  updateUsage()
}
$('#flow').oninput=()=>$('#trace').textContent=''
$('#flow').onsubmit=e=>{
  e.preventDefault()
  const out=$('#trace')
  try{
    const hits=tracePolicy(report,Object.fromEntries(new FormData(e.target)),true)
    out.innerHTML=hits.length?'<h2>'+hits[0].action+' by record '+hits[0].index+'</h2>'+table(['Evaluation','#','Rule','Action','Source','Destination','Service'],hits.map((r,i)=>[i?'Later match':'First match',r.index,r.name,r.action,r.source,r.destination,serviceText(r)])):'No explicit match. Check the device default action.'
    if(report.warnings.length)out.insertAdjacentHTML('afterbegin','<p>Scoped IPv4 result. Excluded records are disabled, inactive or outside the specified interfaces. NAT and routing need separate verification.</p>')
  }catch(err){out.textContent=err.message}
}
function downloadCSV(content,name){
  const link=document.createElement('a')
  link.href=URL.createObjectURL(new Blob([content],{type:'text/csv;charset=utf-8'}))
  link.download=name+'.csv'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href),5000)
}
$('#csv').onclick=()=>downloadCSV(auditCSV(report),'firewall-review')
$('#xlsx').onclick=()=>{
  try{
    const a=document.createElement('a')
    a.href=URL.createObjectURL(xlsxReport(workbookSheets(report)))
    a.download='firewall-review.xlsx';a.click()
    setTimeout(()=>URL.revokeObjectURL(a.href),5000)
  }catch(e){$('#status').textContent=e.message}
}
$('#excel').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob(workbookXML(report),{type:'application/vnd.ms-excel'}))
  a.download='firewall-review.xml'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
function clearChanges(){
  $('#changes').textContent=''
  $('#downloadChanges').hidden=true
  $('#downloadChanges').onclick=null
}
$('#baseline').onchange=clearChanges
$('#compare').onclick=async()=>{
  clearChanges()
  const file=$('#baseline').files[0],current=report
  try{
    check(file,'Choose an earlier snapshot.')
    check(file.size<=MAX_CONFIG_BYTES,'Snapshot exceeds 100 MB.')
    const data=await file.text()
    if(current!==report||file!==$('#baseline').files[0])return
    const binding=current.coverage?.registration
    const prior=await analyzeInput(data,standardProfile(),undefined,undefined,binding?fleet.context(binding):{vdom:current.coverage?.domain})
    if(current!==report||file!==$('#baseline').files[0])return
    const changes=comparePolicies(prior,report,true)
    const rows=[]
    for(const change of changes){
      const {type,before,after,fields}=change,r=after||before
      for(const key of fields||['position','name',...configKeys]){
        rows.push([type,r.policy,r.id,r.name,key,before?.[key],after?.[key]])
      }
    }
    const partial=prior.warnings.length||report.warnings.length
    const headers=['Change','Policy','ID','Rule','Field','Earlier','Current']
    $('#changes').innerHTML='<h2>'+changes.length+' changed records</h2>'+(partial?'<p>Partial comparison of shared modeled records only. Additions and removals are withheld.</p>':'')+table(headers,rows)
    const objects=definitionChanges(prior,report)
    if(objects.length){
      $('#changes').insertAdjacentHTML('beforeend','<h2>Object, schedule and VIP differences</h2><div id="objectChanges"></div>')
      reviewGrid($('#objectChanges'),['Change','Kind','Object','Earlier definition','Current definition'],objects,'object-differences')
    }
    $('#downloadChanges').hidden=!rows.length
    $('#downloadChanges').onclick=()=>downloadCSV(toCSV([headers,...rows]),'policy-changes')
  }catch(err){$('#changes').textContent=err.message}
}
function renderGovernance(){
  displayChecklist()
  const rows=report.segmentation||[]
  const cols=[...new Set(rows.map(e=>e.to))]
  const sources=[...new Set(rows.map(e=>e.from))]
  const legacy=!report.governance
  $('#pairDetail').textContent=''
  $('#editMatrix').onclick=()=>editProfiles(null,'#zoneList')
  $('#pairs').textContent=legacy?'Reimport the original file to evaluate zone context.':'No zone pairs in this audit. Define pairs, save and reassess.'
  if(rows.length){
    const cell=(from,to)=>{
      const i=rows.findIndex(e=>e.from===from&&e.to===to)
      if(i<0)return '<td>—</td>'
      const e=rows[i],tone=e.result==='Fail'?'r5':e.result==='Pass'?'r0':'r3'
      return '<td><button data-pair="'+i+'">'+esc(zoneLimit(e))+'<br><i class="'+tone+'">'+esc(e.result)+'</i></button></td>'
    }
    $('#pairs').innerHTML='<div class="scroll"><table><thead><tr><th>From ↓ / To →</th>'+cols.map(z=>'<th>'+esc(z)+'</th>').join('')+'</tr></thead><tbody>'+
      sources.map(z=>'<tr><td>'+esc(z)+'</td>'+cols.map(to=>cell(z,to)).join('')+'</tr>').join('')+'</tbody></table></div>'
    for(const b of document.querySelectorAll('[data-pair]'))b.onclick=()=>{
      const edge=rows[Number(b.dataset.pair)]
      const detail=$('#pairDetail')
      detail.textContent=zoneTitle(edge)+' · '+edge.missing+' unscoped allows'
      for(const [label,records] of [['Matches',edge.records],['Violations',edge.violations],['Exceptions',edge.exceptions]]){
        const btn=document.createElement('button')
        btn.textContent=label+' ('+records.length+')'
        btn.disabled=!records.length
        btn.onclick=()=>drill({label:zoneTitle(edge)+' · '+label,records})
        detail.append(btn)
      }
    }
  }
  $('#cleanupDays').onchange=renderCleanup
  renderCleanup()
  const headings=['Reference','Local test','Result','Evidence','Records']
  const details=(report.governance?.evidence||[]).map(c=>[c.ref,c.criterion,c.result,c.detail,c.records.join(', ')])
  $('#scopeNote').textContent=legacy?'Reassess this report to generate evidence.':report.governance.scope+' No certification implied.'+(report.governance.incomplete?' Incomplete coverage. Review excluded lines and skipped records.':'')
  $('#evidenceRows').innerHTML=table(headings,details)
  $('#exportEvidence').disabled=legacy
  $('#exportEvidence').onclick=()=>downloadCSV(toCSV([['Source','Review UTC','Profile','Revision','Scope',...headings],
    ...details.map(d=>[report.source,report.reviewDate,report.profile.name,report.revision,$('#scopeNote').textContent,...d])]),'compliance-evidence')
}
function renderCleanup(){
  const headings=['#','Rule','Policy','Reason','Owner','Hits / window','Expires','Review action']
  const candidates=cleanupRecords(report,+$('#cleanupDays').value)
  $('#cleanupRows').innerHTML=table(headings,candidates)
  $('#cleanupDrill').disabled=$('#exportCleanup').disabled=!candidates.length
  $('#cleanupDrill').onclick=()=>drill({label:'Cleanup candidates',records:candidates.map(c=>c[0])})
  $('#exportCleanup').onclick=()=>downloadCSV(toCSV([['Source','Review UTC','Skipped records',...headings],
    ...candidates.map(c=>[report.source,report.reviewDate,report.warnings.length,...c])]),'cleanup-candidates')
}
window.onbeforeprint=()=>{
  $('#paper').innerHTML='<h2>PolicyLens · '+report.reviewDate+' UTC</h2><p>'+esc(report.scope)+'</p>'+
    report.rules.map(r=>'<article><b>#'+r.index+' · '+esc(r.name)+' · '+levels[r.rank]+'</b><p>'+esc([r.policy,r.from,r.to,r.source,r.destination,serviceText(r),r.action,r.location,r.relation,r.enabled==='no'?'Disabled':'Enabled'].join(' / '))+'</p>'+
    [...r.findings,...(r.excepted||[])].map(f=>'<p><b>'+esc(f.reason?'Excepted through '+f.until+' ('+f.reason+') '+f.title:f.title)+'</b> — '+esc(f.detail)+'</p>').join('')+'</article>').join('')+
    (report.device?'<h2>'+esc($('#benchmark').textContent)+'</h2>'+report.device.controls.map(c=>'<p>'+esc([c.id,c.title,c.result,c.evidence,c.expected].join(' · '))+'</p>').join(''):'')+
    (report.governance?'<h2>Compliance evidence</h2><p>'+esc($('#scopeNote').textContent)+'</p>'+report.governance.evidence.map(c=>'<p>'+esc([c.ref,c.criterion,c.result,c.detail,c.records.join(', ')].join(' · '))+'</p>').join(''):'')+
    '<h2>Coverage</h2>'+$('#checks').innerHTML
}
window.onafterprint=()=>$('#paper').textContent=''
$('#print').onclick=()=>window.print()
if(!document.documentElement.classList.contains('portal'))loadPolicy(sample,'Sample policy')

function resultCounts(results){
  const names=['Pass','Fail','Not Applicable','Unable to Determine']
  return names.map(name=>name+' '+results.filter(x=>x===name).length).join(' · ')
}
function displayChecklist(){
  const d=catalogTarget(report),pack=d.checklist
  $('#benchmarkPanel').hidden=false
  catalogOptions(d)
  $('#packWork').hidden=!pack
  $('#packFile').value=''
  $('#packMessage').textContent=''
  $('#deviceSummary').textContent=resultCounts(d.controls.map(c=>c.result))
  $('#openChecklist').onclick=()=>openView('evidence')
  $('#packTarget').textContent=d.family?d.baseline+' · '+d.version:'Manual review only. Import a supported OS version for automatic checks.'
  resetPackPreview()
  if(!pack)return
  const rows=checklistRows(d)
  $('#packName').textContent=checklistLabel(pack)
  $('#packCounts').textContent=rows.length+' imported controls · '+resultCounts(rows.map(r=>r[2]))+'. Coverage applies only to this checklist.'
  $('#packRows').innerHTML=table(['Control','Requirement','Result','Source'],rows)
  const select=$('#manualControl')
  select.replaceChildren()
  pack.controls.forEach((c,i)=>{if(!c.checks.length)select.add(new Option(c.id+' · '+c.title,String(i)))})
  $('#manualReview').hidden=!select.options.length
  select.onchange=()=>{
    const control=pack.controls[select.value]
    const review=control?.review
    const references={'AC-4':['AC-4'],'AU-2':['AU-2'],'SC-7(5)':['SC-7(5)'],'PANW-NM-000069':['PAN-03'],'CASA-ND-000690':['ASA-02','ASA-03']}
    const refs=pack.source&&Object.hasOwn(references,control?.id)?references[control.id]:[]
    const related=(report.governance?.evidence||[]).filter(c=>refs.includes(c.ref))
    $('#manualContext').textContent=control?control.title+(related.length?' Related observations only. '+related.map(c=>c.criterion+' · '+c.detail).join(' / '):''):''
    $('#manualNote').value=review?.note||''
    $('#manualDecision').value=review?.result||'Unable to Determine'
  }
  select.onchange()
}
let checklistApi,personalPacks=[],pendingPack
async function initChecklists(api){
  checklistApi=api
  personalPacks=await api('checklists')
}
function resetPackPreview(){
  pendingPack=null
  $('#packPreview').replaceChildren()
  $('#packLoad').disabled=$('#packRemember').disabled=true
  $('#packStorage').textContent=checklistApi?'Add saves the checklist and mappings privately to your portal account.':'My checklists is available until this page closes or reloads.'
}
$('#packFile').onchange=async()=>{
  resetPackPreview()
  $('#packMessage').textContent=''
  const current=report,file=$('#packFile').files[0]
  if(!file)return
  try{
    check(file.size<=20000000,'Choose a checklist up to 20 MB.')
    const text=await file.text()
    if(report!==current||file!==$('#packFile').files[0])return
    const d=catalogTarget(current)
    const pack=unpackChecklist(text,d.family?d:{...d,family:'Manual',controls:[]})
    const auto=pack.controls.filter(c=>c.checks.length).length
    $('#packPreview').innerHTML=table(['Checklist','Version','Release','Audit target','Mapped','Manual'],[
      [pack.title,pack.version,pack.release||'—',d.vendor+' · '+pack.family,auto,pack.controls.length-auto]])
    const summary=document.createElement('p')
    summary.textContent=pack.controls.length+' controls read. Verify that the checklist applies to this audit. The target for XCCDF and OSCAL comes from the open audit.'
    $('#packPreview').prepend(summary)
    pendingPack={pack,current}
    $('#packLoad').disabled=$('#packRemember').disabled=false
  }catch(e){$('#packPreview').textContent=e instanceof SyntaxError?'Invalid checklist JSON.':e.message}
}
$('#packLoad').onclick=()=>{
  if(!pendingPack||pendingPack.current!==report)return
  const {pack}=pendingPack
  if(!confirm('Apply '+checklistLabel(pack)+' ('+pack.controls.length+' controls)? This replaces any pending checklist reviews.'))return
  report.device={...catalogTarget(report),checklist:pack}
  refreshBenchmark()
}
$('#packRemember').onclick=async()=>{
  const item=pendingPack
  if(!item||item.current!==report)return
  $('#packRemember').disabled=true
  try{
    const {pack}=item
    const key=p=>JSON.stringify([p.vendor,p.family,p.title,p.version,p.release||''])
    check(!personalPacks.some(p=>key(p)===key(pack)),'This version is already saved. Remove it before replacing it.')
    if(checklistApi){
      await checklistApi('checklists',pack)
      personalPacks=await checklistApi('checklists')
    }else personalPacks.push({...pack,count:pack.controls.length})
    if(pendingPack!==item)return
    catalogOptions(catalogTarget(report))
    $('#catalogSource').value='My checklists'
    $('#catalogSource').onchange()
    const index=personalPacks.filter(p=>p.vendor===pack.vendor&&p.family===pack.family).findIndex(p=>key(p)===key(pack))
    $('#catalogChoice').selectedIndex=index
    $('#catalogChoice').onchange()
    $('#packStorage').textContent='Added '+checklistLabel(pack)+'. Choose Load checklist to start reviewing.'
  }catch(e){
    if(pendingPack===item){$('#packRemember').disabled=false;$('#packStorage').textContent=e.message}
  }
}
$('#manualReview').onsubmit=e=>{
  e.preventDefault()
  const i=$('#manualControl').value,c=report.device.checklist.controls[i],note=$('#manualNote').value.trim()
  if(!note||!c||c.checks.length){$('#packMessage').textContent='Provide evidence for a manual control.';return}
  c.review={result:$('#manualDecision').value,note,date:new Date().toISOString()}
  refreshBenchmark()
  $('#manualControl').value=i
  $('#manualControl').onchange()
  $('#packMessage').textContent='Review recorded for '+c.id+'. Save your audit to keep this decision.'
}

function refreshBenchmark(){
  report={...report}
  buildGovernance(report)
  renderGovernance()
  document.dispatchEvent(new Event('policyready'))
}
$('#exportMapping').onclick=()=>{
  const pack=report.device.checklist
  const controls=pack.controls.map(({id,title,checks})=>({id,title,checks}))
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify({...pack,controls},null,2)],{type:'application/json'}))
  a.download='benchmark-mapping.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}

// Public inventories are bundled with the app. Only a publisher link leaves the browser.
function catalogTarget(data){
  return data.device||{vendor:data.format,baseline:'Manual review',version:'Unknown',family:null,controls:[]}
}
// Use the edition recorded with each control, including when reopening older audits.
function cisEditions(d,url){
  const editions=new Map()
  for(const [label,id,key] of d.references||[]){
    const match=/^(CIS .+) (v\d+\.\d+\.\d+) (L[12])$/.exec(label)
    const check=d.controls.find(c=>c.id===key)
    if(!match||!check)continue
    const [,name,version,level]=match
    const edition=name+' '+version
    if(!editions.has(edition)){
      const title=name==='CIS Cisco ASA 9.x'?name+' Firewall Benchmark':name+' Benchmark'
      editions.set(edition,{title,version,url,controls:[]})
    }
    editions.get(edition).controls.push({id:level+' '+id,title:check.title,checks:[key]})
  }
  return [...editions.values()]
}
function catalogOptions(d){
  const cis={FortiGate:'fortinet','Cisco ASA':'cisco','PAN-OS':'palo_alto_networks'}
  const url=Object.hasOwn(cis,d.vendor)?'https://www.cisecurity.org/benchmark/'+cis[d.vendor]:'https://www.cisecurity.org/cis-benchmarks'
  $('#cisPublisher').href=url
  const groups=new Map()
  const mine=personalPacks.filter(p=>p.vendor===d.vendor&&p.family===(d.family||'Manual'))
  if(mine.length)groups.set('My checklists',mine)
  if(d.family&&d.controls.length){
    const all=[...new Map(d.controls.map(c=>[c.id,c])).values()]
    const local=[{title:d.baseline.replace(/ · local v2$/,''),version:'local v2',controls:all.map(c=>({id:c.id,title:c.title,checks:[c.id]}))}]
    groups.set('PolicyLens · automated',local)
    const editions=cisEditions(d,url)
    if(editions.length)groups.set('CIS · selected checks',editions)
  }
  const disa=publicCatalog.filter(p=>p.vendor&&p.vendor===d.vendor)
  if(disa.length)groups.set('DISA STIG · manual',disa)
  groups.set('NIST SP 800-53 · manual',publicCatalog.filter(p=>!p.vendor))
  groups.set('CIS · publisher downloads',[{title:'CIS Benchmarks',url}])
  const source=$('#catalogSource'),choice=$('#catalogChoice'),apply=$('#catalogApply'),link=$('#catalogLink')
  const previous=source.value
  source.replaceChildren(...Array.from(groups.keys(),key=>new Option(key,key)))
  const active=d.checklist
  const matches=p=>active&&p.title===active.title&&p.version===active.version&&(p.release||'')===(active.release||'')
  const activeGroup=[...groups].find(([,items])=>items.some(matches))?.[0]
  if(activeGroup)source.value=activeGroup
  else if(groups.has(previous))source.value=previous
  const selected=()=>groups.get(source.value)[choice.selectedIndex]
  choice.onchange=()=>{
    const p=selected(),count=p.count||p.entries?.length||p.controls?.length
    $('#catalogRemove').hidden=source.value!=='My checklists'
    link.hidden=!p.url
    if(p.url)link.href=p.url
    else link.removeAttribute('href')
    link.textContent=p.vendor?'Download DISA source ZIP':p.entries?'View NIST source JSON':'Open CIS publisher page'
    apply.hidden=!count
    $('#catalogInfo').textContent=source.value==='CIS · selected checks'?
      'Benchmark edition '+p.version+' · '+count+' selected checks · Device OS '+d.version+'. Partial coverage only.':
      p.count?p.count+' controls · Saved checklist for '+p.vendor+' '+p.family:count?count+' controls · '+(p.entries?
      'Offline ID and title inventory. Check applicability and record evidence manually.':'Runs local device checks. Results cover only the listed criteria.') :
      'Choose a version on the publisher page. For an authorized XML or JSON file, use the import option below. PDF files cannot run as checks.'
  }
  source.onchange=()=>{
    choice.replaceChildren(...groups.get(source.value).map(p=>new Option(p.title+(p.version?' · '+p.version:'')+(p.release?' · Release '+p.release:''))))
    choice.onchange()
  }
  source.onchange()
  if(activeGroup){
    choice.selectedIndex=groups.get(activeGroup).findIndex(matches)
    choice.onchange()
  }
  $('#catalogRemove').onclick=async()=>{
    const p=selected(),current=report
    if(!mine.includes(p)||!confirm('Remove '+checklistLabel(p)+' from My checklists? Saved audits will remain.'))return
    try{
      if(checklistApi)await checklistApi('checklists',{remove:p.id})
      personalPacks=personalPacks.filter(x=>x!==p)
      if(report===current){catalogOptions(d);$('#packRemember').disabled=!pendingPack}
    }catch(e){$('#packMessage').textContent=e.message}
  }
  apply.onclick=async()=>{
    try{
      const current=report,item=selected()
      const p=mine.includes(item)&&checklistApi?await checklistApi('checklists/'+item.id):item
      if(report!==current||item!==selected())return
      const controls=p.controls||p.entries.map(([id,title])=>({id,title}))
      const target={...d,family:d.family||'Manual'}
      const pack=unpackChecklist(JSON.stringify({title:p.title,version:p.version,release:p.release,controls,vendor:d.vendor,family:target.family}),target)
      if(p.url)pack.source=p.url
      if(!confirm('Load '+checklistLabel(pack)+' ('+controls.length+' controls)? Verify scope. This replaces the current checklist and its reviews.'))return
      report.device={...d,checklist:pack}
      refreshBenchmark()
      $('#packMessage').textContent='Loaded '+p.title+' '+p.version+'. Review the results below.'
    }catch(e){$('#packMessage').textContent=e.message}
  }
}
