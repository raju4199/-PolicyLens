'use strict'
async function createDesk(api,user,state,home){
  const root=document.documentElement.classList
  const rail=document.createElement('div'),desk=document.createElement('section')
  rail.id='rail';desk.id='desk'
  $('header').after(rail,desk)
  let space=await api('workspace'),audits=[],view='',current=0
  const send=body=>api('workspace',body)
  const scoped=()=>root.contains('reviewing')&&report
  const reset=()=>{
    current++
    root.remove('inDesk')
    desk.replaceChildren()
    rail.querySelectorAll('button').forEach(b=>b.classList.remove('active'))
  }
  const showError=e=>{
    if($('#deskError'))$('#deskError').textContent=e.message
    else {$('#message').hidden=false;$('#message').textContent=e.message}
  }
  const run=fn=>async e=>{
    e?.preventDefault()
    if($('#deskError'))$('#deskError').textContent=''
    try{await fn(e)}catch(err){showError(err)}
  }
  const html=(s,el=$('#bodyDesk'))=>el.insertAdjacentHTML('beforeend',s)
  const button=(label,fn,el=$('#bodyDesk'),primary=false)=>{
    const b=document.createElement('button')
    b.textContent=label;b.onclick=run(fn)
    if(primary)b.className='primary'
    el.append(b);return b
  }
  const options=items=>items.map(x=>{const [v,t]=Array.isArray(x)?x:[x,x];return '<option value="'+esc(v).replaceAll('"','&quot;')+'">'+esc(t)+'</option>'}).join('')
  const input=(k,label,values,placeholder='')=>'<label>'+esc(label)+(values?'<select name="'+k+'" required>'+options(values)+'</select>':'<input name="'+k+'" placeholder="'+esc(placeholder)+'" '+(k.startsWith('opt')?'':'required')+'>')+'</label>'
  const form=(fields,submit,fn)=>{
    const f=document.createElement('form')
    f.innerHTML=fields+'<button class="primary">'+esc(submit)+'</button>'
    f.onsubmit=run(()=>fn(Object.fromEntries(new FormData(f)),f))
    $('#bodyDesk').append(f);return f
  }
  const grid=(cols,rows,name,el=$('#bodyDesk'))=>{
    if(name)button('Download CSV',()=>downloadCSV(toCSV([cols,...rows]),name),el)
    html(table(cols,rows),el)
  }
  const reportOptions=()=>audits.map(a=>[a.id,'#'+a.id+' '+a.label])
  const pick=()=>input('audit','Saved audit',reportOptions())
  const resources=k=>space.resources.filter(r=>r.category===k)
  const getAudit=id=>api('audits/'+Number(id))
  const refresh=()=>open(view)
  const save=async(category,data)=>{await send({op:'resource',category,data});await refresh()}
  function listResources(category){
    for(const item of resources(category)){
      const d=item.data
      html('<article class="line"><b>'+esc(d.name)+'</b><span>'+esc(Object.entries(d).filter(([k])=>!['name','hops'].includes(k)).map(([k,v])=>k+' · '+v).join(' / '))+'</span></article>')
      const el=$('#bodyDesk article:last-child')
      if(category==='path')button('Load path',()=>setHops(d.hops),el)
      if(space.role!=='viewer')button('Remove',async()=>{
        if(confirm('Remove this saved entry?')){await send({op:'forget',id:item.id});await refresh()}
      },el)
    }
  }
  function needReport(){
    if(scoped())return true
    html('<p>Open a saved audit or import a policy to use this module.</p>')
    button('My audits',home);button('Explore sample',()=>$('#demo').click())
    return false
  }
  function useTab(id){
    if(!needReport())return
    if(id==='device'&&!report.device?.controls?.length){html('<p>Import a FortiGate, ASA or PAN-OS policy export with system settings to review device checks.</p>');return}
    reset();openView(id)
    rail.querySelectorAll('button').forEach(b=>b.classList.toggle('active',routes[b.textContent]===id))
    document.getElementById(id).scrollIntoView({block:'nearest'})
  }
  function devices(add=false){
    deviceSetup({items:resources('appliance'),audits,space,send,open,home,run,button,add,getAudit,legacy:()=>{
      if(!resources('device').length&&!audits.length)return
      const block=document.createElement('details')
      block.innerHTML='<summary>Manual snapshot mappings</summary>'
      $('#bodyDesk').append(block)
      inventory(false)
      while(block.nextElementSibling)block.append(block.nextElementSibling)
    }})
  }
  function inventory(app){
    const category=app?'application':'device'
    html('<p>'+(app?'Link a business service to specific record numbers in one immutable audit.':'Associate a firewall name, site and model with a saved audit. Save a new entry for each device snapshot.')+'</p>')
    if(space.role!=='viewer')form(pick()+input('name',app?'Application':'Device name')+input('owner',app?'Business owner':'Site')+(app?input('records','Record numbers',null,'1,2,5')+input('importance','Business impact',['Unrated','Low','Moderate','High','Critical']):input('model','Model / OS')+input('optGroup','Device group')),'Save mapping',async d=>{
      d.audit=Number(d.audit)
      if(app)d.records=[...new Set(d.records.split(',').map(Number))]
      await save(category,d)
    })
    listResources(category)
    if(app){
      for(const item of resources(category)){
        button('Inspect '+item.data.name,async()=>{
          const a=await getAudit(item.data.audit)
          const rows=a.rules.filter(r=>item.data.records.includes(r.index)).map(r=>[r.index,r.name,r.source,r.destination,serviceText(r),r.action,levels[r.rank]])
          $('#mappingRows').replaceChildren()
          grid(['Record','Rule','Source','Destination','Service','Action','Severity'],rows,'application-rules',$('#mappingRows'))
        })
      }
      html('<div id="mappingRows"></div>')
    }
  }
  function objects(){
    const list=report.coverage?.objects
    if(!list){html('<p>Reimport a FortiGate export containing address and service definitions. Other formats lack this object inventory.</p>');return}
    const index=new Map(list.map(x=>[(x.kind.startsWith('service')?'s':'a')+x.name,x]))
    const depths=new Map()
    function depth(obj,path=new Set()){
      if(depths.has(obj))return depths.get(obj)
      if(path.has(obj))return Infinity
      if(path.size>=64)return Infinity
      path.add(obj)
      let n=0
      for(const k of obj.members){
        const child=index.get((obj.kind.startsWith('service')?'s':'a')+k)
        if(child)n=Math.max(n,1+depth(child,path))
        if(n===Infinity)break
      }
      path.delete(obj)
      depths.set(obj,n)
      return n
    }
    html('<p>References include nested definitions reached by imported rules. Unreferenced here does not establish that an object is unused by NAT or other sections.</p>')
    const references=new Map()
    for(const r of report.rules)for(const line of r.objectLines||[]){
      if(!references.has(line))references.set(line,[])
      references.get(line).push(r)
    }
    grid(['Object','Kind','Line','Depth','Members','Active rules','Disabled rules','Review'],list.map(x=>{
      const refs=references.get(x.line)||[]
      const n=depth(x)
      return [x.name,x.kind,x.line,isFinite(n)?n:'Cycle or limit',x.members.join(', '),refs.filter(r=>r.enabled==='yes').length,refs.filter(r=>r.enabled==='no').length,
        !isFinite(n)?'Resolve recursion':n>=3?'Deep nesting':!refs.length?'No parsed references':'Referenced']
    }),'objects')
  }
  function logs(){
    html('<p>Load observed IPv4 flows with source, destination, protocol, port and action. Include policy, from and to for scoped rules. Disagreements need review before tightening access. Unseen rules may still be needed.</p><input id="logFile" type="file" accept=".csv"><div id="logOutput"></div>')
    $('#logFile').onchange=run(async e=>{
      const file=e.target.files[0]
      const target=$('#logOutput');target.replaceChildren()
      check(file&&file.size<=2000000,'Choose a CSV up to 2 MB.')
      const rows=observeTraffic(report,await file.text())
      grid(['Record','Name','Flows','Disagreements','Sources','Destinations','Observed services (first 12)','Review'],rows,'traffic-observations',target)
    })
  }
  function topology(){
    const groups=new Map()
    for(const r of report.rules.filter(r=>r.enabled==='yes')){
      const k=JSON.stringify([r.policy,r.from,r.to])
      if(!groups.has(k))groups.set(k,{r,allow:0,deny:0})
      groups.get(k)[r.action.toLowerCase()]++
    }
    html('<p>Logical policy connections, including covered rules. Verify routing, VPNs and physical connectivity separately.</p>')
    for(const {r,allow,deny} of groups.values())html('<div class="flowMap"><b>'+esc(r.from)+'</b> → <span>'+esc(r.policy)+' · '+allow+' allow / '+deny+' deny</span> → <b>'+esc(r.to)+'</b></div>')
    grid(['Record','Rule','Source','Destination','NAT setting'],report.rules.filter(r=>r.nat).map(r=>[r.index,r.name,r.source,r.destination,r.nat]),'nat-inventory')
  }
  const readHops=()=>[...document.querySelectorAll('#hopList form')].map(f=>Object.fromEntries(new FormData(f)))
  function setHops(hops){
    $('#hopList').replaceChildren()
    for(const hop of hops){
      const f=document.createElement('form')
      f.innerHTML=pick()+input('policy','Policy name')+input('from','From zone')+input('to','To zone')+input('stage','Match addresses',['pre','post'])+
        input('optSrc','SNAT host')+input('optDst','DNAT host')+input('optPort','Translated port')
      f.onsubmit=e=>e.preventDefault()
      for(const [k,v] of Object.entries(hop))if(f.elements.namedItem(k))f.elements.namedItem(k).value=v
      button('Remove hop',()=>{f.remove();$('#pathResult').replaceChildren()},f).type='button'
      $('#hopList').append(f)
    }
    $('#pathResult').replaceChildren()
  }
  function paths(){
    html('<p>Model an ordered route using saved snapshots and explicit translations for this flow. Select pre or post for policy evaluation at each hop. A deny or unknown result stops the simulation. Route discovery and automatic NAT inference are unavailable.</p><div id="hopList"></div>')
    button('Add hop',()=>setHops([...readHops(),{policy:'Default',from:'any',to:'any'}]))
    const f=form(input('source','Source IPv4')+input('destination','Destination IPv4')+input('protocol','Protocol',['tcp','udp'])+input('port','Port'),'Simulate',async packet=>{
      const rows=[]
      $('#pathResult').replaceChildren()
      for(const h of readHops()){
        const a=await getAudit(h.audit)
        check(!a.warnings.length,'Incomplete hop. Resolve skipped records.')
        rows.push({...h,name:'#'+h.audit+' '+a.source,report:a,snat:h.optSrc,dnat:h.optDst,translatedPort:h.optPort})
      }
      grid(['Hop','Zones','Incoming','Match','Rule','Decision','Outgoing'],pathModel(rows,packet),'path',$('#pathResult'))
    })
    f.oninput=()=>$('#pathResult').replaceChildren()
    $('#hopList').oninput=f.oninput
    html('<div id="pathResult"></div>')
    setHops([{policy:'Default',from:'any',to:'any'}])
    if(space.role!=='viewer')form(input('name','Path name'),'Save hop sequence',d=>save('path',{...d,hops:readHops()}))
    listResources('path')
  }
  function frameworks(){
    const refs=[...new Set(report.governance?.evidence.map(x=>x.ref)||[])]
    html('<p>Filter supporting evidence for the current snapshot. Results describe only the local tests listed. They cannot establish compliance with an entire framework. PCI requires an exact cardholder data environment zone name.</p><div class="switches" id="frameworks"></div><label>PCI CDE zone <input id="cde" placeholder="CDE"></label><div id="controlOutput"></div>')
    const mappings=resources('mapping').map(x=>x.data)
    for(const name of new Set([...frameworkMap.map(x=>x[0]),...(report.device?.references||[]).map(x=>x[0]),...mappings.map(x=>x.name)])){
      const label=document.createElement('label'),box=document.createElement('input')
      box.type='checkbox';box.value=name;box.checked=true;label.append(box,name);$('#frameworks').append(label)
    }
    function draw(){
      const selected=[...$('#frameworks').querySelectorAll(':checked')].map(c=>c.value)
      const rows=controlRows(report,mappings,$('#cde').value.trim()).filter(x=>selected.includes(x[0]))
      const target=$('#controlOutput')
      target.replaceChildren()
      grid(['Framework','Control','Local criterion','Test result','Evidence','Records'],rows,'control-crosswalk',target)
    }
    $('#frameworks').onchange=draw;$('#cde').oninput=draw;draw()
    if(refs.length&&space.role!=='viewer'){
      html('<h2>Custom framework mapping</h2>')
      form(input('name','Framework and version')+input('control','Your control ID')+input('ref','Evidence source',refs),'Add mapping',d=>save('mapping',d))
      listResources('mapping')
    }
  }
  function reports(){
    html('<p>'+esc(report.source)+' · '+esc(report.reviewDate)+' · '+report.rules.length+' rules · '+report.warnings.length+' skipped</p>')
    const counts=new Map()
    for(const r of report.rules)for(const f of r.findings)counts.set(f.title,(counts.get(f.title)||0)+1)
    grid(['Finding','Occurrences'],[...counts].sort((a,b)=>b[1]-a[1]),'executive-summary')
    html('<h2>Report downloads</h2><div class="line" id="exports"></div>')
    for(const [name,id] of [['Technical CSV','csv'],['Excel XLSX','xlsx'],['Excel XML','excel'],['Audit JSON','export'],['Remediation CSV','exportCleanup'],['Compliance CSV','exportEvidence']]){
      const b=button(name,()=>$('#'+id).click(),$('#exports'))
      b.disabled=$('#'+id).disabled
    }
    button('Print executive summary',()=>window.print(),$('#exports'))
    button('Print technical report',()=>{reset();window.print()},$('#exports'))
  }
  function requests(){
    html('<p>Submit a rule snapshot and justification for independent review. Reviewers and administrators can see these details. Approved changes generate an offline plan. Validation compares the target fields with a later saved audit.</p>')
    if(space.role!=='viewer'){
      const reviewers=space.reviewers||[]
      const assign=(key,label,fallback)=>'<label>'+label+'<select name="'+key+'"><option value="">'+fallback+'</option>'+options(reviewers)+'</select></label>'
      const f=form(pick()+input('record','Record number')+input('change','Request',['Recertify','Disable','Enable logging','Deny'])+input('reason','Justification')+
        input('optOwner','Business owner')+input('optCampaign','Campaign')+input('optRollback','Rollback plan')+
        assign('first','First reviewer','Any independent reviewer')+assign('second','Second reviewer','One approval'),'Preview impact',async d=>{
        const output=$('#preview')
        output.replaceChildren()
        const a=await getAudit(d.audit)
        const result=changePreview(a,Number(d.record),d.change)
        grid(['Record','Rule','Before','After'],result,'impact',output)
        button('Submit for review',async()=>{
          await send({...d,op:'submit',audit:Number(d.audit),record:Number(d.record)})
          await refresh()
        },output,true)
      })
      html('<div id="preview"></div>')
      f.oninput=()=>$('#preview').replaceChildren()
    }
    html('<h2>Review queue</h2>')
    if(!space.requests.length)html('<p>No requests yet.</p>')
    for(const item of space.requests){
      const d=item.data,r=d.rule
      const el=document.createElement('article')
      $('#bodyDesk').append(el)
      html('<h2>#'+item.id+' · '+esc(d.change)+' · '+esc(item.state)+'</h2><p>'+esc([item.owner,d.label,'Record '+r.index,r.policy,r.from+' → '+r.to,r.source+' → '+r.destination,r.protocol+' '+r.ports,r.action,'Due '+d.due].join(' · '))+'</p><p>'+esc(d.reason)+'</p>',el)
      const nextReviewer=d.reviewers?.[d.decisions?.length||0]
      html('<p>'+esc([d.owner&&'Owner '+d.owner,d.campaign&&'Campaign '+d.campaign,d.rollback&&'Rollback '+d.rollback,d.implementation&&'Evidence '+d.implementation,
        item.state==='Pending'&&nextReviewer&&'Assigned to '+nextReviewer,item.state==='Pending'&&d.due<new Date().toISOString().slice(0,10)&&'Overdue'].filter(Boolean).join(' · '))+'</p>',el)
      for(const x of d.decisions||(d.reviewer?[d]:[]))html('<p>'+esc([x.reviewer,x.decision,x.decided,x.note].filter(Boolean).join(' · '))+'</p>',el)
      if(d.validated)html('<p>Validated against #'+Number(d.validationAudit)+' · '+esc(d.validated)+'</p>',el)
      if(item.state==='Pending'&&(!nextReviewer||nextReviewer===user)&&item.owner!==user&&['reviewer','admin'].includes(space.role)){
        el.append(form(input('decision','Decision',['Approved','Rejected'])+input('note','Review note'),'Record decision',async x=>{
          await send({...x,id:item.id,op:'decide'});await refresh()
        }))
      }
      if(item.state==='Approved'&&item.owner===user){
        button('Download approved plan',()=>downloadJSON('change-'+item.id,{...item,patch:{field:d.field,before:r[d.field],after:d.value}}),el)
        button('Generate proposed snapshot',async()=>{
          const a=await getAudit(d.audit)
          const next=proposedSnapshot(a,r.index,d.change)
          downloadJSON('simulation-'+item.id,{request:item.id,simulation:true,proposed:next,impact:changePreview(a,r.index,d.change)})
        },el)
        el.append(form(pick()+input('optEvidence','Implementation reference'),'Validate new audit',async x=>{
          await send({op:'validate',id:item.id,audit:Number(x.audit),optEvidence:x.optEvidence});await refresh()
        }))
      }
    }
  }
  function downloadJSON(name,obj){
    const link=document.createElement('a')
    link.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'}))
    link.download=name+'.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),5000)
  }
  function connectors(){
    html('<p>Set operator-managed HTTPS endpoints on the server. Outbound delivery is admin-only and sends a saved audit summary without rule bodies. The firewall connector reads a supported export. No firewall write calls are made.</p>')
    grid(['Connector','Configuration'],Object.entries(space.links).map(([k,v])=>[k,v?'Configured':'Offline']))
    if(scoped())button('Download SIEM events',()=>downloadJSON('siem-events',report.rules.flatMap(r=>r.findings.map(f=>({record:r.index,date:report.reviewDate,check:f.id,severity:levels[f.rank],title:f.title})))))
    if(space.role==='admin'){
      form(pick()+input('kind','Destination',['SERVICENOW','SIEM','WEBHOOK']),'Send summary',async d=>{
        check(space.links[d.kind],'Configure PL_'+d.kind+'_URL first.')
        if(!confirm('Send audit #'+d.audit+' summary to the configured '+d.kind+' endpoint?'))return
        const response=await send({op:'connect',kind:d.kind,audit:Number(d.audit),confirm:true})
        $('#delivery').textContent='HTTP '+response.status+' received.'
      })
      html('<p id="delivery"></p>')
      button('Read firewall export',async()=>{
        check(space.links.FIREWALL,'Configure PL_FIREWALL_URL first.')
        if(!confirm('Read the configured firewall export and open a new audit?'))return
        await loadPolicy((await send({op:'connect',kind:'FIREWALL'})).config,'Firewall connector')
      })
    }
  }
  function admin(){
    const roles=['analyst','reviewer','viewer','admin']
    html('<p>Analysts manage their own data. Reviewers also decide other users’ requests. Viewers have read-only storage access. Administrators manage accounts, settings and configured connectors.</p>')
    form(input('name','Username')+input('role','Role',roles),'Create account',async d=>{
      const result=await send({op:'user',...d})
      await refresh()
      $('#credential').textContent='Save the one-time password for '+d.name+' now. '+result.password
    })
    html('<p id="credential"></p>')
    const others=space.users.filter(u=>u.name!==user)
    if(others.length)form(input('name','Account',others.map(x=>x.name))+input('role','New role',roles),'Update role',async d=>{
      if(confirm('Change '+d.name+' to '+d.role+' and end their existing sessions?')){await send({...d,op:'role'});await refresh()}
    })
    grid(['User','Role'],space.users.map(x=>[x.name,x.role]))
    const f=form(input('days','Review interval in days'),'Apply to new requests',async d=>{
      await send({op:'settings',days:Number(d.days)});await refresh()
    })
    f.elements.days.value=space.days
  }
  function register(){
    const id=state().auditId
    const linked=new Map()
    const impact=['Unrated','Low','Moderate','High','Critical']
    for(const {data} of resources('application')){
      if(!id||data.audit!==id)continue
      for(const record of data.records){
        if(!linked.has(record))linked.set(record,[])
        linked.get(record).push(data)
      }
    }
    html('<p>High or critical asset or application importance raises active finding priority by one level, capped at critical. Original findings stay unchanged. Settings-only records need manual review.</p>')
    if(!id)html('<p>Save this snapshot and link record numbers in Applications to include business impact.</p>')
    const rows=[]
    for(const {r,modeled,reason} of policyInventory(report)){
      const apps=linked.get(r.index)||[]
      const importance=apps.reduce((max,a)=>Math.max(max,impact.indexOf(a.importance)),Math.max(0,impact.indexOf(r.criticality)))
      const priority=modeled?Math.min(5,r.rank+(importance>=3&&r.rank?1:0)):-1
      const flags=modeled?r.findings.map(f=>f.title).join(', '):reason
      const owner=[...new Set([r.owner,...apps.map(a=>a.owner)].filter(Boolean))].join(', ')
      rows.push([priority<0?'Needs evidence':priority?levels[priority]:'No active finding',r.index,r.id,r.name,apps.map(a=>a.name).join(', '),impact[importance],owner||'Unknown',flags,r.inspection,r.expires,r.confidence||'Excluded',priority])
    }
    rows.sort((a,b)=>b.at(-1)-a.at(-1))
    html('<div id="riskGrid"></div>')
    reviewGrid($('#riskGrid'),['Priority','Record','ID','Name','Applications','Business impact','Owner','Review','Inspection','Expiry','Confidence'],rows.map(r=>r.slice(0,-1)),'review-priority')
  }
  async function monitoring(){
    const version=current
    const status=await api('monitor')
    if(version!==current)return
    const {runs,notices,devices}=status
    const active=notices.filter(x=>!x.ack)
    html('<h2>Collection health</h2><p>'+(!status.active?'Scheduled collection is off. Configure a read-only source directory as described in DEPLOY.md. Manual imports still work.':status.busy?'Collection running. Refresh to check progress.':'Collection interval '+status.minutes+' minutes. Unchanged inputs are deduplicated within a UTC day.')+'</p>')
    button('Refresh',refresh)
    if(status.active&&status.admin&&devices.length&&!status.busy)button('Collect now',async()=>{await api('monitor',{sync:true});await refresh()})
    if(devices.length)grid(['Source','Device','Group','VDOM','Status','Last check UTC','Latest audit'],devices.map(d=>[d.key,d.label,d.group,d.vdom,d.status||'Waiting',d.checked,d.lastId]),'collection-health')
    html('<h2>Alerts ('+active.length+' open)</h2><p>Alerts are local. Acknowledgement records review and does not change a firewall.</p>')
    if(active.length&&status.admin)form(input('id','Open alert',active.map(n=>[n.id,'#'+n.id+' '+n.device+' / '+n.issue])),'Acknowledge',async d=>{await api('monitor',{id:Number(d.id)});await refresh()})
    if(notices.length)grid(['ID','Device','Alert','Created','Last related audit','Acknowledged'],notices.map(n=>[n.id,n.device,n.issue,n.created,n.audit,n.ack]),'collection-alerts')
    html('<h2>Snapshot trend</h2><p>Latest 250 scheduled reports. Compare ratios only across comparable profiles and scopes.</p><div id="collectionRuns"></div>')
    if(runs.length)reviewGrid($('#collectionRuns'),['Source','Audit','Saved UTC','Configured','High + critical','Excluded','Without high + critical %','Baseline %','Mapped checks %','Events','Latest log UTC'],runs.map(u=>[u.device,u.audit,u.saved,u.summary.total,u.summary.high,u.summary.skipped,...u.summary.scores,u.summary.events,u.summary.lastLog]),'scheduled-reports')
    if(audits.length>1){
      html('<h2>Saved audit comparison</h2><p>Use snapshots from the same device and VDOM. Incomplete snapshots compare only shared modeled rules.</p>')
      form(input('before','Earlier audit',reportOptions())+input('after','Later audit',reportOptions()),'Compare saved audits',async d=>{
        check(d.before!==d.after,'Choose different audits.')
        const [a,b]=await Promise.all([getAudit(d.before),getAudit(d.after)])
        if(version!==current)return
        const rows=comparePolicies(a,b,true).flatMap(c=>(c.fields||['name']).map(k=>[c.type,(c.after||c.before).id,(c.after||c.before).name,k,c.before?.[k],c.after?.[k]]))
        for(const [change,kind,name,earlier,later] of definitionChanges(a,b))rows.push([change,'Object',name,kind,earlier,later])
        reviewGrid($('#auditDifference'),['Change','ID','Rule','Field','Before','After'],rows,'audit-comparison')
      })
      html('<div id="auditDifference"></div>')
    }
  }
  const pages={
    'Live traffic':()=>liveDashboard(api,$('#bodyDesk')),
    'Monitoring':monitoring,'Risk register':register,
    'Device inventory':()=>devices(),'Add device':()=>devices(true),'Applications':()=>inventory(true),
    'Object analysis':objects,'Traffic logs':logs,'Network topology':topology,'NAT & paths':paths,
    'Frameworks':frameworks,'Policy governance':requests,'Reports':reports,'Integrations':connectors,'Administration':admin
  }
  async function dashboard(){
    const [snapshot,items]=await Promise.all([api('workspace'),api('audits')])
    space=snapshot
    updateDeviceChoices(resources('appliance'))
    $('#addDevice').hidden=space.role==='viewer'
    const panel=$('#dashboardSummary')
    if(!panel)return
    const due=space.requests.filter(x=>x.state==='Pending'&&x.data.due<new Date().toISOString().slice(0,10)).length
    const cards=[
      ['Registered devices',resources('appliance').length,'Device inventory'],
      ['Application links',resources('application').length,'Applications'],
      ['Pending decisions',space.requests.filter(x=>x.state==='Pending').length,'Policy governance'],
      ['Overdue requests',due,'Policy governance']
    ]
    panel.innerHTML='<h2>Workspace</h2><div class="cards"></div>'
    for(const [title,n,dest] of cards){
      const b=button(title,()=>open(dest),panel.querySelector('.cards'))
      b.className='card';b.style.textAlign='left'
      const count=document.createElement('b')
      count.textContent=n;b.append(count)
    }
    if(items.length){
      const formats=new Map()
      for(const a of items)formats.set(a.format,(formats.get(a.format)||0)+1)
      html('<p>'+[...formats].map(([k,n])=>esc(k)+' · '+n).join(' &nbsp; / &nbsp; ')+'</p>',panel)
    }
  }
  const sections={
    'Workspace':['Dashboard','New audit','Audit history','Device inventory','Live traffic','Monitoring'],
    'Firewall analysis':['Overview','Inventory','Optimization','Impact','Traffic analytics','Policy context','Rules','Cleanup','Object analysis','Device checks','Traffic logs','Changes'],
    'Risk management':['Risk register','Risk library','Zone matrix','Exceptions','Applications'],
    'Compliance':['Frameworks','Evidence'],
    'Network intelligence':['Network topology','NAT & paths','Traffic test'],
    'Operations':['Policy governance','Reports','Integrations','Audit profiles']
  }
  if(space.role!=='viewer')sections.Workspace.splice(3,0,'Add device')
  $('#addDevice').onclick=run(()=>open('Add device'))
  if(space.role==='admin')sections.Operations.push('Administration')
  const routes={'Inventory':'inventory','Optimization':'optimization','Impact':'impact','Traffic analytics':'events','Policy context':'context','Rules':'explorer','Cleanup':'cleanup','Changes':'diff','Zone matrix':'matrix','Traffic test':'traffic','Device checks':'device','Evidence':'evidence'}
  async function open(name){
    if(name==='Dashboard'||name==='Audit history'){
      await home()
      if(name==='Audit history')$('#history').scrollIntoView()
      else window.scrollTo(0,0)
      return
    }
    if(name==='Overview'&&scoped()){reset();$('#insightPanel').open=true;$('#insightPanel').scrollIntoView();return}
    if(name==='Overview')return home()
    if(name==='New audit')return $('#import').click()
    if(['Risk library','Exceptions','Audit profiles'].includes(name))return editProfiles(null,{'Risk library':'#riskList','Exceptions':'#exceptList'}[name])
    const version=++current
    view=name
    if(routes[name]&&scoped()&&(name!=='Device checks'||report.device?.controls?.length))return useTab(routes[name])
    const [updated,latest]=await Promise.all([api('workspace'),api('audits')])
    if(version!==current)return
    space=updated;audits=latest
    updateDeviceChoices(resources('appliance'))
    const id=state().auditId
    if(id)audits.sort((a,b)=>Number(b.id===id)-Number(a.id===id))
    root.add('inDesk')
    rail.querySelectorAll('button').forEach(b=>b.classList.toggle('active',b.textContent===name))
    desk.innerHTML='<div class="line"><h1>'+esc(name)+'</h1><small class="push">'+esc(user)+' · '+esc(space.role)+'</small></div><p id="deskError" role="alert"></p><div id="bodyDesk"></div>'
    if(scoped())button('Return to review',reset,$('#desk .line'))
    window.scrollTo(0,0)
    if(routes[name])return useTab(routes[name])
    if(['Object analysis','Traffic logs','Network topology','Frameworks','Reports','Risk register'].includes(name)&&!needReport())return
    await pages[name]()
  }
  for(const [section,names] of Object.entries(sections)){
    html('<small>'+esc(section)+'</small>',rail)
    for(const name of names)button(name,()=>open(name),rail)
  }
  root.add('signed')
  const panel=document.createElement('div')
  panel.id='dashboardSummary';$('#totals').after(panel)
  return {reset,dashboard}
}
