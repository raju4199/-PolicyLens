'use strict'
function optionsFor(values){
  return values.map((x,i)=>'<option value="'+i+'">'+esc(x)+'</option>').join('')
}
function reviewGrid(root,headers,rows,file,initial=0,searchByIP){
  const choices=['All categories',...new Set(rows.map(r=>r[0]))]
  const limit=initial||headers.length
  root.innerHTML='<div class="filterline"><select aria-label="Category">'+optionsFor(choices)+'</select><input type="search" placeholder="Search table or IP" aria-label="Search '+esc(file)+'"><span></span><details><summary>Columns</summary><div>'+headers.map((h,i)=>'<label><input type="checkbox" '+(i<limit?'checked':'')+'>'+esc(h)+'</label>').join('')+'</div></details><button>Export CSV</button></div><div class="gridout"></div>'
  const q=root.querySelector('input[type=search]'),select=root.querySelector('select'),out=root.querySelector('.gridout')
  let filtered=rows
  function paint(){
    const term=q.value.trim().toLowerCase()
    let ip
    if(searchByIP&&/^\d+\.\d+\.\d+\.\d+$/.test(term))try{ip=network(term)}catch{}
    const cols=[...root.querySelectorAll('input[type=checkbox]')].flatMap((el,i)=>el.checked?[i]:[])
    filtered=rows.filter(r=>(!select.selectedIndex||choices[select.selectedIndex]===r[0])&&(!term||r.some(v=>String(v??'').toLowerCase().includes(term))||(ip&&searchByIP(r,ip))))
    root.querySelector('span').textContent=filtered.length.toLocaleString()+' rows'
    const project=r=>cols.map(i=>r[i])
    out.innerHTML=cols.length?table(project(headers),filtered.map(project)):'<p>Select at least one column.</p>'
    root.querySelector('button').disabled=!filtered.length||!cols.length
    root.querySelector('button').onclick=()=>downloadCSV(toCSV([project(headers),...filtered.map(project)]),file)
  }
  let timer
  q.oninput=()=>{clearTimeout(timer);timer=setTimeout(paint,160)}
  root.onchange=paint
  paint()
}
function configureOverview(data){
  const all=policyInventory(data),fmt=n=>n.toLocaleString()
  const inventory=$('#inventory'),plans=$('#optimization')
  const enabled=x=>x.r.enabled==='yes'
  const allow=x=>enabled(x)&&x.r.action==='Allow'
  const byIndex=new Map(all.map(x=>[x.r.index,x]))
  const objectCount=data.coverage?.objects?.length||0
  const nat=data.coverage?.mappings||[]
  const candidates=all.filter(x=>allow(x)&&x.modeled)
  const pair=(x,reverse)=>JSON.stringify([x.r.policy,...(reverse?[x.r.to,x.r.from,x.r.destination,x.r.source]:[x.r.from,x.r.to,x.r.source,x.r.destination]),serviceText(x.r)])
  const pairs=new Set(candidates.map(x=>pair(x,false)))
  const reverse=x=>allow(x)&&x.modeled&&pair(x,false)!==pair(x,true)&&pairs.has(pair(x,true))
  const metrics=[
    ['All records',()=>true],['Enabled allow',allow],['Enabled deny',x=>enabled(x)&&x.r.action==='Deny'],
    ['Disabled',x=>x.r.enabled==='no'],['Settings only',x=>!x.modeled],
    ['Any service',x=>allow(x)&&x.anyService],['Any to any',x=>allow(x)&&x.anySource&&x.anyDestination],
    ['Sensitive TCP',x=>allow(x)&&x.sensitive],['Logging off',x=>enabled(x)&&x.r.logging==='no'],
    ['Reverse pair',reverse],['Exceptions',x=>x.r.excepted?.length],['Expiring in 30d',x=>enabled(x)&&x.r.expires>=data.reviewDate&&Date.parse(x.r.expires)-Date.parse(data.reviewDate)<=2592000000]
  ]
  const header=['Action','Record','ID','Rule','Source','Destination','From','To','Service','Status','Scope','Owner','Logging','Schedule','Inspection','Application','NAT','Source expansion','Destination expansion','Service expansion','UUID','Review','Location','Exception','Evidence needed','Combinations','Counter','Days','Expiry','Direction']
  const outside=new Set()
  function direction(r){
    if(!outside.size||!r.zoneContext)return 'Unknown'
    const side=k=>new Set(interfacesOf(r,k).map(z=>z==='any'?'unknown':outside.has(z)?'outside':'inside'))
    const a=side('from'),b=side('to')
    if(a.size>1||b.size>1||a.has('unknown')||b.has('unknown'))return 'Mixed'
    return a.has('outside')?(b.has('outside')?'External':'Inbound'):(b.has('outside')?'Outbound':'Internal')
  }
  const line=({r,modeled,reason,complexity})=>[r.action,r.index,r.id,r.name,r.sourceObjects||r.source,r.destinationObjects||r.destination,r.from,r.to,r.serviceObjects||r.service||(modeled?serviceText(r):''),
    r.enabled==='no'?'Disabled':r.enabled==='yes'?'Enabled':'Unknown',modeled?'Modeled':'Settings only',r.owner,r.logMode||r.logging,r.schedule,r.inspection,r.application,r.translation||r.nat,
    modeled?r.source:'',modeled?r.destination:'',modeled?serviceText(r):'',r.uuid,reason||r.relation,r.location||r.line,r.excepted?.map(f=>f.title+' through '+f.until).join(', '),r.needs?.join(', '),complexity,r.hits??r.observedUsage?.hits,r.days??r.observedUsage?.days,r.expires,direction(r)]
  const zones=[...new Set(data.rules.flatMap(r=>[...interfacesOf(r,'from'),...interfacesOf(r,'to')]).filter(z=>z!=='any'))].sort()
  const categories=[...metrics,['Inbound',x=>direction(x.r)==='Inbound'],['Outbound',x=>direction(x.r)==='Outbound'],['Objects'],['NAT mappings'],['Schedules'],['Inspection profiles',x=>x.r.inspection||x.r.application]]
  categories.push(['Configured allow',x=>x.r.action==='Allow'],['Configured deny',x=>x.r.action==='Deny'],
    ['Unknown logging',x=>enabled(x)&&x.r.logging==='unknown'],['No counters',x=>enabled(x)&&typeof x.r.hits!=='number'&&!x.r.observedUsage])
  const windowDays=Math.max(90,data.profile?.minDays||1)
  const eligible=x=>enabled(x)&&typeof (x.r.observedUsage||x.r).hits==='number'&&(x.r.observedUsage||x.r).days>=windowDays
  const metric=(title,test,available=true)=>{
    const id=categories.push([title,test])-1
    const count=available?all.reduce((n,x)=>n+Number(!!test(x)),0):null
    return '<button data-slice="'+id+'" '+(available?'':'disabled')+'>'+esc(title)+'<b>'+(available?fmt(count):'N/A')+'</b></button>'
  }
  const extra='<div class="breakdown extraReview"><div><h2>Evidence and scope</h2>'+
    metric('Modeled',x=>x.modeled)+metric('Settings only',x=>!x.modeled)+metric('Evidence needed',x=>x.r.needs?.length)+
    metric('Measured usage',eligible)+metric('Unmeasured or short window',x=>enabled(x)&&!eligible(x))+
    '</div><div><h2>Risk distribution</h2>'+[5,4,3,2,1,0].map(i=>metric(levels[i],x=>x.modeled&&x.r.rank===i,!!data.rules.length)).join('')+
    '</div><div><h2>Review priorities</h2>'+metric('Zero hits · ≥ '+windowDays+' days',x=>eligible(x)&&(x.r.observedUsage||x.r).hits===0,all.some(eligible))+
    metric('Past expiry',x=>enabled(x)&&x.r.expires&&x.r.expires<data.reviewDate,all.some(x=>x.r.expires))+
    metric('Conflicting actions',x=>x.r.blockers?.some(b=>b.action!==x.r.action),!!data.rules.length)+
    metric('Processing differs',x=>x.r.processingDifferences?.length,!!data.rules.length)+
    metric('Missing owner',x=>enabled(x)&&!x.r.owner)+'</div></div>'
  inventory.innerHTML='<div class="line"><h2>Configuration inventory</h2><select id="slice">'+optionsFor(categories.map(c=>c[0]))+'</select><details class="boundary"><summary>External interfaces</summary>'+zones.map((z,i)=>'<label><input type="checkbox" value="'+i+'">'+esc(z)+'</label>').join('')+(zones.length?'':'No named interfaces.')+'</details></div><p id="gridNote"></p><div id="recordList"></div>'
  const slice=$('#slice')
  if(data.format!=='FortiGate')for(const option of slice.options){
    if(['Objects','NAT mappings','Schedules','Inspection profiles'].includes(option.text))option.disabled=true
  }
  const mappingBox=document.createElement('div')
  $('#recordList').before(mappingBox)
  function populate(){
    const [name,test]=categories[slice.selectedIndex],root=$('#recordList')
    mappingBox.replaceChildren()
    $('#gridNote').textContent='One row per configured record. Directions assume selected interfaces are external and all other named interfaces internal. Search includes expanded IPv4 ranges. CSV uses visible columns.'
    if(test)return reviewGrid(root,header,all.filter(test).map(line),'policy-inventory',11,(row,ip)=>{
      const item=byIndex.get(row[1])
      if(!item.modeled)return false
      const {sources,destinations}=ruleParts(item.r)
      return sources.some(s=>overlapRange(s,ip))||destinations.some(s=>overlapRange(s,ip))
    })
    if(name==='Objects'){
      $('#gridNote').textContent='Reference counts include modeled rules only. Check NAT, unresolved groups and other sections before retiring objects.'
      return reviewGrid(root,['Kind','Object','Definition','Members','Line','References','Policy IDs','Review'],mapInventory(data,all),'objects')
    }
    if(name==='Schedules')return reviewGrid(root,['State','Name','Days','Start','End','Line'],(data.coverage?.calendars||[]).map(c=>[c.state||'Unknown',c.name,c.day,c.start,c.end,c.line]),'schedules')
    $('#gridNote').textContent='Configured VIPs and source NAT settings. Verify translation order and routing separately.'
    const staticVIPs=nat.filter(v=>v.section==='firewall vip')
    if(staticVIPs.length){
      mappingBox.innerHTML='<form class="filterline"><select aria-label="Mapping">'+optionsFor(staticVIPs.map(v=>v.name))+'</select><input placeholder="External IPv4" required><select aria-label="Transport"><option>tcp</option><option>udp</option><option>sctp</option></select><input placeholder="Port" type="number" min="1" max="65535" required><button>Preview translation</button></form><p role="status"></p>'
      mappingBox.querySelector('form').onsubmit=e=>{
        e.preventDefault()
        const [vip,ip,proto,port]=e.target.elements
        const note=mappingBox.querySelector('p')
        try{
          const result=vipTranslation(staticVIPs[vip.selectedIndex],ip.value,proto.value,port.value)
          note.textContent='Mapped destination '+result.address+' / '+result.port+'. Static mapping only. Policy selection, interface eligibility and routing remain unverified.'
        }catch(err){note.textContent=err.message}
      }
    }
    return reviewGrid(root,['Type','Name','External','Mapped','Interface','Protocol','External port','Mapped port','Settings','Location'],[
      ...nat.map(v=>[v.section,v.name,v.extip,v.mappedip,v.extintf,v.protocol,v.extport,v.mappedport,v.member,v.line]),
      ...all.filter(x=>x.r.translation).map(({r})=>['Policy',r.id,'','',r.to,'','','',r.translation,r.location||r.line])
    ],'nat-inventory')
  }
  slice.onchange=populate
  inventory.querySelector('.boundary').onchange=e=>{const name=zones[+e.target.value];if(e.target.checked)outside.add(name);else outside.delete(name);populate()}
  function showSlice(i){
    slice.selectedIndex=i
    openView('inventory')
    inventory.scrollIntoView({block:'start'})
  }
  inventory.onopen=populate
  plans.innerHTML='<div class="line"><h2>Optimization review</h2><label>Observation and expiry window <select><option>7</option><option>15</option><option>30</option><option selected>90</option><option>180</option></select> days</label></div><p>Order candidates require adjacent, disjoint address spans and comparable counters. Grouping and coverage suggestions require manual verification of security profiles and business intent. No changes are applied.</p><div id="planGrid"></div>'
  plans.onopen=plans.querySelector('select').onchange=()=>reviewGrid($('#planGrid'),['Review','Record','ID','Rule','Earlier ID','Evidence'],planReview(data,all,+plans.querySelector('select').value),'optimization')
  const scores=eligibleScores(data)
  const counts=metrics.map(([,test])=>all.reduce((n,x)=>n+Number(!!test(x)),0))
  const n=all.length
  const charts=$('#overview')
  const gauge=(v,i)=>{
    const percent=v.base?Math.round(100*v.n/v.base):null
    return '<button class="meter" data-score="'+i+'" style="--fill:'+(percent||0)+'%"><span>'+(percent==null?'N/A':percent+'%')+'</span><div><b>'+esc(v.label)+'</b><small>'+(!v.base?'No conclusive checks':fmt(v.n)+' of '+fmt(v.base)+(i?' passed':' enabled modeled rules'))+(i&&v.total>v.base?' · '+(v.total-v.base)+' unresolved':'')+'</small></div></button>'
  }
  charts.innerHTML='<div class="gauges">'+scores.map(gauge).join('')+'</div>'+
    '<div class="breakdown"><div><h2>Policy distribution</h2><div class="stripe">'+[1,2,3].map(i=>'<span style="width:'+counts[i]/n*100+'%"></span>').join('')+'</div>'+
    [0,1,2,3,4].map(i=>'<button data-slice="'+i+'">'+metrics[i][0]+'<b>'+fmt(counts[i])+'</b></button>').join('')+'</div><div><h2>Review signals</h2>'+
    metrics.slice(5,10).map(([label],i)=>'<button data-slice="'+(i+5)+'">'+label+'<span class="mini"><i style="width:'+100*counts[i+5]/Math.max(1,...counts.slice(5,10))+'%"></i></span><b>'+fmt(counts[i+5])+'</b></button>').join('')+'</div>'+
    '<div><h2>Linked records</h2>'+[['Objects',objectCount,14],['VIPs and groups',nat.length,15],['Named schedules',data.coverage?.calendars?.length||0,16],['Expiring in 30 days',counts[11],11],['Exceptions',counts[10],10]].map(([label,count,i])=>'<button data-slice="'+i+'">'+label+'<b>'+fmt(count)+'</b></button>').join('')+'</div></div>'+
    '<small>Enabled settings include explicit ALL references. Sensitive TCP and reverse pairs cover modeled allows. Ratios reflect selected checks and available evidence only. '+esc([data.coverage?.deviceKey,data.coverage?.domain,data.coverage?.local].filter(Boolean).join(' / '))+'</small>'
  const captured=data.coverage?.collectedUTC
  const age=captured?Math.max(0,Math.floor((Date.now()-Date.parse(captured))/3600000)):null
  charts.insertAdjacentHTML('beforeend','<details id="exposure"><summary>Risk, usage and evidence · Configuration age '+(age==null?'unknown':fmt(age)+' hours')+'</summary>'+extra+
    '<small>Risk levels apply to modeled rules. Usage requires at least '+windowDays+' measured days. Zero hits require owner verification. Configuration age uses only the supplied capture time.</small></details>')
  if(data.format!=='FortiGate'){
    for(const i of [14,15,16]){
      const b=charts.querySelector('[data-slice="'+i+'"]')
      b.disabled=true
      b.querySelector('b').textContent='N/A'
      b.title='Native inventory for this category is unavailable in this format.'
    }
  }
  charts.onclick=e=>{
    const b=e.target.closest('button')
    if(!b)return
    if(b.dataset.slice!=null)showSlice(+b.dataset.slice)
    else{
      const v=scores[+b.dataset.score]
      if(v.view==='explorer')drill({label:v.label,records:data.rules.filter(r=>r.enabled==='yes'&&r.rank<4).map(r=>r.index)})
      else if(v.base)openView(v.view)
      else return $('#inspectCoverage').click()
      $('#'+v.view).scrollIntoView({block:'start'})
    }
  }
  const cardTests=[()=>true,r=>r.rank===5,r=>r.rank===4,r=>r.findings.some(f=>['PL-006','PL-007','PL-008','PL-009'].includes(f.id))]
  $('#cards').querySelectorAll('.card').forEach((b,i)=>{
    b.tabIndex=0;b.setAttribute('role','button')
    b.onclick=()=>{drill({label:b.firstChild.textContent,records:data.rules.filter(cardTests[i]).map(r=>r.index)});$('#explorer').scrollIntoView({block:'start'})}
    b.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();b.click()}}
  })
  const impact=$('#impact')
  impact.innerHTML='<h2>Change simulator</h2><p>Compare a single IPv4 match with the current model. Inserted records use the selected policy. Replacing a match clears its counters. This preview cannot apply changes.</p>'+
    '<form id="simulate"><label>Operation<select name="mode"><option>Insert before</option><option>Replace match</option></select></label>'+
    [['record','Record number','1'],['source','Source','any'],['destination','Destination','any'],['port','Port','any'],['from','From zone',''],['to','To zone','']].map(([k,label,d])=>'<label>'+label+'<input name="'+k+'" value="'+d+'"></label>').join('')+
    [['protocol',['tcp','udp','icmp','any','sctp']],['action',['Deny','Allow']],['logging',['yes','no','unknown']]].map(([k,a])=>'<label>'+k+'<select name="'+k+'">'+a.map(v=>'<option>'+v+'</option>').join('')+'</select></label>').join('')+
    '<button class="primary">Preview impact</button></form><div id="impactResults" aria-live="polite"></div>'
  $('#simulate').onsubmit=async e=>{
    e.preventDefault()
    const form=e.target,out=$('#impactResults'),values=Object.fromEntries(new FormData(form))
    form.querySelector('button').disabled=true
    try{
      const next=simulateEdit(data,values.mode,+values.record,values)
      const result=await analyzeInput(next,data.profile)
      reviewGrid(out,['Position','Rule ID','Rule','Before','Simulated'],changeImpact(data,result),'impact')
    }catch(err){out.textContent=err.message}
    finally{form.querySelector('button').disabled=false}
  }
}
