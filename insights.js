'use strict'
function missingEvidenceImpact(coverage){
  const counts=new Map(),affected=new Map()
  for(const [kind] of coverage.pending||[])counts.set(kind,(counts.get(kind)||0)+1)
  for(const p of coverage.partial||[]){
    const kinds=new Set((p.needs||[]).map(item=>item.split(' ',1)[0]))
    for(const kind of kinds)affected.set(kind,(affected.get(kind)||0)+1)
  }
  const labels={dns:'DNS snapshot',feed:'Address feed',schedule:'Schedule state',isdb:'Internet Service Database'}
  return Object.keys(labels).filter(kind=>counts.has(kind))
    .map(kind=>[labels[kind],counts.get(kind),affected.get(kind)||0])
    .sort((a,b)=>b[2]-a[2])
}
// A configured record is counted once whether or not it was modeled.
function policyInventory(data){
  const ports=portRanges(data.profile?.ports||standardProfile().ports)
  const scoped=(r,src)=>r.qualifiers?.includes((src?'src':'dst')+'addr-negate enable')
  const rows=data.rules.map(r=>{
    const {sources,destinations,services}=ruleParts(r)
    return {r,modeled:true,anySource:fullAddress(sources),anyDestination:fullAddress(destinations),
      anyService:services.some(s=>s.protocol==='any'),
      sensitive:services.some(s=>['any','tcp'].includes(s.protocol)&&ports.some(p=>overlapRange(p,s.ports))),
      complexity:sources.length*destinations.length*services.length*interfacesOf(r,'from').length*interfacesOf(r,'to').length}
  })
  data.warnings.forEach((reason,i)=>{
    const p=data.coverage?.partial?.[i]||{}
    const r={...p,index:data.coverage?.skipped?.[i],name:p.name||p.id&&'Rule '+p.id||'Unparsed',
      action:p.action==='accept'?'Allow':p.action==='deny'?'Deny':'Unknown',
      enabled:p.status==='enable'?'yes':p.status==='disable'?'no':'unknown',
      logging:p.logging==='disable'?'no':p.logging==='all'?'yes':'unknown',
      from:p.fromList?.join(', '),to:p.toList?.join(', '),policy:p.id?'Default':'Unknown'}
    const named=(value,name)=>value?.split(/\s+/).some(v=>v===name||v==='"'+name+'"')
    rows.push({r,modeled:false,reason,anySource:!scoped(r,true)&&named(p.source,'all'),
      anyDestination:!scoped(r,false)&&named(p.destination,'all'),
      anyService:!p.qualifiers?.includes('service-negate enable')&&named(p.service,'ALL')})
  })
  return rows.sort((a,b)=>a.r.index-b.r.index)
}
function eligibleScores(data){
  const enabled=data.rules.filter(r=>r.enabled==='yes')
  const assessResults=(label,values,view)=>{
    const conclusive=values.filter(x=>['Pass','Fail'].includes(x.result))
    return {label,view,n:conclusive.filter(x=>x.result==='Pass').length,base:conclusive.length,total:values.length}
  }
  const controls=data.governance?.evidence||[]
  return [
    {label:'Without high or critical findings',n:enabled.filter(r=>r.rank<4).length,
      base:data.profile?.checks.some(c=>c.enabled&&c.rank>=4)||data.profile?.custom.some(c=>c.enabled&&c.rank>=4)?enabled.length:0,
      total:enabled.length,view:'explorer'},
    assessResults('Device baseline',data.device?.controls||[],'device'),
    assessResults('Mapped control tests',controls.filter(x=>['AC-4','AU-2','SC-7(5)'].includes(x.ref)),'evidence')
  ]
}
function mapInventory(data,rows){
  const refs=new Map(),seen=new Map()
  for(const {r} of rows)for(const line of r.objectLines||[]){
    if(!refs.has(line))refs.set(line,[])
    refs.get(line).push(r.id)
  }
  const all=data.coverage?.objects||[]
  return all.map(o=>{
    const definition=o.definition||'',members=o.members||[]
    const key=JSON.stringify([o.kind,definition,[...members].sort()])
    const first=seen.get(key)
    if(!first&&(definition||members.length))seen.set(key,o.name)
    const links=refs.get(o.line)||[]
    return [o.kind,o.name,definition,members.join(', '),o.line,links.length,links.join(', '),first?'Same definition as '+first:!links.length?'No modeled references':'Referenced']
  })
}
function planReview(data,rows,days){
  const plans=[],grouped=new Map(),last=new Map()
  const today=data.reviewDate,until=new Date(Date.parse(today)+days*86400000).toISOString().slice(0,10)
  function add(kind,r,detail,prior=''){plans.push([kind,r.index,r.id,r.name,prior,detail])}
  for(const row of rows){
    const {r,modeled,complexity}=row
    if(r.enabled==='no'){add('Disabled',r,'Confirm business ownership and retention.');continue}
    if(!modeled){add('Evidence needed',r,row.reason);continue}
    if(r.expires&&r.expires<=until)add(r.expires<today?'Expired':'Due soon',r,'Review date '+r.expires)
    for(const ex of r.excepted||[])if(ex.until<=until)add('Exception due',r,ex.title+' through '+ex.until)
    if(r.hits===0&&r.days>=Math.max(days,data.profile?.minDays||1))add('Zero recorded hits',r,r.days+' days observed. Confirm resets and seasonal use.')
    if(!['No overlap','Disabled'].includes(r.relation))add(r.relation,r,r.processingDifferences?.length?'Different processing · '+r.processingDifferences.join(', '):'Inspect earlier matches, inspection profiles and logging.',r.blockers.map(b=>b.id).join(', '))
    if(complexity>1)add('Complex match',r,complexity+' address, service and interface combinations')
    const key=JSON.stringify([r.policy,r.from,r.to,r.action,r.destination,serviceText(r),r.inspection,r.application,r.translation,r.schedule,r.logging,r.logMode,r.qualifiers])
    // Adjacent in the complete ordering, with matching modeled behavior.
    const neighbor=grouped.get(key)
    if(neighbor&&neighbor.index+1===r.index&&neighbor.source!==r.source&&!data.warnings.length&&
      r.relation==='No overlap'&&neighbor.relation==='No overlap'&&r.owner===neighbor.owner&&r.expires===neighbor.expires)
      add('Grouping review',r,'Adjacent records differ in source. Verify ownership, exceptions and inspection before consolidation.',neighbor.id)
    grouped.set(key,r)
    const prev=last.get(r.policy)
    last.set(r.policy,r)
    if(data.warnings.length||!prev||prev.index+1!==r.index||typeof r.hits!=='number'||typeof prev.hits!=='number'||r.days!==prev.days||r.days<days||r.hits<=prev.hits)continue
    const disjoint=(a,b)=>a[0]>b[1]||b[0]>a[1]
    const a=ruleParts(prev),b=ruleParts(r)
    // Only suggest independent adjacent pairs. No reordering is applied.
    if(disjoint([a.sources[0][0],a.sources.at(-1)[1]],[b.sources[0][0],b.sources.at(-1)[1]])||
       disjoint([a.destinations[0][0],a.destinations.at(-1)[1]],[b.destinations[0][0],b.destinations.at(-1)[1]]))
      add('Order review',r,'Disjoint address spans. '+r.hits+' vs '+prev.hits+' hits in '+r.days+' days. Confirm common time window and device behavior.',prev.id)
  }
  return plans
}
function simulateEdit(data,mode,index,values){
  check(!data.warnings.length,'Resolve exclusions before comparing simulated traffic.')
  const next=structuredClone(data)
  const at=next.rules.findIndex(r=>r.index===index)
  check(at>=0,'Choose an existing record number.')
  const current=next.rules[at]
  const proposed=parsePolicy(toCSV([['source','destination','protocol','port','action','from','to','logging'],
    [values.source,values.destination,values.protocol,values.port,values.action,values.from,values.to,values.logging]])).rules[0]
  check(proposed.zoneContext||(!current.zoneContext&&!values.from&&!values.to),'Specify both interface fields.')
  if(mode==='Insert before'){
    const record=next.total+1
    next.rules.splice(at,0,{...proposed,index:record,id:'Preview '+record,name:'Proposed rule',policy:current.policy,location:'Simulation'})
    next.total++
  }else{
    check(mode==='Replace match','Unknown simulation')
    for(const k of ['fromList','toList','sources','destinations','serviceSet','serviceLabel','sourceObjects','destinationObjects','serviceObjects','objectLines','qualifiers','dnsObjects','hits','days'])delete current[k]
    for(const k of ['source','destination','src','dst','protocol','ports','port','action','from','to','zoneContext','logging'])current[k]=proposed[k]
  }
  // Spatial lookup restores original order from index. Assign simulation-only
  // indexes, keeping an independent mapping back to source records.
  next.rules.forEach((r,i)=>{r.original=r.index;r.index=i+1})
  next.simulation=true
  return next
}
function changeImpact(data,next){
  const state=r=>r?[r.action,r.source,r.destination,serviceText(r),r.from,r.to,r.logging,r.relation,
    r.blockers.map(b=>b.id).join(', '),r.findings.map(f=>f.title).join(', ')].join(' / '):'New'
  const byRecord=new Map(data.rules.map(r=>[r.index,state(r)]))
  return next.rules.flatMap(r=>{
    const before=byRecord.get(r.original)||'New',after=state(r)
    return before===after?[]:[[r.index,r.id,r.name,before,after]]
  })
}
// Separate configured objects from packet-model results. Including identity
// and settings allows even unresolved policies to participate in history.
function definitionChanges(before,after){
  function inventory(data){
    const map=new Map()
    function add(kind,name,settings){
      const key=JSON.stringify([kind,name])
      check(!map.has(key),'Duplicate object identity. Check the configuration scope.')
      map.set(key,{kind,name,settings})
    }
    const c=data.coverage||{}
    for(const o of c.objects||[])add(o.kind,o.name,JSON.stringify([o.definition||'',o.members]))
    for(const {section,line,name,...fields} of c.mappings||[])add(section,name,JSON.stringify(fields))
    for(const {section,line,name,state,...fields} of c.calendars||[])add(section||'schedule',name,JSON.stringify(fields))
    return map
  }
  const a=inventory(before),b=inventory(after),changes=[]
  for(const key of new Set([...a.keys(),...b.keys()])){
    const l=a.get(key),r=b.get(key)
    if(l?.settings===r?.settings)continue
    changes.push([l?r?'Modified':'Removed':'Added',(l||r).kind,(l||r).name,l?.settings,r?.settings])
  }
  return changes
}
function vipTranslation(mapping,ip,protocol,port){
  const single=v=>String(v||'').replace(/^"|"$/g,'')
  const lohi=s=>{
    const parts=single(s)
    check(/^[\d.]+(-[\d.]+)?$/.test(parts),'Needs a static IPv4 address or range.')
    return network(parts)
  }
  const ext=lohi(mapping.extip),target=lohi(mapping.mappedip),host=lohi(ip)
  check(mapping.section==='firewall vip'&&!mapping.unmodeled&&(!mapping.type||mapping.type==='static-nat'),'Review extra VIP conditions manually.')
  check(ext[0]!==0&&ext[1]-ext[0]===target[1]-target[0],'Only equal-sized static ranges are supported.')
  check(host[0]===host[1]&&overlapRange(ext,host),'Enter one address in the external range.')
  check(['tcp','udp','sctp'].includes(protocol)&&/^\d+$/.test(port)&&+port>0&&+port<=65535,'Enter a transport protocol and valid port.')
  let translated=+port
  if(mapping.portforward==='enable'){
    check(protocol===(mapping.protocol||'tcp'),'Transport protocol differs from this mapping.')
    const range=v=>{
      check(/^\d+(-\d+)?$/.test(single(v)),'Review multi-port mappings manually.')
      return portRanges(single(v))[0]
    }
    const a=range(mapping.extport),b=range(mapping.mappedport)
    check(a[1]-a[0]===b[1]-b[0]&&port>=a[0]&&port<=a[1],'Port outside mapping or unequal port spans.')
    translated=b[0]+Number(port)-a[0]
  }
  return {address:ipText(target[0]+host[0]-ext[0]),port:translated}
}
// Excel 2003 XML supports multiple sheets without external dependencies.
// Type every text cell explicitly. Do not interpret imported data as formulas.
function workbookSheets(data){
  return [
    ['Overview',[['Metric','Value','Denominator'],['Source',data.source],['Review UTC',data.reviewDate],['Configured',data.total],['Modeled',data.rules.length,data.total],['Excluded',data.warnings.length,data.total],
      ...eligibleScores(data).map(s=>[s.label,s.base?s.n:'N/A',s.base])]],
    ['Review',auditRows(data)],
    ['Control evidence',[['Reference','Criterion','Result','Detail'],...(data.governance?.evidence||[]).map(x=>[x.ref,x.criterion,x.result,x.detail])]],
    ['Optimization',[['Category','Record','ID','Name','Earlier ID','Evidence'],...planReview(data,policyInventory(data),90)]]
  ]
}
function workbookXML(data){
  const xml=v=>String(v??'').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g,'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
  const sheets=workbookSheets(data)
  const parts=['<?xml version="1.0" encoding="UTF-8"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Styles><Style ss:ID="Head"><Font ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#174565" ss:Pattern="Solid"/></Style></Styles>']
  for(const [title,[header,...rows]] of sheets){
    for(let start=0;start<Math.max(1,rows.length);start+=65000){
      parts.push('<Worksheet ss:Name="'+title+(start?' '+(start/65000+1):'')+'"><Table><Column ss:Width="124" ss:Span="'+(header.length-1)+'"/>')
      for(const row of [header,...rows.slice(start,start+65000)])
        parts.push('<Row'+(row===header?' ss:StyleID="Head"':'')+'>'+row.map(v=>'<Cell><Data ss:Type="'+(typeof v==='number'?'Number':'String')+'">'+xml(String(v??'').slice(0,32767))+'</Data></Cell>').join('')+'</Row>')
      parts.push('</Table></Worksheet>')
    }
  }
  parts.push('</Workbook>')
  return parts
}
