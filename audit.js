'use strict'
function tracePolicy(report,query){
  check(!report.warnings.length,'Incomplete import. Resolve skipped records before running a traffic check.')
  const packet={...query}
  for(const [key,field] of [['src','source'],['dst','destination']]){
    check(/^[0-9.]+$/.test(query[field]),'Use a single IPv4 host for each address.')
    packet[key]=network(query[field])
  }
  check(['tcp','udp','icmp','sctp'].includes(query.protocol),'Invalid protocol')
  const port=query.protocol==='icmp'?'1':query.port
  check(/^\d+$/.test(port)&&+port>=1&&+port<=65535,'Enter a port from 1 to 65535.')
  packet.ports=[+port,+port]
  const rules=report.rules.filter(r=>r.policy===query.policy&&r.enabled==='yes')
  if(query.protocol==='icmp')check(!rules.some(r=>serviceParts(r).some(s=>s.protocol==='icmp'&&s.type!=null)),'This policy requires an ICMP type. Generic ICMP traces are unavailable.')
  for(const key of ['from','to']){
    if(rules.some(r=>r[key]!=='any'))check(query[key]?.trim()&&query[key]!=='any','Enter the exact '+key+' zone.')
  }
  return rules.filter(r=>containsPacket(r,packet))
}
const configKeys=['source','destination','protocol','port','from','to','action','enabled','logging','owner','expires','serviceLabel','nat']
function comparePolicies(old,current){
  check(old.format===current.format,'Choose the same export format for both snapshots.')
  check(!old.warnings.length&&!current.warnings.length,'Resolve skipped records in both snapshots before comparing.')
  function index(report){
    const rules=new Map(), counts=new Map()
    for(const r of report.rules){
      const key=JSON.stringify([r.policy,r.stableId||null,r.stableId?null:configKeys.slice(0,6).map(k=>r[k])])
      check(!rules.has(key),'Ambiguous rule identity. Use CSV with unique IDs per policy.')
      const position=(counts.get(r.policy)||0)+1
      counts.set(r.policy,position)
      rules.set(key,{...r,position})
    }
    return rules
  }
  const before=index(old),after=index(current),changes=[]
  for(const [key,r] of after){
    const prev=before.get(key)
    if(!prev){changes.push({type:'Added',after:r});continue}
    const fields=[...configKeys,'name','position'].filter(k=>{
      if(k==='name'&&!r.stableId&&r.name==='Rule '+r.index&&prev.name==='Rule '+prev.index)return false
      return (prev[k]??'')!==(r[k]??'')
    })
    if(fields.length)changes.push({type:fields.length===1&&fields[0]==='position'?'Position':'Modified',before:prev,after:r,fields})
  }
  for(const [key,r] of before)if(!after.has(key))changes.push({type:'Removed',before:r})
  return changes
}
function controlSummary(report,days){
  const rules=report.rules.filter(r=>r.enabled==='yes')
  const windowDays=Math.max(days,report.profile?.minDays||1)
  const has=(r,...titles)=>r.findings.some(f=>titles.includes(f.title))
  const checks=[
    ['Broad access',r=>has(r,'Unrestricted allow','Broad service access','Any destination','Any source')],
    ['Sensitive services',r=>has(r,'Sensitive TCP ports')],
    ['Conflicting actions',r=>has(r,'Shadowed rule','Partial overlap')],
    ['Duplicate or redundant',r=>has(r,'Duplicate match','Redundant rule')],
    ['Logging disabled',r=>has(r,'Logging disabled')],
    ['Past expiry',r=>has(r,'Past review expiry','Past deny expiry')],
    ['Zero hits in at least '+windowDays+' days',r=>has(r,'Zero recorded hits')&&r.days>=windowDays],
    ['Missing owner',r=>!r.owner],
    ['Logging unknown',r=>r.logging==='unknown'],
    ['Insufficient usage data',r=>typeof r.hits!=='number'||r.days<days]
  ]
  if(report.profile){
    checks.splice(7)
    for(const c of [...report.profile.checks.slice(14,17),...report.profile.custom]){
      if(c.enabled)checks.push([c.title,r=>r.findings.some(f=>f.id===c.id)])
    }
    checks.push(['Approved exceptions',r=>r.excepted?.length])
  }
  const available=[
    rules.length>0,rules.length>0,rules.length>0,rules.length>0,
    rules.some(r=>r.logging!=='unknown'),rules.some(r=>r.expires),
    rules.some(r=>typeof r.hits==='number'&&r.days>=windowDays)
  ]
  const ids=[[1,2,3,4],[5],[6,9],[7,8],[11],[13,18],[12]]
  const enabled=new Set(report.profile?.checks.filter(c=>c.enabled).map(c=>c.id))
  return checks.map(([label,test],i)=>{
    const disabled=report.profile&&ids[i]&&!ids[i].some(n=>enabled.has('PL-'+String(n).padStart(3,'0')))
    return {label,records:rules.filter(test).map(r=>r.index),unavailable:!!disabled||available[i]===false}
  })
}
function toCSV(rows){
  return '\uFEFF'+rows.map(row=>row.map(v=>{
    const value=String(v??'')
    return '"'+(/^\s*[=+@-]|^[\t\r\n]/.test(value)?"'":'')+value.replaceAll('"','""')+'"'
  }).join(',')).join('\r\n')
}
function auditCSV(report){
  return toCSV([['Source file','Review UTC','Skipped','Policy','Record','ID','Rule','From','To','Source','Destination','Protocol','Port','Action','Enabled','Logging','Owner','Expires','Hits','Days','Severity','Finding','Recommendation','Profile','Revision','Check ID','Exception reason','Valid through','Location','Confidence','Relationship','Effective earlier records','Snapshot UTC','Configured observations','Evidence needed'],
    ...report.rules.flatMap(r=>(r.findings.length||r.excepted?.length?[...r.findings,...(r.excepted||[])]:[{rank:0}]).map(f=>[report.source,report.reviewDate,report.warnings.length,r.policy,r.index,r.id,r.name,r.from,r.to,r.source,r.destination,r.serviceSet?'See service':r.protocol,r.serviceLabel||r.port,r.action,r.enabled,r.logging,r.owner,r.expires,r.hits,r.days,f.reason?'Excepted':levels[f.rank],f.title,f.detail,report.profile?.name,report.revision,f.id,f.reason,f.until,r.location,f.confidence||r.confidence,r.relation,r.blockers?.map(p=>p.index).join(' / '),report.coverage?.snapshot?.time,'',''])),
    ...report.warnings.map((reason,i)=>{
      const p=report.coverage?.partial?.[i]
      return [report.source,report.reviewDate,report.warnings.length,'',report.coverage?.skipped?.[i],p?.id,p?.name,'','',p?.source,p?.destination,'',p?.service,p?.action,p?.status,p?.logging,'','','','','Not assessed',reason,'',report.profile?.name,report.revision,'','','',p?.line,'Excluded','','',report.coverage?.snapshot?.time,p?.notes?.join(' | '),p?.needs?.join(' | ')]
    })])
}
