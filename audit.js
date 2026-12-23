'use strict'
function tracePolicy(report,query,scoped=false){
  if(report.warnings.length){
    const skipped=report.coverage?.partial
    check(scoped&&report.format==='FortiGate'&&skipped?.length===report.warnings.length&&skipped.every(p=>
      !p.invalid&&(p.status==='disable'||p.scheduleState==='inactive'||['from','to'].some(k=>{
        const list=p[k+'List']
        return query[k]&&query[k]!=='any'&&list?.length&&!list.includes('any')&&!list.includes(query[k])
      }))),'Incomplete import. An excluded rule may apply to this traffic. Resolve its conditions first.')
  }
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
  if(query.protocol==='icmp'){
    if(query.icmpType!=null&&query.icmpType!==''){
      check(/^\d+$/.test(query.icmpType)&&+query.icmpType<=255,'Use an ICMP type from 0 to 255.')
      packet.icmpType=+query.icmpType
    }else check(!rules.some(r=>serviceParts(r).some(s=>s.protocol==='icmp'&&s.type!=null)),'Enter an ICMP type for this policy.')
    if(query.icmpCode!=null&&query.icmpCode!==''){
      check(/^\d+$/.test(query.icmpCode)&&+query.icmpCode<=255,'Use an ICMP code from 0 to 255.')
      packet.icmpCode=+query.icmpCode
    }else check(!rules.some(r=>serviceParts(r).some(s=>s.protocol==='icmp'&&s.type===packet.icmpType&&s.code!=null)),'Enter an ICMP code for this type.')
  }else if(query.sourcePort!=null&&query.sourcePort!==''){
    check(/^\d+$/.test(query.sourcePort)&&+query.sourcePort>=1&&+query.sourcePort<=65535,'Use a source port from 1 to 65535.')
    packet.sourcePort=+query.sourcePort
  }else{
    check(!rules.some(r=>serviceParts(r).some(s=>s.protocol===query.protocol&&s.sourcePorts)),'Enter the source port for this policy.')
  }
  for(const key of ['from','to']){
    if(rules.some(r=>r[key]!=='any'))check(query[key]?.trim()&&query[key]!=='any','Enter the exact '+key+' zone.')
  }
  return rules.filter(r=>containsPacket(r,packet))
}
const configKeys=['source','destination','protocol','port','from','to','action','enabled','logging','owner','expires','serviceLabel','nat','sourceObjects','destinationObjects','serviceObjects','inspection','application','translation','logMode','schedule','qualifiers','uuid']
function comparePolicies(old,current,scoped=false){
  check(old.format===current.format,'Choose the same export format for both snapshots.')
  check(old.coverage?.registration?.id===current.coverage?.registration?.id,'Choose snapshots from the same registered device.')
  check((old.coverage?.domain||'')===(current.coverage?.domain||''),'Select the same VDOM or virtual instance for both snapshots.')
  check(!old.coverage?.deviceKey||!current.coverage?.deviceKey||old.coverage.deviceKey===current.coverage.deviceKey,'Choose snapshots from the same device.')
  const partial=old.warnings.length||current.warnings.length
  check(!partial||scoped,'Resolve skipped records in both snapshots before comparing.')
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
  // Compare relative order among surviving rules. A new first record does
  // not represent a move of every existing rule in the policy.
  function commonOrder(list,other){
    const counters=new Map(),order=new Map()
    for(const [key,r] of list)if(other.has(key)){
      const n=(counters.get(r.policy)||0)+1
      counters.set(r.policy,n);order.set(key,n)
    }
    return order
  }
  const left=commonOrder(before,after),right=commonOrder(after,before)
  for(const [key,r] of after){
    const prev=before.get(key)
    if(!prev){if(!partial)changes.push({type:'Added',after:r});continue}
    const fields=[...configKeys,'name','position'].filter(k=>{
      if(k==='position')return left.get(key)!==right.get(key)
      if(k==='name'&&!r.stableId&&r.name==='Rule '+r.index&&prev.name==='Rule '+prev.index)return false
      return (prev[k]??'')!==(r[k]??'')
    })
    if(fields.length)changes.push({type:fields.length===1&&fields[0]==='position'?'Position':'Modified',before:prev,after:r,fields})
  }
  if(!partial)for(const [key,r] of before)if(!after.has(key))changes.push({type:'Removed',before:r})
  if(partial)check(left.size,'No shared modeled rules to compare.')
  return changes
}
function controlSummary(report,days){
  const rules=report.rules.filter(r=>r.enabled==='yes')
  const windowDays=Math.max(days,report.profile?.minDays||1)
  const sensitive=portRanges(report.profile?.ports||standardProfile().ports)
  const has=(r,...titles)=>r.findings.some(f=>titles.includes(f.title))
  const checks=[
    ['Broad access',r=>has(r,'Unrestricted allow','Broad service access','Any destination','Any source')],
    ['Sensitive TCP inventory',r=>r.action==='Allow'&&serviceParts(r).some(s=>['any','tcp'].includes(s.protocol)&&sensitive.some(p=>overlapRange(p,s.ports)))],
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
  const ids=[[1,2,3,4],null,[6,9],[7,8],[11],[13,18],[12]]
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
  return toCSV(auditRows(report))
}
function auditRows(report){
  return [['Source file','Review UTC','Skipped','Policy','Record','ID','Rule','From','To','Source','Destination','Protocol','Port','Action','Enabled','Logging','Owner','Expires','Hits','Days','Severity','Finding','Recommendation','Profile','Revision','Check ID','Exception reason','Valid through','Location','Confidence','Relationship','Effective earlier records','Snapshot UTC','Configured observations','Evidence needed'],
    ...report.rules.flatMap(r=>(r.findings.length||r.excepted?.length?[...r.findings,...(r.excepted||[])]:[{rank:0}]).map(f=>[report.source,report.reviewDate,report.warnings.length,r.policy,r.index,r.id,r.name,r.from,r.to,r.source,r.destination,r.serviceSet?'See service':r.protocol,r.serviceLabel||r.port,r.action,r.enabled,r.logging,r.owner,r.expires,r.hits,r.days,f.reason?'Excepted':levels[f.rank],f.title,f.detail,report.profile?.name,report.revision,f.id,f.reason,f.until,r.location,f.confidence||r.confidence,r.relation,r.blockers?.map(p=>p.index).join(' / '),report.coverage?.snapshot?.time,'',''])),
    ...report.warnings.map((reason,i)=>{
      const p=report.coverage?.partial?.[i]
      return [report.source,report.reviewDate,report.warnings.length,'',report.coverage?.skipped?.[i],p?.id,p?.name,p?.fromList?.join(', '),p?.toList?.join(', '),p?.source,p?.destination,'',p?.service,p?.action,p?.status,p?.logging,'','',p?.observedUsage?.hits,p?.observedUsage?.days,'Not assessed',reason,'',report.profile?.name,report.revision,'','','',p?.line,'Excluded','','',report.coverage?.snapshot?.time,p?.notes?.join(' | '),p?.needs?.join(' | ')]
    })]
}
