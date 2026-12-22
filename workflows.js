'use strict'
function observeTraffic(data,input){
  check(input.length<=2000000,'Use a traffic sample under 2 MB.')
  const rows=csvRows(input)
  check(rows.length&&rows.length<=10000&&rows.length*data.rules.length<=5000000,'Use 1–10,000 flows and at most five million flow/rule comparisons.')
  const groups=new Map()
  for(const [i,flow] of rows.entries()){
    check(['allow','deny'].includes(flow.action.toLowerCase()),'Use allow or deny for log record '+(i+1))
    const hit=tracePolicy(data,{...flow,policy:flow.policy||'Default',protocol:flow.protocol.toLowerCase()})[0]
    const key=hit?.index||0
    if(!groups.has(key))groups.set(key,{hit,count:0,mismatch:0,sources:new Set(),destinations:new Set(),services:new Set(),tuples:new Set()})
    const group=groups.get(key)
    group.count++
    if(!hit||hit.action.toLowerCase()!==flow.action.toLowerCase())group.mismatch++
    group.sources.add(flow.source);group.destinations.add(flow.destination)
    group.services.add(flow.protocol+'/'+flow.port)
    group.tuples.add(flow.source+' → '+flow.destination+' '+flow.protocol+'/'+flow.port)
  }
  return [...groups.values()].map(g=>[g.hit?.index||'Unmatched',g.hit?.name||'Unknown default',g.count,g.mismatch,
    g.sources.size,g.destinations.size,[...g.services].slice(0,12).join(', '),
    g.mismatch?'Reconcile policy, time, NAT and scope first':g.hit.action==='Allow'?'Review these observed combinations after checking coverage and rare jobs. '+[...g.tuples].slice(0,30).join(' | ')+(g.tuples.size>30?' (first 30 only)':''):'Validate expected blocks'])
}
function pathModel(hops,packet){
  const results=[]
  check(hops.length>0&&hops.length<=20,'Provide 1–20 ordered hops.')
  for(const hop of hops){
    const before={...packet,policy:hop.policy||'Default',from:hop.from,to:hop.to}
    const after={...before,source:hop.snat||before.source,destination:hop.dnat||before.destination,port:hop.translatedPort||before.port}
    for(const point of [before,after]){
      for(const name of ['source','destination']){
        check(/^[0-9.]+$/.test(point[name]),'Use individual IPv4 hosts.')
        network(point[name])
      }
      check(/^\d+$/.test(point.port)&&+point.port>=1&&+point.port<=65535,'Invalid destination port.')
    }
    check(['pre','post'].includes(hop.stage),'Choose a NAT evaluation stage.')
    const rule=tracePolicy(hop.report,hop.stage==='pre'?before:after)[0]
    const describe=x=>x.source+' → '+x.destination+' '+x.protocol+'/'+x.port
    results.push([hop.name,before.from+' → '+before.to,describe(before),hop.stage,rule?.index||'—',rule?.action||'Undetermined',rule?.action==='Allow'?describe(after):'Stopped'])
    if(rule?.action!=='Allow')break
    packet=after
  }
  return results
}
const frameworkMap=[
  ['NIST 800-53 Rev. 5','AC-4','AC-4'],['NIST 800-53 Rev. 5','SC-7(5)','SC-7(5)'],['NIST 800-53 Rev. 5','AU-2','AU-2'],
  ['NIST 800-171 Rev. 3','03.13.06','SC-7(5)'],['NIST 800-171 Rev. 3','03.01.03','AC-4'],
  ['ISO 27001:2022','A.8.22','AC-4'],['ISO 27001:2022','A.8.20','SC-7(5)'],
  ['PCI DSS 4.0.1','1.3.1','AC-4','in'],['PCI DSS 4.0.1','1.3.2','AC-4','out'],
  ['CIS FortiGate 7.4.x v1.0.1','2.2.4','FG-01'],
  ['DISA Firewall SRG 2024-12-04','V-206694','SC-7(5)']
]
function controlRows(data,mappings,cde=''){
  const checks=data.governance?.evidence||[]
  return [...frameworkMap,...mappings.map(m=>[m.name,m.control,m.ref])].flatMap(([name,id,ref,direction])=>{
    let evidence=checks.filter(c=>c.ref===ref)
    if(direction){
      const edges=data.segmentation||[]
      evidence=evidence.filter((c,i)=>cde&&edges[i]&&(direction==='in'?edges[i].to===cde&&edges[i].from!==cde:edges[i].from===cde&&edges[i].to!==cde))
    }
    if(!evidence.length)return [[name,id,ref,'Unable to Determine',direction?'Specify CDE zone and matrix pairs':'No applicable test evidence','—']]
    return evidence.map(c=>[name,id,c.criterion,c.result,c.detail,c.records.join(', ')])
  })
}
function proposedSnapshot(data,record,operation){
  const next=structuredClone(data)
  const rule=next.rules.find(r=>r.index===record)
  check(rule,'Unknown record number.')
  check(data.profile,'Reassess this audit first.')
  if(operation==='Disable')rule.enabled='no'
  else if(operation==='Deny')rule.action='Deny'
  else if(operation==='Enable logging')rule.logging='yes'
  else check(operation==='Recertify','Unknown action.')
  assess(next,data.reviewDate,data.profile)
  next.simulation=true
  return next
}
function changePreview(data,record,operation){
  const next=proposedSnapshot(data,record,operation)
  return next.rules.flatMap((r,i)=>{
    const old=data.rules[i]
    const state=x=>[x.action,x.enabled,x.logging,x.relation,x.findings.map(f=>f.title+' ('+levels[f.rank]+')').join(', ')].join(' · ')
    return state(old)===state(r)&&r.index!==record?[]:[[r.index,r.name,state(old),state(r)]]
  })
}
