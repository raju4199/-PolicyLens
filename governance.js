'use strict'
const riskTemplates=[
  ['Remote desktop exposure','tcp','3389',5,'Restrict remote desktop to approved gateways and administrators.'],
  ['Remote shell exposure','tcp','22',4,'Limit remote administration to approved source networks.'],
  ['Plaintext remote access','tcp','23,513-514',4,'Review legacy remote access and migrate to authenticated encrypted sessions.'],
  ['File sharing exposure','tcp','139,445',4,'Restrict file sharing to trusted client networks.'],
  ['Database exposure','tcp','1433,1521,3306,5432,6379,27017',5,'Limit database access to application tiers and approved administrators.'],
  ['Directory service exposure','tcp','389,636,3268-3269',4,'Restrict directory traffic to managed clients.'],
  ['SNMP exposure','udp','161-162',3,'Limit SNMP to management systems and verify authentication.'],
  ['Industrial protocol exposure','tcp','502,102,20000',5,'Validate authorized industrial control paths with the asset owner.'],
  ['Remote management exposure','tcp','5900,5985-5986',4,'Restrict administrative services to approved management networks.'],
  ['Legacy transfer services','tcp','20-21',3,'Confirm the transfer protocol and restrict access to approved peers.']
]
function zoneTitle(edge){return 'Zone policy · '+edge.from+' → '+edge.to}
function zoneLimit(edge){
  if(edge.mode==='Deny')return 'Deny all'
  if(edge.mode==='Allow')return 'Allow all'
  return edge.mode+' '+edge.ports+' only'
}
function matrixAnalysis(report,profile){
  const edges=profile.matrix||[]
  const rows=edges.map(e=>({...e,records:[],violations:[],exceptions:[],missing:0}))
  const allowed=edges.map(e=>['TCP','UDP'].includes(e.mode)?unionRanges(portRanges(e.ports)):[])
  let work=0,count=0
  report.segmentation=rows
  return (rule,match,flag)=>{
    if(rule.action!=='Allow'||rule.enabled!=='yes'||match.full)return
    for(const [i,e] of rows.entries()){
      if(rule.zoneContext!==true){e.missing++;continue}
      const a=match.zones.get(e.from),b=match.zones.get(e.to)
      let reached=false,violation=false
      for(const box of match.remaining){
        check(++work<15000000,'Zone evaluation exceeds the work limit. Reduce the profile matrix.')
        if(box[4][0]>a||box[4][1]<a||box[5][0]>b||box[5][1]<b)continue
        reached=true
        if(e.mode==='Allow')break
        const protocol=e.mode==='TCP'?1:2
        if(e.mode==='Deny'||box[3][0]!==protocol||box[3][1]!==protocol||
          !allowed[i].some(([lo,hi])=>lo<=box[2][0]&&hi>=box[2][1])){
          violation=true;break
        }
      }
      if(reached)e.records.push(rule.index)
      if(violation){
        check(++count<=15000,'Too many zone findings. Narrow the matrix or policy scope.')
        const note=zoneTitle(e)
        flag(note,'Permitted traffic exceeds '+zoneLimit(e)+'. Confirm the business need and narrow the source, destination or service.',{...edges[i],enabled:true})
        if(rule.excepted.some(f=>f.id===e.id))e.exceptions.push(rule.index)
        else e.violations.push(rule.index)
      }
    }
  }
}
function buildGovernance(report){
  const active=report.rules.filter(r=>r.enabled==='yes')
  const incomplete=report.warnings.length>0||report.coverage?.outside?.length>0
  const evidence=[]
  function add(ref,criterion,result,detail,records=[]){
    evidence.push({ref,criterion,result,detail,records})
  }
  const unknown='Unable to Determine'
  const warnings=report.warnings.length
  if(!report.segmentation.length)add('AC-4','Directed zone permissions',unknown,'Define a zone matrix in Rule management.')
  for(const e of report.segmentation){
    const state=warnings||e.missing||!active.length?unknown:e.violations.length?'Fail':e.exceptions.length?'Review exception':!e.records.length?'No observed allow':'Pass'
    e.result=state
    add('AC-4',zoneTitle(e)+' · '+zoneLimit(e),state,
      e.records.length+' matching allow records, '+e.violations.length+' violations, '+e.exceptions.length+' exceptions, '+e.missing+' unscoped allows.',
      [...e.violations,...e.exceptions])
  }
  const missing=active.filter(r=>!r.owner)
  add('Local','Enabled rules have owners',!active.length||warnings?unknown:missing.length?'Missing data':'Pass',
    missing.length+' enabled records lack owner information.',missing.map(r=>r.index))
  const off=active.filter(r=>r.logging==='no'),unseen=active.filter(r=>r.logging==='unknown')
  add('AU-2','Explicit session logging on enabled rules',warnings||!active.length?unknown:off.length?'Fail':unseen.length?unknown:'Pass',
    off.length+' explicitly disabled, '+unseen.length+' unknown. Confirm required event types separately.',[...off,...unseen].map(r=>r.index))
  const enabled=report.profile.checks.find(c=>c.id==='PL-014')?.enabled
  const catches=active.filter(r=>r.action==='Deny'&&r.protocol==='any'&&r.from==='any'&&r.to==='any'&&
    fullAddress(ruleParts(r).sources)&&fullAddress(ruleParts(r).destinations)&&!['Shadowed','Duplicate','Redundant','Mixed-action coverage'].includes(r.relation))
  add('SC-7(5)','Reachable global fallback deny in each active policy',
    !enabled||!active.length||warnings||report.openPolicies.length?unknown:'Pass',
    !enabled?'Profile disabled this check.':report.openPolicies.length?'Verify implicit defaults for '+report.openPolicies.join(', '):'Check device defaults and authorization for exceptions separately.',catches.map(r=>r.index))
  for(const c of report.device?.controls||[])add(c.id,c.title,c.result,report.device.baseline+' · '+report.device.version+' · '+c.evidence+' · '+c.expected)
  for(const [name,id,key] of report.device?.references||[]){
    const c=report.device.controls.find(c=>c.id===key)
    if(c)add(name+' '+id,c.title,c.result,'Supporting evidence only · '+key+' · '+c.evidence+' · '+c.expected)
  }
  for(const [id,title,result,detail] of checklistRows(report.device))add('Checklist '+id,title,result,checklistLabel(report.device.checklist)+' · '+detail)
  report.governance={scope:'NIST SP 800-53 Rev. 5 evidence crosswalk and local checks. Results apply only to the stated tests.',incomplete,evidence}
}
const cleanupTypes=new Set(['PL-006','PL-007','PL-008','PL-010','PL-012','PL-013','PL-018'])
function cleanupRecords(report,days){
  return report.rules.flatMap(r=>r.findings.filter(f=>cleanupTypes.has(f.id)&&(f.id!=='PL-012'||(r.hits===0&&r.days>=days))).map(f=>[
    r.index,r.name,r.policy,f.title,r.owner||'Unknown',typeof r.hits==='number'?r.hits+' / '+r.days+' days':'Unknown',r.expires||'—',f.detail
  ]))
}
