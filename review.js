'use strict';
const levels=['Clear','Info','Low','Medium','High','Critical']
function review(input,today=new Date().toISOString().slice(0,10),profile=standardProfile()){
  return assess(parsePolicy(input),today,profile)
}
function assess(report,today,profile){
  validateProfile(profile)
  report.profile=structuredClone(profile)
  const active=new Set(),closed=new Set(),checks=new Map(profile.checks.map(c=>[c.title,c]))
  const custom=profile.custom.filter(c=>c.enabled).map(c=>[c,customMatcher(c)])
  const sensitive=portRanges(profile.ports)
  const exceptions=new Map(profile.exceptions.filter(e=>e.until>=today).map(e=>[e.match,e]))
  const compare=firstMatchModel(report.rules,profile.matrix)
  const inspectZones=matrixAnalysis(report,profile)
  report.model='ordered-ipv4-v2'
  report.suppressed=0
  report.reviewDate=today
  for(const r of report.rules){
    r.findings=[]
    const match=r.enabled==='yes'?compare(r):{relation:'Disabled',blockers:[]}
    r.relation=match.relation
    r.blockers=match.blockers
    r.processingDifferences=[]
    for(const blocker of match.blockers)if(blocker.differences){
      for(const field of blocker.differences)if(!r.processingDifferences.includes(field))r.processingDifferences.push(field)
    }
    r.confidence=report.warnings.length?'Provisional':'Modeled'
    r.location=r.location||'Record '+r.index
    r.excepted=[]
    function flag(title,detail,customCheck){
      const c=customCheck||checks.get(title)
      if(!c.enabled)return
      const rank=c.rank
      const finding={rank,title,detail,id:c.id,confidence:r.confidence,location:r.location,record:r.index}
      const e=exceptions.size&&exceptions.get(exceptionKey(report.format,r,c,profile))
      if(e&&e.id===c.id){
        r.excepted.push({...finding,reason:e.reason,until:e.until})
        report.suppressed++
      }else r.findings.push(finding)
    }
    const {sources,destinations,services}=ruleParts(r)
    const allSrc=fullAddress(sources),allDst=fullAddress(destinations)
    const allService=services.some(s=>s.protocol==='any')
    // A default deny can have thousands of blockers but needs no display string.
    const earlier=()=>match.blockers.map(p=>'#'+p.index+' '+p.action).join(', ')
    if(r.enabled==='no')flag('Disabled rule','Excluded from matching. Check ownership and whether the rule can be retired.')
    else if(match.full){
      const title=match.opposite?'Shadowed rule':match.duplicate?'Duplicate match':'Redundant rule'
      flag(title,match.relation+'. Earlier records '+earlier()+' cover the entire match. No packet reaches this rule in the model. '+(r.processingDifferences.length?'Processing differs in '+r.processingDifferences.join(', ')+'. Do not assume interchangeability. ':'')+'Verify logging, inspection and policy intent before changes.')
    }else{
      const fallback=r.action==='Deny'&&allService&&allSrc&&allDst
      if(!fallback&&match.opposite)flag('Partial overlap',match.relation+' with '+earlier()+'. Some traffic still reaches this rule. Verify intended exceptions.')
      active.add(r.policy)
      if(r.from==='any'&&r.to==='any'&&r.src[1]-r.src[0]===4294967295&&r.dst[1]-r.dst[0]===4294967295&&r.protocol==='any'&&r.action==='Deny')closed.add(r.policy)
      if(r.action==='Allow'){
        if(allSrc&&allDst&&allService)flag('Unrestricted allow','All IPv4 addresses and services are configured within this scope. Check earlier exclusions and restrict access.')
        else{
          if(allSrc)flag('Any source','Confirm that every source in the incoming zone needs access.')
          if(allDst)flag('Any destination','Limit access to the intended hosts or subnets.')
          if(allService||services.some(s=>s.protocol!=='icmp'&&s.ports[1]-s.ports[0]===65534))flag('Broad service access','Restrict the protocol and ports to required services.')
        }
        if(allSrc){
          const ports=unionRanges(services.filter(s=>['tcp','any'].includes(s.protocol)).flatMap(s=>
            sensitive.filter(p=>overlapRange(p,s.ports)).map(([a,b])=>[Math.max(a,s.ports[0]),Math.min(b,s.ports[1])])))
          if(ports.length)flag('Sensitive TCP ports','Configured for TCP '+ports.map(p=>rangeText(p)).join(', ')+'. Verify earlier exclusions and restrict access to approved clients.')
        }
      }
    }
    if(r.enabled==='yes'){
      if(r.logging==='no')flag('Logging disabled','Review audit requirements and enable appropriate session logging.')
      if(!r.owner)flag('Missing owner','Assign a business owner to review this rule.')
      if(r.logging==='unknown')flag('Logging unknown','Verify the actual logging configuration.')
      if(typeof r.hits!=='number'||r.days<profile.minDays)flag('Insufficient usage data','Supply counters for at least '+profile.minDays+' days.')
      for(const [c,matches] of custom)if(matches(r))flag(c.title,c.detail,c)
      if(r.hits===0&&r.days>=profile.minDays)flag('Zero recorded hits','No hits in the supplied '+r.days+' days. Check resets, seasonal and disaster recovery use. Obtain approval, disable and monitor before removal.')
      if(r.expires && r.expires<today)flag(r.action==='Allow'?'Past review expiry':'Past deny expiry','Expired '+r.expires+'. Confirm business need with the owner. The rule is still modeled as enabled.')
    }
    inspectZones(r,match,flag)
    r.findings.sort((a,b)=>b.rank-a.rank)
    r.rank=r.findings[0]?.rank||0
  }
  report.openPolicies=[...active].filter(p=>!closed.has(p))
  const deny=checks.get('Missing global deny')
  report.policyFindings=deny.enabled?report.openPolicies.map(policy=>({policy,id:deny.id,rank:deny.rank,title:deny.title,detail:'Verify the implicit action or scoped fallback for this policy.'})):[]
  if(!deny.enabled)report.openPolicies=[]
  buildGovernance(report)
  return report
}
