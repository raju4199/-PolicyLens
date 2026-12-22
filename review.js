'use strict';
const levels=['Clear','Info','Low','Medium','High','Critical']
function covers(a,b){
  return a.policy===b.policy&&['from','to','protocol'].every(k=>a[k]==='any'||a[k]===b[k])&&
    ['src','dst','ports'].every(k=>a[k][0]<=b[k][0]&&a[k][1]>=b[k][1])
}
function intersects(a,b){
  return a.policy===b.policy&&['from','to','protocol'].every(k=>a[k]==='any'||b[k]==='any'||a[k]===b[k])&&
    ['src','dst','ports'].every(k=>a[k][0]<=b[k][1]&&a[k][1]>=b[k][0])
}
function review(input){
  const report=parsePolicy(input),active=[]
  for(const r of report.rules){
    r.findings=[]
    function flag(rank,title,detail){r.findings.push({rank,title,detail})}
    const prior=active.find(p=>covers(p,r))
    if(r.enabled==='no')flag(1,'Disabled rule','Excluded from matching. Check ownership and whether the rule can be retired.')
    else if(prior){
      const conflict=prior.action!==r.action
      const title=conflict?'Shadowed rule':covers(r,prior)?'Duplicate match':'Redundant rule'
      flag(conflict?4:3,title,'Earlier record '+prior.index+' ('+prior.name+') covers this entire match and uses '+prior.action+'. Verify order, logging and policy intent before changing either rule.')
    }else{
      const fallback=r.action==='Deny'&&r.protocol==='any'&&r.src[1]-r.src[0]===4294967295&&r.dst[1]-r.dst[0]===4294967295
      if(!fallback){
        const overlap=active.find(p=>p.action!==r.action&&intersects(p,r))
        if(overlap)flag(3,'Partial overlap','Record '+overlap.index+' ('+overlap.name+') has the opposite action and shares part of this match. Check whether the earlier exception is intended.')
      }
      active.push(r)
      if(r.action==='Allow'){
        const allSrc=r.src[1]-r.src[0]===4294967295,allDst=r.dst[1]-r.dst[0]===4294967295
        if(allSrc&&allDst&&r.protocol==='any')flag(5,'Unrestricted allow','All IPv4 addresses and services match within this scope. Replace with approved sources, destinations and services.')
        else{
          if(allSrc)flag(3,'Any source','Confirm that every source in the incoming zone needs access.')
          if(allDst)flag(3,'Any destination','Limit access to the intended hosts or subnets.')
          if(r.protocol==='any'||(r.protocol!=='icmp'&&r.ports[1]-r.ports[0]===65534))flag(4,'Broad service access','Restrict the protocol and ports to required services.')
        }
        if(allSrc&&['tcp','any'].includes(r.protocol)){
          const ports=[22,23,445,3389,5900,5985,5986].filter(n=>r.ports[0]<=n&&n<=r.ports[1])
          if(ports.length)flag(4,'Sensitive TCP ports','Any source can match TCP '+ports.join(', ')+' under this rule. Verify earlier exceptions and restrict access to approved clients.')
        }
      }
      if(r.logging==='no')flag(2,'Logging disabled','Review audit requirements and enable appropriate session logging.')
    }
    r.findings.sort((a,b)=>b.rank-a.rank)
    r.rank=r.findings[0]?.rank||0
  }
  report.openPolicies=[...new Set(active.map(r=>r.policy))].filter(p=>!active.some(r=>r.policy===p&&r.from==='any'&&r.to==='any'&&r.src[1]-r.src[0]===4294967295&&r.dst[1]-r.dst[0]===4294967295&&r.protocol==='any'&&r.action==='Deny'))
  return report
}
