'use strict'
// Shared by the browser, the optional model gateway and the local MCP process.
// Materialize a small, closed vocabulary. Never interpolate imported text.
const PolicyChat=(()=>{
  const severities=['Clear','Info','Low','Medium','High','Critical']
  const actions=['Allow','Deny','Unknown'],states=['yes','no','unknown']
  const causes=['dns','schedule','feed','isdb','vip','identity','unsupported']
  const guidance={
    dns:'Use the same device and VDOM DNS cache at capture time, including wildcard entries. Import the missing evidence CSV with the original policy.',
    schedule:'Supply firewall local time or verified schedule state for this snapshot. Check timezone and exceptions.',
    feed:'Attach the address feed membership from the same capture.',
    isdb:'Provide the matching Internet Service Database address and service definitions.',
    vip:'Review the VIP and NAT mappings, interface conditions and session evidence. A mapping alone cannot prove the traffic decision.',
    identity:'Verify user or group membership and authentication at the relevant time.',
    unsupported:'Open Configuration checks and coverage for the original diagnostic. Keep this record outside exact comparison until its conditions are verified.'
  }
  const advice=[
    '', 'Confirm the required source, destination and service with the owner.',
    'Confirm which source addresses require access.', 'Check whether the destination scope can be narrowed.',
    'Compare the broad service range with approved application requirements.',
    'Confirm approval for sensitive TCP services and check earlier exclusions.',
    'Verify the earlier action and rule order before proposing any change.',
    'Compare earlier records, logging, inspection and NAT before treating matches as interchangeable.',
    'Check which earlier records cover the match and confirm equivalent processing.',
    'Check intent for both the overlapping and remaining traffic.',
    'Check ownership and retention before retiring a disabled rule.',
    'Verify the logging requirement and the collected session evidence.',
    'Confirm collection continuity, resets, seasonal use and owner approval.',
    'Verify the expiry and current business need. Expiry alone does not disable a rule.',
    'Confirm the actual fallback action on the device.',
    'Assign a business owner.', 'Verify the effective logging setting.',
    'Obtain counters and a measured observation window.',
    'Review the original deny intent before changing an expired policy.'
  ]
  const names=['','Unrestricted allow','Any source','Any destination','Broad service access','Sensitive TCP ports','Shadowed rule','Duplicate match','Redundant rule','Partial overlap','Disabled rule','Logging disabled','Zero recorded hits','Past review expiry','Missing global deny','Missing owner','Logging unknown','Insufficient usage data','Past deny expiry']
  const code=i=>'PL-'+String(i).padStart(3,'0')
  const codes=names.map((_,i)=>code(i)).slice(1)
  const topics=['summary','coverage','high','critical','priority','duplicate','redundant','overlap','shadow','usage','unused','disabled','logging','expiry','allow','deny','processing','ha','live','help','rule',...causes,...codes]
  const count=(x,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(x)&&x>=0&&x<=max
  const allowed=(v,list)=>list.includes(v)?v:list.at(-1)
  const unique=(xs,list)=>[...new Set((Array.isArray(xs)?xs:[]).filter(x=>list.includes(x)))]
  function cleanRow(x){
    const measured=count(x.hits)&&count(x.days,36500)&&x.days>0
    const modeled=x.modeled===true
    return {
      record:x.record,id:typeof x.id==='string'&&/^\d{1,12}$/.test(x.id)?x.id:null,
      modeled,action:allowed(x.action,actions),enabled:allowed(x.enabled,states),logging:allowed(x.logging,states),
      rank:modeled&&count(x.rank,5)?x.rank:null,
      checks:modeled?unique(x.checks,codes):[],other:modeled&&x.other===true,
      causes:modeled?[]:unique(x.causes,causes),
      earlier:modeled&&Array.isArray(x.earlier)?x.earlier.filter(n=>count(n,x.record-1)&&n>0).slice(0,8):[],
      processing:modeled&&x.processing===true,exceptions:modeled&&count(x.exceptions,100000)?x.exceptions:0,
      hits:measured?x.hits:null,days:measured?x.days:null
    }
  }
  function validate(d){
    if(d?.schema!=='policylens-chat-1'||!Array.isArray(d.rows)||d.rows.length<1||d.rows.length>100000||
      typeof d.ref!=='string'||!/^[a-f0-9]{12}$/.test(d.ref))throw Error('Use a PolicyLens chat snapshot.')
    const rows=d.rows.map((r,i)=>{
      if(!r||r.record!==i+1||typeof r.modeled!=='boolean'||r.modeled&&!count(r.rank,5))throw Error('Invalid audit records.')
      return cleanRow(r)
    })
    return {schema:d.schema,ref:d.ref,format:allowed(d.format,['FortiGate','Cisco ASA','PAN-OS','CSV','Unknown']),
      date:typeof d.date==='string'&&/^\d{4}-\d\d-\d\d$/.test(d.date)?d.date:null,simulation:d.simulation===true,
      minimumDays:count(d.minimumDays,36500)&&d.minimumDays>0?d.minimumDays:90,rows}
  }
  function snapshot(data){
    const ref=Array.from(crypto.getRandomValues(new Uint8Array(6)),x=>x.toString(16).padStart(2,'0')).join('')
    const rows=data.rules.map(r=>({
      record:r.index,id:r.id,modeled:true,action:r.action,enabled:r.enabled,logging:r.logging,rank:r.rank,
      checks:r.findings.map(f=>f.id),other:r.findings.some(f=>!codes.includes(f.id)),
      earlier:r.blockers?.slice(0,8).map(b=>b.index),processing:!!r.processingDifferences?.length,
      exceptions:r.excepted?.length,hits:r.hits,days:r.days
    }))
    for(const [i,record] of (data.coverage?.skipped||[]).entries()){
      const p=data.coverage.partial?.[i]||{}
      const reasons=(p.needs||[]).map(x=>x.split(' ')[0]).filter(k=>causes.includes(k))
      if(p.notes?.some(x=>x.startsWith('VIP ')))reasons.push('vip')
      if(p.identity)reasons.push('identity')
      if(!reasons.length)reasons.push('unsupported')
      rows.push({record,id:p.id,modeled:false,action:p.action==='accept'?'Allow':p.action==='deny'?'Deny':'Unknown',
        enabled:p.status==='disable'?'no':p.status==='enable'?'yes':'unknown',
        logging:p.logging==='all'?'yes':p.logging==='disable'?'no':'unknown',causes:reasons,
        hits:p.observedUsage?.hits,days:p.observedUsage?.days})
    }
    if(rows.length!==data.total)throw Error('Reimport this audit to refresh its coverage.')
    return validate({schema:'policylens-chat-1',ref,format:data.format,date:data.reviewDate,simulation:data.simulation,
      minimumDays:Math.max(90,data.profile?.minDays||1),rows:rows.sort((a,b)=>a.record-b.record)})
  }
  function summary(d){
    const s={ref:d.ref,format:d.format,reviewDate:d.date,simulation:d.simulation,configured:d.rows.length,modeled:0,excluded:0,
      enabled:0,disabled:0,unknownStatus:0,enabledAllow:0,enabledDeny:0,reportedCounters:0,minimumDays:d.minimumDays,
      measuredEnabled:0,zeroMeasured:null,severity:{},findings:{},evidence:{}}
    for(const r of d.rows){
      s[r.modeled?'modeled':'excluded']++
      if(r.enabled==='yes'){
        s.enabled++
        if(r.action!=='Unknown')s['enabled'+r.action]++
        if(r.hits!=null)s.reportedCounters++
        if(r.days>=d.minimumDays){s.measuredEnabled++;s.zeroMeasured=(s.zeroMeasured||0)+Number(r.hits===0)}
      }else s[r.enabled==='no'?'disabled':'unknownStatus']++
      if(r.modeled){
        const name=severities[r.rank]
        s.severity[name]=(s.severity[name]||0)+1
        for(const c of r.checks)s.findings[c]=(s.findings[c]||0)+1
      }else for(const c of r.causes)s.evidence[c]=(s.evidence[c]||0)+1
    }
    s.provisional=!!s.excluded
    return s
  }
  function classify(input,previous){
    const q=input.toLowerCase().trim()
    const id=q.match(/\b(?:policy|rule|id)(?:\s*(?:number|id|no\.?))?\s*#?\s*(\d{1,12})\b/)
    const record=q.match(/(?:\brecord\s*#?|#)\s*(\d{1,6})\b/)
    if(id)return {topic:'rule',id:id[1]}
    if(record)return {topic:'rule',record:+record[1]}
    const check=q.match(/\bpl-\d{3}\b/i)?.[0].toUpperCase()
    if(codes.includes(check))return {topic:check}
    for(const [re,topic] of [
      [/\bha\b|failover|high availability/,'ha'],[/telemetry|live traffic|dashboard empty|no logs|syslog/,'live'],
      [/dns|fqdn/,'dns'],[/schedule|calendar/,'schedule'],[/\bvip|dnat|snat|\bnat\b/,'vip'],[/feed/,'feed'],[/isdb|internet service/,'isdb'],[/identity|membership/,'identity'],
      [/skip|exclud|coverage|incomplete|adhur|missing evidence|unmodeled|unscored|provisional/,'coverage'],
      [/duplicate|same rule/,'duplicate'],[/redundan/,'redundant'],[/shadow/,'shadow'],[/overlap|conflict/,'overlap'],
      [/zero.?hit|unused|0 hit|inactive/,'unused'],[/usage|hit|counter|insufficient data|last used/,'usage'],
      [/processing|different settings/,'processing'],
      [/logging|log disabled/,'logging'],[/disabl/,'disabled'],[/expir/,'expiry'],[/allow/,'allow'],[/deny|denied/,'deny'],
      [/high.*critical|critical.*high|risk|priorit|sabse|urgent/,'priority'],[/critical/,'critical'],[/high/,'high'],
      [/problem|summary|overview|total|kitn|issue|analyse|analy[sz]|wrong|galat|batao|status|error/,'summary']
    ])if(re.test(q))return {topic}
    if(previous&&/why|kaise|kyu|kyon|solution|what next|fix|explain|inke|iska|inme|detail|next|aur|more|show|which/.test(q))return previous
    return {topic:'help'}
  }
  function matches(r,t,d){
    if(codes.includes(t))return r.checks.includes(t)
    if(causes.includes(t))return r.causes.includes(t)
    switch(t){
      case 'coverage':return !r.modeled
      case 'high':return r.rank===4
      case 'critical':return r.rank===5
      case 'priority':return r.rank>=4
      case 'duplicate':return r.checks.includes('PL-007')
      case 'redundant':return r.checks.includes('PL-008')
      case 'shadow':return r.checks.includes('PL-006')
      case 'overlap':return r.earlier.length>0
      case 'usage':return r.enabled==='yes'&&!(r.days>=d.minimumDays)
      case 'unused':return r.enabled==='yes'&&r.days>=d.minimumDays&&r.hits===0
      case 'disabled':return r.enabled==='no'
      case 'logging':return r.enabled==='yes'&&r.logging==='no'
      case 'expiry':return r.checks.some(c=>['PL-013','PL-018'].includes(c))
      case 'allow':case 'deny':return r.enabled==='yes'&&r.action.toLowerCase()===t
      case 'processing':return r.processing
      default:return false
    }
  }
  function answer(d,query,offset=0,limit=8){
    const s=summary(d),t=query.topic
    const result={topic:t,summary:s,offset,examples:[]}
    const scope=s.provisional?' Provisional review. '+s.excluded+' records are outside exact comparison.':''
    const risk=(s.severity.High||0)+(s.severity.Critical||0)
    const checkNames=keys=>keys.map(k=>names[Number(k.slice(3))]+' ('+k+')').join(', ')
    let rows=[]
    if(t==='help')result.message='Ask about coverage, missing evidence, high severity, duplicates, usage, logging or a record number. For example, “Record #2 kyun flag hua?”'
    else if(t==='ha')result.message='Automatic failover is a deployment capability. An audit cannot tell whether the server failed. This release supports backup and manual recovery. Check the portal health and the standby arrangement separately.'
    else if(t==='live')result.message='Registration alone supplies no events. Check Live traffic for the source, VDOM, timestamps and relay status. This snapshot does not include live connection status.'
    else if(t==='summary'){
      result.message=s.modeled+' of '+s.configured+' records modeled. '+(s.modeled?risk+' high or critical modeled records.':'Severity unavailable.')+scope+
        (s.excluded?' Review the exclusions first.':'')+(s.measuredEnabled?'':' No enabled rule has counters covering '+s.minimumDays+' days.')
      rows=d.rows.filter(r=>r.rank>=4)
    }else if(t==='rule'){
      rows=d.rows.filter(r=>query.record!=null?r.record===query.record:r.id===query.id)
      if(!rows.length)result.message='No matching record. Use the record number shown in the audit, for example “record #2”.'
      else if(rows.length>1)result.message='Multiple policies share this ID. Select a record number.'
      else{
        const r=rows[0]
        const checks=checkNames(r.checks)
        const reasons=r.causes.map(c=>guidance[c]).join(' ')
        result.message='Record #'+r.record+(r.id?' · ID '+r.id:'')+' · '+r.action+' · '+(r.enabled==='yes'?'enabled':r.enabled==='no'?'disabled':'status unknown')+'. '+
          (r.modeled?severities[r.rank]+'. '+(checks||'No active standard rule findings.')+' '+
            r.checks.slice(0,3).map(c=>advice[Number(c.slice(3))]).join(' ')+(r.other?' Additional checks apply. See the original review.':'')+
            (r.earlier.length?' Earlier overlapping records include #'+r.earlier.join(', #')+'.':'')+(r.processing?' Processing settings differ. Verify before consolidation.':''):
            'Outside exact comparison. '+reasons)+(r.hits==null?' Usage unknown.':' Reported '+r.hits+' hits in '+r.days+' days.')+scope
      }
    }else{
      rows=d.rows.filter(r=>matches(r,t,d))
      const label={coverage:'outside exact comparison',priority:'high or critical',usage:'without enough usage evidence',unused:'with measured zero hits',logging:'with logging disabled',allow:'enabled allows',deny:'enabled denies',processing:'with differing processing'}[t]||t
      if(t==='coverage'){
        const breakdown=Object.entries(s.evidence).sort((a,b)=>b[1]-a[1])
        result.message=s.excluded+' of '+s.configured+' records excluded from comparison.'+(breakdown.length?' Reasons can overlap. '+breakdown.map(([k,n])=>k.toUpperCase()+' '+n).join(', ')+'. '+guidance[breakdown[0][0]]:'')
      }else if(t==='usage'||t==='unused'){
        result.message=s.measuredEnabled+' of '+s.enabled+' enabled records have at least '+s.minimumDays+' measured days. '+
          (s.zeroMeasured==null?'Zero-hit count unavailable.':s.zeroMeasured+' show zero recorded hits.')+' Missing counters cannot establish inactivity. Obtain the observation period and verify resets and collection gaps.'+
          (t==='usage'?' Listed records lack sufficient evidence.':'')
      }else{
        const c=codes.includes(t)?t:({duplicate:'PL-007',redundant:'PL-008',shadow:'PL-006',overlap:'PL-009',logging:'PL-011',disabled:'PL-010'})[t]
        const modeledOnly=!causes.includes(t)&&!['allow','deny','logging','disabled'].includes(t)
        result.message=(!s.modeled&&modeledOnly?'No comparison data available.':rows.length+' matching records · '+(codes.includes(t)?checkNames([t]):label)+'. ')+
          (guidance[t]|| (c?advice[Number(c.slice(3))]:'Open a record to review its evidence and confirm the business requirement.'))+scope
      }
    }
    if(['high','critical','priority','summary'].includes(t)&&rows.length){
      const causes={}
      for(const r of rows)for(const c of r.checks)causes[c]=(causes[c]||0)+1
      const top=Object.entries(causes).sort((a,b)=>b[1]-a[1]).slice(0,3)
      if(top.length)result.message+=' Frequent checks on these records include '+top.map(([c,n])=>names[+c.slice(3)]+' ('+n+')').join(', ')+'.'
    }
    result.totalMatches=rows.length
    result.examples=rows.slice(offset,offset+limit)
    result.nextOffset=offset+limit<rows.length?offset+limit:null
    result.checks=Object.fromEntries([...new Set(result.examples.flatMap(r=>r.checks))].map(k=>[k,names[Number(k.slice(3))]]))
    return result
  }
  function localText(answer,question){
    if(!/\b(kya|hai|hain|kaise|kyu|kyun|kyon|batao|kitne|kitna|nahi|nhi|huye|hua|karo|dikhao|iska|kaun|hue)\b/i.test(question))return answer.message
    const s=answer.summary
    const line={
      summary:s.configured+' mein se '+s.modeled+' records compare hue. '+(s.excluded?s.excluded+' ke liye exact comparison pending hai. Pehle coverage check karein.':''),
      coverage:s.excluded?'Kuch rules ke liye complete evidence nahi mila. Ek rule ki multiple dependencies ho sakti hain.':'Is audit mein koi record skip nahi hua.',
      usage:'Hit counters aur observation period ke bina rule ko unused nahi keh sakte.',
      unused:'Missing data ko zero hits nahi maana ja sakta.',
      ha:'Automatic failover abhi available nahi hai. Audit se server down hone ka proof nahi milta.',
      live:'Device registration ke baad logs aur metrics ka source alag se configure karna hota hai.',
      rule:'Neeche selected rule ka evidence dekhein.',
      duplicate:'Pehle wale rules ka match, NAT, logging aur inspection check karein.',
      high:'High severity wale records ke checks aur exceptions verify karein.'
    }[answer.topic]
    return (line?line+'\n':'')+answer.message
  }
  return {snapshot,validate,summary,classify,answer,topics,localText}
})()
if(typeof module!=='undefined'&&module.exports)module.exports=PolicyChat
