'use strict'
const catalog=[
  ['PL-001','Unrestricted allow',5],['PL-002','Any source',3],['PL-003','Any destination',3],
  ['PL-004','Broad service access',4],['PL-005','Sensitive TCP ports',4],
  ['PL-006','Shadowed rule',4],['PL-007','Duplicate match',3],['PL-008','Redundant rule',3],
  ['PL-009','Partial overlap',3],['PL-010','Disabled rule',1],['PL-011','Logging disabled',2],
  ['PL-012','Zero recorded hits',2],['PL-013','Past review expiry',4],['PL-014','Missing global deny',1],
  ['PL-015','Missing owner',1],['PL-016','Logging unknown',1],['PL-017','Insufficient usage data',1],
  ['PL-018','Past deny expiry',3]
]
function standardProfile(){
  return {name:'Standard',ports:'22,23,445,3389,5900,5985,5986',minDays:1,
    checks:catalog.map(([id,title,rank],i)=>({id,title,rank,enabled:i<14||id==='PL-018'})),custom:[],exceptions:[],matrix:[]}
}
function requireSetting(ok,message){if(!ok)throw Error(message)}
function portRanges(text){
  const items=text.split(',').map(s=>s.trim())
  requireSetting(items.length<=100,'Use at most 100 port entries.')
  return items.map(s=>{
    const [lo,hi=lo]=s.split('-').map(Number)
    requireSetting(/^\d{1,5}(-\d{1,5})?$/.test(s)&&lo>0&&hi>=lo&&hi<=65535,'Invalid port list. Use 22,443,8000-8090.')
    return [lo,hi]
  })
}
function validText(v,max=120){return typeof v==='string'&&v.length<=max&&!!v.trim()}
function validateProfile(p){
  const need=requireSetting
  need(validText(p.name,60)&&validText(p.ports,1300),'Provide a profile name and sensitive TCP ports.')
  portRanges(p.ports)
  need(Number.isInteger(p.minDays)&&p.minDays>=1&&p.minDays<=36500,'Observation days must be between 1 and 36500.')
  need(Array.isArray(p.checks)&&p.checks.length===catalog.length&&Array.isArray(p.custom)&&p.custom.length<=50&&Array.isArray(p.exceptions)&&p.exceptions.length<=200,'Invalid profile or too many checks or exceptions.')
  const ids=new Set(),names=new Set()
  const matrix=p.matrix===undefined?[]:p.matrix
  need(Array.isArray(matrix)&&matrix.length<=100,'Use up to 100 directed zone pairs.')
  const pairs=new Set()
  for(const edge of matrix){
    need([edge.from,edge.to].every(v=>validText(v,48)&&v===v.trim()&&!['any','*'].includes(v.toLowerCase())),'Use exact zone names without surrounding spaces.')
    need(['Deny','Allow','TCP','UDP'].includes(edge.mode)&&Number.isInteger(edge.rank)&&edge.rank>=1&&edge.rank<=5,'Invalid zone policy or severity.')
    need(validText(edge.ports,120),'Enter ports or * for unrestricted services.')
    if(['TCP','UDP'].includes(edge.mode))portRanges(edge.ports)
    const pair=JSON.stringify([edge.from,edge.to])
    need(!pairs.has(pair),'Only one policy per directed zone pair is allowed.')
    pairs.add(pair)
    need(typeof edge.id==='string'&&/^Z-[a-z0-9-]{1,50}$/i.test(edge.id)&&!ids.has(edge.id),'Invalid zone ID.')
    ids.add(edge.id)
  }
  for(const [i,c] of [...p.checks,...p.custom].entries()){
    need(typeof c.enabled==='boolean'&&Number.isInteger(c.rank)&&c.rank>=1&&c.rank<=5,'Invalid check severity or toggle.')
    need(validText(c.title,80)&&!names.has(c.title.trim().toLowerCase())&&!ids.has(c.id),'Use unique check names and IDs.')
    ids.add(c.id);names.add(c.title.trim().toLowerCase())
    if(i<catalog.length){
      need(c.id===catalog[i][0]&&c.title===catalog[i][1],'Unknown built-in check.')
      continue
    }
    need(typeof c.id==='string'&&/^C-[a-z0-9-]{1,50}$/i.test(c.id)&&validText(c.detail,500),'Provide a valid custom check and recommendation.')
    need(['Allow','Deny','*'].includes(c.action)&&['tcp','udp','icmp','sctp','*'].includes(c.protocol),'Invalid protocol or action.')
    for(const k of ['source','destination','from','to','policy','ports'])need(validText(c[k]),'Provide '+k+' or use *.')
    for(const k of ['source','destination'])if(!['*','any'].includes(c[k])){
      need(/^[0-9./]+$/.test(c[k]),'Enter an IPv4 address, CIDR, any or *.')
      readNetwork(c[k])
    }
    if(c.ports!=='*'){
      need(c.protocol!=='icmp','ICMP cannot have ports.')
      portRanges(c.ports)
    }
  }
  for(const e of p.exceptions){
    need(ids.has(e.id)&&validText(e.match,4096)&&validText(e.reason,250)&&validText(e.label,200),'Invalid exception. Provide a reason and matching check.')
    need(typeof e.until==='string'&&/^\d{4}-\d\d-\d\d$/.test(e.until)&&Number.isFinite(Date.parse(e.until))&&new Date(e.until).toISOString().startsWith(e.until),'Provide a valid exception expiry.')
  }
}
function validateLibrary(lib){
  requireSetting(Array.isArray(lib.profiles)&&lib.profiles.length>0&&lib.profiles.length<=20,'Use 1 to 20 profiles.')
  const names=new Set()
  for(const p of lib.profiles){
    validateProfile(p)
    names.add(p.name.trim().toLowerCase())
  }
  requireSetting(names.size===lib.profiles.length,'Each profile needs a unique name.')
  requireSetting(lib.profiles.some(p=>p.name===lib.active),'Select a profile.')
}
function readNetwork(s){
  return typeof network==='function'?network(s):require('./engine.js').network(s)
}
function overlapRange(a,b){return a[0]<=b[1]&&b[0]<=a[1]}
function customMatcher(c){
  const ports=c.ports==='*'?null:portRanges(c.ports)
  const addresses=['source','destination'].map(k=>c[k]==='*'?null:readNetwork(c[k]))
  return r=>{
    if(['action','policy'].some(k=>c[k]!=='*'&&c[k]!==r[k]))return false
    if(['from','to'].some(k=>c[k]!=='*'&&!interfacesOf(r,k).includes(c[k])))return false
    if(!serviceParts(r).some(s=>(c.protocol==='*'||s.protocol==='any'||c.protocol===s.protocol)&&
        (!ports||(s.protocol!=='icmp'&&ports.some(p=>overlapRange(p,s.ports))))))return false
    return addresses.every((range,i)=>{
      const field=i?'destination':'source',actual=i?(r.destinations||[r.dst]):(r.sources||[r.src])
      return !range||(c[field]==='any'?fullAddress(actual):actual.some(x=>overlapRange(range,x)))
    })
  }
}
// An exception follows one specific match, not other rules reusing its ID.
function exceptionKey(format,r,c,p){
  return JSON.stringify([format,r.policy,r.stableId||r.index,r.name,r.from,r.to,r.source,r.destination,
    r.protocol,r.serviceLabel||r.port,r.action,r.enabled,r.logging,c.id,c.rank,c.id.startsWith('Z-')?[c.from,c.to,c.mode,c.ports]:c.id.startsWith('C-')?c:null,
    c.id==='PL-005'?p.ports:null,['PL-013','PL-018'].includes(c.id)?r.expires:null,
    ...[r.deviceKey,r.domain,r.uuid,r.inspection,r.application,r.translation,r.schedule,r.qualifiers].some(Boolean)?
      [r.deviceKey,r.domain,r.uuid,r.inspection,r.application,r.translation,r.schedule,r.qualifiers]:[],
    ...r.registrationId?[r.registrationId]:[]])
}
if(typeof module!=='undefined'&&module.exports)module.exports={standardProfile,validateLibrary}
