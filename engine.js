'use strict';
function check(ok,msg){if(!ok) throw Error(msg)}
function network(s){
  if(s.includes('-')){
    const pair=s.split('-')
    check(pair.length===2&&pair.every(v=>/^[0-9.]+$/.test(v)),'Invalid IPv4 range')
    const [lo,hi]=pair.map(x=>network(x)[0])
    check(lo<=hi,'Reversed IPv4 range')
    return [lo,hi]
  }
  if(['all','any','any4','*'].includes(s.toLowerCase()))s='0.0.0.0/0'
  check(/^\d+\.\d+\.\d+\.\d+(\/\d{1,2})?$/.test(s),'Expected IPv4 or CIDR')
  const [addr,bits='32']=s.split('/')
  let n=0
  for(const oct of addr.split('.')){
    check(+oct<=255 && String(+oct)===oct,'Invalid IPv4')
    n=n*256+Number(oct)
  }
  check(+bits<=32,'Invalid prefix')
  const size=2**(32-bits)
  check(n%size===0,'Nonzero host bits in CIDR')
  return [n,n+size-1]
}
function subnet(ip,mask){
  const m=network(mask)[0], bits=32-Math.log2(2**32-m)
  check(Number.isInteger(bits),'Invalid mask')
  return ip+'/'+bits
}
function csvRows(s,columns){
  const rows=[]
  let row=[],v='',quoted=false,closed=false
  for(let i=0;i<=s.length;i++){
    const c=s[i]??'\n'
    if(quoted){
      if(c!=='"')v+=c
      else if(s[i+1]==='"'){v+='"';i++}
      else {quoted=false;closed=true}
    }else if(c===','||c==='\n'){
      row.push(v.trim());v='';closed=false
      if(c==='\n'){if(row.some(Boolean)){check(rows.length<=100000,'This import exceeds 100,000 records.');rows.push(row)};row=[]}
    }else if(c==='"'&&!v&&!closed)quoted=true
    else {check(!closed&&c!=='"','Malformed CSV quoting');v+=c}
  }
  check(!quoted,'Unclosed CSV field')
  const header=rows.shift()?.map(k=>k.toLowerCase())||[]
  const fields='source destination protocol port action id name enabled logging policy from to hits days owner expires'.split(' ')
  if(columns)check(header.join(',')===columns.join(',')&&header.length===columns.length,'Use the exported evidence CSV columns in their original order.')
  else{
    check(fields.slice(0,5).every(k=>header.includes(k)),'CSV needs source, destination, protocol, port and action')
    check(new Set(header).size===header.length&&header.every(k=>fields.includes(k)),'Unexpected or repeated CSV column. Use the template.')
  }
  return rows.map((values,i)=>{
    check(values.length===header.length,'Wrong field count in record '+(i+1))
    return Object.fromEntries(header.map((k,j)=>[k,values[j]]))
  })
}
const services={ssh:22,telnet:23,smtp:25,domain:53,http:80,www:80,https:443,rdp:3389,ftp:21}
function asa(line){
  const w=line.split(/\s+/)
  const take=()=>w.shift()||''
  take()
  const policy=take()
  if(w[0]==='line'){take();take()}
  check(take()==='extended','Expected extended ACL')
  const action=take(),protocol=take()
  function addr(){
    const a=take()
    if(a==='host')return take()
    if(['any','any4'].includes(a))return 'any'
    return subnet(a,take())
  }
  const source=addr(),destination=addr()
  const portNum=()=>{const p=take();return Object.hasOwn(services,p)?services[p]:p}
  let port='any'
  if(w[0]==='eq'){take();port=portNum()}
  if(w[0]==='range'){take();port=portNum()+'-'+portNum()}
  const enabled=w.at(-1)==='inactive'?(w.pop(),'no'):'yes'
  const logging=w[0]==='log'&&!['disable','default'].includes(w[1])?'yes':'unknown'
  check(!w.length||/^log( (disable|default|[0-7]|informational|warnings))?( interval \d+)?$/.test(w.join(' ')),'Unsupported ACL qualifier')
  return {policy,action,protocol,source,destination,port,enabled,logging}
}
function pan(s,add){
  check(!/<!DOCTYPE/i.test(s),'DOCTYPE unsupported')
  const xml=new DOMParser().parseFromString(s,'application/xml')
  check(!xml.querySelector('parsererror'),'Invalid XML')
  const groups=xml.querySelectorAll('security > rules, rules:root')
  check(groups.length===1,'Provide a single security rules section')
  for(const e of groups[0].children)add(e.getAttribute('name'),()=>{
    const val=k=>e.querySelector(':scope > '+k)?.textContent.trim()
    function one(k){
      const a=e.querySelectorAll(':scope > '+k+' > member')
      check(a.length===1,'Expected one '+k+' member')
      return a[0].textContent.trim()
    }
    const allowed='from to source destination application service action disabled negate-source negate-destination source-user category log-start log-end description tag profile-setting log-setting rule-type'.split(' ')
    check([...e.children].every(x=>allowed.includes(x.tagName))&&one('application')==='any'&&(!val('source-user')||one('source-user')==='any')&&(!val('category')||one('category')==='any')&&(!val('rule-type')||val('rule-type')==='universal')&&val('negate-source')!=='yes'&&val('negate-destination')!=='yes','Unsupported condition or application')
    const svc=one('service')
    check(['any','service-http','service-https'].includes(svc),'Unsupported service')
    return {name:e.getAttribute('name'),from:one('from'),to:one('to'),source:one('source'),destination:one('destination'),protocol:svc==='any'?'any':'tcp',port:svc==='any'?'any':svc==='service-http'?80:443,action:val('action'),enabled:val('disabled')==='yes'?'no':'yes',logging:val('log-end')==='yes'||val('log-start')==='yes'?'yes':val('log-end')==='no'?'no':'unknown'}
  })
  return xml
}
function parsePolicy(input,evidence){
  const s=input.replace(/\r\n?/g,'\n').replace(/^\uFEFF/,''),rules=[],warnings=[],coverage={outside:[],skipped:[]}
  let total=0,format,xml
  function add(label,read,location){
    check(++total<=100000,'This import exceeds 100,000 rules. Split it by independent policy.')
    try{
      const r=read()
      r.location=r.location||location||'Record '+total
      r.stableId=r.id||(format==='PAN-OS'?r.name:null)
      r.index=total;r.id=r.stableId||String(total);r.name=r.name||'Rule '+r.id
      if(r.hits || r.days){
        check(/^\d+$/.test(r.hits)&&Number.isSafeInteger(+r.hits)&&/^\d+$/.test(r.days)&&+r.days>0&&+r.days<=36500,'Provide nonnegative hits and positive observation days')
        r.hits=Number(r.hits)
        r.days=Number(r.days)
      }
      if(r.expires)check(/^\d{4}-\d{2}-\d{2}$/.test(r.expires)&&Number.isFinite(Date.parse(r.expires))&&new Date(r.expires).toISOString().startsWith(r.expires),'Invalid expiry date')
      r.zoneContext=!!(r.from&&r.to)
      r.policy=r.policy||'Default';r.from=r.from||'any';r.to=r.to||'any'
      check(r.source&&r.destination,'Missing or unresolved address')
      r.src=r.sources?.[0]||network(r.source);r.dst=r.destinations?.[0]||network(r.destination)
      r.protocol=r.protocol?.toLowerCase()
      if(r.protocol==='ip')r.protocol='any'
      check(['tcp','udp','icmp','sctp','any'].includes(r.protocol),'Invalid protocol')
      r.port=String(r.port).toLowerCase()
      const [a,b=a]=r.port.split('-').map(Number)
      check(r.port==='any'||(['tcp','udp','sctp'].includes(r.protocol)&&/^\d+(-\d+)?$/.test(r.port)&&a>=1&&a<=b&&b<=65535),'Invalid destination port or range')
      r.ports=r.port==='any'?[1,65535]:[a,b]
      const action=r.action?.toLowerCase()
      check(['permit','accept','allow','deny','drop','block'].includes(action),'Invalid action')
      r.action=['permit','allow','accept'].includes(action)?'Allow':'Deny'
      r.enabled=(r.enabled??'yes').toLowerCase()
      r.logging=(r.logging||'unknown').toLowerCase()
      check(['yes','no'].includes(r.enabled)&&['yes','no','unknown'].includes(r.logging),'Invalid enabled or logging value')
      rules.push(r)
     }catch(err){
      coverage.skipped.push(total)
      warnings.push((location||'Record '+total)+' — '+(err instanceof TypeError?'Invalid or missing value':err.message))
    }
  }
  if(s.trimStart().startsWith('<')){format='PAN-OS';xml=pan(s.trim(),add)}
  else if(/^\s*config firewall policy\b/m.test(s)){format='FortiGate';forti(s,add,coverage,evidence)}
  else if(/^\s*access-list\s/m.test(s)){
    format='Cisco ASA'
    for(const [i,line] of s.split('\n').entries()){
      const l=line.trim()
      if(!l||l.startsWith('!')||/^access-list \S+ remark\b/.test(l))continue
      if(/^access-list\s/.test(l))add(null,()=>asa(l),'Line '+(i+1))
      else coverage.outside.push(i+1)
    }
  }else {format='CSV';for(const r of csvRows(s))add(r.id,()=>r)}
  check(evidence==null||format==='FortiGate','Supplemental evidence requires a FortiGate export.')
  check(rules.length,warnings[0]||'No rules found')
  return {format,total,rules,warnings,coverage,device:format==='CSV'?undefined:deviceBaseline(s,format,xml)}
}

if(typeof module!=='undefined'&&module.exports)module.exports={network}
