'use strict';
function check(ok,msg){if(!ok) throw Error(msg)}
function network(s){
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
function csvRows(s){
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
      if(c==='\n'){if(row.some(Boolean))rows.push(row);row=[]}
    }else if(c==='"'&&!v&&!closed)quoted=true
    else {check(!closed&&c!=='"','Malformed CSV quoting');v+=c}
  }
  check(!quoted,'Unclosed CSV field')
  const header=rows.shift()?.map(k=>k.toLowerCase())||[]
  const fields='source destination protocol port action id name enabled logging policy from to'.split(' ')
  check(fields.slice(0,5).every(k=>header.includes(k)),'CSV needs source, destination, protocol, port and action')
  check(new Set(header).size===header.length&&header.every(k=>fields.includes(k)),'Unexpected or repeated CSV column. Use the template.')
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
function forti(s,add){
  const addresses=new Map()
  check(!/^config vdom\b/m.test(s),'Export one VDOM at a time')
  const blocks=type=>[...s.matchAll(new RegExp('^config firewall '+type+'[ \\t]*\\n([\\s\\S]*?)^end[ \\t]*$','gm'))]
  function edits(block){
    const entries=[...block[1].matchAll(/^\s*edit (.+)\n([\s\S]*?)^\s*next\s*$/gm)]
    check(entries.length===(block[1].match(/^\s*edit /gm)||[]).length,'Incomplete or nested FortiGate entries')
    return entries.map(([,id,body])=>{
      const d=Object.create(null)
      for(const l of body.trim().split('\n')){
        const m=l.trim().match(/^set (\S+) (.+)$/)
        if(m)d[m[1]]=m[2].replace(/^"(.*)"$/,'$1')
        else d.invalid=true
      }
      return [id.trim().replace(/^"(.*)"$/,'$1'),d]
    })
  }
  for(const block of blocks('address'))for(const [id,d] of edits(block)){
    if(d.subnet&&(!d.type||d.type==='ipmask'))try{addresses.set(id,subnet(...d.subnet.split(' ')))}catch{}
  }
  const policies=blocks('policy')
  check(policies.length===1&&s.match(/^config firewall policy\s*$/gm)?.length===1,'Expected one complete config firewall policy section')
  for(const [id,d] of edits(policies[0]))add(id,()=>{
    const allowed='name uuid srcintf dstintf srcaddr dstaddr action schedule service logtraffic logtraffic-start status comments nat utm-status ssl-ssh-profile av-profile webfilter-profile ips-sensor application-list inspection-mode'.split(' ')
    check(Object.keys(d).every(k=>allowed.includes(k))&&d.schedule==='always','Unsupported policy option or schedule')
    check([d.srcintf,d.dstintf].every(v=>v&&!v.includes('"')),'Expected single interfaces')
    const resolve=a=>a==='all'?'any':addresses.get(a)
    const service=d.service?.toLowerCase()
    check(service==='all'||Object.hasOwn(services,service),'Unsupported service')
    return {id,name:d.name,from:d.srcintf,to:d.dstintf,source:resolve(d.srcaddr),destination:resolve(d.dstaddr),action:d.action||'deny',protocol:service==='all'?'any':'tcp',port:services[service]||'any',enabled:d.status==='disable'?'no':'yes',logging:d.logtraffic==='disable'?'no':d.logtraffic==='all'?'yes':'unknown'}
  })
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
}
function parsePolicy(input){
  const s=input.replace(/\r\n?/g,'\n').trim(),rules=[],warnings=[]
  let total=0,format
  function add(label,read){
    check(++total<=5000,'Limit exceeded. Use up to 5,000 rules.')
    try{
      const r=read()
      r.index=total;r.id=r.id||String(total);r.name=r.name||'Rule '+r.id
      r.policy=r.policy||'Default';r.from=r.from||'any';r.to=r.to||'any'
      check(r.source&&r.destination,'Missing or unresolved address')
      r.src=network(r.source);r.dst=network(r.destination)
      r.protocol=r.protocol?.toLowerCase()
      if(r.protocol==='ip')r.protocol='any'
      check(['tcp','udp','icmp','any'].includes(r.protocol),'Invalid protocol')
      r.port=String(r.port).toLowerCase()
      const [a,b=a]=r.port.split('-').map(Number)
      check(r.port==='any'||(['tcp','udp'].includes(r.protocol)&&/^\d+(-\d+)?$/.test(r.port)&&a>=1&&a<=b&&b<=65535),'Invalid destination port or range')
      r.ports=r.port==='any'?[1,65535]:[a,b]
      const action=r.action?.toLowerCase()
      check(['permit','accept','allow','deny','drop','block'].includes(action),'Invalid action')
      r.action=['permit','allow','accept'].includes(action)?'Allow':'Deny'
      r.enabled=(r.enabled??'yes').toLowerCase()
      r.logging=(r.logging||'unknown').toLowerCase()
      check(['yes','no'].includes(r.enabled)&&['yes','no','unknown'].includes(r.logging),'Invalid enabled or logging value')
      rules.push(r)
    }catch(err){warnings.push('Record '+total+' ('+String(label||total).slice(0,60)+') — '+err.message)}
  }
  if(s.startsWith('<')){format='PAN-OS';pan(s,add)}
  else if(/^config firewall policy\b/m.test(s)){format='FortiGate';forti(s,add)}
  else if(/^access-list\s/m.test(s)){
    format='Cisco ASA'
    for(const l of s.split('\n'))if(/^access-list\s/.test(l)&&!/^access-list \S+ remark\b/.test(l))add(l.split(' ')[1],()=>asa(l))
  }else {format='CSV';for(const r of csvRows(s))add(r.id,()=>r)}
  check(rules.length,warnings[0]||'No rules found')
  return {format,total,rules,warnings}
}
