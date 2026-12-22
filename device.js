'use strict'
// This local policy is separate from regulatory or vendor certification.
const deviceFamilies={'FortiGate':['7.4','7.6'],'Cisco ASA':['9.18','9.20'],'PAN-OS':['10.2','11.1','11.2']}
// Selected references only. Each row is evidence for the stated local test.
function benchmarkRefs(vendor,family){
  if(vendor==='FortiGate'&&family==='7.4')return [
    ['CIS FortiGate 7.4.x v1.0.1 L1','2.4.4','FG-01'],
    ['CIS FortiGate 7.4.x v1.0.1 L2','2.1.9','FG-02']]
  if(vendor==='Cisco ASA'&&['9.18','9.20'].includes(family))return [
    ['CIS Cisco ASA 9.x v1.1.0 L1','1.6.2','ASA-01'],
    ['CIS Cisco ASA 9.x v1.1.0 L1','1.10.1','ASA-04'],
    ['CIS Cisco ASA 9.x v1.1.0 L1','1.10.6','ASA-05']]
  if(vendor==='PAN-OS'&&['11.1','11.2'].includes(family))return [
    ['CIS Palo Alto Firewall 11 v1.2.0 L1','1.4.1','PAN-03']]
  return []
}
function deviceBaseline(input,vendor='FortiGate',xml){
  const pan=vendor==='PAN-OS',asa=vendor==='Cisco ASA'
  const headers=pan?[]:input.split('\n').filter(l=>asa?/^ASA Version /.test(l):/^#config-version=/.test(l))
  const raw=pan?xml.documentElement.getAttribute('version'):
    headers.length!==1?'':asa?headers[0].slice(12).trim():headers[0].match(/-(\d+\.\d+\.\d+)(?:-|:|$)/)?.[1]
  const valid=asa?/^\d+\.\d+\(\d+\)\d*$/:pan?/^\d+\.\d+\.\d+(?:-h\d+)?$/:/^\d+\.\d+\.\d+$/
  const version=valid.test(raw)?raw:'Unknown'
  const family=version.match(/^\d+\.\d+/)?.[0]
  const supported=deviceFamilies[vendor].includes(family)
  const baseline='PolicyLens '+(vendor==='FortiGate'?'FortiOS':vendor)+' '+(supported?family:'unsupported')+' · local v2'
  const controls=[],settings=new Map(),stack=[]
  const unknown='Unable to Determine'
  const device={baseline,vendor,version,family:supported?family:null,controls,references:benchmarkRefs(vendor,family)}
  if(asa||pan){
    if(asa)asaBaseline(input,record)
    else panBaseline(xml,record)
    return device
  }
  let entry=0
  for(const [i,raw] of input.split('\n').entries()){
    const line=raw.trim()
    if(line.startsWith('config ')){if(!stack.length)entry=0;stack.push(line.slice(7));continue}
    if(line==='end'){stack.pop();continue}
    if(stack.length!==1)continue
    if(line.startsWith('edit ')){entry=i+1;continue}
    if(line==='next'){entry=0;continue}
    const access=stack[0]==='system interface'&&line.match(/^(set|unset|append|unselect|remove|clear) allowaccess(?:\s+(.*))?$/)
    if(access){
      const key='system interface/allowaccess'
      if(!settings.has(key))settings.set(key,[])
      settings.get(key).push({line:i+1,op:access[1],value:access[2]||'',entry})
      continue
    }
    const m=line.match(/^set (\S+)\s+(.+)$/)||line.match(/^unset (\S+)$/)
    if(!m)continue
    const key=stack[0]+'/'+m[1]
    if(!settings.has(key))settings.set(key,[])
    settings.get(key).push({line:i+1,value:m[2]||'',entry})
  }
  function record(id,title,state,evidence,expected){
    controls.push({id,title,result:supported?state:unknown,evidence:supported?evidence:'Requires a single recognized '+vendor+' version. Supported families '+deviceFamilies[vendor].join(', '),expected})
  }
  function single(id,title,key,acceptable,pass,expected){
    const items=settings.get(key)||[],item=items[0]
    if(items.length!==1||!acceptable.test(item.value)){
      record(id,title,unknown,'Missing, ambiguous or unsupported setting',expected)
    }else record(id,title,pass(item.value)?'Pass':'Fail','Line '+item.line+' · '+key+' = '+item.value,expected)
  }
  single('FG-01','Admin idle timeout','system global/admintimeout',/^\d{1,5}$/,v=>+v>=1&&+v<=15,'1–15 minutes')
  single('FG-02','Strong cryptography','system global/strong-crypto',/^(enable|disable)$/,v=>v==='enable','Enable strong-crypto')
  single('FG-03','NTP synchronization setting','system ntp/ntpsync',/^(enable|disable)$/,v=>v==='enable','Enable ntpsync')
  single('FG-04','Primary syslog setting','log syslogd setting/status',/^(enable|disable)$/,v=>v==='enable','Enable the primary syslog destination if required')
  const interfaces=new Map()
  for(const item of settings.get('system interface/allowaccess')||[]){
    const previous=interfaces.get(item.entry)
    const values=item.value.split(/\s+/)
    const state=previous||{known:false,protocols:new Set()}
    if(item.op==='set'||item.op==='unset'){
      state.known=item.op==='set'&&!!item.value
      state.protocols.clear()
    }
    if(item.op==='unselect'){
      for(const value of values)state.protocols.delete(value)
    }else if(item.op==='remove'||item.op==='clear'||item.op==='unset'){
      state.known=false
      state.protocols.clear()
    }else{
      for(const value of values)state.protocols.add(value)
    }
    interfaces.set(item.entry,{...state,line:item.line})
  }
  if(!interfaces.size)record('FG-05','Explicit management protocols',unknown,'No explicit allowaccess found','Exclude HTTP and Telnet')
  for(const [entry,x] of interfaces){
    const recognized=entry&&x.known&&x.protocols.size&&[...x.protocols].every(v=>'ping https ssh snmp http telnet fgfm radius-acct probe-response fabric ftm speed-test'.split(' ').includes(v))
    const insecure=entry&&(x.protocols.has('http')||x.protocols.has('telnet'))
    record('FG-05','Management protocols · interface entry at line '+entry,insecure?'Fail':recognized?'Pass':unknown,
      'Through line '+x.line+' · '+(insecure?'HTTP or Telnet configured':recognized?'No HTTP or Telnet in this setting':'Incomplete protocol list or scope'),'Exclude HTTP and Telnet')
  }
  const communities=settings.get('system snmp community/status')||[]
  if(!communities.length)record('FG-06','SNMP community state',unknown,'No explicit community status','Disable legacy communities')
  for(const x of communities)record('FG-06','SNMP community at line '+x.entry,
    x.value==='enable'?'Fail':x.value==='disable'?'Pass':unknown,'Status setting at line '+x.line,'Disable legacy communities')
  const ntp=settings.get('system ntp/ntpsync')||[]
  if(ntp.length===1&&ntp[0].value==='disable')record('FG-07','NTP custom server selection','Not Applicable','NTP disabled at line '+ntp[0].line,'Applies when NTP synchronization is enabled')
  else if(ntp.length===1&&ntp[0].value==='enable'){
    const type=settings.get('system ntp/type')||[]
    if(type.length===1&&type[0].value==='fortiguard')record('FG-07','NTP custom server selection','Not Applicable','FortiGuard selected at line '+type[0].line,'Applies only to custom NTP sources')
    else record('FG-07','NTP custom server selection',unknown,'Verify custom NTP endpoints and source trust manually','Validate approved time sources')
  }else record('FG-07','NTP custom server selection',unknown,'NTP state unknown','Applies when NTP synchronization is enabled')
  const numeric=(id,title,key,min,max,expected)=>single(id,title,key,/^\d{1,10}$/,v=>+v>=min&&+v<=max,expected)
  numeric('FG-08','Admin lockout threshold','system global/admin-lockout-threshold',1,5,'1–5 attempts')
  numeric('FG-09','Admin lockout duration','system global/admin-lockout-duration',300,2147483647,'At least 300 seconds')
  single('FG-10','Admin HTTPS redirect','system global/admin-https-redirect',/^(enable|disable)$/,v=>v==='enable','Enable HTTPS redirection')
  single('FG-11','Password policy','system password-policy/status',/^(enable|disable)$/,v=>v==='enable','Enable password policy')
  numeric('FG-12','Configured minimum password length','system password-policy/minimum-length',14,128,'At least 14 characters')
  single('FG-13','Administrator concurrent sessions','system global/admin-concurrent',/^(enable|disable)$/,v=>v==='disable','Disable concurrent admin sessions')
  single('FG-14','Local-in allowed management logging','log setting/local-in-allow',/^(enable|disable)$/,v=>v==='enable','Enable local-in allow logging')
  return device
}

function asaBaseline(input,record){
  const lines=input.split('\n').map((s,i)=>({text:s.trim().replace(/\s+/g,' '),line:i+1}))
  function setting(id,title,key,syntax,pass,expected){
    const items=lines.filter(x=>x.text===key||x.text.startsWith(key+' ')||x.text==='no '+key||x.text.startsWith('no '+key+' '))
    const item=items[0],m=items.length===1&&item.text.match(syntax)
    record('ASA-'+id,title,m?(pass(m)?'Pass':'Fail'):'Unable to Determine',
      m?'Line '+item.line+' · '+key+(m[1]?' · '+m[1]:''):'Missing, ambiguous or unsupported setting',expected)
  }
  setting('01','SSH protocol','ssh version',/^ssh version ([12])$/,m=>m[1]==='2','Explicit SSH version 2')
  setting('02','SSH idle timeout','ssh timeout',/^ssh timeout (\d{1,4})$/,m=>+m[1]>=1&&+m[1]<=15,'1–15 minutes')
  setting('03','Console idle timeout','console timeout',/^console timeout (\d{1,4})$/,m=>+m[1]>=1&&+m[1]<=15,'1–15 minutes')
  setting('04','System logging','logging enable',/^(no )?logging enable$/,m=>!m[1],'Enable logging')
  setting('05','Log timestamps','logging timestamp',/^(no )?logging timestamp$/,m=>!m[1],'Enable timestamps')
  setting('06','SSH authentication','aaa authentication ssh console',/^(no )?aaa authentication ssh console(?: [\w.-]+(?: LOCAL)?)?$/,m=>!m[1]&&m[0].split(' ').length>=5,'Specify an authentication source')
  setting('07','Password minimum length','password-policy minimum-length',/^password-policy minimum-length (\d{1,3})$/,m=>+m[1]>=14,'At least 14 characters')
  setting('08','Time source authentication','ntp authenticate',/^(no )?ntp authenticate$/,m=>!m[1],'Enable NTP authentication')
  for(const [id,title,pattern,expected] of [
    ['09','Telnet management',/^telnet \S+ \S+ \S+$/,'Remove Telnet management grants'],
    ['10','Unrestricted SSH',/^ssh (?:0|0\.0\.0\.0) (?:0|0\.0\.0\.0) \S+$/,'Restrict SSH management sources']
  ]){
    const hits=lines.filter(x=>pattern.test(x.text))
    record('ASA-'+id,title,hits.length?'Fail':'Unable to Determine',hits.length?'Explicit grant at line '+hits[0].line:'No matching grant in export. Confirm complete scope.',expected)
  }
}
function panBaseline(xml,record){
  const entries=xml.querySelectorAll('config > devices > entry')
  const root=entries.length===1?entries[0]:null
  function setting(id,title,path,valid,pass,expected){
    const selector=':scope > deviceconfig > '+path.replaceAll('/',' > ')
    const items=root?.querySelectorAll(selector)
    const value=items?.length===1&&!items[0].children.length?items[0].textContent.trim():''
    const known=valid.test(value)
    record('PAN-'+id,title,known?(pass(value)?'Pass':'Fail'):'Unable to Determine',
      'deviceconfig/'+path+(known?' = '+value:' · Missing, ambiguous or unsupported'),expected)
  }
  for(const [id,protocol] of [['01','http'],['02','telnet']]){
    setting(id,'Management '+protocol.toUpperCase(),'system/service/disable-'+protocol,/^(yes|no)$/,v=>v==='yes','Disable '+protocol.toUpperCase())
  }
  for(const [id,title,key,min,max] of [
    ['03','Admin idle timeout in minutes','idle-timeout',1,10],
    ['04','Failed sign-in attempts','admin-lockout/failed-attempts',1,5],
    ['05','Lockout time in minutes','admin-lockout/lockout-time',5,60]
  ])setting(id,title,'setting/management/'+key,/^\d{1,5}$/,v=>(id==='05'&&+v===0)||(+v>=min&&+v<=max),id==='05'?'5–60 or 0 (manual unlock)':min+'–'+max)
  for(const [id,priority] of [['06','primary'],['07','secondary']]){
    const path='system/ntp-servers/'+priority+'-ntp-server/ntp-server-address'
    const nodes=root?.querySelectorAll(':scope > deviceconfig > '+path.replaceAll('/',' > '))
    const present=nodes?.length===1&&!nodes[0].children.length&&/^[a-z0-9.:-]+$/i.test(nodes[0].textContent.trim())
    record('PAN-'+id,priority+' NTP address present',present?'Pass':'Unable to Determine',path+(present?' configured':' unconfirmed'),'Specify a source and separately verify trust')
  }
}

// Imported files are data only. Never evaluate scripts, check references or external URLs.
const undetermined='Unable to Determine'
function unpackChecklist(text,device){
  check(device?.family,'Import a policy with a supported version header first.')
  let pack
  text=text.replace(/^\uFEFF/,'')
  if(text.trimStart().startsWith('<')){
    check(!/<!DOCTYPE|<!ENTITY/i.test(text),'XML entities and DTDs are unsupported.')
    const xml=new DOMParser().parseFromString(text,'application/xml'),root=xml.documentElement
    const ns=root.namespaceURI
    check(root.localName==='Benchmark'&&/^http:\/\/checklists\.nist\.gov\/xccdf\/1\.[12]$/.test(ns||'')&&!xml.querySelector('parsererror'),'Expected an XCCDF 1.1 or 1.2 Benchmark.')
    const field=(node,name)=>[...node.children].find(n=>n.localName===name&&n.namespaceURI===ns)?.textContent.trim()
    const release=[...root.children].find(n=>n.localName==='plain-text'&&n.getAttribute('id')==='release-info')?.textContent.match(/\bRelease:\s*(\d+)\b/i)?.[1]
    const rules=Array.from(root.getElementsByTagNameNS(ns,'Rule'))
    pack={vendor:device.vendor,family:device.family,title:field(root,'title'),version:field(root,'version'),release,
      controls:rules.map(r=>({id:r.getAttribute('id'),title:field(r,'title')}))}
  }else{
    pack=JSON.parse(text)
    if(pack?.catalog?.metadata){
      const catalog=pack.catalog,controls=[]
      function visit(node,depth){
        check(depth<40,'OSCAL hierarchy exceeds 40 levels.')
        for(const group of node.groups||[])visit(group,depth+1)
        for(const item of node.controls||[]){
          check(controls.length<5000,'Expected up to 5,000 controls.')
          controls.push({id:item.id,title:item.title})
          visit(item,depth+1)
        }
      }
      visit(catalog,0)
      pack={vendor:device.vendor,family:device.family,title:catalog.metadata.title,version:catalog.metadata.version,controls}
    }
  }
  check(typeof pack?.title==='string'&&pack.title.trim(),'Missing checklist title. Supply a title in the source file.')
  check(typeof pack.version==='string'&&pack.version.trim(),'Missing checklist version. Supply the published version in the source file.')
  check(pack?.vendor===device.vendor&&pack.family===device.family,'Checklist vendor or OS family does not match this audit.')
  check(Array.isArray(pack.controls)&&pack.controls.length>=1&&pack.controls.length<=5000,'Expected 1–5,000 controls.')
  const str=(x,max)=>{
    check(typeof x==='string'&&x.trim()&&x.length<=max&&!/[\u0000-\u001f]/.test(x),'Missing or invalid checklist text.')
    return x.trim()
  }
  const ids=new Set(),available=new Set(device.controls.map(c=>c.id))
  const controls=pack.controls.map(c=>{
    const id=str(c?.id,256),title=str(c.title,512)
    check(!ids.has(id),'Duplicate control ID.')
    ids.add(id)
    const checks=c.checks??[]
    check(Array.isArray(checks)&&checks.length<=available.size&&checks.every(k=>available.has(k))&&new Set(checks).size===checks.length,'Unknown or repeated local check ID.')
    return {id,title,checks}
  })
  const result={title:str(pack.title,512),version:str(pack.version,80),vendor:device.vendor,family:device.family,controls}
  if(pack.release!=null)result.release=str(pack.release,80)
  return result
}
function checklistRows(device){
  const pack=device?.checklist
  if(!pack)return []
  const byId=new Map()
  for(const c of device.controls){
    if(!byId.has(c.id))byId.set(c.id,[])
    byId.get(c.id).push(c)
  }
  return pack.controls.map(c=>{
    if(!c.checks.length)return [c.id,c.title,c.review?.result||undetermined,c.review?'Manual · '+c.review.date+' · '+c.review.note:'Manual review required']
    const items=c.checks.flatMap(k=>byId.get(k)||[{id:k,result:undetermined}])
    const result=items.some(x=>x.result==='Fail')?'Fail':items.some(x=>x.result===undetermined)?undetermined:
      items.every(x=>x.result==='Not Applicable')?'Not Applicable':items.every(x=>x.result==='Pass')?'Pass':undetermined
    return [c.id,c.title,result,'Mapped · '+c.checks.join(', ')+' · See device evidence']
  })
}
function checklistLabel(pack){
  return [pack.title,pack.version,pack.release&&'Release '+pack.release,pack.vendor,pack.family].filter(Boolean).join(' · ')
}
