'use strict'
// This local policy is separate from regulatory or vendor certification.
function deviceBaseline(input){
  const version=input.match(/^#config-version=[^\r\n]*?-(\d+\.\d+\.\d+)(?:-|:|$)/m)?.[1]||'Unknown'
  const supported=/^7\.4\.\d+$/.test(version)
  const controls=[],settings=new Map(),stack=[]
  const unknown='Unable to Determine'
  let entry=0
  for(const [i,raw] of input.split('\n').entries()){
    const line=raw.trim()
    if(line.startsWith('config ')){stack.push(line.slice(7));continue}
    if(line==='end'){stack.pop();continue}
    if(stack.length!==1)continue
    if(line.startsWith('edit ')){entry=i+1;continue}
    if(line==='next'){entry=0;continue}
    const m=line.match(/^set (\S+)\s+(.+)$/)
    if(!m)continue
    const key=stack[0]+'/'+m[1]
    if(!settings.has(key))settings.set(key,[])
    settings.get(key).push({line:i+1,value:m[2],entry})
  }
  function record(id,title,state,evidence,expected){
    controls.push({id,title,result:supported?state:unknown,evidence:supported?evidence:'Requires a FortiOS 7.4.x export header',expected})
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
  const interfaces=settings.get('system interface/allowaccess')||[]
  if(!interfaces.length)record('FG-05','Explicit management protocols',unknown,'No explicit allowaccess found','Exclude HTTP and Telnet')
  for(const x of interfaces){
    const insecure=/\b(http|telnet)\b/i.test(x.value)
    record('FG-05','Management protocols · interface entry at line '+x.entry,insecure?'Fail':'Pass',
      'Line '+x.line+' · '+(insecure?'HTTP or Telnet configured':'No HTTP or Telnet in this setting'),'Exclude HTTP and Telnet')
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
  return {baseline:'PolicyLens FortiOS 7.4 · local baseline v1',version,controls}
}
