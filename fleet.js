'use strict'
// The browser and server use the same list of supported import contracts.
const fleet=(()=>{
  const platforms={
    FortiGate:{label:'Fortinet · FortiGate',scope:'VDOM',hint:'FortiOS CLI with the firewall policy and object definitions. Include system settings for device checks.'},
    'Cisco ASA':{label:'Cisco · ASA',scope:'Security context',hint:'Export the extended IPv4 access lists for one security context. Include system settings for device checks.'},
    'PAN-OS':{label:'Palo Alto Networks · PAN-OS',scope:'Virtual system',hint:'Use a PAN-OS XML export with one security rulebase for the chosen virtual system.'},
    CSV:{label:'Other vendor · Policy CSV',scope:'Virtual instance',hint:'Convert ordered IPv4 rules to the PolicyLens CSV template. Vendor system checks and native configuration parsing are unavailable.'}
  }
  const columns='name,kind,platform,vendor,ip,parent,domain,model,site,group'.split(',')
  const nameKey=s=>s.toLowerCase()
  function address(s){
    if(s.includes(':')&&/^[0-9a-f:.]+$/i.test(s)){
      try{return new URL('http://['+s+']/').hostname.slice(1,-1)}catch{}
    }
    if(s.split('.').length===4&&s.split('.').every(t=>/^(0|[1-9][0-9]{0,2})$/.test(t)&&+t<=255))return s
    throw Error('Enter a valid management IPv4 or IPv6 address.')
  }
  function validate(input,saved){
    if(!Array.isArray(input)||!input.length)throw Error('Provide at least one device.')
    const names=new Map(),ips=new Set(),domains=new Set()
    const scope=d=>JSON.stringify([nameKey(d.parent),d.domain])
    for(const d of saved){
      names.set(nameKey(d.name),d)
      if(d.parent)domains.add(scope(d))
      else ips.add(d.ip)
    }
    const entries=input.map((row,i)=>{
      const fail=message=>{throw Error('Device '+(i+1)+' · '+message)}
      if(!row||typeof row!=='object'||Object.keys(row).some(k=>!columns.includes(k)))fail('Use only the device template fields.')
      const d={}
      for(const k of columns){
        const value=row[k]??''
        if(typeof value!=='string'||value.length>80||/[\x00-\x1f\x7f]/.test(value))fail('Check '+k+' (maximum 80 characters).')
        d[k]=value.trim()
      }
      if(!d.name||names.has(nameKey(d.name)))fail('Enter a unique device name.')
      if(!['Firewall','Router'].includes(d.kind)||!Object.hasOwn(platforms,d.platform))fail('Choose a supported device type and platform.')
      if(d.kind==='Router'&&d.platform!=='CSV')fail('Router policies require normalized CSV.')
      if(d.platform==='CSV'&&!d.vendor)fail('Specify your vendor for CSV imports.')
      if(d.platform!=='CSV'){
        const vendor=platforms[d.platform].label.split(' · ')[0]
        if(d.vendor&&d.vendor!==vendor)fail('Vendor and platform disagree.')
        d.vendor=vendor
      }
      if(!!d.parent!==!!d.domain)fail('Virtual devices need both a parent and an instance name.')
      if(d.parent){
        if(d.ip)fail('A virtual device inherits the parent IP. Leave IP blank.')
        if(domains.has(scope(d)))fail('That virtual instance is already registered on the parent.')
        domains.add(scope(d))
      }else{
        try{d.ip=address(d.ip)}catch(e){fail(e.message)}
        if(ips.has(d.ip))fail('That management IP is already registered. Use a virtual device for a separate context.')
        ips.add(d.ip)
      }
      names.set(nameKey(d.name),d)
      return d
    })
    entries.forEach((d,i)=>{
      if(!d.parent)return
      const parent=names.get(nameKey(d.parent))
      if(!parent||parent.parent||parent.platform!==d.platform||parent.kind!==d.kind||nameKey(parent.vendor)!==nameKey(d.vendor))
        throw Error('Device '+(i+1)+' · Select a physical parent of the same type and vendor.')
      d.parent=parent.name
      d.vendor=parent.vendor
    })
    return entries
  }
  function binding(id,d){
    return {id,name:d.name,kind:d.kind,platform:d.platform,vendor:d.vendor,parent:d.parent,domain:d.domain}
  }
  function context(registration){
    const {name,platform,domain}=registration
    return {registration,device:name,expected:platform,domain,vdom:platform==='FortiGate'?domain:''}
  }
  // Only operator-provided paths on the existing HTTPS gateway. Device IPs,
  // labels and user form fields never become network destinations.
  function exportPaths(owner){
    const result=new Map()
    try{
      const paths=JSON.parse(process.env.PL_DEVICE_PATHS||'[]')
      if(!Array.isArray(paths)||!paths.length)return result
      const base=new URL(process.env.PL_FIREWALL_URL)
      if(base.protocol!=='https:'||base.username||base.password)return result
      for(const entry of paths){
        if(!entry||entry.owner!==owner)continue
        const {id,name,path}=entry
        if(!Number.isSafeInteger(id)||typeof name!=='string'||!name||typeof path!=='string'||
          !/^\/(?!\/)[a-z0-9_./-]+$/i.test(path)||path.split('/').some(x=>x==='.'||x==='..')||result.has(id))return new Map()
        const target=new URL(path,base)
        if(target.origin!==base.origin)return new Map()
        result.set(id,{name,url:target.href})
      }
    }catch{return new Map()}
    return result
  }
  function exportURL(owner,registered){
    const entry=exportPaths(owner).get(registered.id)
    if(entry?.name!==registered.name)return
    return entry?.url
  }
  return {platforms,columns,validate,binding,context,exportPaths,exportURL}
})()
if(typeof module!=='undefined'&&module.exports)module.exports=fleet
