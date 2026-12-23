'use strict'
// Parse a single VDOM export. Keep only modeled data and line references.
const evidenceFields=['kind','key','reference','value','days','observed_utc']
function readEvidence(text,template){
  const dns=new Map(),usage=new Map(),feed=new Map(),isdb=new Map(),schedule=new Map()
  const context={dns,usage,feed,isdb,schedule}
  if(text==null)return context
  const expected=new Map(template.map(([kind,key,ref])=>[kind+'|'+key,ref]))
  let time
  for(const [i,row] of csvRows(text.replace(/\r\n?/g,'\n').replace(/^\uFEFF/,''),evidenceFields).entries()){
    const {kind,key,reference,value,days,observed_utc}=row
    const where='Evidence row '+(i+2)+' · '
    if(!value&&!days&&!observed_utc)continue
    check(expected.get(kind+'|'+key)===reference,where+'Reference does not match this configuration. Download a new template.')
    const date=Date.parse(observed_utc)
    check(Number.isFinite(date)&&new Date(date).toISOString().replace('.000Z','Z')===observed_utc&&date<=Date.now(),where+'Use a valid past UTC timestamp such as 2026-01-01T12:00:00Z.')
    check(!time||time===observed_utc,where+'Use one observation time per snapshot.')
    time=observed_utc
    const name=key.slice(1)
    if(kind==='schedule'){
      check(!days&&!schedule.has(name)&&['active','inactive'].includes(value),where+'Provide active or inactive once per schedule.')
      schedule.set(name,value)
    }else if(kind==='feed'||kind==='isdb'){
      const [addresses,services,...extra]=value.split('|')
      const map=context[kind]
      check(!days&&!map.has(name)&&!extra.length&&(kind==='isdb'?!!services:services===undefined),where+'Provide one complete snapshot per reference.')
      const ranges=unionRanges(addresses.trim().split(/\s+/).map(item=>{
        check(/^[\d./-]+$/.test(item)&&!(item.includes('-')&&item.includes('/')),where+'Use IPv4 addresses, ranges or CIDRs.')
        try{return network(item)}catch{throw Error(where+'Invalid IPv4 range.')}
      }))
      if(kind==='feed')feed.set(name,ranges)
      else{
        const ports=services.trim().split(/\s+/).map(item=>{
          const m=item.match(/^(tcp|udp|sctp)\/(\d+(?:-\d+)?)$/)
          check(m,where+'Use service entries such as tcp/443 or udp/500-501.')
          return {protocol:m[1],ports:portRanges(m[2])[0]}
        })
        isdb.set(name,{ranges,ports})
      }
    }else if(kind==='dns'){
      const ips=value.split(/\s+/)
      check(!days&&!dns.has(name)&&ips.every(ip=>/^\d+\.\d+\.\d+\.\d+$/.test(ip)),where+'Provide all IPv4 addresses on one row separated by spaces. Leave days empty.')
      dns.set(name,unionRanges(ips.map(ip=>{try{return network(ip)}catch{throw Error(where+'Invalid IPv4 address')}})))
    }else{
      check(!usage.has(name)&&/^\d+$/.test(value)&&Number.isSafeInteger(+value)&&/^\d+$/.test(days)&&+days>0&&+days<=36500,where+'Use one row per policy with nonnegative hits and positive observation days.')
      usage.set(name,{hits:value,days})
    }
  }
  check(time,'No evidence supplied. Fill in the template or remove the evidence file.')
  return {...context,time}
}
function forti(s,add,coverage,evidence){
  const blocks=new Map(['address','addrgrp','service custom','service group','policy'].map(k=>[k,new Map()]))
  const lines=s.split('\n')
  const words=s=>{
    const tokens=s.match(/"[^"]*"|[^\s"]+/g)||[]
    check(tokens.join(' ')===s.trim().replace(/"\s+"/g,'" "'),'Ambiguous or unsupported object syntax')
    return tokens.map(x=>x.replace(/^"|"$/g,''))
  }
  const vips=new Set(),feeds=new Set(),details=new Map()
  let section='',detail
  let inFeed=false
  let block=null,row=null,depth=0,policySections=0,inVip=false
  for(let i=0;i<lines.length;i++){
    const line=lines[i]
    const l=line.trim(),n=i+1
    if(!l||l.startsWith('#'))continue
    check(l!=='config vdom','Provide one VDOM per export.')
    if(l.startsWith('config ')){
      if(!depth){
        section=l.slice(7)
        detail=null
        inFeed=l==='config system external-resource'
        inVip=l==='config firewall vip'||l==='config firewall vipgrp'
        block=blocks.get(l.replace(/^config firewall /,''))
        if(block===blocks.get('policy'))policySections++
      }else if(row)row.invalid=n
      depth++
    }
    if(!block||depth>1){
      if(depth===1&&['firewall vip','firewall vipgrp','firewall schedule onetime','firewall schedule recurring','system external-resource'].includes(section)){
        if(l.startsWith('edit ')){
          detail={section,line:n}
          const name=l.slice(5).replace(/^"|"$/g,'')
          details.set(section+'|'+name,detail)
        }else if(l==='next')detail=null
        else if(detail){
          const field=l.match(/^set (start|end|day|extip|mappedip|extintf|portforward|protocol|extport|mappedport|member|type) (.+)$/)
          if(field)detail[field[1]]=field[2]
        }
      }
      if(depth===1&&inVip&&l.startsWith('edit '))vips.add(l.slice(5).replace(/^"|"$/g,''))
      if(depth===1&&inFeed&&l.startsWith('edit '))feeds.add(l.slice(5).replace(/^"|"$/g,''))
      if(add)coverage.outside.push(n)
      if(l==='end'&&depth)depth--
      continue
    }
    if(l.startsWith('config '))continue
    if(l==='end'){
      check(!row,'Missing next before line '+n)
      depth--;block=null;continue
    }
    if(l.startsWith('edit ')){
      const [name]=words(l.slice(5))
      check(name&&!row&&!block.has(name),'Invalid or duplicate entry at line '+n)
      row={name,line:n,data:Object.create(null)}
      block.set(name,row)
    }else if(row&&l==='next'){row.end=n;row=null}
    else if(row){
      // Quoted comments may span lines. Never interpret their contents as commands.
      if(/^set comments?\s+"/.test(l)){
        let value=l.slice(l.indexOf('"')+1)
        while(!/(?:^|[^\\])(?:\\\\)*"$/.test(value)){
          check(!/(?:^|[^\\])(?:\\\\)*"/.test(value)&&++i<lines.length,'Invalid comment at line '+n)
          value=lines[i].trimEnd()
        }
        continue
      }
      if(block===blocks.get('service custom')&&/^unset icmp(type|code)$/.test(l)){
        delete row.data[l.slice(6)]
        continue
      }
      const m=l.match(/^set (\S+)\s+(.+)$/)
      if(!m||Object.hasOwn(row.data,m[1]))row.invalid=n
      else row.data[m[1]]=m[2]
    }else throw Error('Unrecognized structure at line '+n)
  }
  check(!depth&&!row&&policySections===1,'Expected one complete firewall policy section.')
  const address=blocks.get('address'),groups=blocks.get('addrgrp')
  const service=blocks.get('service custom'),serviceGroups=blocks.get('service group')
  const template=[]
  for(const [name,{data}] of address){
    const host=data.fqdn?.replace(/^"|"$/g,'')
    if(data.type==='fqdn'&&host)template.push(['dns',':'+name,(host.includes('*')?'wildcard cache ':'host ')+host,'','',''])
  }
  const scheduleInfo=name=>details.get('firewall schedule onetime|'+name)||details.get('firewall schedule recurring|'+name)
  const schedules=new Set(),servicesDB=new Set()
  const tokens=value=>{try{return value?words(value):[]}catch{return []}}
  for(const [id,{data}] of blocks.get('policy')){
    for(const name of tokens(data.schedule))if(name!=='always')schedules.add(name)
    for(const name of tokens(data['internet-service-name']))servicesDB.add(name)
    template.push(['usage','#'+id,data.uuid?'uuid '+data.uuid:'name '+(data.name||'(unnamed)'),'','',''])
  }
  for(const name of schedules){
    const info=scheduleInfo(name)
    template.push(['schedule',':'+name,['schedule',name,info?.day,info?.start,info?.end].filter(Boolean).join(' '),'','',''])
  }
  for(const name of servicesDB)template.push(['isdb',':'+name,'service '+name,'','',''])
  for(const name of feeds)if(details.get('system external-resource|'+name)?.type==='address')
    template.push(['feed',':'+name,'address feed '+name,'','',''])
  if(!add)return [evidenceFields,...template]
  const {dns,usage,time,feed,isdb,schedule}=readEvidence(evidence,template)
  if(time)coverage.snapshot={time,dns:dns.size,usage:usage.size,feed:feed.size,isdb:isdb.size,schedule:schedule.size}
  coverage.objects=[]
  for(const [kind,entries] of blocks)if(kind!=='policy')for(const entry of entries.values()){
    let members=[]
    try{
      members=[entry.data.member,entry.data['exclude-member']].filter(Boolean).flatMap(words)
    }catch{members=['[unparsed members]']}
    coverage.objects.push({kind,name:entry.name,line:entry.line,members})
  }
  const metadata='uuid comment comments color visibility tagging allow-routing fabric-object category'
  function validate(obj,allowed){
    check(!obj.invalid,'Unparsed statement at line '+obj.invalid)
    const keys=new Set((metadata+' '+allowed).split(' '))
    const bad=Object.keys(obj.data).find(k=>!keys.has(k))
    check(!bad,'Unsupported option '+bad+' in entry at line '+obj.line)
    return obj.data
  }
  function list(value){
    check(value,'Missing object reference')
    return words(value)
  }
  const full=[[0,4294967295]]
  const predefined={SSH:[['tcp',22]],HTTP:[['tcp',80]],HTTPS:[['tcp',443]],RDP:[['tcp',3389]],TELNET:[['tcp',23]],SMTP:[['tcp',25]],FTP:[['tcp',21]],DNS:[['tcp',53],['udp',53]]}
  coverage.partial=[]
  const requested=new Set(),configured=new Map()
  for(const [id,policy] of blocks.get('policy'))readPolicy(id,policy)
  coverage.pending=template.filter(([kind,key])=>requested.has(kind+'|'+key))
  function inspectSettings(d,id){
    const notes=[],seen=new Set(),needs=[]
    const need=(kind,name)=>{
      requested.add(kind+'|:'+name)
      needs.push(kind+' '+name)
    }
    if(d.status==='disable')notes.push('Disabled')
    if(d.logtraffic==='disable')notes.push('Logging disabled')
    if(!d.logtraffic)notes.push('Logging unspecified')
    if(d['service-negate']!=='enable'&&tokens(d.service).includes('ALL'))notes.push('ALL service configured')
    for(const key of ['srcaddr','dstaddr'])if(d[key+'-negate']!=='enable'&&tokens(d[key]).includes('all'))
      notes.push(key==='srcaddr'?'Source includes all':'Destination includes all')
    // Compare explicit configuration only. Do not infer forwarding or rule shadowing.
    if(d.status!=='disable'){
      const key=JSON.stringify(Object.keys(d).sort().filter(k=>!['uuid','name','comments','comment','action','status','logtraffic'].includes(k)).map(k=>[k,d[k]]))
      const earlier=configured.get(key)
      if(earlier)notes.push('Same configured conditions as policy '+earlier.id+' ('+(earlier.action===(d.action||'deny')?'same':'different')+' action)')
      else configured.set(key,{id,action:d.action||'deny'})
    }
    if(usage.has(id)){
      const u=usage.get(id)
      notes.push(u.hits+' hits over '+u.days+' days')
    }
    for(const name of tokens(d.schedule))if(name!=='always'){
      const info=scheduleInfo(name)
      if(!schedule.has(name))need('schedule',name)
      notes.push([name,info?.day,info?.start,info?.end,schedule.get(name)].filter(Boolean).join(' '))
    }
    for(const name of tokens(d['internet-service-name']))if(!isdb.has(name))need('isdb',name)
    const queue=[...tokens(d.srcaddr),...tokens(d.dstaddr)]
    while(queue.length){
      const name=queue.pop()
      if(seen.has(name))continue
      seen.add(name)
      const group=groups.get(name)?.data
      const vipGroup=details.get('firewall vipgrp|'+name)
      for(const member of [group?.member,group?.exclude==='enable'?group['exclude-member']:null,vipGroup?.member])
        for(const child of tokens(member))queue.push(child)
      const vip=details.get('firewall vip|'+name)
      if(vip)notes.push('VIP '+name+' '+(vip.extip||'?')+' → '+(vip.mappedip||'?')+
        (vip.portforward==='enable'?' '+(vip.protocol||'tcp')+' '+(vip.extport||'?')+' → '+(vip.mappedport||'?'):''))
      if(feeds.has(name)&&!feed.has(name))need('feed',name)
      const obj=address.get(name)?.data
      if(obj?.fqdn&&!dns.has(name))need('dns',name)
    }
    if(!notes.length)notes.push('No additional settings flagged')
    return {notes,needs}
  }
  function readPolicy(id,policy){
    const skipped=coverage.skipped.length
    add(id,()=>modelPolicy(id,policy),'Policy '+id+' · Lines '+policy.line+'–'+policy.end)
    if(coverage.skipped.length===skipped)return
    const d=policy.data
    coverage.partial.push({id,line:policy.line,...inspectSettings(d,id),name:d.name?.replace(/^"|"$/g,''),
      status:d.status||'enable',action:d.action||'deny',source:d.srcaddr,destination:d.dstaddr,
      service:d.service||d['internet-service-name'],schedule:d.schedule,logging:d.logtraffic})
  }
  function modelPolicy(id,policy){
    const refs=new Set(),dnsObjects=new Set()
    let visits=0
    function resolve(name,isService,stack=[]){
      check(++visits<5000&&stack.length<64,'Object expansion limit at line '+policy.line)
      check(!stack.includes(name),'Recursive group at policy line '+policy.line)
      const obj=(isService?service:address).get(name),group=(isService?serviceGroups:groups).get(name)
      check(!(obj&&group),'Ambiguous object reference')
      if(obj||group)refs.add((obj||group).line)
      if(group){
        const d=validate(group,isService?'member':'member exclude exclude-member')
        const children=v=>list(v).flatMap(x=>resolve(x,isService,[...stack,name]))
        const values=children(d.member)
        if(isService)return values
        check(!d.exclude||['enable','disable'].includes(d.exclude),'Invalid exclusion option')
        return d.exclude==='enable'?excludeRanges(unionRanges(values),unionRanges(children(d['exclude-member']))):values
      }
      if(!isService){
        if(!obj&&name==='all')return full
        check(!vips.has(name),'VIP requires destination NAT context')
        if(!obj&&feed.has(name))return feed.get(name)
        check(obj||!feeds.has(name),'External address feed requires a snapshot')
        check(obj,'Unresolved address object')
        if(dns.has(name)){
          const d=validate(obj,'type fqdn associated-interface')
          check(!d['associated-interface']||d['associated-interface'].replaceAll('"','')==='any','Interface-constrained address')
          dnsObjects.add(name)
          return dns.get(name)
        }
        check(!obj.data.fqdn&&!obj.data['wildcard-fqdn'],'FQDN needs a DNS snapshot at line '+obj.line)
        const d=validate(obj,'type subnet start-ip end-ip associated-interface')
        check(!d['associated-interface']||d['associated-interface'].replaceAll('"','')==='any','Interface-constrained address')
        if(d.type==='iprange')return [network(d['start-ip']+'-'+d['end-ip'])]
        check(!d.type||d.type==='ipmask','Unsupported address type')
        if(name==='all'&&!d.subnet)return full
        check(d.subnet,'Missing subnet')
        const pair=list(d.subnet)
        check(pair.length===2&&pair.every(x=>/^[\d.]+$/.test(x)),'Invalid subnet')
        return [network(subnet(...pair))]
      }
      if(!obj){
        if(name==='ALL')return [{protocol:'any',ports:[1,65535]}]
        check(Object.hasOwn(predefined,name),'Unknown service')
        return predefined[name].map(([protocol,port])=>({protocol,ports:[port,port]}))
      }
      if(obj.data.protocol==='IP'&&name==='ALL'){
        const d=validate(obj,'protocol protocol-number')
        check(!d['protocol-number']||d['protocol-number']==='0','Specific IP protocol requires separate modeling')
        return [{protocol:'any',ports:[1,65535]}]
      }
      if(obj.data.protocol==='ICMP'){
        const d=validate(obj,'protocol icmptype icmpcode')
        check(!d.icmpcode,'ICMP code requires separate modeling')
        check(!d.icmptype||(/^\d+$/.test(d.icmptype)&&+d.icmptype<=255),'Invalid ICMP type')
        return [{protocol:'icmp',ports:[1,65535],type:d.icmptype?+d.icmptype:undefined}]
      }
      const d=validate(obj,'protocol tcp-portrange udp-portrange sctp-portrange')
      check(!d.protocol||d.protocol==='TCP/UDP/SCTP','Unsupported custom service protocol')
      const result=[]
      for(const protocol of ['tcp','udp','sctp']){
        const raw=d[protocol+'-portrange']
        if(raw)for(const ports of portRanges(list(raw).join(',')))result.push({protocol,ports})
      }
      check(result.length,'Service lacks supported ports')
      return result
    }
    // These settings affect processing after the ordered IPv4 policy match.
    const processing='ippool poolname port-preserve fixedport auto-asic-offload anti-replay traffic-shaper traffic-shaper-reverse tcp-mss-sender tcp-mss-receiver'
    const internet=policy.data['internet-service']==='enable'
    const d=validate(policy,'name srcintf dstintf srcaddr dstaddr srcaddr-negate dstaddr-negate action schedule service logtraffic logtraffic-start status nat utm-status ssl-ssh-profile av-profile webfilter-profile ips-sensor application-list inspection-mode '+processing+(internet?' internet-service internet-service-name':''))
    const one=k=>{const x=list(d[k]);check(x.length===1,'Expected one '+k);return x[0]}
    const calendar=one('schedule')
    if(calendar!=='always'){
      check(schedule.has(calendar),'Schedule requires a snapshot')
      check(schedule.get(calendar)==='active','Schedule inactive at snapshot')
    }
    check(!d.status||['enable','disable'].includes(d.status),'Invalid policy status')
    check(!d.action||['accept','deny'].includes(d.action),'Unsupported action')
    const addresses=k=>{
      const neg=d[k+'-negate']
      check(!neg||['enable','disable'].includes(neg),'Unknown negation')
      const ranges=unionRanges(list(d[k]).flatMap(x=>resolve(x,false)))
      return neg==='enable'?excludeRanges(full,ranges):ranges
    }
    const sources=addresses('srcaddr')
    let destinations,raw
    if(internet){
      check(!d.dstaddr&&!d.service&&!d['dstaddr-negate'],'Mixed internet service conditions')
      const entries=list(d['internet-service-name']).map(name=>isdb.get(name))
      check(entries.length&&entries.every(Boolean),'Internet service requires FortiGuard definitions')
      raw=entries[0].ports
      check(entries.every(entry=>JSON.stringify(entry.ports)===JSON.stringify(raw)),'Different service definitions require paired address and port modeling')
      destinations=unionRanges(entries.flatMap(entry=>entry.ranges))
    }else{
      destinations=addresses('dstaddr')
      raw=list(d.service).flatMap(x=>resolve(x,true))
    }
    const serviceSet=raw.some(x=>x.protocol==='any')?[{protocol:'any',ports:[1,65535]}]:
      ['tcp','udp','sctp'].flatMap(protocol=>unionRanges(raw.filter(x=>x.protocol===protocol).map(x=>x.ports)).map(ports=>({protocol,ports})))
    if(serviceSet[0]?.protocol!=='any'){
      const types=new Set(raw.filter(x=>x.protocol==='icmp').map(x=>x.type))
      for(const type of types.has(undefined)?[undefined]:[...types].sort((a,b)=>a-b))
        serviceSet.push({protocol:'icmp',ports:[1,65535],type})
    }
    check(sources.length&&destinations.length&&serviceSet.length,'Empty resolved match')
    check(sources.length*destinations.length*serviceSet.length<=500000,'Policy exceeds the normalized region storage limit')
    const first=serviceSet[0]
    return {id,...usage.get(id),dnsObjects:[...dnsObjects],name:d.name?.replace(/^"|"$/g,''),from:one('srcintf'),to:one('dstintf'),
      sources,destinations,serviceSet,source:addressesText(sources),destination:addressesText(destinations),
      action:d.action||'deny',protocol:first.protocol,port:['any','icmp'].includes(first.protocol)?'any':rangeText(first.ports),
      serviceLabel:serviceText({serviceSet}),enabled:d.status==='disable'?'no':'yes',
      logging:d.logtraffic==='disable'?'no':d.logtraffic==='all'?'yes':'unknown',
      location:'Lines '+policy.line+'–'+policy.end,objectLines:[...refs],nat:d.nat||'unspecified'}
  }
}
