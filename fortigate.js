'use strict'
// Parse a single VDOM export. Keep only modeled data and line references.
function forti(s,add,coverage){
  const blocks=new Map(['address','addrgrp','service custom','service group','policy'].map(k=>[k,new Map()]))
  const lines=s.split('\n')
  const words=s=>{
    const tokens=s.match(/"[^"]*"|[^\s"]+/g)||[]
    check(tokens.join(' ')===s.trim().replace(/"\s+"/g,'" "'),'Ambiguous or unsupported object syntax')
    return tokens.map(x=>x.replace(/^"|"$/g,''))
  }
  let block=null,row=null,depth=0,policySections=0
  for(const [i,line] of lines.entries()){
    const l=line.trim(),n=i+1
    if(!l||l.startsWith('#'))continue
    check(l!=='config vdom','Provide one VDOM per export.')
    if(l.startsWith('config ')){
      if(!depth){
        block=blocks.get(l.replace(/^config firewall /,''))
        if(block===blocks.get('policy'))policySections++
      }else if(row)row.invalid=n
      depth++
    }
    if(!block||depth>1){
      coverage.outside.push(n)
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
      const m=l.match(/^set (\S+)\s+(.+)$/)
      if(!m||Object.hasOwn(row.data,m[1]))row.invalid=n
      else row.data[m[1]]=m[2]
    }else throw Error('Unrecognized structure at line '+n)
  }
  check(!depth&&!row&&policySections===1,'Expected one complete firewall policy section.')
  const address=blocks.get('address'),groups=blocks.get('addrgrp')
  const service=blocks.get('service custom'),serviceGroups=blocks.get('service group')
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
  for(const [id,policy] of blocks.get('policy'))add(id,()=>{
    const refs=new Set()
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
        check(obj,'Unresolved address object')
        const d=validate(obj,'type subnet start-ip end-ip associated-interface')
        check(!d['associated-interface']||d['associated-interface'].replaceAll('"','')==='any','Interface-constrained address')
        if(d.type==='iprange')return [network(d['start-ip']+'-'+d['end-ip'])]
        check(!d.type||d.type==='ipmask','Unsupported address type')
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
      const d=validate(obj,'protocol tcp-portrange udp-portrange')
      check(!d.protocol||d.protocol==='TCP/UDP/SCTP','Unsupported custom service protocol')
      const result=[]
      for(const protocol of ['tcp','udp']){
        const raw=d[protocol+'-portrange']
        if(raw)for(const ports of portRanges(list(raw).join(',')))result.push({protocol,ports})
      }
      check(result.length,'Service lacks supported ports')
      return result
    }
    const d=validate(policy,'name srcintf dstintf srcaddr dstaddr srcaddr-negate dstaddr-negate action schedule service logtraffic logtraffic-start status nat utm-status ssl-ssh-profile av-profile webfilter-profile ips-sensor application-list inspection-mode')
    const one=k=>{const x=list(d[k]);check(x.length===1,'Expected one '+k);return x[0]}
    check(one('schedule')==='always','Schedule requires external context')
    check(!d.status||['enable','disable'].includes(d.status),'Invalid policy status')
    check(!d.action||['accept','deny'].includes(d.action),'Unsupported action')
    const addresses=k=>{
      const neg=d[k+'-negate']
      check(!neg||['enable','disable'].includes(neg),'Unknown negation')
      const ranges=unionRanges(list(d[k]).flatMap(x=>resolve(x,false)))
      return neg==='enable'?excludeRanges(full,ranges):ranges
    }
    const sources=addresses('srcaddr'),destinations=addresses('dstaddr')
    const raw=list(d.service).flatMap(x=>resolve(x,true))
    const serviceSet=raw.some(x=>x.protocol==='any')?[{protocol:'any',ports:[1,65535]}]:
      ['tcp','udp'].flatMap(protocol=>unionRanges(raw.filter(x=>x.protocol===protocol).map(x=>x.ports)).map(ports=>({protocol,ports})))
    check(sources.length&&destinations.length&&serviceSet.length,'Empty resolved match')
    check(sources.length*destinations.length*serviceSet.length<=4096,'Policy expansion exceeds 4096 regions')
    const first=serviceSet[0]
    return {id,name:d.name?.replace(/^"|"$/g,''),from:one('srcintf'),to:one('dstintf'),
      sources,destinations,serviceSet,source:addressesText(sources),destination:addressesText(destinations),
      action:d.action||'deny',protocol:first.protocol,port:first.protocol==='any'?'any':rangeText(first.ports),
      serviceLabel:serviceText({serviceSet}),enabled:d.status==='disable'?'no':'yes',
      logging:d.logtraffic==='disable'?'no':d.logtraffic==='all'?'yes':'unknown',
      location:'Lines '+policy.line+'–'+policy.end,objectLines:[...refs],nat:d.nat||'unspecified'}
  },'Lines '+policy.line+'–'+policy.end)
}
