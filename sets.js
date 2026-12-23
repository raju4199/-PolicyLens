'use strict'
// Canonical closed intervals. Keep service protocol paired with its port range.
function unionRanges(input){
  const out=[]
  for(const [lo,hi] of [...input].sort((a,b)=>a[0]-b[0])){
    const last=out.at(-1)
    if(last&&lo<=last[1]+1)last[1]=Math.max(last[1],hi)
    else out.push([lo,hi])
  }
  return out
}
function excludeRanges(base,removed){
  // Both inputs are canonical. A removal may span a gap between base ranges.
  if(!removed.length)return base
  const remaining=[]
  let next=0
  for(const [start,end] of base){
    let cursor=start
    while(next<removed.length&&removed[next][1]<start)next++
    while(next<removed.length&&removed[next][0]<=end){
      const [lo,hi]=removed[next]
      if(cursor<lo)remaining.push([cursor,lo-1])
      cursor=hi+1
      if(hi>=end)break
      next++
    }
    if(cursor<=end)remaining.push([cursor,end])
  }
  return remaining
}
function ipText(n){return [24,16,8,0].map(b=>(n>>>b)&255).join('.')}
function rangeText([a,b],fmt=String){return a===b?fmt(a):fmt(a)+'-'+fmt(b)}
function addressesText(ranges){
  return ranges.map(x=>x[1]-x[0]===4294967295?'any':rangeText(x,ipText)).join(', ')
}
function serviceParts(r){return r.serviceSet||[{protocol:r.protocol,ports:r.ports}]}
function serviceText(r){
  return serviceParts(r).map(s=>s.protocol==='icmp'&&s.type!=null?'ICMP type '+s.type+(s.code!=null?' code '+s.code:''):s.protocol.toUpperCase()+(s.protocol==='any'||s.protocol==='icmp'?'':' / '+(s.ports[0]===1&&s.ports[1]===65535?'any':rangeText(s.ports))+(s.sourcePorts?' from '+rangeText(s.sourcePorts):''))).join(', ')
}
function fullAddress(sets){return sets.length===1&&sets[0][0]===0&&sets[0][1]===4294967295}
function ruleParts(r){
  return {sources:r.sources||[r.src],destinations:r.destinations||[r.dst],services:serviceParts(r)}
}
function interfacesOf(r,key){return r[key+'List']||[r[key]]}
function containsPacket(r,packet){
  if(r.policy!==packet.policy||!['from','to'].every(k=>r[k]==='any'||interfacesOf(r,k).includes(packet[k])))return false
  const {sources,destinations,services}=ruleParts(r)
  return sources.some(p=>overlapRange(p,packet.src))&&destinations.some(p=>overlapRange(p,packet.dst))&&
    services.some(s=>(s.protocol==='any'||s.protocol===packet.protocol)&&(s.type==null||s.type===packet.icmpType)&&
      (s.code==null||s.code===packet.icmpCode)&&(!s.sourcePorts||packet.sourcePort>=s.sourcePorts[0]&&packet.sourcePort<=s.sourcePorts[1])&&overlapRange(s.ports,packet.ports))
}
// Subtract a box by peeling off disjoint slabs around its intersection.
function subtractBox(box,cut,out){
  let covered=true
  for(let i=0;i<box.length;i++){
    if(!overlapRange(box[i],cut[i])){out.push(box);return false}
    if(box[i][0]<cut[i][0]||box[i][1]>cut[i][1])covered=false
  }
  if(covered)return true
  const center=box.slice()
  for(let i=0;i<center.length;i++){
    const [a,b]=center[i],lo=Math.max(a,cut[i][0]),hi=Math.min(b,cut[i][1])
    if(a<lo){const left=center.slice();left[i]=[a,lo-1];out.push(left)}
    if(b>hi){const right=center.slice();right[i]=[hi+1,b];out.push(right)}
    center[i]=[lo,hi]
  }
  return true
}
// Index bounding boxes, then sort candidates back into the original evaluation order.
// The index only discards provably disjoint rules. Subtraction still decides coverage.
function spatialIndex(entries,incremental=false){
  const bounds=Array.from({length:entries[0].bounds.length},()=>[Infinity,-Infinity])
  for(const e of entries)for(let i=0;i<bounds.length;i++){
    const a=e.bounds[i],b=bounds[i]
    if(a[0]<b[0])b[0]=a[0]
    if(a[1]>b[1])b[1]=a[1]
  }
  function leaf(){
    if(!incremental)return {bounds,entries}
    // Only reachable earlier rules join their leaf. Identical bounds can
    // otherwise turn a large set of duplicate rules into a quadratic scan.
    const active=[]
    for(const entry of entries)entry.bucket=active
    return {bounds,entries:active}
  }
  if(entries.length<=16)return leaf()
  let axis=0,best=0
  for(let i=0;i<bounds.length;i++){
    const span=bounds[i][1]-bounds[i][0]
    if(!span)continue
    let lo=Infinity,hi=-Infinity
    for(const e of entries){
      const a=e.bounds[i],mid=a[0]+a[1]
      if(mid<lo)lo=mid
      if(mid>hi)hi=mid
    }
    const score=(hi-lo)/span
    if(score>best){best=score;axis=i}
  }
  if(!best)return leaf()
  entries.sort((a,b)=>a.bounds[axis][0]+a.bounds[axis][1]-b.bounds[axis][0]-b.bounds[axis][1])
  const mid=entries.length>>1
  return {bounds,left:spatialIndex(entries.slice(0,mid),incremental),right:spatialIndex(entries.slice(mid),incremental)}
}
function nearby(node,target,out){
  for(let k=0;k<target.length;k++)if(!overlapRange(node.bounds[k],target[k]))return
  if(node.entries){
    for(const e of node.entries)if(e.bounds.every((x,k)=>overlapRange(x,target[k])))out.push(e)
  }else{
    nearby(node.left,target,out)
    nearby(node.right,target,out)
  }
}
function volume(box,clip=box){
  let n=1n
  for(let i=0;i<box.length;i++){
    const size=Math.min(box[i][1],clip[i][1])-Math.max(box[i][0],clip[i][0])+1
    if(size<=0)return 0n
    n*=BigInt(size)
  }
  return n
}
function firstMatchModel(rules,matrix=[]){
  const zones=new Map()
  // Zero represents every zone not explicitly named in the snapshot.
  for(const r of rules)for(const key of ['from','to'])for(const z of interfacesOf(r,key))if(z!=='any'&&!zones.has(z))zones.set(z,zones.size+1)
  for(const edge of matrix)for(const z of [edge.from,edge.to])if(!zones.has(z))zones.set(z,zones.size+1)
  const zoneRanges=Array.from({length:zones.size+1},(_,i)=>i?[i,i]:[0,zones.size])
  const zone=z=>zoneRanges[z==='any'?0:zones.get(z)]
  // Reserve one coordinate per ICMP type and one for other IP protocols.
  const proto={tcp:[1,1],udp:[2,2],sctp:[3,3],icmp:[4,65539],any:[1,65540]}
  const protocolRange=s=>s.protocol==='icmp'&&s.type!=null?[4+s.type*256+(s.code??0),4+s.type*256+(s.code??255)]:proto[s.protocol]
  const anySourcePort=[1,65535]
  const sourceRange=s=>s.sourcePorts||anySourcePort
  const envelope=xs=>xs.reduce(([a,b],[c,d])=>[Math.min(a,c),Math.max(b,d)])
  const history=new Map()
  const entries=new Map()
  let stored=0
  for(const r of rules){
    if(r.enabled!=='yes')continue
    const {sources,destinations,services}=ruleParts(r)
    const from=interfacesOf(r,'from'),to=interfacesOf(r,'to')
    const size=sources.length*destinations.length*services.length*from.length*to.length
    check(size<=500000,'Rule exceeds the normalized region storage limit')
    const entry={rule:r,bounds:null,from:null,to:null,bucket:null,boxes:null}
    if(size===1){
      const s=services[0]
      entry.bounds=[sources[0],destinations[0],s.ports,protocolRange(s),zone(from[0]),zone(to[0]),sourceRange(s)]
    }else{
      entry.from=from.map(zone)
      entry.to=to.map(zone)
      entry.bounds=[envelope(sources),envelope(destinations),envelope(services.map(s=>s.ports)),envelope(services.map(protocolRange)),envelope(entry.from),envelope(entry.to),envelope(services.map(sourceRange))]
    }
    entries.set(r,entry)
    if(!history.has(r.policy))history.set(r.policy,{list:[],disjoint:true})
    history.get(r.policy).list.push(entry)
  }
  for(const group of history.values()){
    const pending=group.list
    group.list=[]
    if(pending.length>64)group.tree=spatialIndex(pending,true)
    else for(const entry of pending)entry.bucket=group.list
  }
  return r=>{
    const entry=entries.get(r),group=history.get(r.policy)
    const boxes=[]
    if(!entry.from)boxes.push(entry.bounds)
    else{
      const {sources,destinations,services}=ruleParts(r)
      for(const a of sources)for(const b of destinations)for(const s of services)
        for(const from of entry.from)for(const to of entry.to)boxes.push([a,b,s.ports,protocolRange(s),from,to,sourceRange(s)])
    }
    const blockers=[],earlier=group.tree?[]:group.list
    if(group.tree){
      nearby(group.tree,entry.bounds,earlier)
      if(earlier.length>1)earlier.sort((a,b)=>a.rule.index-b.rule.index)
    }
    let remaining=boxes,scratch=[],duplicate=false,generalized=false
    // A broad fallback over disjoint regions needs no fragmented residual
    // when the zone evaluator will not consume it.
    const countOnly=group.disjoint&&earlier.length>128&&boxes.length===1&&(!matrix.length||r.action==='Deny')
    let uncovered=countOnly?volume(boxes[0]):0n
    for(const prior of earlier){
      let contributed=false
      if(!countOnly&&prior.boxes.length>16){
        // Query each residual against only the intersecting pieces of a large group.
        prior.tree??=spatialIndex(prior.boxes.map(bounds=>({bounds})))
        scratch.length=0
        const cuts=[]
        for(const box of remaining){
          cuts.length=0
          nearby(prior.tree,box,cuts)
          if(!cuts.length){scratch.push(box);continue}
          contributed=true
          let pieces=[box]
          for(const cut of cuts){
            const next=[]
            for(const piece of pieces)subtractBox(piece,cut.bounds,next)
            pieces=next
            if(!pieces.length)break
          }
          for(const piece of pieces)scratch.push(piece)
        }
        const previous=remaining
        remaining=scratch
        scratch=previous===boxes?[]:previous
      }else for(const cut of prior.boxes){
        if(countOnly){
          const size=volume(boxes[0],cut)
          if(size){uncovered-=size;contributed=true}
          if(!uncovered){remaining=[];break}
          continue
        }
        // Reuse the two residual buffers. Keep the original boxes intact for later rules.
        scratch.length=0
        for(const box of remaining)if(subtractBox(box,cut,scratch))contributed=true
        const previous=remaining
        remaining=scratch
        scratch=previous===boxes?[]:previous
        if(!remaining.length)break
      }
      if(contributed){
        const p=prior.rule
        const differences=['translation','inspection','application','logMode','logging','schedule','qualifiers','nat'].filter(k=>p[k]!==r[k])
        blockers.push({index:p.index,id:p.id,action:p.action,location:p.location,...differences.length?{differences}:{}})
        if(blockers.length===1&&!remaining.length)duplicate=prior.boxes.length===boxes.length&&
          boxes.every((box,i)=>box.every(([lo,hi],k)=>lo===prior.boxes[i][k][0]&&hi===prior.boxes[i][k][1]))
        if(p.action!==r.action&&boxes.length===1&&prior.boxes.every(box=>box.every(([a,b],i)=>boxes[0][i][0]<=a&&boxes[0][i][1]>=b)))generalized=true
      }
      if(!remaining.length)break
    }
    const full=!remaining.length
    if(!full){
      stored+=boxes.length
      check(stored<=500000,'Too many normalized regions. Export a smaller complete policy.')
      if(blockers.length)group.disjoint=false
      entry.boxes=boxes
      entry.bucket.push(entry)
    }
    const opposite=blockers.some(p=>p.action!==r.action)
    const mixed=opposite&&blockers.some(p=>p.action===r.action)
    const relation=full?(mixed?'Mixed-action coverage':opposite?'Shadowed':duplicate?'Duplicate':'Redundant'):
      opposite?(generalized?'Generalized':'Correlated'):blockers.length?'Partial same-action coverage':'No overlap'
    return {full,opposite,mixed,duplicate,relation,blockers,remaining,zones}
  }
}
