'use strict'
function timeline(box,saved,getAudit,run){
  box.querySelector('.timeline')?.remove()
  const region=document.createElement('div')
  region.className='timeline'
  box.append(region)
  region.innerHTML='<h2>Device history</h2><p>Up to 12 recent snapshots, ordered by save time. Compare like profiles and coverage. Timestamps of actual changes require device evidence. IDs can be reused.</p><form><label>Rule ID or UUID (optional)<input name="rule"></label><button class="primary">Load history</button></form><div class="timelineResults"></div>'
  const form=region.querySelector('form'),out=region.querySelector('.timelineResults')
  form.onsubmit=run(async()=>{
    const key=form.elements.rule.value.trim()
    const series=[],rules=[]
    form.querySelector('button').disabled=true
    try{
      const list=[...saved].sort((a,b)=>b.id-a.id).slice(0,12).reverse()
      for(const [i,item] of list.entries()){
        out.textContent='Reading snapshot '+(i+1)+' of '+list.length
        const data=await getAudit(item.id)
        if(!region.isConnected)return
        const scores=eligibleScores(data)
        const rate=x=>x.base?Math.round(100*x.n/x.base):null
        const overlaps=data.rules.filter(r=>r.blockers?.length).length
        series.push([item.id,item.saved,data.profile?.name,data.revision,data.total,data.rules.length,item.high,overlaps,rate(scores[1]),rate(scores[2])])
        if(key){
          const matches=policyInventory(data).filter(x=>x.r.uuid===key||x.r.id===key)
          if(!matches.length)rules.push([item.id,item.saved,'No matching record'])
          for(const {r,modeled,reason} of matches)rules.push([item.id,item.saved,r.name,r.uuid,r.policy,r.index,r.action,r.enabled,r.source,r.destination,
            modeled?serviceText(r):r.service,r.inspection,r.translation,r.logging,r.hits,r.days,r.firsthit,r.lasthit,r.modified,r.changedby,r.relation||reason])
        }
      }
      const graph=(name,k)=>{
        const max=Math.max(1,...series.map(row=>row[k]||0))
        return '<section><h2>'+name+'</h2><div class="rankBars">'+series.map((s,i)=>'<button data-history="'+i+'"><span>#'+s[0]+' · '+esc(s[1].slice(0,10))+'</span><progress value="'+(s[k]||0)+'" max="'+max+'"></progress><b>'+(s[k]??'N/A')+'</b></button>').join('')+'</div></section>'
      }
      out.innerHTML='<div class="streamSplit">'+graph('Configured rules',4)+graph('Mapped checks passed (%)',9)+graph('Overlap review',7)+'</div><p class="timelineNote"></p><div class="trend"></div><div class="recordTrail"></div>'
      for(const b of region.querySelectorAll('[data-history]'))b.onclick=()=>{
        const [id,saved,profile,revision,total,modeled,high]=series[+b.dataset.history]
        region.querySelector('.timelineNote').textContent='#'+id+' · '+saved+' · '+profile+' revision '+revision+' · '+modeled+' of '+total+' modeled · '+high+' high or critical'
      }
      reviewGrid(out.querySelector('.trend'),['Audit','Saved UTC','Profile','Revision','Configured','Modeled','High + critical','Overlap','Baseline pass %','Mapped pass %'],series,'snapshot-trend')
      if(key)reviewGrid(out.querySelector('.recordTrail'),['Audit','Saved UTC','Rule','UUID','Policy','Position','Action','Status','Source','Destination','Service','Inspection','Translation','Logging','Hits','Days','First hit','Last hit','Modified','Changed by','Relationship'],rules,'rule-history')
    }finally{form.querySelector('button').disabled=false}
  })
  region.scrollIntoView({block:'nearest'})
}
// A small OOXML package. Inline text cells cannot become worksheet formulas.
function xlsxReport(sheets){
  const encoder=new TextEncoder(),archive=[],directory=[]
  const crcTable=Array.from({length:256},(_,c)=>{
    for(let i=0;i<8;i++)c=(c>>>1)^((c&1)?0xedb88320:0)
    return c
  })
  let offset=0,entries=0
  function add(name,pieces){
    const key=encoder.encode(name),bytes=[]
    let crc=-1,size=0
    for(const part of pieces){
      const chunk=encoder.encode(part)
      for(let i=0;i<chunk.length;i++)crc=(crc>>>8)^crcTable[(crc^chunk[i])&255]
      bytes.push(chunk);size+=chunk.length
    }
    if(size+offset>0xffffff00)throw Error('Workbook too large. Export a filtered review.')
    const head=new Uint8Array(30),h=new DataView(head.buffer)
    h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(12,33,true)
    h.setUint32(14,~crc,true);h.setUint32(18,size,true);h.setUint32(22,size,true);h.setUint16(26,key.length,true)
    const item=new Uint8Array(46),v=new DataView(item.buffer)
    v.setUint32(0,0x02014b50,true);v.setUint16(4,20,true);item.set(head.subarray(4),6);v.setUint32(42,offset,true)
    archive.push(head,key,...bytes);directory.push(item,key);entries++
    offset+=head.length+key.length+size
  }
  const sheetNS='http://schemas.openxmlformats.org/spreadsheetml/2006/main'
  const relNS='http://schemas.openxmlformats.org/officeDocument/2006/relationships'
  const rels=body=>'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'+body+'</Relationships>'
  const content='application/vnd.openxmlformats-officedocument.spreadsheetml.'
  const each=fn=>sheets.map(([name],i)=>fn(i+1,name)).join('')
  add('[Content_Types].xml',['<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="'+content+'sheet.main+xml"/>'+each(i=>'<Override PartName="/xl/worksheets/sheet'+i+'.xml" ContentType="'+content+'worksheet+xml"/>')+'</Types>'])
  add('_rels/.rels',[rels('<Relationship Id="rId1" Type="'+relNS+'/officeDocument" Target="xl/workbook.xml"/>')])
  add('xl/workbook.xml',['<workbook xmlns="'+sheetNS+'" xmlns:r="'+relNS+'"><sheets>'+each((i,name)=>'<sheet name="'+esc(name).replaceAll('"','&quot;')+'" sheetId="'+i+'" r:id="rId'+i+'"/>')+'</sheets></workbook>'])
  add('xl/_rels/workbook.xml.rels',[rels(each(i=>'<Relationship Id="rId'+i+'" Type="'+relNS+'/worksheet" Target="worksheets/sheet'+i+'.xml"/>'))])
  function* worksheet(rows){
    if(rows.length>1048576)throw Error('Too many worksheet rows. Export a smaller review.')
    yield '<worksheet xmlns="'+sheetNS+'"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols><col min="1" max="'+rows[0].length+'" width="22" customWidth="1"/></cols><sheetData>'
    let block=''
    for(const row of rows){
      block+='<row>'+row.map(v=>typeof v==='number'&&Number.isFinite(v)?'<c><v>'+v+'</v></c>':
        '<c t="inlineStr"><is><t xml:space="preserve">'+esc(String(v??'').slice(0,32767).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/g,''))+'</t></is></c>').join('')+'</row>'
      if(block.length>128000){yield block;block=''}
    }
    yield block+'</sheetData></worksheet>'
  }
  sheets.forEach(([,rows],i)=>add('xl/worksheets/sheet'+(i+1)+'.xml',worksheet(rows)))
  const tail=new Uint8Array(22),end=new DataView(tail.buffer)
  end.setUint32(0,0x06054b50,true);end.setUint16(8,entries,true);end.setUint16(10,entries,true)
  end.setUint32(12,directory.reduce((n,b)=>n+b.length,0),true);end.setUint32(16,offset,true)
  return new Blob([...archive,...directory,tail],{type:content+'sheet'})
}
function inspectionReview(data,rows){
  const names=new Map((data.coverage?.infrastructure||[]).map(x=>[x.kind+'|'+x.name,x]))
  const keys=[['ips-sensor','ips sensor'],['av-profile','antivirus profile'],['application-list','application list'],['webfilter-profile','webfilter profile'],['ssl-ssh-profile','firewall ssl-ssh-profile']]
  return rows.filter(x=>x.r.enabled==='yes'&&x.r.action==='Allow').map(({r,modeled})=>{
    const f=r.inspectionFields||{},group=f['profile-group'],utm=f['utm-status']
    const effective=group?names.get('firewall profile-group|'+group)?.fields:f
    let unresolved=0,missing=0
    const columns=keys.map(([key,kind])=>{
      if(!effective){unresolved++;return 'Unresolved group'}
      const name=effective[key]
      if(!name){missing++;return 'No explicit reference'}
      const profile=names.get(kind+'|'+name)
      if(!profile){unresolved++;return name+' · definition unavailable'}
      return name+' · line '+profile.line
    })
    return [utm==='disable'?'Inspection disabled':utm!=='enable'?'Activation unknown':unresolved?'Definition missing':missing?'Partial references':'All five referenced',
      r.index,r.id,r.name,group,...columns,modeled?'Modeled':'Settings only']
  })
}
function snatReview(infra,rows){
  const pools=new Map()
  let central='Unspecified'
  for(const item of infra){
    if(item.kind==='firewall ippool')pools.set(item.name,pools.has(item.name)||item.ambiguous?null:item)
    if(item.kind==='system settings'&&item.fields['central-nat'])central=item.fields['central-nat']
  }
  return rows.filter(({r})=>r.action==='Allow').flatMap(({r})=>{
    const f=r.snat||{}
    return (f.pools?.length?f.pools:['']).map(name=>{
      const p=pools.get(name)
      const state=r.enabled==='no'?'Disabled':central==='enable'?'Check central map':
        f.nat==='disable'?'Policy NAT disabled':f.nat!=='enable'?'No explicit activation':
        f.ippool!=='enable'?'No explicit pool activation':!p?'Unresolved pool':
        !p.fields.startip||!p.fields.endip?'Check range':'Pool referenced'
      return [state,r.index,r.id,r.name,central,f.nat,f.ippool,name,p?.fields.type,p?.fields.startip,p?.fields.endip,p?.fields['associated-interface'],p?.line]
    })
  })
}
function routeCandidates(rows,ip){
  check(/^\d+\.\d+\.\d+\.\d+$/.test(ip),'Enter a single IPv4 destination.')
  const host=network(ip)[0],result=[]
  for(const entry of rows.filter(x=>x.kind==='router static')){
    const f=entry.fields
    if(f.status==='disable'||f.dstaddr)continue
    try{
      const parts=(f.dst||'0.0.0.0 0.0.0.0').split(/\s+/)
      const cidr=parts.length===2?subnet(...parts):parts[0]
      const [lo,hi]=network(cidr)
      if(lo<=host&&host<=hi)result.push([cidr,entry.name,f.device||f['sdwan-zone'],f.gateway,f.distance,f.priority,f.blackhole,entry.line,hi-lo])
    }catch{}
  }
  return result.sort((a,b)=>a[8]-b[8]).map(row=>row.slice(0,8))
}
// Address membership only. Keep 128-bit values local to the lookup so
// reports remain serializable and IPv4 comparisons remain independent.
function ipv6Number(text){
  const pair=text.split('::')
  const group=s=>s?s.split(':'):[]
  const left=group(pair[0]),right=group(pair[1])
  const missing=8-left.length-right.length
  if(pair.length>2||(pair.length===2?missing<=0:missing!==0)||
    [...left,...right].some(s=>!/^[\da-f]{1,4}$/i.test(s)))throw Error('Enter a single IPv6 address in hexadecimal notation.')
  return [...left,...Array(missing).fill('0'),...right].reduce((a,b)=>(a<<16n)+BigInt('0x'+b),0n)
}
function ipv6Review(infra,source,destination){
  const definitions=new Map(),policies=[]
  for(const item of infra){
    if(['firewall policy6','firewall policy'].includes(item.kind))policies.push(item)
    if(['firewall address6','firewall addrgrp6','firewall vip6'].includes(item.kind))
      definitions.set(item.name,definitions.has(item.name)?null:item)
  }
  function matcher(ip){
    const target=ipv6Number(ip),cache=new Map()
    function test(name,depth){
      if(cache.has(name))return cache.get(name)
      if(depth>48)return null
      const o=definitions.get(name)
      if(!o)return !definitions.has(name)&&name==='all'?true:null
      if(o.ambiguous)return null
      cache.set(name,null)
      const f=o.fields
      let result=null
      try{
        if(o.kind==='firewall addrgrp6'){
          if(!f['exclude-member']&&(!f.exclude||f.exclude==='disable'))result=members(f.member,depth+1)
        }else if(o.kind==='firewall address6'){
          if((!f.type||f.type==='ipprefix')&&f.ip6&&!f['start-ip']&&!f['end-ip']){
            const parts=f.ip6.split('/')
            if(parts.length===2&&/^\d{1,3}$/.test(parts[1])&&+parts[1]<=128){
              const shift=128n-BigInt(parts[1])
              result=(target>>shift)===(ipv6Number(parts[0])>>shift)
            }
          }else if(f.type==='iprange'&&!f.ip6){
            const a=ipv6Number(f['start-ip']),b=ipv6Number(f['end-ip'])
            if(a<=b)result=a<=target&&target<=b
          }
        }
      }catch{result=null}
      cache.set(name,result)
      return result
    }
    function members(raw,depth){
      if(!raw)return null
      const tokens=raw.includes('"')?raw.match(/"[^"]+"|[^\s"]+/g):[raw]
      if(!tokens||tokens.join(' ')!==raw)return null
      const values=tokens.map(x=>test(x.replace(/^"|"$/g,''),depth))
      return values.includes(true)?true:values.includes(null)?null:false
    }
    return raw=>members(raw,0)
  }
  const src=matcher(source),dst=matcher(destination)
  return policies.map(p=>{
    const f=p.fields,suffix=p.kind==='firewall policy6'?'':'6'
    const from=f['srcaddr'+suffix],to=f['dstaddr'+suffix]
    const unknown=p.ambiguous||Object.keys(f).some(k=>k.endsWith('-negate')&&f[k]!=='disable')
    const match=unknown?[null,null]:[src(from),dst(to)]
    const category=f.status==='disable'?'Disabled':match.includes(false)?'Outside addresses':match.includes(null)?'Unknown':'Address candidate'
    return [category,p.name,f.name,p.line,from,to,f.srcintf,f.dstintf,f.service,f.schedule,f.action]
  })
}
function ipv6Panel(help,result,infra){
  help.innerHTML='<p>Check IPv6 address membership in standalone and dual-stack rules. A candidate still needs interface, user, time, service, NAT and ordering checks. Ambiguous addresses remain unknown.</p><form class="filterline"><label>Source IPv6<input required name="source" placeholder="2001:db8::1"></label><label>Destination IPv6<input required name="destination" placeholder="2001:db8:1::1"></label><button>Check addresses</button></form>'
  const form=help.querySelector('form')
  form.onsubmit=e=>{
    e.preventDefault()
    try{
      const values=ipv6Review(infra,form.elements.source.value.trim(),form.elements.destination.value.trim())
      reviewGrid(result,['Review','ID','Name','Line','Sources','Destinations','Ingress','Egress','Services','Schedule','Configured action'],values,'ipv6-addresses')
    }catch(err){result.textContent=err.message}
  }
}
function configureContext(data){
  const panel=$('#context')
  panel.replaceChildren()
  panel.onopen=()=>{
    if(panel.childElementCount)return
    const rows=policyInventory(data),infra=data.coverage?.infrastructure||[]
    panel.innerHTML='<h2>Policy context</h2><p>Each entry links to the exported settings. Profile references and configured routes cannot establish actual inspection or forwarding.</p><div class="filterline"><label>Review <select id="contextKind"></select></label></div><div id="contextHelp"></div><div id="contextRows"></div>'
    const select=$('#contextKind'),help=$('#contextHelp'),result=$('#contextRows')
    const screens=new Map()
    const grid=(columns,values)=>reviewGrid(result,columns,values,'policy-context')
    const view=(label,fn)=>{screens.set(label,fn);select.add(new Option(label,label))}
    const note=msg=>{help.textContent=msg}
    if(data.format==='FortiGate'){
      view('Inspection coverage',()=>{
        note('Enabled allows only. Resolve unknown definitions and check each profile’s actual settings and applicability before drawing conclusions.')
        grid(['Review','Record','ID','Name','Profile group','IPS','Antivirus','Application control','Web filtering','SSL inspection','Traffic scope'],inspectionReview(data,rows))
      })
      view('Identity conditions',()=>{
        note('Explicit users and groups require runtime authentication and membership evidence. They remain outside the traffic model.')
        grid(['Condition','Record','ID','Name','Users','Groups','Action','Review'],rows.filter(x=>x.r.identity).map(({r,reason})=>[r.identity.groups.length?'Group':'User',r.index,r.id,r.name,r.identity.users.join(', '),r.identity.groups.join(', '),r.action,reason]))
      })
      const infrastructure=(label,kinds,description)=>view(label,()=>{
        note(description)
        const subset=infra.filter(r=>kinds.includes(r.kind))
        const fields=[...new Set(subset.flatMap(r=>Object.keys(r.fields)))]
        grid(['Section','Entry','Line',...fields],subset.map(r=>[r.kind,r.name,r.line,...fields.map(k=>r.fields[k])]))
      })
      infrastructure('NAT and IP pools',['firewall ippool','firewall central-snat-map','system settings','firewall vip6'],'Configured central translation rules and pool ranges. For IPv4 static destination mapping previews, open Inventory → NAT mappings. Dynamic port selection needs session data.')
      view('Source NAT references',()=>{
        note('Configured allows and their pool references. A policy can list several pools. Confirm central NAT mode and compare with observed translations in traffic logs.')
        grid(['Review','Record','ID','Name','Central NAT','Policy NAT','Use pool','Pool','Type','First IP','Last IP','Interface','Definition line'],snatReview(infra,rows))
      })
      infrastructure('HA and interfaces',['system ha','system interface','system global'],'Review configured cluster mode, monitored interfaces and interface assignments. Global settings may be absent in a VDOM slice.')
      infrastructure('Routing and SD-WAN',['router static','router policy','system sdwan','system sdwan/members','system sdwan/service'],'Configured routing and SD-WAN entries. Dynamic routing, policy routes, link health and SLA decisions require runtime evidence.')
      view('Static route lookup',()=>{
        help.innerHTML='<p>Matching enabled static prefixes, longest first. Named destinations and dynamic paths are outside this lookup. Verify the active route on the device.</p><form class="filterline"><input aria-label="IPv4 destination" placeholder="IPv4 destination" required><button>Find prefixes</button></form>'
        help.querySelector('form').onsubmit=e=>{
          e.preventDefault()
          try{grid(['Prefix','Entry','Device / zone','Gateway','Distance','Priority','Blackhole','Line'],routeCandidates(infra,help.querySelector('input').value.trim()))}
          catch(err){result.textContent=err.message}
        }
      })
      infrastructure('IPv6 configuration',['firewall policy6','firewall policy','firewall address6','firewall addrgrp6','firewall vip6'],'IPv6 sections and dual-stack rule references. Address checks run separately from IPv4 comparisons.')
      view('IPv6 address lookup',()=>ipv6Panel(help,result,infra))
      view('Schedule evidence',()=>{
        const cs=data.coverage?.calendars||[]
        note('These states apply to the chosen firewall-local snapshot only. Verify timezone and daylight saving with the device.')
        grid(['State','Name','Type','Weekdays','From','Until','Source line'],cs.map(x=>[x.state||'Unknown',x.name,x.section,x.day,x.start,x.end,x.line]))
      })
      view('Object cleanup',()=>{
        note('Counts include resolved policy references. Check references from skipped policies, VPNs, NAT and other sections before retiring any object.')
        const objects=mapInventory(data,rows)
        grid(['Review','Kind','Object','Definition','Members','Line','References','Policies'],objects.filter(o=>o[7]!=='Referenced'||o[0].includes('grp')&&!o[3]).map(o=>[o[0].includes('grp')&&!o[3]?'Empty group':o[7],...o.slice(0,7)]))
      })
    }
    view('Order and processing differences',()=>{
      note('Even identical match fields can have different logging, NAT or inspection effects. Relationships use ordered matches in the modeled scope.')
      grid(['Relationship','Record','Rule','Earlier IDs','Processing differences','Confidence'],data.rules.filter(r=>r.blockers?.length).map(r=>[r.relation,r.index,r.name,r.blockers.map(b=>b.id).join(', '),r.processingDifferences?.join(', '),r.confidence]))
    })
    view('Ownership and activity',()=>{
      note('Only exported counters and supplied timestamps appear here. Missing counters cannot establish inactivity.')
      grid(['Activity','Record','ID','Name','Criticality','Owner','Justification','Modified UTC','Changed by','Reported hits','Reported days','First hit UTC','Last hit UTC','Reset UTC','Review expiry','Counter issue'],rows.map(({r})=>{
        const u=r.reportedUsage||r.observedUsage||r
        return [r.enabled==='no'?'Disabled':r.counterIssue?'Check counters':u.hits===0?'Zero measured':u.hits>0?'Used':'Unknown',r.index,r.id,r.name,r.criticality,r.owner,r.justification,r.modified,r.changedby,u.hits,u.days,r.firsthit,r.lasthit,r.reset,r.expires,r.counterIssue]
      }))
    })
    select.onchange=()=>{help.replaceChildren();result.replaceChildren();screens.get(select.value)()}
    select.onchange()
  }
}
async function domainReports(){
  const container=$('#domainPreview'),start=$('#readDomains')
  const task=beginImport()
  $('#error').textContent=''
  container.replaceChildren()
  try{
    check(!$('#evidenceFile').files.length,'Use a separate evidence CSV for each individual VDOM.')
    const device=registeredDevices.get($('#registeredDevice').value)
    const {data,label}=await importText()
    const parts=selectVDOM(data.replace(/\r\n?/g,'\n').replace(/^\uFEFF/,''),null,true)
    check(parts.length,'Choose an export with a config vdom wrapper.')
    const local=$('#wallTime').value,collectedUTC=$('#captureTime').value?$('#captureTime').value+'Z':undefined
    const rows=[],lookup=[]
    for(const part of parts){
      if(task.signal.aborted)return
      start.textContent='Analyzing '+(rows.length+1)+' of '+parts.length
      const child=device&&[...registeredDevices.values()].find(d=>d.platform==='FortiGate'&&d.parent===device.name&&d.domain===part.name)
      const context={...(child?fleet.context(child):{expected:'FortiGate',vdom:part.name,device:device?.name||$('#scopeDevice').value.trim()}),local,collectedUTC}
      try{
        const r=await analyzeInput(part.text,currentProfile(),task.signal,undefined,context)
        rows.push([part.name,r.total,r.rules.length,r.warnings.length,r.rules.filter(x=>x.rank>=4).length,child?child.name:'One-time'])
        lookup.push({part,context})
      }catch(err){rows.push([part.name,'—','—','—','—',err.message])}
      await new Promise(resolve=>setTimeout(resolve,0))
    }
    if(task.signal.aborted)return
    const columns=['VDOM','Total','Modeled','Excluded','High + critical','Device / status']
    container.innerHTML='<p>Each VDOM is evaluated independently. Unregistered instances open as one-time audits. Save each review separately.</p>'+table(columns,rows)+'<div class="filterline"><select aria-label="Choose VDOM"></select><button>Open review</button><button>Export CSV</button></div>'
    const select=container.querySelector('select')
    for(const {part} of lookup)select.add(new Option(part.name))
    const [open,download]=container.querySelectorAll('.filterline button')
    download.onclick=()=>downloadCSV(toCSV([columns,...rows]),'vdom-summary')
    open.disabled=!lookup.length
    open.onclick=async()=>{
      const {part,context}=lookup[select.selectedIndex]
      const active=beginImport()
      try{await loadPolicy(part.text,label+' / '+part.name,active.signal,undefined,context)}
      catch(err){if(!active.signal.aborted)$('#error').textContent=err.message}
      finally{active.done()}
    }
  }catch(err){if(!task.signal.aborted)$('#error').textContent=err.message}
  finally{task.done();start.textContent='Review all VDOMs'}
}
