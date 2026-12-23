'use strict'
function readFortiEvent(line,scope={}){
  if(!line||line.length>65536)return
  const d=Object.create(null)
  for(const m of line.matchAll(/(?:^|\s)([\w-]+)=(?:"((?:[^"\\]|\\.)*)"|(\S+))/g))d[m[1]]=m[2]??m[3]
  if(!['traffic','utm','event'].includes(d.type)||!(d.action||d.subtype||d.logid))return
  if((scope.domain&&scope.domain!==d.vd)||(scope.deviceKey&&scope.deviceKey!==d.devname&&scope.deviceKey!==d.devid))return null
  const t=/^\d{19}$/.test(d.eventtime)?Number(d.eventtime.slice(0,13)):
    /^\d{10}$/.test(d.eventtime)?Number(d.eventtime)*1000:
    /^[+-]\d{4}$/.test(d.tz)?Date.parse(d.date+'T'+d.time+d.tz):NaN
  const size=s=>/^\d{1,15}$/.test(s)?Number(s):0
  const app=d.app||d.service
  return {device:d.devname||d.devid,domain:d.vd,kind:d.type,subtype:d.subtype,time:Number.isFinite(t)?t:null,
    nat:d.trandisp,translatedSource:d.transip,translatedSourcePort:d.transport,translatedDestination:d.tranip,translatedDestinationPort:d.tranport,sourcePort:d.srcport,
    action:d.action,policy:d.policyid,uuid:d.poluuid,src:d.srcip,dst:d.dstip,port:d.dstport,input:d.srcintf,output:d.dstintf,
    user:d.user,country:d.dstcountry,origin:d.srccountry,app,category:d.appcat,
    cloud:scope.cloudApps?.includes(app)?app:undefined,vpn:d.subtype==='vpn'?d.tunneltype||d.action||'vpn':undefined,
    security:d.type==='utm'?d.subtype||'UTM':undefined,level:d.level,
    bytes:d.type==='traffic'?size(d.sentbyte)+size(d.rcvdbyte):0,denied:['deny','block','blocked','drop'].includes(d.action)}
}
// Only retain allowlisted fields. Never preserve raw syslog messages in reports.
function trafficSummary(text,scope={},keepRows=true){
  if(text.length>32000000)throw Error('Use a log segment under 32 MB.')
  const fields=['Application','User','Country','Policy','Interface','Device','VDOM','VPN','Event','Hour UTC','Source','Destination','Security events','App category','Cloud apps','Source country','Egress','Policy UUID','NAT','Translated source','Translated destination']
  const groups=fields.map(()=>new Map()),events=[]
  let parsed=0,ignored=0,outside=0,bytes=0,denies=0,first=Infinity,last=-Infinity,untimed=0
  for(const line of text.split(/\r?\n/)){
    if(!line.trim())continue
    const d=readFortiEvent(line,scope)
    if(d===null){outside++;continue}
    if(!d){ignored++;continue}
    const {time:t,bytes:amount,device,denied}=d
    const date=t!=null?new Date(t).toISOString():''
    if(date){first=Math.min(first,t);last=Math.max(last,t)}else untimed++
    parsed++;bytes+=amount;if(denied)denies++
    const values=[d.app,d.user,d.country,d.policy,d.input,device,d.domain,
      d.vpn,d.kind+'/'+(d.subtype||'other'),date.slice(0,13),d.src,d.dst,d.security,d.category,d.cloud,d.origin,d.output,d.uuid,d.nat,d.translatedSource,d.translatedDestination]
    values.forEach((key,i)=>{
      if(!key)return
      const group=groups[i]
      if(!group.has(key)&&group.size>=5000)key='Other (overflow)'
      const item=group.get(key)||{key,count:0,bytes:0,denies:0,first:null,last:null}
      item.count++;item.bytes+=amount;if(denied)item.denies++
      if(date){
        if(!item.first||item.first>date)item.first=date
        if(!item.last||item.last<date)item.last=date
      }
      group.set(key,item)
    })
    if(keepRows&&events.length<10000)events.push([d.kind,date,device,d.domain,d.policy,d.action,d.input,d.output,d.src,d.dst,d.port,d.app,d.user,amount,d.uuid,d.sourcePort,d.nat,d.translatedSource,d.translatedSourcePort,d.translatedDestination,d.translatedDestinationPort])
  }
  if(!parsed)throw Error('No matching FortiGate traffic, event or UTM records. Check the log format and device scope.')
  return {parsed,ignored,outside,bytes,denies,untimed,first:Number.isFinite(first)?new Date(first).toISOString():null,last:Number.isFinite(last)?new Date(last).toISOString():null,
    groups:fields.map((name,i)=>({name,items:[...groups[i].values()].sort((a,b)=>b.count-a.count)})),events}
}
function configureTraffic(data){
  const panel=$('#events')
  if(data.coverage?.registration&&data.format!=='FortiGate'){
    panel.innerHTML='<h2>Traffic analytics</h2><p>Native log analysis is unavailable for this platform. Open <b>Traffic logs</b> in the sidebar to review observed IPv4 flows in CSV format against the policy.</p>'
    return
  }
  panel.innerHTML='<h2>Traffic analytics</h2><p>Import a FortiGate key=value log or syslog export. Use the exact device name or ID and VDOM from the log. Summaries cover the supplied segment only. Event counts are not hit counters.</p>'+
    '<div class="filterline"><input type="file" id="eventFile" aria-label="FortiGate logs"><input id="eventDevice" placeholder="Device (all by default)"><input id="eventDomain" placeholder="VDOM (all by default)"><button id="processEvents" class="primary">Analyze log</button></div>'+
    '<p id="eventState" role="status"></p><div id="eventSummary"></div>'
  $('#processEvents').before(Object.assign(document.createElement('input'),{id:'cloudNames',placeholder:'Cloud app names, comma-separated',title:'Exact cloud application names for this organization'}))
  $('#eventDevice').value=data.coverage?.deviceKey||''
  $('#eventDomain').value=data.coverage?.domain||''
  $('#eventDomain').readOnly=!!data.coverage?.registration?.domain
  const summary=$('#eventSummary'),state=$('#eventState')
  function show(result){
    const list=result.groups.map(g=>g.name)
    if(result.events?.length)list.push('Events')
    state.textContent=[result.first||'Time unknown',result.last||'Time unknown',result.untimed+' untimed',result.ignored+' unparsed',result.outside+' outside scope'].join(' · ')
    summary.innerHTML='<div class="cards">'+[['Log records',result.parsed],['Denied or blocked',result.denies],['Reported traffic bytes',result.bytes],['Policy ID groups',result.groups[3].items.length]].map(([k,v])=>'<div class="card">'+k+'<b>'+esc(Number(v).toLocaleString())+'</b></div>').join('')+'</div><p>Bytes sum reported fields and can include repeated session updates. Groups combine matching labels across selected devices. '+(result.events?.length?'Event search covers the first 10,000 parsed records.':'Stored snapshots contain aggregates only.')+'</p><label>Group by <select id="dimension">'+optionsFor(list)+'</select></label><div id="eventBars"></div><div id="eventRows"></div>'
    if(data.format==='FortiGate'&&result.groups[5].items.length===1&&result.groups[6].items.length===1){
      summary.insertAdjacentHTML('beforeend','<details><summary>Match observed policy IDs to this snapshot</summary><p>Confirm this segment covers the same device, VDOM and configuration period. IDs can be reused. A missing observation does not establish inactivity.</p><button>Confirm scope and correlate</button><div id="correlation"></div></details>')
      summary.querySelector('details button').onclick=()=>{
        const logById=new Map(result.groups[3].items.map(item=>[item.key,item]))
        const linked=policyInventory(data).map(({r,modeled})=>{
          const log=logById.get(r.id)
          logById.delete(r.id)
          return [log?'Observed':'No observation',r.id,r.name,modeled?'Modeled':'Settings only',log?.count,log?.first,log?.last,log?.bytes,r.hits,r.days]
        })
        for(const [id,log] of logById)linked.push(['No matching ID',id,'','',log.count,log.first,log.last,log.bytes])
        reviewGrid($('#correlation'),['Result','Policy ID','Name','Scope','Log events','First UTC','Last UTC','Bytes','Counter','Days'],linked,'observed-policy-ids')
      }
    }
    const select=$('#dimension')
    function renderGroup(){
      const group=result.groups[select.selectedIndex],bars=$('#eventBars')
      bars.replaceChildren()
      if(!group)return reviewGrid($('#eventRows'),['Type','UTC','Device','VDOM','Policy ID','Action','In','Out','Source','Destination','Port','Application','User','Bytes','Policy UUID','Source port','NAT','Translated source','Translated source port','Translated destination','Translated destination port'],result.events,'log-events')
      bars.innerHTML=group.items.slice(0,8).map(item=>'<div><span>'+esc(item.key)+'</span><progress value="'+Number(item.count)+'" max="'+Number(group.items[0].count)+'"></progress><b>'+Number(item.count)+'</b></div>').join('')
      reviewGrid($('#eventRows'),[group.name,'Records','Denied or blocked','Bytes','First UTC','Last UTC'],group.items.map(i=>[i.key,i.count,i.denies,i.bytes,i.first,i.last]),'traffic-summary')
    }
    select.onchange=renderGroup;renderGroup()
  }
  if(data.telemetry)show(data.telemetry)
  $('#processEvents').onclick=async()=>{
    summary.replaceChildren()
    try{
      const file=$('#eventFile').files[0],scope={deviceKey:$('#eventDevice').value.trim(),domain:$('#eventDomain').value.trim()}
      check(file&&file.size<=32000000,'Select a FortiGate log file up to 32 MB.')
      state.textContent='Reading log…'
      const text=await file.text()
      if(report!==data)return
      scope.cloudApps=$('#cloudNames').value.split(',').map(v=>v.trim()).filter(Boolean)
      show(trafficSummary(text,scope))
    }catch(e){state.textContent=e.message}
  }
}
if(typeof module!=='undefined'&&module.exports)module.exports={trafficSummary,readFortiEvent}
