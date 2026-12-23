'use strict'
async function liveDashboard(api,root){
  const fmt=n=>n==null?'—':Number(n).toLocaleString(undefined,{maximumFractionDigits:2})
  const utc=t=>t==null?'—':new Date(t).toISOString().replace('T',' ').slice(0,19)
  const {devices}=await api('live')
  if(!root.isConnected)return
  const categories={app:'Applications',user:'Users',vpn:'VPN',cloud:'Cloud applications',country:'Destination country',origin:'Source country',
    security:'Security events',category:'App categories',policy:'Policy ID',uuid:'Policy UUID',input:'Ingress interface',output:'Egress interface',action:'Action',level:'Severity',kind:'Log type',nat:'NAT',translatedSource:'Translated source',translatedDestination:'Translated destination'}
  root.innerHTML='<div class="deviceBar"><h2>Traffic and device health</h2><small id="liveStatus" role="status"></small></div>'
  if(!devices.length){
    root.insertAdjacentHTML('beforeend','<div class="emptyFleet"><h2>Waiting for a telemetry source</h2><p>Register a FortiGate, then configure its collector in telemetry.json. Use the deployment guide to connect a sanitized log stream and optional health samples. Historical traffic, interface utilization and device status require evidence.</p><a href="/OPERATIONS.md" target="_blank" rel="noopener">Open telemetry setup guide</a></div><p>For a file-based review, open an audit and select Traffic analytics to load a FortiGate log.</p>')
    return
  }
  root.insertAdjacentHTML('beforeend','<div class="inputs"><label>Device<select id="liveDevice"></select></label><label>Time window<select id="livePeriod"><option value="15">15 minutes</option><option value="60" selected>1 hour</option><option value="360">6 hours</option><option value="1440">1 day</option><option value="10080">7 days</option><option value="43200">30 days</option></select></label><label>Breakdown<select id="liveGroup"></select></label><label>Search events<input id="liveQuery" type="search" maxlength="200" placeholder="User, application, policy…"></label></div><div class="deviceActions"><button id="liveRefresh">Refresh</button><button id="pauseLive">Pause updates</button><button id="livePrint">Print / PDF</button><button id="liveExport">Export JSON</button></div><div id="liveBody"></div>')
  const find=s=>root.querySelector(s)
  find('#liveBody').insertAdjacentHTML('beforebegin','<details id="usageLink"><summary>Compare traffic to the latest saved audit</summary><p>Uses timestamped traffic events from this device and VDOM over the selected window, independent of search. A unique rule UUID links observations. Events may include session updates. Missing events cannot establish zero hits.</p><button id="usageCompare">Compare by UUID</button><p id="usageInfo"></p><div id="usageTable"></div></details>')
  const selector=find('#liveDevice'),period=find('#livePeriod'),group=find('#liveGroup'),search=find('#liveQuery'),status=find('#liveStatus'),panel=find('#liveBody')
  for(const d of devices)selector.add(new Option(d.name+' / '+d.domain,d.id))
  for(const [key,label] of Object.entries(categories))group.add(new Option(label,key))
  let timer,version=0,paused=false,cursor='',latest
  const toggle=v=>{paused=v;find('#pauseLive').textContent=v?'Resume updates':'Pause updates'}
  let usageVersion=0
  const clearUsage=()=>{
    usageVersion++
    find('#usageTable').replaceChildren()
    find('#usageInfo').textContent=''
  }
  find('#usageCompare').onclick=async()=>{
    clearUsage()
    const version=usageVersion
    const info=find('#usageInfo')
    info.textContent='Checking traffic records…'
    try{
      const data=await api('live?'+new URLSearchParams({device:selector.value,minutes:period.value,usage:1}))
      if(version!==usageVersion||!info.isConnected)return
      if(!data.audit){info.textContent='Save a policy audit against this registration first.';return}
      info.textContent='Audit #'+data.audit+' saved '+data.saved+' · '+utc(data.start)+' to '+utc(data.now)+' UTC'
      reviewGrid(find('#usageTable'),['Evidence','ID','Rule','UUID','Events','First UTC','Last UTC'],data.usage.map(r=>[r.state,r.id,r.name,r.uuid,r.n,utc(r.first),utc(r.last)]),'observed-rules')
    }catch(e){if(version===usageVersion)info.textContent=e.message}
  }
  const render=data=>{
    const {summary:s,buckets,groups,rows,now,start,step,health:h,digests}=data
    const device=devices.find(d=>d.id===+selector.value)
    const bars=Array.from({length:30},(_,i)=>buckets.find(b=>b.bucket===i))
    const max=Math.max(1,...bars.map(b=>b?.n||0))
    const label=categories[group.value]
    const fresh=h&&now-h.time<=300000
    panel.innerHTML='<p>'+esc(device.name)+' · '+esc(device.domain)+' · '+utc(start)+' to '+utc(now)+' UTC. Totals cover the full window. Charts and event rows follow the search.</p>'+
      '<div class="deviceStats">'+[['Events',s.events],['Blocked events',s.events?s.denied:null],['Reported MB',s.events?s.bytes/1e6:null],['Untimed events',s.untimed]].map(([k,v])=>'<div><small>'+k+'</small><b>'+fmt(v)+'</b></div>').join('')+'</div>'+
      '<div class="streamSplit"><section><h2>Event volume</h2><div class="liveBars">'+bars.map((b,i)=>'<button title="'+utc(start+step*i)+' UTC · '+fmt(b?.n||0)+' events" style="height:'+Math.max(2,(b?.n||0)/max*100)+'%" data-time="'+i+'" aria-label="'+(b?.n||0)+' events starting '+utc(start+step*i)+'"></button>').join('')+'</div><p id="barDetail">Each interval covers '+fmt(step/1000)+' seconds. Untimed events use receipt time.</p></section>'+
      '<section><h2>'+label+'</h2><div class="rankBars">'+groups.slice(0,6).map((g,i)=>'<button data-key="'+i+'"><span>'+esc(g.label)+'</span><progress value="'+g.n+'" max="'+groups[0].n+'"></progress><b>'+fmt(g.n)+'</b></button>').join('')+'</div>'+(!groups.length?'<p>No matching evidence for this category.</p>':'')+'</section></div>'+
      '<h2>Health and bandwidth</h2>'+(h?'<p>'+(fresh?'Latest':'Stale')+' sample · '+utc(h.time)+' UTC · CPU '+fmt(h.cpu)+'% · Memory '+fmt(h.memory)+'% · Uptime '+fmt(h.uptime/3600)+' hours · HA '+esc(h.ha||'unknown')+'</p>'+
      table(['Interface','State','Link Mbps','Rx Mbps','Tx Mbps','Rx %','Tx %'],h.interfaces.map(x=>[x.name,x.up?'Up':'Down',x.speedMbps,...[x.rx,x.tx,x.rxPct,x.txPct].map(v=>fresh?fmt(v):'—')])):'<p>Waiting for interface counters. Log byte totals can include repeated session updates.</p>')+
      '<h2>'+label+' · most frequent 200</h2><div id="liveGroups"></div><h2>Event archive</h2><p>'+device.days+' days retention · '+(device.raw?'Raw search enabled for sanitized logs':'Structured fields only')+' · newest 100 matches per page</p><div id="liveRows"></div><div class="deviceActions"><button id="liveTop">Newest</button><button id="liveMore">Older events</button></div>'+
      '<h2>Daily reports of received events · UTC</h2>'+table(['Day','Events','Reported MB','Blocked','Latest audit UTC','High + critical','Delivery'],digests.map(x=>[x.day,x.events,fmt(x.bytes/1e6),x.denied,x.latest?.saved,x.latest?.high,x.status]))
    const headers=['Category','Events','Blocked','Reported bytes','First UTC','Last UTC']
    reviewGrid(find('#liveGroups'),headers,groups.map(x=>[x.label,x.n,x.denied,x.bytes,utc(x.first),utc(x.last)]),'traffic-breakdown')
    reviewGrid(find('#liveRows'),['Type','UTC','Policy','Action','Source','Destination','App','User','Bytes','Source port','Destination port','NAT','Translated source','Translated source port','Translated destination','Translated destination port',...device.raw?['Sanitized raw event']:[]],rows.map(r=>[r.kind,utc(r.time),r.policy,r.action,r.src,r.dst,r.app,r.user,r.bytes,r.sourcePort,r.port,r.nat,r.translatedSource,r.translatedSourcePort,r.translatedDestination,r.translatedDestinationPort,...device.raw?[r.raw]:[]]),'events')
    find('#liveMore').disabled=!data.next
    find('#liveMore').onclick=()=>{toggle(true);cursor=data.next;refresh()}
    find('#liveTop').onclick=()=>{cursor='';refresh()}
    for(const b of panel.querySelectorAll('[data-time]'))b.onclick=()=>{
      const n=+b.dataset.time,v=bars[n]
      find('#barDetail').textContent=utc(start+step*n)+' UTC · '+fmt(v?.n||0)+' events · '+fmt(v?.denied||0)+' blocked · '+fmt(v?.bytes||0)+' reported bytes'
    }
    for(const b of panel.querySelectorAll('[data-key]'))b.onclick=()=>{search.value=groups[+b.dataset.key].label;cursor='';refresh()}
  }
  async function refresh(){
    clearTimeout(timer)
    if(!root.isConnected)return
    const seq=++version
    const params=new URLSearchParams({device:selector.value,minutes:period.value,dimension:group.value,q:search.value,before:cursor})
    try{
      const data=await api('live?'+params)
      if(seq!==version||!root.isConnected)return
      latest=data
      render(data)
      status.textContent='Updated '+utc(data.now)+' UTC · '+(paused?'Paused':'Every 10 seconds')
    }catch(e){if(seq===version){status.textContent=e.message;latest=null;panel.replaceChildren()}}
    if(seq===version&&!paused&&root.isConnected)timer=setTimeout(refresh,10000)
  }
  find('#pauseLive').onclick=()=>{toggle(!paused);if(!paused)cursor='';refresh()}
  find('#liveRefresh').onclick=refresh
  find('#livePrint').onclick=()=>window.print()
  find('#liveExport').onclick=()=>{
    if(!latest)return
    const a=document.createElement('a')
    a.href=URL.createObjectURL(new Blob([JSON.stringify(latest)],{type:'application/json'}));a.download='telemetry-window.json';a.click()
    setTimeout(()=>URL.revokeObjectURL(a.href),5000)
  }
  for(const field of [selector,period,group])field.onchange=()=>{if(field!==group)clearUsage();cursor='';refresh()}
  search.oninput=()=>{cursor='';version++;clearTimeout(timer);timer=setTimeout(refresh,300)}
  panel.onfocusin=()=>{clearTimeout(timer);toggle(true);status.textContent='Updates paused during review'}
  await refresh()
}
