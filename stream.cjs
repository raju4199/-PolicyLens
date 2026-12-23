'use strict'
// Passive data from provisioned collectors. No device URL or credentials are
// accepted from the dashboard. Archive ownership follows the registration.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto')
const {readFortiEvent}=require('./telemetry.js')
const DAY=86400000
const dims=['app','user','cloud','category','country','origin','vpn','security','input','output','action','kind','level','policy','uuid','nat','translatedSource','translatedDestination']
const clean=s=>typeof s==='string'&&s.length>0&&s.length<=100&&!/[\r\n]/.test(s)
const valid=(x,max=Number.MAX_SAFE_INTEGER)=>Number.isFinite(x)&&x>=0&&x<=max
function healthSample(h,now){
  const time=Date.parse(h.observedUTC)
  if(!Number.isFinite(time)||!String(h.observedUTC).endsWith('Z')||time>now+60000||time<now-DAY||
    !valid(h.cpuPct,100)||!valid(h.memoryPct,100)||!valid(h.uptimeSec)||!Array.isArray(h.interfaces)||h.interfaces.length>256)throw Error('Invalid health sample')
  const names=new Set()
  const interfaces=h.interfaces.map(({name,rxBytes,txBytes,speedMbps,up})=>{
    if(!clean(name)||names.has(name)||![rxBytes,txBytes].every(v=>Number.isSafeInteger(v)&&v>=0)||
      !(speedMbps>0&&valid(speedMbps))||typeof up!=='boolean')throw Error('Invalid interface sample')
    names.add(name)
    return {name,rxBytes,txBytes,speedMbps,up}
  })
  return {time,cpu:h.cpuPct,memory:h.memoryPct,uptime:h.uptimeSec,ha:clean(h.haRole)?h.haRole:null,interfaces}
}
function rates(latest,previous){
  if(!latest)return null
  const elapsed=(latest.time-previous?.time)/1000
  return {...latest,interfaces:latest.interfaces.map(row=>{
    const old=previous?.interfaces.find(x=>x.name===row.name)
    if(!old?.up||!row.up||!(elapsed>0&&elapsed<=600)||latest.uptime<previous.uptime||
      latest.uptime<elapsed||old.speedMbps!==row.speedMbps||row.rxBytes<old.rxBytes||row.txBytes<old.txBytes)return row
    const rx=(row.rxBytes-old.rxBytes)*8/elapsed/1e6,tx=(row.txBytes-old.txBytes)*8/elapsed/1e6
    return {...row,rx,tx,rxPct:rx/row.speedMbps*100,txPct:tx/row.speedMbps*100}
  })}
}
function createStreams(db,ops,folder=process.env.PL_COLLECTION_DIR){
  db.exec('CREATE TABLE IF NOT EXISTS traffic(id INTEGER PRIMARY KEY,device INTEGER,owner TEXT,ts INTEGER,bytes INTEGER,denied INTEGER,event TEXT,raw TEXT);'+
    'CREATE INDEX IF NOT EXISTS traffic_window ON traffic(owner,device,ts DESC,id DESC);'+
    'CREATE TABLE IF NOT EXISTS health(owner TEXT,device INTEGER,ts INTEGER,body TEXT,PRIMARY KEY(owner,device,ts));'+
    'CREATE TABLE IF NOT EXISTS received(owner TEXT,device INTEGER,batch TEXT,ts INTEGER,PRIMARY KEY(owner,device,batch));'+
    'CREATE TABLE IF NOT EXISTS digests(owner TEXT,device INTEGER,day TEXT,body TEXT,status TEXT,PRIMARY KEY(owner,device,day));'+
    'CREATE TABLE IF NOT EXISTS archive_policy(owner TEXT,device INTEGER,days INTEGER,PRIMARY KEY(owner,device))')
  function sources(){
    if(!folder)return []
    const file=path.join(folder,'telemetry.json')
    if(!fs.existsSync(file))return []
    const stat=fs.lstatSync(file)
    if(!stat.isFile()||stat.size>100000)throw Error('Check telemetry manifest')
    const list=JSON.parse(fs.readFileSync(file,'utf8'))
    const keys=new Set(),tokens=new Set(),devices=new Set()
    if(!Array.isArray(list))throw Error('Check telemetry manifest')
    for(const s of list){
      if(!s||!clean(s.key)||!/^[\w-]+$/.test(s.key)||!clean(s.owner)||!clean(s.logDevice)||!clean(s.domain)||
        !Number.isSafeInteger(s.registrationId)||!clean(s.token)||s.token.length<32||tokens.has(s.token)||keys.has(s.key)||devices.has(s.registrationId)||
        !Number.isInteger(s.keepDays)||s.keepDays<1||s.keepDays>365||
        s.retainRaw!==undefined&&typeof s.retainRaw!=='boolean'||
        s.cloudApps!==undefined&&(!Array.isArray(s.cloudApps)||!s.cloudApps.every(clean))||
        s.email&&(!clean(s.email)||!/^[^\s@]+@[^\s@]+$/.test(s.email)))throw Error('Invalid telemetry source')
      keys.add(s.key);tokens.add(s.token);devices.add(s.registrationId)
    }
    return list
  }
  function active(s){
    const d=ops.registration(s.owner,s.registrationId)
    return ops.roleOf(s.owner)==='admin'&&d?.platform==='FortiGate'&&(!d.domain||d.domain===s.domain)
  }
  function authenticate(key,header){
    const s=sources().find(x=>x.key===key)
    if(!s||!active(s)||typeof header!=='string')return
    const a=Buffer.from(header),b=Buffer.from('Bearer '+s.token)
    if(a.length===b.length&&crypto.timingSafeEqual(a,b))return s
  }
  function ingest(s,body,now=Date.now()){
    if(!active(s)||!body||!clean(body.batch)||!Array.isArray(body.lines)||body.lines.length>2000)throw Error('Invalid upload')
    const {owner,registrationId:id}=s
    const sample=body.health?healthSample(body.health,now):null
    const records=[]
    let untimed=0,rejected=0
    const scope={deviceKey:s.logDevice,domain:s.domain,cloudApps:s.cloudApps}
    for(const line of body.lines){
      if(typeof line!=='string'||/[\r\n]/.test(line))throw Error('One event per line required')
      const e=readFortiEvent(line,scope)
      if(!e||e.time>now+60000||e.time!=null&&e.time<now-s.keepDays*DAY){rejected++;continue}
      if(e.time==null)untimed++
      records.push([owner,id,e.time??now,e.bytes,+e.denied,JSON.stringify(e),s.retainRaw===true?line:null])
    }
    db.exec('BEGIN IMMEDIATE')
    try{
      const added=db.prepare('INSERT OR IGNORE INTO received VALUES(?,?,?,?)').run(owner,id,body.batch,now)
      if(added.changes){
        db.prepare('INSERT OR REPLACE INTO archive_policy VALUES(?,?,?)').run(owner,id,s.keepDays)
        const insert=db.prepare('INSERT INTO traffic(owner,device,ts,bytes,denied,event,raw) VALUES(?,?,?,?,?,?,?)')
        for(const row of records)insert.run(...row)
        if(sample)db.prepare('INSERT OR IGNORE INTO health VALUES(?,?,?,?)').run(owner,id,sample.time,JSON.stringify(sample))
      }
      db.exec('COMMIT')
      return {duplicate:!added.changes,accepted:added.changes?records.length:0,rejected,untimed}
    }catch(e){db.exec('ROLLBACK');throw e}
  }
  const windowSQL=' FROM traffic WHERE owner=? AND device=? AND ts>=? AND ts<?'
  function totals(owner,id,start,end){
    return db.prepare("SELECT count(*) AS events,total(bytes) AS bytes,sum(denied) AS denied,max(ts) AS last,sum(json_extract(event,'$.time') IS NULL) AS untimed"+windowSQL).get(owner,id,start,end)
  }
  function read(owner,params,now=Date.now()){
    const configs=sources().filter(s=>s.owner===owner&&active(s))
    const devices=configs.map(s=>({id:s.registrationId,name:ops.registration(owner,s.registrationId).name,domain:s.domain,days:s.keepDays,raw:s.retainRaw===true}))
    const id=Number(params.get('device'))
    if(!id)return {devices}
    const d=devices.find(x=>x.id===id)
    if(!d)throw Error('Unconfigured device')
    const minutes=Number(params.get('minutes'))||60,dim=params.get('dimension')||'app'
    if(!dims.includes(dim)||![15,60,360,1440,10080,43200].includes(minutes))throw Error('Invalid report selection')
    const start=Math.max(now-minutes*60000,now-d.days*DAY),args=[owner,id,start,now+1],q=(params.get('q')||'').trim().slice(0,200)
    if(params.get('usage')==='1'){
      const audit=db.prepare('SELECT id,saved,payload FROM audits WHERE owner=? AND device_id=? ORDER BY id DESC LIMIT 1').get(owner,id)
      if(!audit)return {usage:[]}
      const report=JSON.parse(audit.payload)
      if(report.format!=='FortiGate'||report.simulation||report.coverage?.domain&&report.coverage.domain!==d.domain)throw Error('Check audit scope')
      const events=db.prepare("SELECT lower(json_extract(event,'$.uuid')) AS uuid,count(*) AS n,min(ts) AS first,max(ts) AS last"+windowSQL+
        " AND json_extract(event,'$.kind')='traffic' AND json_extract(event,'$.time') IS NOT NULL AND json_extract(event,'$.uuid') IS NOT NULL GROUP BY 1").all(...args)
      const byUUID=new Map(events.map(x=>[x.uuid,x])),seen=new Set(),duplicates=new Set()
      const rules=[...report.rules,...report.coverage?.partial||[]]
      const key=r=>String(r.uuid||'').toLowerCase()
      for(const r of rules){
        const uuid=key(r)
        if(seen.has(uuid))duplicates.add(uuid)
        seen.add(uuid)
      }
      const usage=rules.map(r=>{
        const uuid=key(r)
        const reason=!uuid?'Missing UUID':duplicates.has(uuid)?'Ambiguous UUID':null
        const hits=!reason&&byUUID.get(uuid)
        return {state:reason||(hits?'Observed':'No matching evidence'),id:r.id,name:r.name,uuid,...hits}
      })
      return {audit:audit.id,saved:audit.saved,start,now,usage}
    }
    const filter=q?" AND instr(lower("+(d.raw?"event||' '||coalesce(raw,'')":"event")+"),lower(?))>0":''
    const values=q?[...args,q]:args
    const groups=db.prepare("SELECT json_extract(event,'$."+dim+"') AS label,count(*) AS n,total(bytes) AS bytes,sum(denied) AS denied,min(ts) AS first,max(ts) AS last"+windowSQL+filter+" AND label IS NOT NULL GROUP BY label ORDER BY n DESC,label LIMIT 200").all(...values)
    const step=Math.ceil((now+1-start)/30)
    const buckets=db.prepare('SELECT CAST((ts-?)/? AS INTEGER) AS bucket,count(*) AS n,total(bytes) AS bytes,sum(denied) AS denied'+windowSQL+filter+' GROUP BY bucket').all(start,step,...values)
    const before=params.get('before')
    const cursor=before&&before.split(',').map(Number)
    if(before&&(cursor.length!==2||!cursor.every(Number.isSafeInteger)))throw Error('Invalid cursor')
    const raw=d.raw?',raw':''
    const rows=db.prepare('SELECT id,ts,event'+raw+windowSQL+filter+(before?' AND (ts,id)<(?,?)':'')+' ORDER BY ts DESC,id DESC LIMIT 101').all(...values,...(cursor||[]))
    const more=rows.length>100
    if(more)rows.pop()
    const health=db.prepare('SELECT body FROM health WHERE owner=? AND device=? ORDER BY ts DESC LIMIT 2').all(owner,id).map(x=>JSON.parse(x.body))
    const digests=db.prepare('SELECT day,body,status FROM digests WHERE owner=? AND device=? ORDER BY day DESC LIMIT 31').all(owner,id).map(r=>({...JSON.parse(r.body),day:r.day,status:r.status}))
    const last=rows.at(-1)
    return {devices,summary:totals(...args),now,start,groups,buckets,step,health:rates(...health),digests,
      rows:rows.map(x=>({...JSON.parse(x.event),received:x.ts,raw:x.raw})),next:more?last.ts+','+last.id:null}
  }
  async function daily(now=Date.now()){
    const end=Math.floor(now/DAY)*DAY,day=new Date(end-DAY).toISOString().slice(0,10)
    const configs=sources()
    for(const {owner,device,days} of db.prepare('SELECT * FROM archive_policy').all()){
      const config=configs.find(s=>s.owner===owner&&s.registrationId===device)
      const limit=config?.keepDays??days
      if(limit!==days)db.prepare('UPDATE archive_policy SET days=? WHERE owner=? AND device=?').run(limit,owner,device)
      if(!config?.retainRaw)db.prepare('UPDATE traffic SET raw=NULL WHERE owner=? AND device=? AND raw IS NOT NULL').run(owner,device)
      for(const table of ['traffic','health','received'])db.prepare('DELETE FROM '+table+' WHERE owner=? AND device=? AND ts<?').run(owner,device,now-limit*DAY)
    }
    db.prepare('DELETE FROM digests WHERE day<?').run(new Date(end-31*DAY).toISOString().slice(0,10))
    for(const s of configs){
      const {owner,registrationId:id}=s
      if(!active(s))continue
      if(!db.prepare('SELECT 1 FROM digests WHERE owner=? AND device=? AND day=?').get(owner,id,day)){
        const summary=totals(owner,id,end-DAY,end)
        const latest=db.prepare('SELECT rules,high,skipped,saved FROM audits WHERE owner=? AND device_id=? AND saved<? ORDER BY id DESC LIMIT 1').get(owner,id,new Date(end).toISOString())
        const report={day,device:id,scope:'Received records only. Missing logs cannot establish inactivity.',...summary,latest}
        const mail=s.email&&process.env.PL_ALLOW_REPORT_EMAIL==='1'&&process.env.PL_REPORT_URL
        db.prepare('INSERT INTO digests VALUES(?,?,?,?,?)').run(owner,id,day,JSON.stringify(report),mail?'Pending':'Local')
        if(mail){
          let status='Delivery failed'
          try{
            const url=new URL(mail)
            if(url.protocol!=='https:'||url.username||url.password)throw Error()
            const headers={'Content-Type':'application/json'}
            if(process.env.PL_REPORT_TOKEN)headers.Authorization='Bearer '+process.env.PL_REPORT_TOKEN
            const res=await fetch(url,{method:'POST',headers,body:JSON.stringify({to:s.email,subject:'PolicyLens daily report '+day,report}),signal:AbortSignal.timeout(12000),redirect:'error'})
            await res.body?.cancel()
            if(res.ok)status='Gateway accepted'
          }catch{}
          db.prepare('UPDATE digests SET status=? WHERE owner=? AND device=? AND day=?').run(status,owner,id,day)
        }
      }
    }
  }
  function start(){
    if(!folder&&!db.prepare('SELECT 1 FROM archive_policy LIMIT 1').get())return
    const tick=()=>daily().catch(()=>console.error('Check telemetry manifest and report storage.'))
    tick();setInterval(tick,3600000).unref()
  }
  return {authenticate,ingest,read,daily,start}
}
module.exports={createStreams,rates}
