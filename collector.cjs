'use strict'
// Only server-configured inputs. There is no client-controlled URL or path.
const fs=require('node:fs'),path=require('node:path')
const {Worker,isMainThread,parentPort,workerData}=require('node:worker_threads')
const {createHash}=require('node:crypto')
const {trafficSummary}=require('./telemetry.js')
const fleet=require('./fleet.js')
const now=()=>new Date().toISOString()
async function notify(device,audit,summary){
  const url=new URL(process.env.PL_WEBHOOK_URL)
  if(url.protocol!=='https:'||url.username||url.password)throw Error('Expected HTTPS webhook')
  const headers={'Content-Type':'application/json'}
  if(process.env.PL_WEBHOOK_TOKEN)headers.Authorization='Bearer '+process.env.PL_WEBHOOK_TOKEN
  const {total,high,off,skipped,due,exceptionDue,logError,scores}=summary
  const res=await fetch(url,{method:'POST',headers,redirect:'error',signal:AbortSignal.timeout(12000),
    body:JSON.stringify({device,audit,at:now(),total,high,off,skipped,due,exceptionDue,logError,scores})})
  await res.body?.cancel()
  if(!res.ok)throw Error('Summary delivery failed')
}
function readFile(folder,name,limit,optional=false){
  const file=path.join(folder,name)
  if(optional&&!fs.existsSync(file))return
  const stat=fs.lstatSync(file)
  if(!stat.isFile()||stat.size>limit)throw Error('Input file is unavailable or too large.')
  return fs.readFileSync(file,'utf8')
}
async function getExport(owner,registration){
  const url=new URL(registration?fleet.exportURL(owner,registration):process.env.PL_FIREWALL_URL)
  if(url.protocol!=='https:'||url.username||url.password)throw Error('Invalid configured export endpoint.')
  const headers=process.env.PL_FIREWALL_TOKEN?{Authorization:'Bearer '+process.env.PL_FIREWALL_TOKEN}:{}
  const res=await fetch(url,{headers,redirect:'error',signal:AbortSignal.timeout(30000)})
  if(!res.ok)throw Error('Export unavailable.')
  const chunks=[]
  let size=0
  for await(const chunk of res.body){
    if((size+=chunk.length)>100000000)throw Error('Export too large.')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}
async function processSnapshot({folder,source,profile,revision,lastHash,registration}){
  const {key,device,vdom,remote,localTime}=source
  const input=remote?await getExport(source.owner,registration):readFile(folder,key+'.conf',100000000)
  const evidence=readFile(folder,key+'.csv',100000000,true)
  const log=readFile(folder,key+'.log',32000000,true)
  const today=now().slice(0,10)
  const hash=createHash('sha256')
  for(const value of [input,evidence,log,JSON.stringify([source,revision,profile,today,registration])]){
    hash.update(String(value?.length)+':')
    if(value)hash.update(value)
  }
  const digest=hash.digest('hex')
  if(digest===lastHash)return {digest}
  if(input.trimStart().startsWith('<'))throw Error('XML requires an interactive browser import.')
  // Load the exact same parser and analyzer scripts used by the browser.
  const code=['engine','sets','device','fortigate','library','governance','review','audit','insights']
    .map(name=>fs.readFileSync(path.join(__dirname,name+'.js'),'utf8')).join('\n')
  const {parsePolicy,assess,eligibleScores}=Function(code+'\nreturn {parsePolicy,assess,eligibleScores}')()
  const parsed=parsePolicy(input,evidence,{...(registration?fleet.context(registration):{device,vdom}),local:localTime,collectedUTC:source.collectedUTC})
  const report=assess(parsed,today,profile)
  report.revision=revision
  report.source=device+(vdom?' / '+vdom:'')
  report.collection={key,collected:now(),group:source.group||''}
  let logError=false
  if(log!=null){
    try{
      if(registration&&registration.platform!=='FortiGate')throw Error('Unsupported device log format.')
      report.telemetry=trafficSummary(log,{domain:vdom,deviceKey:source.logDevice||device},false)
    }
    catch{logError=true}
  }
  const snapshot=report.coverage.snapshot?.time
  const due=new Date(Date.now()+30*86400000).toISOString().slice(0,10)
  const configHash=createHash('sha256').update(input).digest('hex')
  const summary={total:report.total,high:0,disabled:0,off:0,due:0,exceptionDue:0,skipped:report.warnings.length,configHash,
    lastLog:report.telemetry?.last,events:report.telemetry?.parsed,logError,snapshot,
    scores:eligibleScores(report).map(x=>x.base?Math.round(x.n*100/x.base):null)}
  for(const r of report.rules){
    if(r.rank>=4)summary.high++
    if(r.enabled==='no')summary.disabled++
    else{
      if(r.logging==='no')summary.off++
      if(r.expires&&r.expires<=due)summary.due++
      if(r.excepted.some(x=>x.until<=due))summary.exceptionDue++
    }
  }
  for(const p of report.coverage.partial||[]){
    if(p.status==='disable')summary.disabled++
    else if(p.logging==='disable')summary.off++
  }
  const payload=JSON.stringify(report)
  if(Buffer.byteLength(payload)>256000000)throw Error('Report too large.')
  return {digest,payload,summary,format:report.format,count:report.rules.length}
}
function runWorker(data){
  return new Promise((resolve,reject)=>{
    const worker=new Worker(__filename,{workerData:data,resourceLimits:{maxOldGenerationSizeMb:1024}})
    const timer=setTimeout(()=>{worker.terminate();reject(Error('Collection timeout'))},180000)
    worker.once('message',result=>result.error?reject(Error('Collection failed')):resolve(result))
    worker.once('error',reject)
    worker.once('exit',code=>{clearTimeout(timer);if(code)reject(Error('Worker stopped'))})
  })
}
function monitor(db,ops,libraryFor,save,folder=process.env.PL_COLLECTION_DIR){
  db.exec("CREATE TABLE IF NOT EXISTS collection_state(owner TEXT,device TEXT,status TEXT,checked TEXT,hash TEXT,lastId INTEGER,PRIMARY KEY(owner,device)); CREATE TABLE IF NOT EXISTS collection_runs(owner TEXT,device TEXT,audit INTEGER PRIMARY KEY,saved TEXT,summary TEXT); CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT,device TEXT,issue TEXT,created TEXT,ack TEXT,audit INTEGER)")
  const sources=()=>{
    if(!folder)return []
    if(!fs.existsSync(path.join(folder,'sources.json'))&&fs.existsSync(path.join(folder,'telemetry.json')))return []
    const list=JSON.parse(readFile(folder,'sources.json',100000))
    if(!Array.isArray(list)||list.length>100)throw Error('Invalid source list')
    const seen=new Set()
    for(const s of list){
      if(!s||typeof s.key!=='string'||!/^[\w-]{1,64}$/.test(s.key)||seen.has(s.key)||
        typeof s.device!=='string'||!s.device.trim()||s.device.length>80||typeof s.owner!=='string'||
        s.registrationId!=null&&(!Number.isSafeInteger(s.registrationId)||s.registrationId<1)||
        [s.remote,s.expectLogs,s.sendSummary].some(x=>x!=null&&typeof x!=='boolean')||
        s.highThreshold!=null&&(!Number.isSafeInteger(s.highThreshold)||s.highThreshold<1)||
        [s.group,s.localTime,s.collectedUTC,s.vdom,s.logDevice].some(x=>x!=null&&(typeof x!=='string'||x.length>100)))throw Error('Invalid source')
      seen.add(s.key)
    }
    return list
  }
  function alert(owner,key,issue,audit){
    if(!db.prepare('UPDATE notices SET audit=? WHERE owner=? AND device=? AND issue=? AND ack IS NULL').run(audit||null,owner,key,issue).changes)
      db.prepare('INSERT INTO notices(owner,device,issue,created,audit) VALUES(?,?,?,?,?)').run(owner,key,issue,now(),audit||null)
  }
  let busy=false
  async function sync(user){
    if(busy)return false
    busy=true
    try{
      for(const source of sources()){
        const {owner,key}=source
        if(user&&owner!==user||ops.roleOf(owner)!=='admin')continue
        const prior=db.prepare('SELECT s.*,a.id AS existing FROM collection_state s LEFT JOIN audits a ON a.id=s.lastId AND a.owner=s.owner WHERE s.owner=? AND device=?').get(owner,key)
        let id=prior?.existing||null,digest=id?prior.hash:null,status='Current'
        try{
          const library=libraryFor(owner)
          const registration=source.registrationId&&ops.registration(owner,source.registrationId)
          if(source.registrationId&&(!registration||registration.name!==source.device||registration.domain!==(source.vdom||'')))throw Error('Check registered device and virtual scope.')
          const result=await runWorker({folder,source,registration,profile:library.profiles.find(p=>p.name===library.active),revision:library.revision,lastHash:digest})
          if(ops.roleOf(owner)!=='admin')continue
          if(registration&&!ops.registration(owner,registration.id))throw Error('Device removed during collection.')
          if(result.payload){
            const m=result.summary,previous=db.prepare('SELECT summary FROM collection_runs WHERE owner=? AND audit=?').get(owner,id)
            db.exec('BEGIN IMMEDIATE')
            try{
              const newId=save(owner,source.device+(source.vdom?' / '+source.vdom:''),result.format,result.count,m.high,m.skipped,result.payload,registration?.id)
              db.prepare('INSERT INTO collection_runs VALUES(?,?,?,?,?)').run(owner,key,newId,now(),JSON.stringify(m))
              if(m.high>=(source.highThreshold||1))alert(owner,key,'High severity threshold reached',newId)
              if(m.skipped)alert(owner,key,'Incomplete traffic model',newId)
              if(m.off)alert(owner,key,'Logging disabled on enabled rules',newId)
              if(m.due||m.exceptionDue)alert(owner,key,'Policy or exception due within 30 days',newId)
              if(m.logError)alert(owner,key,'Unusable log segment',newId)
              if(previous){
                const old=JSON.parse(previous.summary)
                if(old.configHash!==m.configHash)alert(owner,key,'Configuration file changed',newId)
                if(old.total!==m.total)alert(owner,key,'Configured rule count changed',newId)
                if(m.scores.some((v,i)=>v!=null&&old.scores[i]!=null&&v<old.scores[i]))alert(owner,key,'Review ratio decreased',newId)
              }
              db.exec('COMMIT');id=newId;digest=result.digest
            }catch(e){db.exec('ROLLBACK');throw e}
            if(source.sendSummary===true&&process.env.PL_ALLOW_SCHEDULED_WEBHOOK==='1'){
              try{await notify(key,id,m)}catch{alert(owner,key,'Scheduled summary delivery failed',id)}
            }
          }
          const latest=db.prepare('SELECT summary FROM collection_runs WHERE audit=? AND owner=?').get(id,owner)
          if(latest){
            const {lastLog,snapshot}=JSON.parse(latest.summary)
            if(source.expectLogs&&(!lastLog||Date.now()-Date.parse(lastLog)>3600000))alert(owner,key,'No recent timed events',id)
            if(snapshot&&Date.now()-Date.parse(snapshot)>86400000)alert(owner,key,'Evidence older than 24 hours',id)
          }
        }catch{status='Failed';alert(owner,key,'Collection failed. Verify input format, evidence and service access.',id)}
        db.prepare('INSERT OR REPLACE INTO collection_state VALUES(?,?,?,?,?,?)').run(owner,key,status,now(),digest,id)
      }
      return true
    }finally{busy=false}
  }
  const minutes=Number(process.env.PL_COLLECTION_MINUTES||60)
  function start(){
    if(!folder)return
    if(!Number.isInteger(minutes)||minutes<5||minutes>10080)throw Error('Check PL_COLLECTION_MINUTES')
    const tick=()=>sync().catch(()=>console.error('Check collection directory and sources.json'))
    tick();setInterval(tick,minutes*60000).unref()
  }
  function status(user){
    const admin=ops.roleOf(user)==='admin'
    const runs=db.prepare('SELECT r.* FROM collection_runs r JOIN audits a ON a.id=r.audit AND a.owner=r.owner WHERE r.owner=? ORDER BY r.audit DESC LIMIT 250').all(user)
    const state=db.prepare('SELECT device,status,checked,lastId FROM collection_state WHERE owner=?').all(user)
    return {admin,busy:admin&&busy,active:!!folder,minutes,
      devices:sources().filter(x=>x.owner===user).map(x=>({key:x.key,label:x.device,group:x.group,vdom:x.vdom,...state.find(y=>y.device===x.key)})),
      runs:runs.map(r=>({...r,summary:JSON.parse(r.summary)})),
      notices:db.prepare('SELECT * FROM notices WHERE owner=? ORDER BY ack IS NULL DESC,id DESC LIMIT 250').all(user)}
  }
  function acknowledge(owner,id){
    return !!db.prepare('UPDATE notices SET ack=? WHERE owner=? AND id=? AND ack IS NULL').run(now(),owner,id).changes
  }
  return {start,status,sync,acknowledge}
}
if(!isMainThread)processSnapshot(workerData).then(r=>parentPort.postMessage(r),()=>parentPort.postMessage({error:true}))
module.exports={monitor,processSnapshot,notify}
