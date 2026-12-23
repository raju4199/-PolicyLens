'use strict'
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto')
const {DatabaseSync}=require('node:sqlite')
const {promisify}=require('node:util')
const env=process.env
process.umask(0o077)
const dir=path.resolve(env.POLICYLENS_DATA||path.join(__dirname,'.portal'))
fs.mkdirSync(dir,{recursive:true,mode:0o700})
const db=new DatabaseSync(path.join(dir,'portal.sqlite'))
const {standardProfile,validateLibrary}=require('./library.js')
db.exec('CREATE TABLE IF NOT EXISTS libraries(owner TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)')
db.exec('CREATE TABLE IF NOT EXISTS checklists(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, title TEXT, version TEXT, release TEXT, vendor TEXT, family TEXT, payload TEXT, UNIQUE(owner,title,version,release,vendor,family))')
function libraryFor(user){
  const row=db.prepare('SELECT revision,payload FROM libraries WHERE owner=?').get(user)
  return row?{...JSON.parse(row.payload),revision:row.revision}:{revision:0,profiles:[standardProfile()],active:'Standard'}
}
db.exec('PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,salt TEXT,hash BLOB); CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY,owner TEXT,label TEXT,saved TEXT,format TEXT,rules INTEGER,high INTEGER,skipped INTEGER,payload TEXT); CREATE INDEX IF NOT EXISTS history ON audits(owner,id)')
const derive=(p,s)=>promisify(crypto.scrypt)(p,s,32,{N:131072,r:8,p:1,maxmem:192*1024*1024})
const token=()=>crypto.randomBytes(32).toString('base64url')
const sessions=new Map(),attempts=new Map()
const ops=require('./operations.cjs')(db,sessions,derive,token,s=>chatAccounts.drop(s))
if(!db.prepare('PRAGMA table_info(audits)').all().some(c=>c.name==='device_id'))db.exec('ALTER TABLE audits ADD COLUMN device_id INTEGER')
db.exec('CREATE INDEX IF NOT EXISTS device_history ON audits(owner,device_id,id)')
function saveAudit(owner,label,format,count,high,skipped,payload,deviceId=null){
  const next=db.prepare("SELECT 1+max(coalesce((SELECT max(id) FROM audits),0),coalesce((SELECT value FROM preferences WHERE key='lastAudit'),0)) AS id").get().id
  db.prepare("INSERT OR REPLACE INTO preferences VALUES('lastAudit',?)").run(next)
  db.prepare('INSERT INTO audits(id,owner,label,saved,format,rules,high,skipped,payload,device_id) VALUES(?,?,?,?,?,?,?,?,?,?)')
    .run(next,owner,label,new Date().toISOString(),format,count,high,skipped,payload,deviceId)
  return next
}
const collection=require('./collector.cjs').monitor(db,ops,libraryFor,saveAudit)
const streams=require('./stream.cjs').createStreams(db,ops)
const modelChat=require('./chat-gateway.cjs')
const chatAccounts=modelChat.accounts()
const sendChat=modelChat.gateway(db,ops,chatAccounts)
const pairing=modelChat.pairing(db,sessions)
const ttl=30*60*1000
const secure=!!env.TLS_CERT
const cookie=secure?'__Host-policy':'policy'
const host=env.HOST_IP||'127.0.0.1',port=Number(env.PORT||8834)
const expiry=setInterval(()=>{
  for(const [key,s] of sessions){
    if(s.until<Date.now()){chatAccounts.drop(s);sessions.delete(key)}
    else chatAccounts.status(s)
  }
  for(const [key,s] of attempts)if(s.until<Date.now())attempts.delete(key)
},60000)
expiry.unref()
const types={html:'text/html',js:'application/javascript',css:'text/css',csv:'text/csv',md:'text/plain'}
const allowed='chat-core.js chat-ui.js chat.css live.js policy-context.js fleet.js device-setup.js insights.js overview.js telemetry.js insights.css analysis-worker.js index.html audit.css app.js engine.js sets.js public-catalog.js device.js fortigate.js library.js governance.js profiles.js review.js audit.js views.js portal.js workspace.js workflows.js workspace.css portal.css DEPLOY.md README.md USER_GUIDE.md OPERATIONS.md CHAT.md sample.csv baseline.csv'.split(' ')
let busy=false
function validReport(r){
  const rank=n=>Number.isInteger(n)&&n>=0&&n<=5
  return r&&['CSV','Cisco ASA','PAN-OS','FortiGate'].includes(r.format)&&Array.isArray(r.rules)&&r.total>0&&r.total<=100000&&
    (r.rules.length||r.format==='FortiGate'&&r.coverage?.partial?.length===r.total)&&
    Array.isArray(r.warnings)&&Array.isArray(r.openPolicies)&&r.total===r.rules.length+r.warnings.length&&
    typeof r.reviewDate==='string'&&/^\d{4}-\d\d-\d\d$/.test(r.reviewDate)&&r.rules.every(x=>x&&Number.isInteger(x.index)&&rank(x.rank)&&
      ['Allow','Deny'].includes(x.action)&&['any','tcp','udp','icmp','sctp'].includes(x.protocol)&&typeof x.port==='string'&&/^(any|\d+(-\d+)?)$/.test(x.port)&&
      ['yes','no'].includes(x.enabled)&&['yes','no','unknown'].includes(x.logging)&&Array.isArray(x.findings)&&x.findings.every(f=>f&&rank(f.rank)))
}
async function serve(req,res){
  const url=req.url
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('Referrer-Policy','no-referrer')
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
  const reply=(status,data)=>{res.writeHead(status,{'Content-Type':'application/json'});res.end(JSON.stringify(data))}
  const fail=(status,error)=>reply(status,{error})
  if(url==='/api/mcp'){
    if(!secure||req.method!=='POST'||req.headers.origin||req.headers.cookie||req.headers['content-type']!=='application/json')return fail(403,'Local MCP bridge required.')
    try{
      let size=0
      const parts=[]
      for await(const chunk of req){
        if((size+=chunk.length)>4096)return fail(413,'Request too large')
        parts.push(chunk)
      }
      return pairing.request(req.headers.authorization,JSON.parse(Buffer.concat(parts).toString('utf8')),reply,fail)
    }catch{return fail(400,'Invalid MCP request or saved report.')}
  }
  const ingest=url.match(/^\/api\/ingest\/([\w-]{1,100})$/)
  if(ingest){
    if(!secure||req.method!=='POST'||req.headers.origin||req.headers['content-type']!=='application/json')return fail(403,'HTTPS collector required')
    try{
      const source=streams.authenticate(ingest[1],req.headers.authorization)
      if(!source)return fail(403,'Collector unavailable')
      const chunks=[]
      let n=0
      for await(const chunk of req){
        if((n+=chunk.length)>2000000)return fail(413,'Split this batch')
        chunks.push(chunk)
      }
      return reply(200,streams.ingest(source,JSON.parse(Buffer.concat(chunks).toString('utf8'))))
    }catch{return fail(400,'Invalid telemetry batch or source')}
  }
  const sid=(req.headers.cookie||'').split('; ').find(v=>v.startsWith(cookie+'='))?.split('=')[1]
  const session=sessions.get(sid)
  const user=session?.until>Date.now()?session.user:null
  const setCookie=value=>res.setHeader('Set-Cookie',cookie+'='+value+'; Path=/; HttpOnly; SameSite=Strict'+(secure?'; Secure':'')+(value?'':'; Max-Age=0'))
  if(req.method==='GET'){
    if(url==='/health')return reply(200,{ok:true})
    const file=url==='/'?'index.html':url.slice(1)
    if(allowed.includes(file)){
      let data=fs.readFileSync(path.join(__dirname,file),'utf8')
      if(file==='index.html')data=data.replace('<html lang="en">','<html lang="en" class="portal">').replace("default-src 'none';","default-src 'none'; connect-src 'self';")
      res.writeHead(200,{'Content-Type':types[file.split('.').pop()]+'; charset=utf-8'})
      return res.end(data)
    }
    if(url==='/api/session')return reply(200,{user})
  }else if(req.method!=='POST')return fail(405,'Method not allowed')
  if(req.method==='POST'&&(req.headers.origin!==(secure?'https':'http')+'://'+req.headers.host||req.headers['content-type']!=='application/json'||req.headers['x-policylens']!=='1'))return fail(403,'Invalid origin')
  if(!user&&!(url==='/api/login'&&req.method==='POST'))return fail(401,'Sign in again')
  if(user)session.until=Date.now()+ttl
  if(req.method==='GET'){
    if(url==='/api/checklists')return reply(200,db.prepare('SELECT id,title,version,release,vendor,family,json_array_length(payload,\'$.controls\') AS count FROM checklists WHERE owner=? ORDER BY title,version,release').all(user))
    const packId=url.match(/^\/api\/checklists\/(\d+)$/)?.[1]
    if(packId){
      const row=db.prepare('SELECT payload FROM checklists WHERE id=? AND owner=?').get(packId,user)
      return row?reply(200,JSON.parse(row.payload)):fail(404,'Checklist unavailable')
    }
    if(url==='/api/workspace')return reply(200,ops.snapshot(user))
    if(url==='/api/chat'){
      const admin=ops.roleOf(user)==='admin'
      return reply(200,{providers:admin?modelChat.configured():[],canLink:secure&&ops.roleOf(user)!=='viewer',
        accounts:admin&&secure?{...chatAccounts.status(session),codexAvailable:!!env.PL_CODEX_SOCKET}:null,links:pairing.status(sid)})
    }
    if(url==='/api/monitor')return reply(200,collection.status(user))
    if(url==='/api/live'||url.startsWith('/api/live?')){
      try{return reply(200,streams.read(user,new URLSearchParams(url.split('?')[1])))}
      catch{return fail(400,'Check telemetry source and device settings.')}
    }
    if(url==='/api/library')return reply(200,libraryFor(user))
    if(url==='/api/audits')return reply(200,db.prepare("SELECT a.id,label,saved,format,rules,high,skipped,device_id AS deviceId,json_extract(d.data,'$.name') AS deviceName FROM audits a LEFT JOIN resources d ON d.id=a.device_id AND d.owner=a.owner AND d.category='appliance' WHERE a.owner=? ORDER BY a.id DESC").all(user))
    const id=url.match(/^\/api\/audits\/(\d+)$/)?.[1]
    if(id){
      const row=db.prepare('SELECT payload FROM audits WHERE id=? AND owner=?').get(id,user)
      return row?reply(200,JSON.parse(row.payload)):fail(404,'Audit unavailable')
    }
    return fail(404,'Unknown path')
  }
  const chunks=[]
  let bytes=0
  for await(const chunk of req){
    if((bytes+=chunk.length)>(url==='/api/audits'?256000000:url==='/api/checklists'?20000000:url==='/api/library'||url==='/api/workspace'?1000000:4096))return fail(413,'Request too large')
    chunks.push(chunk)
  }
  let body
  try{body=JSON.parse(Buffer.concat(chunks).toString())}catch{return fail(400,'Invalid JSON')}
  if(!body)return fail(400,'Missing data')
  if(user&&ops.roleOf(user)==='viewer'&&url!=='/api/logout'&&url!=='/api/login')return fail(403,'Viewer access is read only')
  if(url==='/api/chat/link'&&secure)return pairing.link(sid,body,reply,fail)
  if(url==='/api/chat/account'){
    if(!secure||ops.roleOf(user)!=='admin')return fail(403,'A signed-in administrator and HTTPS are required.')
    return chatAccounts.connect(session,body,reply,fail)
  }
  if(url==='/api/chat')return sendChat(user,body,reply,fail,session)
  if(url==='/api/monitor'){
    if(ops.roleOf(user)!=='admin')return fail(403,'Administrator access required')
    if(body.sync===true){
      if(!env.PL_COLLECTION_DIR)return fail(400,'No collection sources configured')
      if(collection.status(user).busy)return fail(409,'A collection is already running')
      collection.sync(user).catch(()=>console.error('Collection could not complete'))
      return reply(202,{started:true})
    }
    if(!Number.isSafeInteger(body.id)||!collection.acknowledge(user,body.id))return fail(400,'Select an open alert')
    return reply(200,{ok:true})
  }
  if(url==='/api/checklists'){
    if(Number.isSafeInteger(body.remove)){
      db.prepare('DELETE FROM checklists WHERE id=? AND owner=?').run(body.remove,user)
      return reply(200,{ok:true})
    }
    const {title,version,release='',vendor,family,controls}=body
    const valid=(s,n)=>typeof s==='string'&&s.length<=n&&s.trim()===s&&!!s&&!/[\u0000-\u001f]/.test(s)
    if(!valid(title,512)||!valid(version,80)||(release!==''&&!valid(release,80))||
       !valid(vendor,40)||!valid(family,40)||!Array.isArray(controls)||!controls.length||controls.length>5000||
       controls.some(c=>!valid(c?.id,256)||!valid(c.title,512)||!Array.isArray(c.checks)||c.checks.length>50||
         c.checks.some(k=>!valid(k,32)))||new Set(controls.map(c=>c.id)).size!==controls.length)
      return fail(400,'Invalid checklist metadata or controls')
    const payload=JSON.stringify({title,version,...(release?{release}:{}),vendor,family,controls:controls.map(({id,title,checks})=>({id,title,checks}))})
    const row=db.prepare('INSERT OR IGNORE INTO checklists(owner,title,version,release,vendor,family,payload) VALUES(?,?,?,?,?,?,?)')
      .run(user,title,version,release,vendor,family,payload)
    return row.changes?reply(201,{id:row.lastInsertRowid}):fail(409,'That checklist version is already in your library.')
  }
  if(url==='/api/workspace')return ops.write(user,body,reply,fail)
  if(url==='/api/library'){
    const {profiles,active,revision}=body
    try{validateLibrary({profiles,active})}catch(e){return fail(400,e.message)}
    if(libraryFor(user).revision!==revision)return fail(409,'Profile library changed. Reload before editing again.')
    db.prepare('INSERT INTO libraries(owner,revision,payload) VALUES(?,?,?) ON CONFLICT(owner) DO UPDATE SET revision=excluded.revision,payload=excluded.payload')
      .run(user,revision+1,JSON.stringify({profiles,active}))
    return reply(200,libraryFor(user))
  }
  if(url==='/api/login'){
    const ip=req.socket.remoteAddress
    let counter=attempts.get(ip)
    if(!counter||counter.until<Date.now())attempts.set(ip,counter={count:0,until:Date.now()+300000})
    if(counter.count>=8||busy)return fail(429,'Please retry later. Failed sign-ins are limited for five minutes.')
    counter.count++
    if(typeof body.user!=='string'||typeof body.password!=='string')return fail(400,'Invalid input')
    const row=db.prepare('SELECT * FROM users WHERE name=?').get(body.user)
    busy=true
    let hash
    try{hash=await derive(body.password,row?.salt||token())}finally{busy=false}
    if(!row||!crypto.timingSafeEqual(hash,row.hash))return fail(401,'Incorrect username or password')
    attempts.delete(ip)
    chatAccounts.drop(session)
    sessions.delete(sid)
    const key=token()
    sessions.set(key,{user:row.name,until:Date.now()+ttl})
    setCookie(key)
    return reply(200,{user:row.name})
  }
  if(url==='/api/logout'){chatAccounts.drop(session);sessions.delete(sid);setCookie('');return reply(200,{ok:true})}
  if(url==='/api/audits'){
    const {label,report}=body
    if(typeof label!=='string'||!label.trim()||label.length>120||!validReport(report))return fail(400,'Invalid label or audit')
    const binding=report.coverage?.registration
    if(binding!=null){
      const d=ops.registration(user,binding.id)
      const matches=r=>r.deviceKey===d.name&&(r.domain||'')===d.domain&&r.registrationId===d.id
      const partial=report.coverage.partial||[]
      if(!d||d.platform!==report.format||report.coverage.deviceKey!==d.name||(report.coverage.domain||'')!==d.domain||
        !report.rules.every(matches)||!Array.isArray(partial)||!partial.every(r=>r&&matches(r)))
        return fail(400,'Check the registered device, format and virtual scope. Reimport the correct export.')
      report.coverage.registration=d
    }
    const id=saveAudit(user,label.trim(),report.format,report.rules.length,report.rules.filter(r=>r.rank>=4).length,report.warnings.length,JSON.stringify(report),binding?.id)
    return reply(201,{id})
  }
  if(url==='/api/remove'&&Number.isSafeInteger(body.id)){
    db.prepare('DELETE FROM collection_runs WHERE audit=? AND owner=?').run(body.id,user)
    db.prepare('DELETE FROM audits WHERE id=? AND owner=?').run(body.id,user)
    return reply(200,{ok:true})
  }
  fail(404,'Unknown path')
}
async function main(){
  const [, ,cmd,name]=process.argv
  if(cmd==='backup'){
    const folder=path.join(dir,'private-backup')
    fs.mkdirSync(folder,{mode:0o700,recursive:true})
    const file=path.join(folder,'portal-'+Date.now()+'-'+crypto.randomUUID()+'.sqlite')
    await require('node:sqlite').backup(db,file)
    const snapshot=new DatabaseSync(file,{readOnly:true})
    try{
      if(snapshot.prepare('PRAGMA integrity_check').get().integrity_check!=='ok')
        throw Error('Backup failed its integrity check')
    }finally{snapshot.close()}
    console.log(file)
    return
  }
  if(cmd==='grant-admin'){
    if(!db.prepare("UPDATE users SET role='admin' WHERE name=?").run(name).changes)throw Error('Unknown account')
    console.log('Role updated. Restart the service to invalidate sessions.')
    return
  }
  if(cmd==='add-user'||cmd==='reset-user'){
    if(!/^[a-z0-9._-]{2,40}$/i.test(name||''))throw Error('Provide a username (2-40 letters, numbers, dots, underscores or hyphens)')
    const salt=token(),password=token().slice(0,24)
    const sql=cmd==='add-user'?'INSERT OR IGNORE INTO users(salt,hash,name) VALUES(?,?,?)':'UPDATE users SET salt=?,hash=? WHERE name=?'
    if(!db.prepare(sql).run(salt,await derive(password,salt),name).changes)throw Error('Check username and command')
    if(cmd==='add-user'&&name==='admin')db.prepare("UPDATE users SET role='admin' WHERE name=?").run(name)
    console.log('Username: '+name+'\nPassword: '+password)
    return
  }
  if(cmd)throw Error('Unknown command')
  if(!db.prepare('SELECT 1 FROM users LIMIT 1').get()){
    if(env.POLICYLENS_ALLOW_EMPTY!=='1')throw Error('Create an account first with node server.cjs add-user admin')
    console.log('First start: docker compose exec portal node server.cjs add-user admin')
  }
  if(!secure&&host!=='127.0.0.1')throw Error('TLS_CERT and TLS_KEY required for VM access')
  const handler=(req,res)=>serve(req,res).catch(()=>{if(!res.headersSent)res.writeHead(500);res.end()})
  const server=secure?require('node:https').createServer({cert:fs.readFileSync(env.TLS_CERT),key:fs.readFileSync(env.TLS_KEY)},handler):require('node:http').createServer(handler)
  server.requestTimeout=30000
  collection.start()
  streams.start()
  server.listen(port,host,()=>console.log('PolicyLens '+(secure?'https':'http')+'://'+host+':'+server.address().port))
}
main().catch(e=>{console.error(e.message);process.exitCode=1})
