'use strict'
const roles=['analyst','reviewer','viewer','admin']
const names=['SERVICENOW','SIEM','WEBHOOK','FIREWALL']
const text=(v,max=120)=>typeof v==='string'&&!!v.trim()&&v.length<=max
const now=()=>new Date().toISOString()
function operations(db,sessions,derive,token){
  if(!db.prepare('PRAGMA table_info(users)').all().some(c=>c.name==='role')){
    db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'analyst'; UPDATE users SET role='admin' WHERE name='admin'")
  }
  db.exec('CREATE TABLE IF NOT EXISTS resources(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, category TEXT, data TEXT); CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, state TEXT, data TEXT); CREATE TABLE IF NOT EXISTS preferences(key TEXT PRIMARY KEY, value INTEGER)')
  const roleOf=user=>db.prepare('SELECT role FROM users WHERE name=?').get(user)?.role
  const audit=(user,id)=>db.prepare('SELECT * FROM audits WHERE owner=? AND id=?').get(user,id)
  const adminDays=()=>db.prepare("SELECT value FROM preferences WHERE key='days'").get()?.value||90
  const publicRule=r=>({index:r.index,id:r.id,policy:r.policy,from:r.from,to:r.to,source:r.source,destination:r.destination,
    protocol:r.protocol,ports:r.serviceLabel||r.port,action:r.action,enabled:r.enabled,logging:r.logging,rank:r.rank})
  const links=()=>Object.fromEntries(names.map(n=>[n,!!process.env['PL_'+n+'_URL']]))
  function snapshot(user){
    const role=roleOf(user)
    const resources=db.prepare('SELECT id,category,data FROM resources WHERE owner=? ORDER BY id DESC').all(user).map(x=>({...x,data:JSON.parse(x.data)}))
    const requests=db.prepare('SELECT * FROM requests WHERE owner=? OR ? ORDER BY id DESC').all(user,+['reviewer','admin'].includes(role)).map(x=>({...x,data:JSON.parse(x.data)}))
    return {role,resources,requests,days:adminDays(),links:links(),users:role==='admin'?db.prepare('SELECT name,role FROM users ORDER BY name').all():[]}
  }
  async function write(user,b,reply,fail){
    const role=roleOf(user),admin=role==='admin',bad=msg=>fail(400,msg),forbidden=()=>fail(403,'Insufficient permissions')
    if(role==='viewer'||!role)return forbidden()
    const {op,id}=b
    if(op==='user'||op==='role'||op==='settings'){
      if(!admin)return forbidden()
      if(op==='settings'){
        if(!Number.isInteger(b.days)||b.days<1||b.days>3650)return bad('Select 1–3650 days.')
        db.prepare("INSERT OR REPLACE INTO preferences VALUES ('days',?)").run(b.days)
      }else{
        if(!text(b.name,40)||!/^[a-z0-9._-]{2,40}$/i.test(b.name)||!roles.includes(b.role)||b.name===user)return bad('Invalid username or role. You cannot change your own role.')
        if(op==='user'){
          const salt=token(),password=token().slice(0,24)
          const hash=await derive(password,salt)
          if(roleOf(user)!=='admin')return forbidden()
          if(!db.prepare('INSERT OR IGNORE INTO users(name,salt,hash,role) VALUES(?,?,?,?)').run(b.name,salt,hash,b.role).changes)return bad('Account already exists.')
          return reply(200,{password})
        }
        if(!db.prepare('UPDATE users SET role=? WHERE name=?').run(b.role,b.name).changes)return bad('Unknown account')
        for(const [sid,s] of sessions)if(s.user===b.name)sessions.delete(sid)
      }
    }else if(op==='resource'){
      const {category,data}=b
      if(!['device','application','mapping','path'].includes(category)||!data||!text(data.name)||JSON.stringify(data).length>16000)return bad('Check name and resource size.')
      if(['application','device'].includes(category)){
        const a=audit(user,data.audit)
        if(!a)return bad('Choose a saved audit.')
        if(category==='application'){
          const records=JSON.parse(a.payload).rules.map(r=>r.index)
          if(!Array.isArray(data.records)||!data.records.length||!data.records.every(n=>records.includes(n)))return bad('Provide valid record numbers from the saved audit.')
        }
      }
      db.prepare('INSERT INTO resources(owner,category,data) VALUES(?,?,?)').run(user,category,JSON.stringify(data))
    }else if(op==='forget'){
      db.prepare('DELETE FROM resources WHERE owner=? AND id=?').run(user,id)
    }else if(op==='submit'){
      const a=audit(user,b.audit)
      if(!a||!text(b.reason,800)||!['Recertify','Disable','Enable logging','Deny'].includes(b.change))return bad('Select a saved audit, action and justification.')
      const result=JSON.parse(a.payload),r=result.rules.find(x=>x.index===b.record)
      if(!r)return bad('Unknown record number.')
      const changes={'Disable':['enabled','no'],'Enable logging':['logging','yes'],'Deny':['action','Deny']}
      const [field,value]=changes[b.change]||[]
      if(field&&(!r.stableId||result.warnings.length||result.rules.filter(x=>x.stableId===r.stableId&&x.policy===r.policy).length!==1||r[field]===value))return bad('Changes require a complete import, unique stable ID and a different target state.')
      const data={audit:a.id,label:a.label,format:a.format,created:now(),reason:b.reason,change:b.change,rule:publicRule(r),field,value,
        due:new Date(Date.now()+adminDays()*86400000).toISOString().slice(0,10)}
      db.prepare("INSERT INTO requests(owner,state,data) VALUES(?,'Pending',?)").run(user,JSON.stringify(data))
    }else if(op==='decide'||op==='validate'){
      const item=db.prepare('SELECT * FROM requests WHERE id=?').get(id)
      if(!item)return bad('Unknown request')
      const data=JSON.parse(item.data)
      let state
      if(op==='decide'){
        if(!['reviewer','admin'].includes(role)||item.owner===user)return forbidden()
        if(item.state!=='Pending'||!['Approved','Rejected'].includes(b.decision)||!text(b.note,600))return bad('A pending request and decision note are required.')
        state=b.decision==='Approved'&&data.change==='Recertify'?'Certified':b.decision
        Object.assign(data,{reviewer:user,note:b.note,decided:now()})
      }else{
        if(item.owner!==user||item.state!=='Approved')return forbidden()
        const newer=audit(user,b.audit)
        if(!newer||newer.id===data.audit||newer.saved<=data.decided||newer.format!==data.format)return bad('Select a new audit saved after approval in the same format.')
        const report=JSON.parse(newer.payload)
        const matches=report.rules.filter(x=>x.stableId===data.rule.id&&x.policy===data.rule.policy)
        if(report.simulation||report.warnings.length||matches.length!==1)return bad('Need a complete new report and one matching stable rule ID.')
        const after=publicRule(matches[0])
        if(after[data.field]!==data.value||['source','destination','protocol','ports','from','to','action','enabled','logging'].some(k=>k!==data.field&&after[k]!==data.rule[k]))return bad('Snapshot differs from the approved target. Review match fields and action.')
        state='Validated'
        Object.assign(data,{validated:now(),validationAudit:newer.id})
      }
      db.prepare('UPDATE requests SET state=?,data=? WHERE id=?').run(state,JSON.stringify(data),id)
    }else if(op==='connect'){
      if(!admin||!names.includes(b.kind))return forbidden()
      const prefix='PL_'+b.kind,endpoint=process.env[prefix+'_URL']
      if(!endpoint||!endpoint.startsWith('https://'))return bad('Configure a fixed HTTPS endpoint on the server first.')
      const headers={Accept:'application/json'}
      if(process.env[prefix+'_TOKEN'])headers.Authorization='Bearer '+process.env[prefix+'_TOKEN']
      const options={signal:AbortSignal.timeout(12000),redirect:'error',headers}
      if(b.kind!=='FIREWALL'){
        const a=audit(user,b.audit)
        if(!a||b.confirm!==true)return bad('Confirm summary delivery for a saved audit.')
        const summary={audit:a.id,format:a.format,rules:a.rules,high:a.high,skipped:a.skipped,saved:a.saved}
        options.method='POST'
        headers['Content-Type']='application/json'
        options.body=JSON.stringify(b.kind==='SERVICENOW'?{short_description:'PolicyLens audit '+a.id+' review',description:JSON.stringify(summary)}:summary)
      }
      try{
        const response=await fetch(endpoint,options)
        if(!response.ok)return bad('Connector returned HTTP '+response.status)
        if(b.kind==='FIREWALL'){
          let size=0
          const bytes=[]
          for await(const chunk of response.body){
            size+=chunk.length
            if(size>100000000)return bad('Export exceeds 100 MB')
            bytes.push(chunk)
          }
          return reply(200,{config:Buffer.concat(bytes).toString('utf8')})
        }
        await response.body?.cancel()
        return reply(200,{status:response.status})
      }catch{return bad('Connector request failed. Check HTTPS, credentials and server reachability.')}
    }else return bad('Unknown operation')
    return reply(200,{ok:true})
  }
  return {roleOf,snapshot,write}
}
module.exports=operations
