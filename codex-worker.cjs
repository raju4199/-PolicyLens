'use strict'
// Dedicated container. Only the private socket is shared with the portal.
// The official app-server owns login and has a separate temporary home per session.
const fs=require('node:fs'),http=require('node:http')
const {spawn}=require('node:child_process')
const {createInterface}=require('node:readline')
const socket='/run/policylens/chat.sock'
function launch(){
  const home=fs.mkdtempSync('/tmp/lens-')
  const cwd=home+'/empty'
  fs.mkdirSync(cwd)
  const disabled=['shell_tool','unified_exec','apps','plugins','browser_use','view_image','multi_agent','memories','workspace_dependencies','code_mode']
  const args=['app-server','--listen','stdio://','-c','web_search="disabled"','-c','analytics.enabled=false','-c','cli_auth_credentials_store="file"',
    ...disabled.flatMap(name=>['-c','features.'+name+'=false'])]
  const child=spawn('/opt/codex',args,{cwd,env:{HOME:home,CODEX_HOME:home,PATH:'/usr/local/bin:/usr/bin:/bin',LANG:'C.UTF-8'},stdio:['pipe','pipe','ignore']})
  child.once('close',()=>fs.rmSync(home,{recursive:true,force:true}))
  return {child,cwd}
}
function client({child,cwd}=launch()){
  const waiting=new Map()
  let seq=0,closed=false,challenge,ready=false,turn
  const send=data=>child.stdin.write(JSON.stringify(data)+'\n')
  const call=(method,params)=>new Promise((resolve,reject)=>{
    if(closed)return reject(Error('Session closed'))
    const id=++seq
    const timer=setTimeout(()=>{waiting.delete(id);reject(Error('No reply'));stop()},20000)
    waiting.set(id,(result,error)=>{
      clearTimeout(timer)
      if(error)reject(Error('Request failed'))
      else resolve(result)
    })
    send({id,method,params})
  })
  function stop(){
    if(closed)return
    closed=true
    ready=false
    for(const pending of waiting.values())pending(null,true)
    waiting.clear()
    turn?.end(false)
    if(child.exitCode==null)child.kill('SIGKILL')
  }
  child.on('error',stop)
  child.on('exit',stop)
  child.stdin.on('error',stop)
  createInterface({input:child.stdout}).on('line',line=>{
    if(closed)return
    try{
      const {id,result,error,method,params:p}=JSON.parse(line)
      if(id!=null){
        // Refuse all server-initiated requests, including tool approval.
        if(method)return send({id,error:{code:-32601,message:'Unavailable'}})
        waiting.get(id)?.(result,error);waiting.delete(id)
        return
      }
      if(method==='account/login/completed'&&challenge&&p.loginId===challenge){
        if(!p.success)return stop()
        ready=true
        challenge=null
      }
      if(!turn||p?.threadId!==turn.thread)return
      if(method==='item/completed'&&p.item.type==='agentMessage'&&typeof p.item.text==='string')
        turn.answer=p.item.text.trim().slice(0,8000)
      if(method==='turn/completed')turn.end(p.turn.status==='completed')
    }catch{stop()}
  })
  async function initialize(){
    await call('initialize',{clientInfo:{name:'policylens',title:'PolicyLens',version:'1.0.0'}})
    send({method:'initialized',params:{}})
  }
  async function login(){
    await initialize()
    const result=await call('account/login/start',{type:'chatgptDeviceCode'})
    if(result.type!=='chatgptDeviceCode'||result.verificationUrl!=='https://auth.openai.com/codex/device'||
       !/^[A-Z0-9-]{6,24}$/i.test(result.userCode)||!result.loginId)throw Error('Invalid response')
    challenge=result.loginId
    return result.userCode
  }
  async function answer(input,instructions){
    if(!ready||turn)throw Error('Sign in first')
    const {thread}=await call('thread/start',{cwd,ephemeral:true,sandbox:'read-only',approvalPolicy:'never',baseInstructions:instructions})
    return new Promise((resolve,reject)=>{
      const timeout=setTimeout(stop,75000)
      const current=turn={thread:thread.id,answer:'',end(ok){
        if(turn!==current)return
        clearTimeout(timeout)
        turn=null
        if(ok&&current.answer)resolve(current.answer)
        else reject(Error('No model answer'))
        if(!closed)call('thread/unsubscribe',{threadId:thread.id}).catch(()=>{})
      }}
      call('turn/start',{threadId:thread.id,input:[{type:'text',text:input}],approvalPolicy:'never',
        sandboxPolicy:{type:'readOnly',networkAccess:false,access:{type:'restricted',includePlatformDefaults:false,readableRoots:[cwd]}}
      }).catch(()=>current.end(false))
    })
  }
  return {initialize,login,answer,stop,get state(){return closed?'closed':ready?'ready':'pending'}}
}
function service(make=client,clock=Date.now){
  const pool=new Map()
  function close(key){
    pool.get(key)?.app.stop()
    pool.delete(key)
  }
  function prune(){
    for(const [key,s] of pool)if(clock()>=s.until||s.app.state==='closed')close(key)
  }
  async function handle({key,action,input,instructions}){
    prune()
    if(!/^[0-9a-f]{64}$/.test(key))throw Error()
    if(action==='stop'){close(key);return {}}
    if(action==='start'){
      if(pool.size>=4||pool.has(key))throw Error()
      const s={app:make(),until:clock()+600000}
      pool.set(key,s)
      try{return {code:await s.app.login(),until:s.until}}
      catch{close(key);throw Error()}
    }
    const s=pool.get(key)
    if(!s)return {state:'closed'}
    if(s.app.state==='ready'&&!s.started){s.started=true;s.until=clock()+1800000}
    if(action==='status')return {state:s.app.state,until:s.until}
    if(action!=='ask'||!s.started||s.busy||typeof input!=='string'||typeof instructions!=='string')throw Error()
    s.busy=true
    try{return {message:await s.app.answer(input,instructions)}}
    finally{s.busy=false}
  }
  return {handle,prune}
}
if(require.main===module){
  process.umask(0o077)
  const worker=service()
  setInterval(worker.prune,5000).unref()
  if(fs.existsSync(socket))fs.unlinkSync(socket)
  http.createServer(async(req,res)=>{
    try{
      if(req.method!=='POST'||req.url!=='/')throw Error()
      let body=''
      req.setEncoding('utf8')
      for await(const chunk of req){body+=chunk;if(body.length>64000)throw Error()}
      const result=await worker.handle(JSON.parse(body))
      res.end(JSON.stringify(result))
    }catch{res.writeHead(400);res.end('{}')}
  }).listen(socket)
}
module.exports={client,service}
