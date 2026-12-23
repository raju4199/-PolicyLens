'use strict'
// Run on a trusted collector beside a sanitized, append-only FortiGate log.
// No network listener and no direct access to the firewall.
const fs=require('node:fs'),crypto=require('node:crypto')
const digest=b=>crypto.createHash('sha256').update(b).digest('hex')
function readBatch(file,state){
  const fd=fs.openSync(file,'r')
  try{
    const info=fs.fstatSync(fd)
    if(!info.isFile())throw Error('Expected a regular log file')
    const identity=info.dev+'-'+info.ino+'-'+info.birthtimeMs
    const read=(start,len)=>{
      const buf=Buffer.alloc(len)
      return buf.subarray(0,fs.readSync(fd,buf,0,len,start))
    }
    const mark=at=>digest(read(Math.max(0,at-128),Math.min(at,128)))
    let offset=state.offset||0
    if(state.identity!==identity||info.size<offset||state.mark!==mark(offset))offset=0
    const buf=read(offset,Math.min(480000,info.size-offset)),lines=[]
    let next=0
    while(lines.length<1000){
      const stop=buf.indexOf(10,next)
      if(stop===-1)break
      lines.push(buf.subarray(next,stop).toString('utf8').replace(/\r$/,''))
      next=stop+1
    }
    if(!next&&buf.length>=480000)throw Error('Oversized log line')
    return {identity,offset:offset+next,mark:mark(offset+next),lines}
  }finally{fs.closeSync(fd)}
}
async function relay(env=process.env){
  const url=new URL(env.PL_INGEST_URL)
  if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||!/^\/api\/ingest\/[\w-]+$/.test(url.pathname)||
    !env.PL_LOG_FILE||!env.PL_CURSOR||!env.PL_INGEST_TOKEN||env.PL_INGEST_TOKEN.length<32)throw Error('Check relay configuration')
  const state=fs.existsSync(env.PL_CURSOR)?JSON.parse(fs.readFileSync(env.PL_CURSOR,'utf8')):{}
  const {lines,...position}=readBatch(env.PL_LOG_FILE,state)
  function save(){
    fs.writeFileSync(env.PL_CURSOR+'.new',JSON.stringify(state),{mode:0o600})
    fs.renameSync(env.PL_CURSOR+'.new',env.PL_CURSOR)
  }
  const send=async body=>{
    const payload=JSON.stringify(body)
    const res=await fetch(url,{method:'POST',redirect:'error',signal:AbortSignal.timeout(12000),
      headers:{'Content-Type':'application/json',Authorization:'Bearer '+env.PL_INGEST_TOKEN},
      body:JSON.stringify({...body,batch:digest(payload)})})
    if(!res.ok)throw Error('Collector returned HTTP '+res.status)
    const result=await res.json()
    if(result.rejected)console.warn(result.rejected+' records rejected. Check timestamps, format and source.')
  }
  if(lines.length){
    await send({lines,position})
    Object.assign(state,position)
    save()
  }
  if(env.PL_HEALTH_FILE&&fs.existsSync(env.PL_HEALTH_FILE)){
    const health=JSON.parse(fs.readFileSync(env.PL_HEALTH_FILE,'utf8'))
    if(health.observedUTC!==state.health){
      await send({health,lines:[]})
      state.health=health.observedUTC
      save()
    }
  }
}
if(require.main===module){
  const work=async()=>{
    try{await relay()}catch{console.error('Relay failed. Check input files, scope, certificate and delivery configuration.')}
    setTimeout(work,5000)
  }
  work()
}
module.exports={readBatch,relay}
