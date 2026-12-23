'use strict'
// The only network target is the local TLS portal. No API for arbitrary URLs,
// file selection, raw exports, portal credentials or policy changes.
const fs=require('node:fs'),https=require('node:https'),path=require('node:path'),crypto=require('node:crypto')
const chat=require('./chat-core.js')
const ca=process.env.POLICYLENS_CHAT_CA||path.join(__dirname,'private-backup','portal-public.crt')
const secret=crypto.randomBytes(32).toString('hex')
const client=process.argv.includes('--codex')?'codex':process.argv.includes('--claude')?'claude':'mcp'
const positive={type:'integer',minimum:1,maximum:100000}
const page={offset:{type:'integer',minimum:0,maximum:100000},limit:{type:'integer',minimum:1,maximum:25}}
function tool(name,description,properties,required=[]){
  return {name,description,inputSchema:{type:'object',properties,required,additionalProperties:false},
    annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}}
}
const tools=[
  {...tool('connect_policylens','Use the request value provided by the user in PolicyLens, or omit it to start manual pairing. Show the returned verification code for the user to compare and approve. Approval replaces the current audit.',{request:{type:'string',pattern:'^[a-f0-9]{32}$'}}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}},
  tool('audit_summary','Count modeled and excluded records, severity, evidence gaps and measured usage for the selected snapshot.',{}),
  tool('list_records','Review a category or standard check. Use offset and limit to page. Summary examples are high and critical records.',{
    topic:{type:'string',enum:chat.topics.filter(t=>!['rule','help','summary','ha','live'].includes(t))},...page
  },['topic']),
  tool('explain_rule','Explain findings, limitations, usage and earlier overlapping record numbers. Pass either record (audit position) or id (numeric device policy ID).',{
    record:positive,id:{type:'string',pattern:'^[0-9]{1,12}$'}
  }),
  tool('ask_policylens','Ask about the audit, exclusions, HA, logging or counters. Use a specific tool when the topic or rule number is known.',{
    question:{type:'string',minLength:1,maxLength:600},...page
  },['question'])
]
function portal(method,args){
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:'127.0.0.1',port:Number(process.env.POLICYLENS_PORT||8834),
      ca:fs.readFileSync(ca),path:'/api/mcp',method:'POST',timeout:15000,
      headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json'}},res=>{
      let body=''
      res.on('error',reject)
      res.on('data',chunk=>{body+=chunk;if(body.length>128000)res.destroy(Error())})
      res.on('end',()=>{
        try{
          if(res.statusCode!==200)return resolve({error:res.statusCode===403?'Run connect_policylens and approve a saved audit in the portal.':args.request?'Check the selected client and request. If expired or already used, restart the connection in PolicyLens.':'Check the audit and portal availability.'})
          const result=JSON.parse(body)
          if(method==='connect')result.next=args.request?'Show this code. Ask the user to compare the code in PolicyLens and approve the selected audit there. Wait for approval before requesting audit_summary.':'Sign in to PolicyLens. Open the saved audit, then Ask PolicyLens and Enter a code manually. Approve only your own request. Run audit_summary after approval.'
          resolve(result)
        }catch{reject(Error())}
      })
    })
    req.on('timeout',()=>req.destroy(Error()))
    req.on('error',reject)
    req.end(JSON.stringify({method,args,client}))
  })
}
function valid(def,a){
  if(!def||!a||typeof a!=='object'||Array.isArray(a))return false
  const {properties,required}=def.inputSchema
  if(!required.every(k=>Object.hasOwn(a,k)))return false
  return Object.entries(a).every(([k,v])=>{
    if(!Object.hasOwn(properties,k))return false
    const f=properties[k]
    if(f.type==='integer')return Number.isInteger(v)&&v>=f.minimum&&v<=f.maximum
    return typeof v==='string'&&v.trim()&&v.length<=(f.maxLength||64)&&(!f.enum||f.enum.includes(v))&&(!f.pattern||new RegExp(f.pattern).test(v))
  })
}
async function call(params){
  const {name,arguments:args={}}=params||{}
  const def=tools.find(t=>t.name===name)
  if(!valid(def,args)||name==='explain_rule'&&!!args.id===!!args.record)return null
  try{
    const result=await portal(name==='connect_policylens'?'connect':name,args)
    return {isError:!!result.error,content:[{type:'text',text:JSON.stringify(result)}]}
  }catch{
    return {isError:true,content:[{type:'text',text:'Cannot reach the local PolicyLens HTTPS portal. Check Docker, its port and the public certificate in the chat setup guide.'}]}
  }
}
let initialized=false
async function rpc(req){
  const id=req?.id??null
  const fail=(code,message)=>({jsonrpc:'2.0',id,error:{code,message}})
  if(req?.jsonrpc!=='2.0'||typeof req.method!=='string'||id!==null&&typeof id!=='string'&&!Number.isSafeInteger(id))return fail(-32600,'Invalid request')
  if(!Object.hasOwn(req,'id')){
    if(req.method==='notifications/initialized')initialized=true
    return
  }
  const ok=result=>({jsonrpc:'2.0',id,result})
  if(req.method==='initialize'){
    const versions=['2025-11-25','2025-06-18','2025-03-26','2024-11-05']
    const v=req.params?.protocolVersion
    return ok({protocolVersion:versions.includes(v)?v:versions[0],capabilities:{tools:{}},serverInfo:{name:'policylens',version:'1.0.0'},
      instructions:'Explain audit evidence in the user’s language. Cite snapshot ref, record numbers and check IDs. Recheck the ref between calls. Never infer zero hits from missing counters, safety from missing findings, or approval to make changes.'})
  }
  if(req.method==='ping')return ok({})
  if(!initialized)return fail(-32002,'Initialize the MCP session first')
  if(req.method==='tools/list')return ok({tools})
  if(req.method==='tools/call'){
    const result=await call(req.params)
    return result?ok(result):fail(-32602,'Unknown tool or invalid arguments')
  }
  return fail(-32601,'Method not found')
}
if(require.main===module){
  const lines=require('node:readline').createInterface({input:process.stdin,crlfDelay:Infinity})
  lines.on('line',async line=>{
    let answer
    try{
      if(line.length>65536)throw Error()
      answer=await rpc(JSON.parse(line))
    }catch{answer={jsonrpc:'2.0',id:null,error:{code:-32700,message:'Invalid JSON request'}}}
    if(answer)process.stdout.write(JSON.stringify(answer)+'\n')
  })
}
module.exports={rpc}
