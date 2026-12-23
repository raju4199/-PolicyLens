'use strict'
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),https=require('node:https')
const {execFileSync,spawn}=require('node:child_process')
const assert=require('node:assert/strict')
const chat=require('./chat-core.js'),{pairing,explain}=require('./chat-gateway.cjs')
const review=Function(['engine','sets','device','fortigate','library','governance','review','audit','insights'].map(n=>fs.readFileSync(n+'.js','utf8')).join('\n')+'\nreturn review')()
const sample=review(fs.readFileSync('sample.csv','utf8'))
sample.source='sample.csv'
sample.revision=0
const subset=chat.snapshot(sample)
assert.equal(chat.summary(subset).zeroMeasured,2)
assert.equal(chat.answer(subset,chat.classify('why is rule 102 high')).examples[0].record,2)
assert.equal(chat.answer(subset,chat.classify('record #2 kyu flag hua')).examples[0].id,'102')
assert.equal(chat.answer(subset,chat.classify('duplicate rules')).totalMatches,1)
assert.ok(!JSON.stringify(subset).includes('10.20.'))
assert.ok(!JSON.stringify(subset).includes('Web team'))
const partial=review(fs.readFileSync('accuracy/fortigate.txt','utf8').replace('set srcaddr "Office"','set srcaddr "Unknown"'))
const p=chat.snapshot(partial)
assert.equal(chat.summary(p).zeroMeasured,null)
assert.equal(chat.answer(p,chat.classify('skip kyun huye')).totalMatches,1)
assert.equal(p.rows[0].rank,null)
assert.equal(chat.answer(p,{topic:'high'}).examples.some(r=>!r.modeled),false)
let now=0
const grants=pairing({prepare:()=>({get:()=>true})},new Map([['s',{until:3600000,user:'test'}]]),()=>now)
const token='Bearer '+'c'.repeat(64),out=(status,data)=>({status,data})
const issue=()=>grants.request(token,{method:'connect'},out,out).data.code
const link=code=>grants.link('s',{code,consent:true,audit:1},out,out)
const expired=issue()
now=181000
assert.equal(link(expired).status,400)
assert.equal(link(issue()).status,200)
now+=1800001
assert.equal(grants.status('s').length,0)
const launch=()=>grants.link('s',{action:'start',client:'claude',audit:1},out,out).data.request
const claim=(request,client='claude')=>grants.request(token,{method:'connect',client,args:{request}},out,out)
const attempt=launch()
assert.equal(claim(attempt,'codex').status,400)
const proof=claim(attempt)
assert.equal(proof.status,200)
assert.equal(claim(attempt).status,400)
assert.equal(link(proof.data.code).status,400)
const accept={request:attempt,code:proof.data.code,consent:true,audit:1}
assert.equal(grants.link('s',{...accept,audit:2},out,out).status,410)
assert.equal(grants.link('s',accept,out,out).status,200)
assert.equal(grants.link('s',accept,out,out).status,410)
const abandoned=launch()
grants.link('s',{action:'cancel',request:abandoned,audit:1},out,out)
assert.equal(claim(abandoned).status,400)
const old=launch()
now+=180001
assert.equal(claim(old).status,400)
async function protocolTests(){
  const {PassThrough}=require('node:stream')
  const child=new (require('node:events').EventEmitter)()
  child.stdin=new PassThrough()
  child.stdout=new PassThrough()
  child.kill=()=>{child.stdin.end();child.stdout.end()}
  const push=message=>child.stdout.write(JSON.stringify(message)+'\n')
  const received=[]
  child.stdin.on('data',bytes=>{
    const {method,id,params,error}=JSON.parse(bytes)
    received.push({method,id,params,error})
    if(method==='initialize'||method==='thread/unsubscribe')push({id,result:{}})
    if(method==='account/login/start')push({id,result:{type:'chatgptDeviceCode',verificationUrl:'https://auth.openai.com/codex/device',userCode:'TEST-1234',loginId:'first'}})
    if(method==='thread/start')push({id,result:{thread:{id:'t'}}})
    if(method==='turn/start'){
      push({id,result:{turn:{id:'a'}}})
      push({method:'item/commandExecution/requestApproval',id:444,params:{}})
      push({method:'item/completed',params:{threadId:'t',item:{type:'agentMessage',text:'Example reply'}}})
      push({method:'turn/completed',params:{threadId:'t',turn:{status:'completed'}}})
    }
  })
  const app=require('./codex-worker.cjs').client({child,cwd:'/empty'})
  assert.equal(await app.login(),'TEST-1234')
  const complete=loginId=>push({method:'account/login/completed',params:{success:true,loginId}})
  complete('other')
  assert.equal(app.state,'pending')
  complete('first')
  assert.equal(app.state,'ready')
  assert.equal(await app.answer('sample','verify'),'Example reply')
  assert.equal(received.find(r=>r.method==='thread/start').params.ephemeral,true)
  assert.equal(received.find(r=>r.method==='turn/start').params.sandboxPolicy.type,'readOnly')
  assert.ok(received.some(r=>r.id===444&&r.error))
  app.stop()
  assert.equal(app.state,'closed')
}
async function providerTests(){
  const original=global.fetch
  try{
    const session={},accounts=require('./chat-gateway.cjs').accounts(undefined,()=>now)
    const apiKey='sk-ant-test-only-00000000000'
    global.fetch=async(url,request)=>{
      assert.equal(url,'https://api.anthropic.com/v1/models')
      assert.equal(request.headers['x-api-key'],apiKey)
      assert.equal(request.redirect,'error')
      return Response.json({data:[{id:'claude-test'}]})
    }
    const linked=await accounts.connect(session,{provider:'claude',apiKey,action:'start'},out,out)
    assert.equal(linked.status,200)
    assert.equal(JSON.stringify(linked).includes(apiKey),false)
    assert.deepEqual(accounts.status({}).models,[])
    global.fetch=async(url,request)=>{
      assert.equal(JSON.parse(request.body).model,'claude-test')
      assert.equal(request.headers['x-api-key'],apiKey)
      return Response.json({content:[{type:'text',text:'Connected'}]})
    }
    const question={provider:'claude',model:'claude-test',question:'Why?'}
    assert.equal(await accounts.ask(session,question,{}),'Connected')
    now+=1800001
    await assert.rejects(accounts.ask(session,question,{}))
    assert.equal(session.claude,undefined)
    for(const provider of ['openai','anthropic']){
      const prefix='PL_CHAT_'+provider.toUpperCase()
      global.fetch=async(url,request)=>{
        assert.ok(!request.body.includes('10.20.'))
        assert.ok(!request.body.includes('test-secret'))
        assert.equal(request.redirect,'error')
        if(provider==='openai'){
          assert.equal(JSON.parse(request.body).store,false)
          return Response.json({output:[{type:'message',content:[{type:'output_text',text:'OK'}]}]})
        }
        return Response.json({content:[{type:'text',text:'OK'}]})
      }
      assert.equal(await explain(provider,'why',chat.answer(subset,{topic:'summary'}),{[prefix+'_MODEL']:'test',[prefix+'_KEY']:'test-secret'}),'OK')
    }
  }finally{global.fetch=original}
  console.log('Minimized evidence, missing counters, finding links, expiration and mock model responses passed')
}
async function run(){
  await protocolTests()
  await providerTests()
  const folder=fs.mkdtempSync(path.join(os.tmpdir(),'pl-chat-'))
  const pipe=process.platform==='win32'?'\\\\.\\pipe\\pl-'+path.basename(folder):path.join(folder,'test.sock')
  const worker=require('./codex-worker.cjs').service(()=>({
    state:'pending',
    async login(){this.state='ready';return 'DEMO-1234'},
    async answer(input){
      assert.ok(!input.includes('10.20.'))
      assert.equal(JSON.parse(input).evidence.summary.configured,9)
      return 'Browser account response'
    },
    stop(){this.state='closed'}
  }))
  const mock=require('node:http').createServer(async(req,res)=>{
    let text=''
    for await(const chunk of req)text+=chunk
    res.end(JSON.stringify(await worker.handle(JSON.parse(text))))
  })
  await new Promise(resolve=>mock.listen(pipe,resolve))
  const env={...process.env,PORT:'0',HOST_IP:'127.0.0.1',POLICYLENS_DATA:folder,PL_COLLECTION_DIR:'',PL_CODEX_SOCKET:pipe,
    TLS_CERT:path.join(folder,'public.crt'),TLS_KEY:path.join(folder,'server.key'),PL_CHAT_OPENAI_KEY:'',PL_CHAT_ANTHROPIC_KEY:''}
  const openssl=process.env.OPENSSL||((process.platform==='win32'&&fs.existsSync('C:/Program Files/Git/usr/bin/openssl.exe'))?'C:/Program Files/Git/usr/bin/openssl.exe':'openssl')
  let bridge,server,browser
  try{
    execFileSync(openssl,['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1','-keyout',env.TLS_KEY,'-out',env.TLS_CERT],{stdio:'ignore'})
    const add=user=>({user,password:execFileSync(process.execPath,['server.cjs','add-user',user],{env,encoding:'utf8'}).match(/Password: (\S+)/)[1]})
    const admin=add('admin'),other=add('second')
    server=spawn(process.execPath,['server.cjs'],{env,stdio:['ignore','pipe','inherit']})
    const url=await new Promise((accept,reject)=>{
      server.once('exit',()=>reject(Error('Test portal stopped')))
      server.stdout.once('data',b=>accept(b.toString().trim().split(' ')[1]))
    })
    const request=(route,body,cookie='')=>new Promise((accept,reject)=>{
      const r=https.request(url+'/api/'+route,{method:body?'POST':'GET',ca:fs.readFileSync(env.TLS_CERT),headers:{
        'Content-Type':'application/json',Origin:url,'X-PolicyLens':'1',cookie}},res=>{
        let text=''
        res.on('data',chunk=>text+=chunk)
        res.on('end',()=>accept({status:res.statusCode,data:JSON.parse(text),cookie:res.headers['set-cookie']?.[0].split(';')[0]}))
      })
      r.on('error',reject)
      r.end(body?JSON.stringify(body):undefined)
    })
    const a=(await request('login',admin)).cookie,b=(await request('login',other)).cookie
    const saved=(await request('audits',{label:'Fixture',report:sample},a)).data.id
    assert.ok(saved)
    assert.equal((await request('chat')).status,401)
    assert.equal((await request('mcp',{},a)).status,403)
    assert.equal((await request('chat',{provider:'openai',audit:saved,question:'Explain'},a)).status,400)
    const startDevice={provider:'codex',action:'start'}
    assert.equal((await request('chat/account',startDevice,b)).status,403)
    assert.equal((await request('chat/account',startDevice,a)).data.code,'DEMO-1234')
    assert.equal((await request('chat/account',{...startDevice,action:'status'},a)).data.ready,true)
    const askAI={provider:'codex',question:'Why?',audit:saved,consent:true}
    assert.equal((await request('chat',{...askAI,consent:false},a)).status,400)
    assert.equal((await request('chat',{...askAI,audit:3333},a)).status,404)
    assert.equal((await request('chat',askAI,a)).data.message,'Browser account response')
    const another=(await request('login',admin)).cookie
    assert.equal((await request('chat',askAI,another)).status,400)
    await request('chat/account',{...startDevice,action:'disconnect'},a)
    assert.equal((await request('chat',askAI,a)).status,400)
    bridge=spawn(process.execPath,['policylens-mcp.cjs','--codex'],{env:{...env,POLICYLENS_PORT:new URL(url).port,POLICYLENS_CHAT_CA:env.TLS_CERT},stdio:['pipe','pipe','inherit']})
    const lines=require('node:readline').createInterface({input:bridge.stdout})[Symbol.asyncIterator]()
    let serial=0
    const send=(method,params,notice=false)=>{
      bridge.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params,...notice?{}:{id:++serial}})+'\n')
      if(!notice)return lines.next().then(x=>JSON.parse(x.value))
    }
    const call=(name,args={})=>send('tools/call',{name,arguments:args})
    const extract=async task=>JSON.parse((await task).result.content[0].text)
    assert.equal((await send('initialize',{protocolVersion:'2025-06-18'})).result.protocolVersion,'2025-06-18')
    send('notifications/initialized',{},true)
    assert.equal((await send('tools/list')).result.tools.length,5)
    assert.equal((await call('audit_summary',{file:'unexpected'})).error.code,-32602)
    assert.equal((await call('audit_summary')).result.isError,true)
    const start=(await request('chat/link',{audit:saved,action:'start',client:'codex'},a)).data
    assert.equal((await request('chat/link',{audit:saved,action:'poll',request:start.request},b)).status,410)
    const match=await extract(call('connect_policylens',{request:start.request}))
    assert.equal((await call('audit_summary')).result.isError,true)
    const confirm=await request('chat/link',{audit:saved,action:'poll',request:start.request},a)
    assert.equal(confirm.data.match,match.code)
    assert.equal((await request('chat/link',{audit:saved,action:'cancel',request:start.request},a)).status,200)
    assert.equal((await request('chat/link',{audit:saved,consent:true,code:match.code},a)).status,400)
    const body={code:(await extract(call('connect_policylens'))).code,audit:saved,consent:true}
    assert.equal((await request('chat/link',body,b)).status,404)
    assert.equal((await request('chat/link',{...body,consent:false},a)).status,400)
    assert.equal((await request('chat/link',body,a)).status,200)
    assert.equal((await request('chat/link',body,a)).status,400)
    assert.equal((await extract(call('audit_summary'))).configured,9)
    assert.equal((await extract(call('list_records',{topic:'high',limit:1}))).nextOffset,1)
    assert.equal((await extract(call('explain_rule',{id:'102'}))).examples[0].record,2)
    assert.equal((await extract(call('ask_policylens',{question:'duplicate rules'}))).totalMatches,1)
    await request('chat/link',{disconnect:true},a)
    assert.equal((await call('audit_summary')).result.isError,true)
    body.code=(await extract(call('connect_policylens'))).code
    assert.equal((await request('chat/link',body,a)).status,200)
    await request('logout',{},a)
    assert.equal((await call('audit_summary')).result.isError,true)
    console.log('HTTPS sign-in, stdio MCP negotiation, independent accounts, single-use code, revocation and logout passed')
    if(process.env.PLAYWRIGHT_CORE){
      browser=await require(process.env.PLAYWRIGHT_CORE).firefox.launch()
      const page=await browser.newPage({ignoreHTTPSErrors:true})
      const errors=[]
      page.on('pageerror',e=>errors.push(e.message))
      page.setDefaultTimeout(12000)
      await page.goto(url)
      await page.fill('#username',admin.user)
      await page.fill('#password',admin.password)
      await page.click('#auth button')
      await page.click('#history button[data-ask]')
      await page.waitForSelector('#codexStart')
      if(process.env.PL_CHAT_PREVIEW)await page.locator('.chatSettings').screenshot({path:path.join(os.tmpdir(),'PolicyLens-account-panel.png')})
      await page.click('#codexStart')
      await page.waitForSelector('#deviceCode')
      assert.equal(await page.innerText('#deviceCode'),'DEMO-1234')
      assert.equal(await page.getAttribute('#authStage a','href'),'https://auth.openai.com/codex/device')
      await page.waitForFunction(()=>document.querySelector('#chatProvider').value==='codex')
      page.once('dialog',d=>d.accept())
      await page.fill('#chatQuestion','Why skipped?')
      await page.click('#chatSend')
      await page.waitForSelector('#chatLog :text("Browser account response")')
      await page.click('#providerLinks button')
      await page.waitForFunction(()=>document.querySelector('#chatProvider').value==='local')
      await page.click('#claudeStart')
      await page.waitForSelector('#claudeKey')
      await page.click('#authCancel')
      await page.click('#mcpOptions summary')
      await page.click('#connectCodex')
      await page.waitForSelector('#authRequest',{state:'attached'})
      await page.evaluate(()=>{
        Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.copied=text}},configurable:true})
      })
      await page.click('#copyConnect')
      assert.equal(await page.evaluate(()=>window.copied),await page.textContent('#authRequest'))
      const ticket=(await page.textContent('#authRequest')).match(/[0-9a-f]{32}/)[0]
      const expected=await extract(call('connect_policylens',{request:ticket}))
      await page.waitForSelector('#authMatch')
      assert.equal(await page.innerText('#authMatch'),expected.code)
      assert.equal((await call('audit_summary')).result.isError,true)
      await page.click('#authApprove')
      await page.waitForSelector('.accessGrant:has-text("Codex")')
      assert.equal((await extract(call('audit_summary'))).configured,9)
      await page.click('.accessGrant button')
      await page.waitForSelector('.accessGrant',{state:'hidden'})
      assert.equal((await call('audit_summary')).result.isError,true)
      await page.fill('#chatQuestion','Rule 102 kyu flag hua?')
      await page.click('#chatSend')
      await page.waitForSelector('#chatLog :text("PL-005")')
      await page.click('#chatLog button:text-is("Inspect listed rules")')
      await page.waitForSelector('#explorer aside:has-text("Remote desktop")')
      assert.equal(await page.locator('#explorer tbody tr').count(),1)
      assert.ok(await page.isVisible('#chatLog'))
      await page.click('#chatLink summary')
      await page.fill('#chatCode',(await extract(call('connect_policylens'))).code)
      await page.click('#chatShare button')
      await page.waitForSelector('#disconnectChat')
      assert.equal((await extract(call('audit_summary'))).configured,9)
      await page.setViewportSize({width:390,height:790})
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth),0)
      await page.click('#disconnectChat')
      await page.waitForSelector('#disconnectChat',{state:'hidden'})
      assert.equal((await call('audit_summary')).result.isError,true)
      await page.click('#chatClear')
      assert.equal(await page.locator('.chatMine').count(),0)
      await page.click('#home')
      await page.click('#demo')
      await page.click('#askLens')
      await page.click('#claudeStart')
      await page.waitForSelector('#authSave')
      await page.click('#authSave')
      await page.waitForSelector('#claudeKey')
      assert.match(await page.innerText('#chatScope'),/Saved audit/)
      await page.click('#authCancel')
      assert.ok(await page.isVisible('#codexStart'))
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth),0)
      assert.deepEqual(errors,[])
      console.log('Firefox login, audit chat, pairing and mobile layout passed')
    }
  }finally{
    mock.close()
    await browser?.close()
    for(const child of [bridge,server])if(child&&child.exitCode===null){
      await new Promise(resolve=>{child.once('exit',resolve);child.kill()})
    }
    for(const name of fs.readdirSync(folder))fs.unlinkSync(path.join(folder,name))
    fs.rmdirSync(folder)
  }
}
run().catch(e=>{console.error(e);process.exitCode=1})
