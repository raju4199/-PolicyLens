'use strict'
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path')
const {DatabaseSync}=require('node:sqlite')
const {createStreams,rates}=require('./stream.cjs')
const {relay}=require('./relay.cjs')
const {parsePolicy,review,tracePolicy}=Function(['engine','sets','device','fortigate','library','governance','review','audit'].map(f=>fs.readFileSync(f+'.js','utf8')).join('\n')+'\nreturn {parsePolicy,review,tracePolicy}')()
const cfg=fs.readFileSync('accuracy/fortigate.txt','utf8').replace(/\r/g,'')
const services='config firewall service custom\nedit "Example"\nset tcp-portrange 443:8000-8100 445:8050-8200\nnext\nedit "IC"\nset protocol ICMP\nset icmptype 3\nset icmpcode 4\nnext\nend\n'
const scoped=review(services+cfg.replace('set service "HTTPS"','set service "Example"'))
const flow={policy:'Default',source:'192.0.2.7',destination:'198.51.100.10',from:'lan',to:'dmz',protocol:'tcp',port:'443'}
assert.throws(()=>tracePolicy(scoped,flow),/source port/)
assert.equal(tracePolicy(scoped,{...flow,sourcePort:'8010'})[0].id,'1')
assert.equal(tracePolicy(scoped,{...flow,sourcePort:'8170'})[0].id,'2')
const icmp=review(services+cfg.replace('set service "HTTPS"','set service "IC"'))
const packet={...flow,protocol:'icmp',icmpType:3}
assert.throws(()=>tracePolicy(icmp,packet),/ICMP code/)
assert.equal(tracePolicy(icmp,{...packet,icmpCode:4})[0].id,'1')
assert.ok(!tracePolicy(icmp,{...packet,icmpCode:0}).some(r=>r.id==='1'))
const infra=parsePolicy('config system ha\nset mode a-p\nset password dummy\nend\n'+cfg)
assert.equal(infra.coverage.infrastructure[0].fields.mode,'a-p')
assert.ok(!JSON.stringify(infra).includes('dummy'))
const {fortiInfrastructure,ipv6Review,ipv6Number,snatReview}=Function(['fortigate','policy-context'].map(n=>fs.readFileSync(n+'.js','utf8')).join('\n')+'\nreturn {fortiInfrastructure,ipv6Review,ipv6Number,snatReview}')()
const pool=parsePolicy('config firewall ippool\nedit "Office SNAT"\nset startip 192.0.2.8\nset endip 192.0.2.12\nnext\nend\n'+cfg.replace('set action accept','set action accept\nset nat enable\nset ippool enable\nset poolname "Office SNAT"'))
assert.equal(snatReview(pool.coverage.infrastructure,[{r:pool.rules[0]}])[0][0],'Pool referenced')
const v6='config firewall address6\nedit "Site A"\nset ip6 2001:db8::/48\nnext\nend\nconfig firewall addrgrp6\nedit "Network"\nset member "Site A"\nnext\nend\nconfig firewall policy6\nedit 1\nset srcaddr "Network"\nset dstaddr "all"\nnext\nedit 2\nset srcaddr "invalid"\nset dstaddr "all"\nnext\nend\nconfig firewall policy\nedit 3\nset srcaddr6 "all"\nset dstaddr6 "Network"\nnext\nend'
const results=ipv6Review(fortiInfrastructure(v6),'2001:db8::1','2001:db8:1::1')
assert.deepEqual(results.map(x=>x[0]),['Address candidate','Unknown','Outside addresses'])
assert.throws(()=>ipv6Number('2001:db8:1::0::1'))
assert.equal(ipv6Number('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'),(1n<<128n)-1n)
const counters='id,source,destination,protocol,port,action,hits,days,reset\n17,any,any,any,any,allow,0,90,2026-01-02T00:00:00Z'
assert.ok(parsePolicy(counters,null,{collectedUTC:'2026-01-03T00:00:00Z'}).rules[0].counterIssue)
assert.equal(parsePolicy(counters,null,{collectedUTC:'2026-05-03T00:00:00Z'}).rules[0].hits,0)
async function test(){
  const native=global.fetch
  const db=new DatabaseSync(':memory:')
  const folder=fs.mkdtempSync(path.join(require('os').tmpdir(),'policy-stream-'))
  const file=k=>path.join(folder,k)
  const now=Date.parse('2026-05-08T23:58:00Z')
  const source={key:'one',owner:'operator',registrationId:4,logDevice:'unit',domain:'root',token:'synthetic'.repeat(5),keepDays:7,cloudApps:['Meet'],email:'test@example.invalid'}
  fs.writeFileSync(file('telemetry.json'),JSON.stringify([source]))
  db.exec('CREATE TABLE audits(owner TEXT,device_id INTEGER,rules INTEGER,high INTEGER,skipped INTEGER,saved TEXT,id INTEGER PRIMARY KEY,payload TEXT)')
  const service=createStreams(db,{registration:()=>({platform:'FortiGate',domain:'root'}),roleOf:()=> 'admin'},folder)
  const log='devname=unit vd=root type=traffic action=accept app=Meet dstcountry=France sentbyte=8000 trandisp=snat transip=192.0.2.4 transport=1543 policyid=17 poluuid=abc eventtime='+now/1000
  const metric=(delta,rxBytes)=>({observedUTC:new Date(now+delta).toISOString(),cpuPct:12,memoryPct:32,uptimeSec:3000+delta/1000,interfaces:[{name:'port1',rxBytes,txBytes:400,speedMbps:10,up:true}]})
  const report=()=>service.read('operator',new URLSearchParams('device=4&dimension=cloud&q=meet'),now+10000)
  try{
    assert.equal(service.authenticate('one','invalid'),undefined)
    assert.equal(service.authenticate('one','Bearer '+source.token).registrationId,4)
    const first={batch:'a',lines:[log,log.replace('root','other')],health:metric(0,0)}
    assert.equal(service.ingest(source,first,now).rejected,1)
    assert.equal(service.ingest(source,first,now).duplicate,true)
    service.ingest(source,{batch:'b',lines:[],health:metric(10000,1250000)},now+10000)
    const out=report()
    assert.equal(out.health.interfaces[0].rxPct,10)
    const reset={...out.health,time:out.health.time+10000,interfaces:[{name:'port1',rxBytes:0,txBytes:0,speedMbps:10,up:true}]}
    assert.equal(rates(reset,out.health).interfaces[0].rx,undefined)
    assert.equal(out.summary.events,1)
    assert.equal(out.groups[0].label,'Meet')
    assert.equal(out.rows[0].raw,undefined)
    assert.equal(out.rows[0].translatedSource,'192.0.2.4')
    assert.equal(out.rows[0].translatedSourcePort,'1543')
    assert.throws(()=>service.read('other',new URLSearchParams('device=4')))
    assert.equal(db.prepare('SELECT raw FROM traffic').get().raw,null)
    db.prepare('INSERT INTO audits(owner,device_id,payload) VALUES(?,?,?)').run('operator',4,JSON.stringify({format:'FortiGate',rules:[{uuid:'ABC'},{uuid:'def'},{uuid:'bad'},{uuid:'bad'},{}]}))
    const link=service.read('operator',new URLSearchParams('device=4&usage=1'),now+10000)
    assert.deepEqual(link.usage.map(r=>r.state),['Observed','No matching evidence','Ambiguous UUID','Ambiguous UUID','Missing UUID'])
    assert.equal(link.usage[0].n,1)
    assert.equal(service.ingest(source,{batch:'wrong',lines:[log.replace('devname=unit','devname=other')]},now).rejected,1)
    assert.throws(()=>service.ingest(source,{batch:'stale',lines:[],health:metric(-2*86400000,2)},now))
    let mails=0
    process.env.PL_ALLOW_REPORT_EMAIL='1';process.env.PL_REPORT_URL='https://mock.invalid/report'
    global.fetch=async(url,o)=>{
      assert.equal(url.hostname,'mock.invalid')
      assert.ok(!o.body.includes('Meet'))
      mails++
      return new Response('ok')
    }
    await service.daily(now+180000)
    await service.daily(now+180000)
    assert.equal(mails,1)
    assert.equal(report().digests[0].status,'Gateway accepted')
    fs.writeFileSync(file('test.log'),log+'\n'+log.slice(0,20))
    const options={PL_LOG_FILE:file('test.log'),PL_CURSOR:file('cursor'),PL_INGEST_URL:'https://mock.invalid/api/ingest/one',PL_INGEST_TOKEN:source.token}
    global.fetch=async(url,o)=>new Response(JSON.stringify(service.ingest(source,JSON.parse(o.body),now)))
    await relay(options);await relay(options)
    assert.equal(report().summary.events,2)
    fs.appendFileSync(file('test.log'),log.slice(20)+'\n')
    await relay(options)
    assert.equal(report().summary.events,3)
    fs.writeFileSync(file('telemetry.json'),JSON.stringify([{...source,retainRaw:true}]))
    const raw=service.authenticate('one','Bearer '+source.token)
    service.ingest(raw,{batch:'sanitized',lines:[log+' test=sanitized']},now)
    const search=new URLSearchParams('device=4&q=sanitized')
    assert.equal(service.read('operator',search,now).rows[0].raw,log+' test=sanitized')
    fs.writeFileSync(file('telemetry.json'),JSON.stringify([source]))
    assert.equal(service.read('operator',search,now).rows.length,0)
    await service.daily(now+9*86400000)
    assert.equal(report().summary.events,0)
    console.log('Port pairs, ICMP codes, infrastructure, collector, scope, retention, delivery and utilization passed')
  }finally{
    global.fetch=native;db.close()
    for(const k of ['cursor','test.log','telemetry.json'])if(fs.existsSync(file(k)))fs.unlinkSync(file(k))
    fs.rmdirSync(folder)
  }
}
test().catch(e=>{console.error(e);process.exitCode=1})
async function browserChecks(){
  const browser=await require(process.env.PLAYWRIGHT_CORE).firefox.launch()
  try{
    const p=await browser.newPage()
    p.setDefaultTimeout(15000)
    const errors=[]
    p.on('pageerror',e=>errors.push(e.message))
    await p.goto(require('node:url').pathToFileURL(path.resolve('index.html')).href)
    await p.click('#exposure summary')
    await p.click('#exposure button:has-text("Zero hits")')
    assert.equal(await p.locator('#recordList tbody tr').count(),2)
    await p.click('#import')
    await p.fill('dialog textarea',v6)
    await p.click('#readIPv6')
    await p.fill('#domainPreview input[name=source]','2001:db8::1')
    await p.fill('#domainPreview input[name=destination]','2001:db8:1::1')
    await p.click('#domainPreview button:text-is("Check addresses")')
    assert.equal(await p.locator('#domainPreview tbody tr').count(),3)
    await p.fill('dialog textarea','config vdom\nedit "east"\n'+cfg+'\nnext\nedit "west"\n'+cfg+'\nnext\nend')
    await p.click('#readDomains')
    await p.waitForSelector('#domainPreview tbody tr')
    assert.equal(await p.locator('#domainPreview tbody tr').count(),2)
    await p.selectOption('#domainPreview select',{label:'west'})
    await p.click('#domainPreview button:text-is("Open review")')
    await p.waitForSelector('#source:has-text("west")')
    assert.equal(await p.evaluate(()=>report.total),6)
    await p.click('[data-view=context]')
    assert.ok(await p.locator('#contextRows tbody tr').count())
    const dl=p.waitForEvent('download')
    await p.click('#xlsx')
    const workbook=fs.readFileSync(await (await dl).path())
    assert.equal(workbook.readUInt32LE(0),0x04034b50)
    assert.equal(workbook.readUInt16LE(workbook.length-12),8)
    if(process.env.PL_PREVIEW)fs.writeFileSync(path.join(require('os').tmpdir(),'PolicyLens-fixture.xlsx'),workbook)
    await p.evaluate(async()=>{
      const root=document.createElement('section')
      root.id='testStream';document.body.prepend(root)
      const t=Date.now(),devices=[{id:1,name:'Example',domain:'root',days:7}]
      const result={devices,now:t,start:t-3600000,step:120000,summary:{events:1,bytes:8000,denied:0},buckets:[{bucket:2,n:1,bytes:8000}],
        groups:[{label:'Demo',n:1,bytes:8000,first:t,last:t}],rows:[{kind:'traffic',app:'Demo',time:t,bytes:8000}],digests:[]}
      await liveDashboard(async()=>result,root)
    })
    await p.waitForSelector('#liveRows tbody tr')
    assert.match(await p.innerText('#liveRows'),/Demo/)
    await p.click('#pauseLive')
    assert.deepEqual(errors,[])
    console.log('Dashboard reconciliation, multiple VDOMs, inspection, Excel and stream UI passed')
  }finally{await browser.close()}
}
if(process.env.PLAYWRIGHT_CORE)browserChecks().catch(e=>{console.error(e);process.exitCode=1})
