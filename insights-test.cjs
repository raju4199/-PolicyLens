'use strict'
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path')
const {DatabaseSync}=require('node:sqlite')
const {monitor,notify}=require('./collector.cjs')
const {trafficSummary}=require('./telemetry.js')
const fleet=require('./fleet.js')
const load=f=>fs.readFileSync(f,'utf8')
const deployed=load('Dockerfile').match(/^COPY (.+) \.\//m)[1].split(' ')
const installed=load('install.sh').match(/^install -m 644 (.+) "\$app\/"$/m)[1].split(' ')
const allowed=load('server.cjs').match(/const allowed='([^']+)'/)[1].split(' ')
const included=new Set(load('.dockerignore').split(/\r?\n/))
for(const file of [...allowed,'stream.cjs','collector.cjs','operations.cjs','server.cjs']){
  assert.ok(fs.existsSync(file)&&deployed.includes(file)&&included.has('!'+file)&&installed.includes(file),'Missing runtime file '+file)
}
const impact=Function(load('insights.js')+'\nreturn missingEvidenceImpact')()
assert.deepEqual(impact({pending:[['feed'],['dns'],['dns']],partial:[{needs:['dns A','dns B','feed X']},{needs:['dns B']},{needs:[]}]}),
  [['DNS snapshot',2,2],['Address feed',1,1]])
const {vipTranslation,definitionChanges}=Function(['engine','sets','library','insights'].map(n=>load(n+'.js')).join('\n')+'\nreturn {vipTranslation,definitionChanges}')()
const vip={section:'firewall vip',extip:'192.0.2.10-192.0.2.11',mappedip:'10.0.0.1-10.0.0.2',portforward:'enable',extport:'8080',mappedport:'80'}
assert.deepEqual(vipTranslation(vip,'192.0.2.11','tcp','8080'),{address:'10.0.0.2',port:80})
assert.throws(()=>vipTranslation({...vip,unmodeled:true},'192.0.2.10','tcp','8080'),/Review/)
assert.throws(()=>vipTranslation(vip,'192.0.2.10','udp','8080'),/protocol/)
const {parsePolicy,standardProfile,assess,review,tracePolicy,comparePolicies,controlSummary,policyInventory,planReview,simulateEdit,changeImpact,scheduleAt,mapInventory}=Function(
  ['engine','sets','device','fortigate','library','governance','review','audit','insights'].map(n=>load(n+'.js')).join('\n')+
  '\nreturn {parsePolicy,standardProfile,assess,review,tracePolicy,comparePolicies,controlSummary,policyInventory,planReview,simulateEdit,changeImpact,scheduleAt,mapInventory}')()
const sample=review(load('sample.csv'))
const config=load('accuracy/fortigate.txt').replace(/\r/g,'')
const [root,virtual]=fleet.validate([{name:'Gateway',kind:'Firewall',platform:'FortiGate',ip:'2001:db8::1'},
  {name:'Office',kind:'Firewall',platform:'FortiGate',parent:'Gateway',domain:'inside'}],[])
assert.throws(()=>fleet.validate([{...root,name:'Alias',ip:'2001:db8:0:0:0:0:0:1'}],[root]),/already registered/)
const context=fleet.context(fleet.binding(17,virtual))
const registered=parsePolicy(config,undefined,context)
assert.equal(registered.rules[0].registrationId,17)
assert.equal(registered.coverage.domain,'inside')
assert.throws(()=>parsePolicy(load('sample.csv'),undefined,context),/Expected FortiGate/)
assert.throws(()=>comparePolicies(registered,parsePolicy(config,undefined,fleet.context(fleet.binding(18,virtual)))),/same registered device/)
const csv='id,source,destination,protocol,port,action,logging,hits,days\n'
const pair=review(csv+'1,192.0.2.1,any,tcp,22,allow,yes,2,90\n2,192.0.2.2,any,tcp,443,allow,yes,100,90')
assert.deepEqual(controlSummary(pair,90)[1].records,[1])
assert.equal(planReview(pair,policyInventory(pair),90).filter(x=>x[0]==='Order review').length,1)
const dup=review(csv+'1,any,any,any,any,allow,yes,,\n2,any,any,any,any,allow,no,,')
assert.deepEqual(controlSummary(dup,90)[4].records,[2])
assert.equal(dup.rules[1].relation,'Duplicate')
const variant=profile=>review(config.replace('set action accept','set action accept\n        set ips-sensor "'+profile+'"'))
assert.deepEqual(comparePolicies(variant('A'),variant('B'))[0].fields,['inspection'])
const nested='config vdom\nedit "blue"\n'+config+'\nnext\nedit "green"\n'+config+'\nnext\nend'
assert.throws(()=>parsePolicy(nested),/Select one VDOM/)
const blue=parsePolicy(nested,undefined,{vdom:'blue',device:'test'})
assert.equal(blue.rules.length,review(config).rules.length)
assert.equal(blue.rules[0].deviceKey,'test')
assert.throws(()=>comparePolicies(blue,parsePolicy(nested,undefined,{vdom:'green'})),/VDOM/)
const multi=review(config.replace('set srcintf "lan"','set srcintf "lan" "guest"'))
const flow={policy:'Default',source:'192.0.2.7',destination:'198.51.100.10',protocol:'tcp',port:'443',from:'guest',to:'dmz'}
assert.equal(tracePolicy(multi,flow)[0].index,1)
assert.equal(mapInventory(multi,policyInventory(multi)).length,3)
assert.equal(definitionChanges(multi,review(config.replace('192.0.2.7','192.0.2.8'))).length,1)
const unknown=review(config.replace('set srcaddr "Office"','set srcaddr "absent"'))
assert.throws(()=>tracePolicy(unknown,{...flow,from:'lan'},true),/Incomplete/)
assert.ok(Array.isArray(tracePolicy(unknown,flow,true)))
assert.ok(!comparePolicies(unknown,multi,true).some(x=>x.type==='Added'||x.type==='Removed'))
const weekly={section:'firewall schedule recurring',start:'23:00',end:'02:00',day:'monday'}
assert.equal(scheduleAt(weekly,'2026-01-06T01:00'),'active')
assert.equal(scheduleAt(weekly,'2026-01-06T02:00'),'inactive')
const once={section:'firewall schedule onetime',start:'12:00 2026/01/01',end:'12:00 2026/02/01'}
assert.equal(scheduleAt(once,'2026-01-01T12:00'),'active')
assert.equal(scheduleAt(once,'2026-02-01T12:00'),'inactive')
const preview=simulateEdit(sample,'Insert before',1,{...flow,action:'Deny',logging:'yes'})
assert.ok(changeImpact(sample,assess(preview,sample.reviewDate,sample.profile)).length)
assert.equal(sample.rules.length,9)
const logs='devname=demo type=traffic vd=root action=deny policyid=1 eventtime=1750000000 app="App A" sentbyte=21 rcvdbyte=2\n'+
  'devname=demo type=event vd=root subtype=vpn action=tunnel-up\n'+
  'devname=other type=traffic vd=local action=accept\ninvalid'
const stats=trafficSummary(logs,{deviceKey:'demo',domain:'root'})
assert.deepEqual([stats.parsed,stats.denies,stats.bytes,stats.ignored,stats.outside],[2,1,23,1,1])
assert.equal(stats.groups[0].items[0].key,'App A')
console.log('Rule accuracy, VDOM, scheduling, inventory, impact and log checks passed')
async function run(){
  const native=global.fetch
  const original=process.env.PL_WEBHOOK_URL
  try{
    process.env.PL_WEBHOOK_URL='https://mock.invalid/summary'
    global.fetch=async(url,options)=>{
      assert.equal(url.href,'https://mock.invalid/summary')
      assert.equal(options.redirect,'error')
      assert.equal(JSON.parse(options.body).total,9)
      assert.ok(!options.body.includes('private'))
      return new Response(null,{status:201})
    }
    await notify('sample',1,{total:9,secret:'private'})
  }finally{
    global.fetch=native
    if(original==null)delete process.env.PL_WEBHOOK_URL
    else process.env.PL_WEBHOOK_URL=original
  }
  const folder=fs.mkdtempSync(path.join(require('os').tmpdir(),'policylens-collection-'))
  const write=(name,content)=>fs.writeFileSync(path.join(folder,name),content)
  const db=new DatabaseSync(':memory:')
  db.exec('CREATE TABLE audits(id INTEGER PRIMARY KEY,owner TEXT,payload TEXT)')
  const save=(owner,label,format,count,high,skipped,payload)=>db.prepare('INSERT INTO audits(owner,payload) VALUES(?,?)').run(owner,payload).lastInsertRowid
  const service=monitor(db,{roleOf:()=> 'admin',registration:()=>fleet.binding(3,{...root,name:'demo'})},()=>({profiles:[standardProfile()],active:'Standard',revision:0}),save,folder)
  write('sources.json',JSON.stringify([{owner:'admin',device:'demo',key:'primary',expectLogs:true}]))
  write('primary.conf',config);write('primary.log',logs)
  await service.sync('admin')
  let status=service.status('admin')
  assert.equal(status.devices[0].status,'Current')
  assert.equal(status.runs[0].summary.events,2)
  assert.ok(status.notices.length)
  assert.equal(service.status('other').runs.length,0)
  assert.equal(service.acknowledge('other',status.notices[0].id),false)
  assert.equal(service.acknowledge('admin',status.notices[0].id),true)
  await service.sync('admin')
  assert.equal(service.status('admin').runs.length,1)
  write('sources.json',JSON.stringify([{owner:'admin',device:'demo',key:'primary',registrationId:3}]))
  await service.sync('admin')
  assert.equal(JSON.parse(db.prepare('SELECT payload FROM audits ORDER BY id DESC LIMIT 1').get().payload).coverage.registration.id,3)
  write('primary.conf',load('accuracy/cisco-asa.txt'))
  await service.sync('admin')
  assert.equal(service.status('admin').devices[0].status,'Failed')
  write('primary.conf','invalid')
  await service.sync('admin')
  status=service.status('admin')
  assert.equal(status.devices[0].status,'Failed')
  assert.equal(status.runs.length,2)
  db.close()
  for(const name of ['sources.json','primary.conf','primary.log'])fs.unlinkSync(path.join(folder,name))
  fs.rmdirSync(folder)
  console.log('Collector isolation, deduplication, alerts and failure retention passed')
}
run().catch(e=>{console.error(e);process.exitCode=1})
