'use strict'
const fs=require('node:fs'),assert=require('node:assert/strict')
const {DatabaseSync}=require('node:sqlite')
const {review,pathModel,observeTraffic,proposedSnapshot,controlRows}=Function(
  ['engine','sets','device','fortigate','library','governance','review','audit','workflows'].map(f=>fs.readFileSync(f+'.js','utf8')).join('\n')+
  '\nreturn {review,pathModel,observeTraffic,proposedSnapshot,controlRows}')()
const sample=review(fs.readFileSync('sample.csv','utf8'))
const clean=review(fs.readFileSync('accuracy/clean.csv','utf8'))
const logs=observeTraffic(sample,fs.readFileSync('accuracy/traffic-log.csv','utf8'))
assert.deepEqual(logs.map(x=>x.slice(2,4)),[[2,0],[1,1]])
const hop={name:'A',report:sample,from:'any',to:'any',stage:'pre',dnat:'198.51.100.10'}
const packet={source:'192.0.2.1',destination:'10.20.1.5',protocol:'tcp',port:'443'}
const second={...hop,name:'B',report:clean,dnat:''}
assert.deepEqual(pathModel([hop,second],packet).map(x=>x[4]),[1,1])
assert.equal(pathModel([{...hop,stage:'post'}],packet)[0][4],8)
assert.equal(pathModel([second,hop],packet).length,1)
assert.equal(pathModel([second,hop],packet)[0][5],'Deny')
const plan=proposedSnapshot(sample,1,'Disable')
assert.equal(plan.rules[0].enabled,'no')
assert.equal(sample.rules[0].enabled,'yes')
assert.ok(plan.simulation)
const controls=controlRows(sample,[])
assert.ok(controls.filter(x=>x[0].startsWith('PCI')).every(x=>x[3]==='Unable to Determine'))
const profile=JSON.parse(fs.readFileSync('accuracy/segmentation-profile.json','utf8'))
const scoped=review(fs.readFileSync('accuracy/segmentation.csv','utf8'),'2026-12-23',profile)
assert.ok(controlRows(scoped,[],'Servers').some(x=>x[1]==='1.3.1'&&x[3]==='Fail'))
assert.equal(review(fs.readFileSync('accuracy/nested-fortigate.txt','utf8')).coverage.objects.length,8)
async function testConnectors(){
  const db=new DatabaseSync(':memory:')
  db.exec("CREATE TABLE users(name TEXT,role TEXT); INSERT INTO users VALUES('test','admin');CREATE TABLE audits(id INTEGER,owner TEXT,format TEXT,rules INTEGER,high INTEGER,skipped INTEGER,saved TEXT,payload TEXT); INSERT INTO audits VALUES(1,'test','CSV',9,4,0,'2026-01-01','private')")
  const ops=require('./operations.cjs')(db,new Map())
  const call=b=>ops.write('test',b,(code,data)=>({code,data}),code=>({code}))
  let count=0
  const native=global.fetch
  try{
    global.fetch=async (url,options)=>{
      count++
      assert.ok(url.startsWith('https://mock.invalid/'))
      if(count===5)assert.equal(url,'https://mock.invalid/exports/office.conf')
      assert.equal(options.redirect,'error')
      if(options.method==='POST'){
        assert.ok(!options.body.includes('private'))
        assert.ok(options.body.includes('CSV'))
        return new Response(null,{status:201})
      }
      return new Response('fixture')
    }
    for(const kind of ['SERVICENOW','WEBHOOK','SIEM','FIREWALL']){
      process.env['PL_'+kind+'_URL']='https://mock.invalid/'+kind
      const params={op:'connect',kind,audit:1,confirm:true}
      if(kind!=='FIREWALL')assert.equal((await call({...params,confirm:false})).code,400)
      const result=await call(params)
      assert.equal(result.code,200)
      if(kind==='FIREWALL')assert.equal(result.data.config,'fixture')
      else assert.equal(result.data.status,201)
    }
    assert.equal(count,4)
    const reg=await call({op:'register',devices:[{name:'Office',kind:'Firewall',platform:'Cisco ASA',ip:'192.0.2.1'}]})
    const id=reg.data.ids[0],params={op:'connect',kind:'FIREWALL',registrationId:id}
    const entry={id,name:'Office',owner:'test',path:'/exports/office.conf'}
    for(const invalid of [{owner:'other'},{name:'Other'},{path:'//other.invalid/test'},{path:'/../bad'},{path:'https://mock.invalid/other'}]){
      process.env.PL_DEVICE_PATHS=JSON.stringify([{...entry,...invalid}])
      assert.deepEqual(ops.snapshot('test').gateways,[])
      assert.equal((await call(params)).code,400)
    }
    process.env.PL_DEVICE_PATHS=JSON.stringify([entry])
    assert.deepEqual(ops.snapshot('test').gateways,[id])
    assert.equal((await call(params)).data.config,'fixture')
    assert.equal(count,5)
  }finally{global.fetch=native;db.close()}
  console.log('Workspace, traffic, multi-hop NAT, control mappings, simulation and mock connector tests passed')
}
testConnectors()
