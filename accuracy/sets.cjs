'use strict'
const fs=require('node:fs'),assert=require('node:assert/strict'),path=require('node:path')
const read=f=>fs.readFileSync(path.join(__dirname,f),'utf8')
const {review,tracePolicy}=Function(['engine.js','sets.js','device.js','fortigate.js','library.js','governance.js','review.js','audit.js'].map(f=>read('../'+f)).join('\n')+'\nreturn {review,tracePolicy}')()
const combined=read('combined.csv')
const r=review(combined)
assert.deepEqual(r.rules[2].blockers.map(x=>x.id),['101','102'])
assert.equal(r.rules[2].relation,'Shadowed')
assert.equal(r.rules[3].relation,'Redundant')
assert.equal(review(combined.replace('128/25','128/26')).rules[2].relation,'Generalized')
assert.equal(review(combined.replace('443,allow','443,deny')).rules[2].relation,'Mixed-action coverage')
assert.equal(review(combined.replace('0/25','0-192.0.2.255')).rules[3].relation,'Duplicate')
const fort=read('nested-fortigate.txt'),f=review(fort)
assert.deepEqual(f.warnings,[])
assert.deepEqual(f.device.controls.slice(0,7).map(c=>c.result),['Fail','Pass','Fail','Pass','Fail','Unable to Determine','Not Applicable'])
assert.ok(review(fort.replace('7.4.3','8.0.0')).device.controls.every(c=>c.result==='Unable to Determine'))
assert.ok(!JSON.stringify(review(fort.replace('set admintimeout 25','set password ENC SECRET_PLACEHOLDER'))).includes('SECRET_PLACEHOLDER'))
assert.equal(f.rules[2].relation,'Shadowed')
const flow=(report,n,port,protocol='tcp')=>tracePolicy(report,{policy:'Default',from:'lan',to:'dmz',source:'192.0.2.'+n,destination:'198.51.100.10',protocol,port:String(port)})[0]?.id
for(const n of [10,11,20,21]){
  const excluded=n===11||n===20
  assert.equal(flow(f,n,443),excluded?'2':'1')
  assert.equal(flow(f,n,8081),excluded?undefined:'1')
  assert.equal(flow(f,n,5353,'udp'),excluded?undefined:'1')
  assert.equal(flow(f,n,5353),undefined)
}
const neg=review(fort.replace('set srcaddr "Staff"','set srcaddr "Staff"\n        set srcaddr-negate enable'))
assert.equal(flow(neg,10,8081),undefined)
assert.equal(flow(neg,11,8081),'1')
for(const file of [fort.replace('set member "Filtered"','set member "Staff"'),fort.replace('set srcaddr "Staff"','set srcaddr "Unknown"'),fort.replace('set schedule "always"','set schedule "workdays"')]){
  const partial=review(file)
  assert.equal(partial.warnings.length,1)
  assert.throws(()=>flow(partial,11,443),/Incomplete/)
  assert.equal(partial.rules[0].confidence,'Provisional')
}
// Independent exhaustive reference over a finite packet universe. Use no production match helpers.
let seed=727
function rand(n){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return Math.floor(seed/4294967296*n)}
const points=[]
for(let a=0;a<8;a++)for(let b=0;b<4;b++)for(let p=1;p<=8;p++)for(const t of ['tcp','udp'])points.push({a,b,p,t})
const bounds=n=>{const x=rand(n),y=rand(n);return [Math.min(x,y),Math.max(x,y)]}
const ip=(prefix,pair)=>prefix+pair[0]+'-'+prefix+pair[1]
const titles=['Shadowed rule','Redundant rule','Duplicate match','Partial overlap']
const scores=titles.map(()=>({tp:0,fp:0,fn:0}))
let packets=0
for(let trial=0;trial<200;trial++){
  const rules=Array.from({length:15},()=>({src:bounds(8),dst:bounds(4),port:bounds(8).map(n=>n+1),proto:rand(2)?'tcp':'udp',action:rand(2)?'allow':'deny',on:rand(6)!==0}))
  rules.push({...rules[0]})
  const csv=['source,destination,protocol,port,action,enabled',...rules.map(x=>[ip('192.0.2.',x.src),ip('198.51.100.',x.dst),x.proto,x.port.join('-'),x.action,x.on?'yes':'no'].join(','))].join('\n')
  const report=review(csv)
  assert.equal(report.warnings.length,0)
  const seen=rules.map(()=>new Set()),hits=rules.map(()=>new Set()),blocks=rules.map(()=>new Set())
  const inside=(x,[lo,hi])=>lo<=x&&x<=hi
  for(const [k,{a,b,p,t}] of points.entries()){
    let first
    rules.forEach((x,i)=>{
      if(!x.on||x.proto!==t||!inside(a,x.src)||!inside(b,x.dst)||!inside(p,x.port))return
      seen[i].add(k)
      if(first===undefined){first=i;hits[i].add(k)}else blocks[i].add(first)
    })
    const actual=tracePolicy(report,{policy:'Default',source:'192.0.2.'+a,destination:'198.51.100.'+b,protocol:t,port:String(p)})[0]
    assert.equal(actual?.index,first===undefined?undefined:first+1)
    packets++
  }
  rules.forEach((x,i)=>{
    if(!x.on)return
    const prev=[...blocks[i]]
    const conflict=prev.some(j=>rules[j].action!==x.action)
    const duplicate=prev.length===1&&seen[i].size===seen[prev[0]].size
    const expected=hits[i].size?(conflict?3:-1):conflict?0:duplicate?2:1
    assert.deepEqual(report.rules[i].blockers.map(b=>b.index),prev.map(j=>j+1).sort((a,b)=>a-b))
    scores.forEach((s,j)=>{
      const found=report.rules[i].findings.some(f=>f.title===titles[j])
      if(found&&expected===j)s.tp++
      else if(found)s.fp++
      else if(expected===j)s.fn++
    })
  })
}
console.log(packets+' packet decisions matched')
scores.forEach(({tp,fp,fn},i)=>{
  console.log(titles[i],{tp,fp,fn,precision:tp/(tp+fp),recall:tp/(tp+fn)})
  assert.ok(tp>0&&fp===0&&fn===0)
})

const {unpackChecklist,checklistRows,deviceBaseline}=Function(read('../engine.js')+'\n'+read('../device.js')+'\nreturn {unpackChecklist,checklistRows,deviceBaseline}')()
const checklist=read('device-checklist.json')
const d=f.device
d.checklist=unpackChecklist(checklist,d)
assert.deepEqual(checklistRows(d).map(x=>x[2]),['Fail','Pass','Unable to Determine','Unable to Determine'])
assert.throws(()=>unpackChecklist(checklist.replace('7.4','7.6'),d),/family/)
assert.throws(()=>unpackChecklist(checklist.replace('FG-01','ASA-01'),d),/Unknown/)
assert.throws(()=>unpackChecklist(checklist.replace('A2','A1'),d),/Duplicate/)
assert.equal(deviceBaseline(fort.replace('7.4.3','7.6.0')).controls[0].result,'Fail')
assert.equal(deviceBaseline(fort.replace('set admintimeout 25','set admintimeout 10\n unset admintimeout')).controls[0].result,'Unable to Determine')
for(const family of ['9.18','9.20']){
  const config='ASA Version '+family+'(3)11\nssh version 2\nssh timeout 30\nno logging enable\naaa authentication ssh console LOCAL\nssh 0.0.0.0 0.0.0.0 outside\naccess-list LAN extended deny ip any any'
  const a=review(config).device
  assert.equal(a.family,family)
  assert.deepEqual(a.controls.map(c=>c.result),['Pass','Fail','Unable to Determine','Fail','Unable to Determine','Pass','Unable to Determine','Unable to Determine','Unable to Determine','Fail'])
  assert.ok(review(config.replace(family,'9.12')).device.controls.every(c=>c.result==='Unable to Determine'))
}
console.log('Device versions, evidence and checklist mappings passed')

assert.equal(f.device.references[0][1],'2.4.4')
assert.equal(review(fort.replace('7.4.3','7.6.0')).device.references.length,0)
assert.equal(review(fort).governance.evidence.find(c=>c.ref.endsWith(' 2.4.4')).result,'Fail')
const accessState=lines=>deviceBaseline(fort.replace('set allowaccess ping https http',lines)).controls.filter(c=>c.id==='FG-05').map(c=>c.result)
assert.deepEqual(accessState('set allowaccess https\nappend allowaccess http'),['Fail'])
assert.deepEqual(accessState('set allowaccess https telnet\nunselect allowaccess telnet'),['Pass'])
assert.deepEqual(accessState('set allowaccess https\nunset allowaccess'),['Unable to Determine'])
assert.deepEqual(accessState('append allowaccess ssh'),['Unable to Determine'])
assert.deepEqual(accessState('set allowaccess http\nnext\nedit "other"\nset allowaccess ssh'),['Fail','Pass'])
