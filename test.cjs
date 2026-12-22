const assert=require('node:assert/strict')
const fs=require('node:fs')
const {pathToFileURL}=require('node:url')
const {review,tracePolicy,comparePolicies,controlSummary,auditCSV,standardProfile,exceptionKey}=Function(
  ['engine.js','sets.js','device.js','fortigate.js','library.js','governance.js','review.js','audit.js'].map(f=>fs.readFileSync(f,'utf8')).join('\n')+
  '\nreturn {review,tracePolicy,comparePolicies,controlSummary,auditCSV,standardProfile,exceptionKey}')()
const sample=fs.readFileSync('sample.csv','utf8')
assert.deepEqual(review(sample).rules.map(r=>r.rank),[3,4,4,0,4,3,1,5,4])
assert.equal(review(sample).rules[5].findings[0].title,'Duplicate match')
assert.equal(review(sample.replace('Public web','"Public, web"')).rules[0].name,'Public, web')
assert.equal(review(sample.replace('10.20.1.5','999.0.0.1')).warnings.length,1)
const asa=review(`access-list INSIDE extended permit tcp any 10.0.0.0 255.0.0.0 range 20 90
access-list INSIDE extended deny tcp any host 10.0.1.1 eq ssh
access-list OUTSIDE extended deny tcp any host 10.0.1.1 eq ssh
access-list OUTSIDE extended permit ip object-group GROUP any`)
assert.deepEqual(asa.rules.map(r=>r.rank),[4,4,0])
assert.equal(asa.warnings.length,1)
const mixed=review('access-list LAN extended deny tcp any host 10.0.0.1 eq 443\naccess-list LAN extended permit tcp any any eq 443')
assert.ok(mixed.rules[1].findings.some(f=>f.title==='Partial overlap'))
const forti=review(`config firewall address
    edit "Server"
        set subnet 10.0.0.2 255.255.255.255
    next
end
config firewall policy
    edit 1
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "Server"
        set action accept
        set schedule "always"
        set service "SSH"
    next
    edit 2
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end`)
assert.deepEqual(forti.rules.map(r=>r.rank),[4,0])
const current=review(sample,'2026-01-01')
const flow={policy:'Default',source:'10.30.0.8',destination:'10.20.2.4',protocol:'tcp',port:'3389'}
assert.deepEqual(tracePolicy(current,flow).map(r=>r.index),[2,3,8,9])
assert.throws(()=>tracePolicy(current,{...flow,source:'any'}))
assert.throws(()=>tracePolicy(asa,flow),/Incomplete/)
assert.deepEqual(controlSummary(current,90).find(c=>c.label.startsWith('Zero')).records,[2,5])
assert.ok(current.rules[1].findings.some(f=>f.title==='Past review expiry'))
assert.equal(review(sample.replace('0,120,Operations','-1,120,Operations')).warnings.length,1)
assert.equal(comparePolicies(current,current).length,0)
assert.throws(()=>comparePolicies(current,review(sample.replace('102,Remote','101,Remote'))),/Ambiguous/)
assert.deepEqual(comparePolicies(review(fs.readFileSync('baseline.csv','utf8')),current).map(d=>d.type),['Modified','Added','Position'])
assert.ok(auditCSV(review(sample.replace('Public web','=1+1'))).includes("'=1+1"))
const profile=standardProfile()
const rule={id:'C-1',title:'DNS service',enabled:true,rank:5,source:'10.10.0.0/16',destination:'10.20.0.2',
  protocol:'udp',ports:'52-54',from:'*',to:'*',policy:'Default',action:'Allow',detail:'Review DNS'}
profile.custom.push(rule)
profile.ports='443,6000-7000'
profile.checks[4].rank=5
profile.checks[1].enabled=false
profile.minDays=90
const audit=day=>review(sample,day,profile)
const configured=audit('2026-01-01')
assert.deepEqual(configured.rules[0].findings.map(f=>f.id),['PL-005'])
assert.equal(configured.rules[0].rank,5)
assert.equal(configured.rules[2].findings.some(f=>f.id==='PL-012'),false)
assert.deepEqual(configured.rules.filter(r=>r.findings.some(f=>f.id===rule.id)).map(r=>r.index),[4,8])
const approval={match:exceptionKey('CSV',configured.rules[3],rule,profile),id:rule.id,reason:'Lab',label:'DNS',until:'2026-02-01'}
profile.exceptions.push(approval)
const approved=audit('2026-02-01')
assert.equal(approved.suppressed,1)
assert.equal(approved.rules[3].rank,0)
assert.equal(approved.rules[7].findings.some(f=>f.id==='C-1'),true)
assert.match(auditCSV(approved),/Lab/)
assert.equal(audit('2026-02-02').suppressed,0)
assert.equal(review(sample.replace('udp,53','udp,54'),'2026-01-01',profile).suppressed,0)
assert.equal(configured.profile.exceptions.length,0)
assert.deepEqual(tracePolicy(approved,flow).map(r=>r.index),[2,3,8,9])
profile.ports='100-50'
assert.throws(()=>audit('2026-01-01'),/Invalid port/)
const zones=JSON.parse(fs.readFileSync('accuracy/segmentation-profile.json','utf8'))
const zoneData=fs.readFileSync('accuracy/segmentation.csv','utf8')
const zoneReview=review(zoneData,'2026-01-01',zones)
assert.deepEqual(zoneReview.segmentation.map(e=>e.violations),[[4],[]])
assert.deepEqual(zoneReview.segmentation.map(e=>e.records),[[4],[2]])
assert.deepEqual(zoneReview.segmentation.map(e=>e.result),['Fail','Pass'])
assert.ok(zoneReview.rules[3].findings.some(f=>f.title==='Remote desktop exposure'))
assert.ok(review(sample,'2026-01-01',zones).segmentation.every(e=>e.result==='Unable to Determine'))
const broadened=review(zoneData.replace('443,allow','443-445,allow'),'2026-01-01',zones)
assert.deepEqual(broadened.segmentation[1].violations,[2])
const changed=structuredClone(zones)
changed.matrix.push({...changed.matrix[0],id:'Z-repeat'})
assert.throws(()=>review(zoneData,'2026-01-01',changed),/one policy/)
const guest=zones.matrix[0]
zones.exceptions.push({id:guest.id,match:exceptionKey('CSV',zoneReview.rules[3],guest,zones),reason:'Approved lab',label:'Guest',until:'2026-01-02'})
assert.equal(review(zoneData,'2026-01-01',zones).segmentation[0].result,'Review exception')
assert.equal(review(zoneData,'2026-01-03',zones).segmentation[0].result,'Fail')
console.log('Core, profile and segmentation tests passed')
async function browserTest(){
  const browser=await require(process.env.PLAYWRIGHT_CORE).firefox.launch()
  try{
    const p=await browser.newPage()
    p.setDefaultTimeout(4500)
    const errors=[]
    p.on('pageerror',e=>errors.push(e.message))
    await p.goto(pathToFileURL(require('node:path').resolve('index.html')).href)
    assert.equal(await p.locator('#explorer tbody tr').count(),9)
    await p.fill('#search','remote desktop')
    assert.equal(await p.locator('#explorer tbody tr').count(),1)
    await p.click('[data-view=controls]')
    await p.click('button:has-text("Zero hits in")')
    assert.equal(await p.locator('#explorer tbody tr').count(),2)
    await p.click('[data-view=usage]')
    await p.selectOption('#usageFilter',{label:'Zero hits'})
    assert.equal(await p.locator('#activity tbody tr').count(),2)
    await p.click('[data-view=traffic]')
    for(const key of ['source','destination','port'])await p.fill('[name='+key+']',flow[key])
    await p.click('#flow button')
    assert.match(await p.innerText('#trace'),/Allow by record 2/)
    await p.click('[data-view=diff]')
    await p.setInputFiles('#baseline','baseline.csv')
    await p.click('#compare')
    await p.waitForSelector('#changes h2')
    assert.match(await p.innerText('#changes'),/3 changed records/)
    const csv=p.waitForEvent('download')
    await p.click('#csv')
    assert.match(fs.readFileSync(await (await csv).path(),'utf8'),/Past review expiry/)
    await p.emulateMedia({media:'print'})
    await p.evaluate(()=>window.onbeforeprint())
    assert.equal(await p.locator('#paper article:visible').count(),9)
    await p.emulateMedia({media:'screen'})
    await p.click('#import')
    await p.fill('textarea','<security><rules><entry name="Policy">'+['from','to','source','destination','service','application'].map(k=>'<'+k+'><member>any</member></'+k+'>').join('')+'<action>allow</action></entry></rules></security>')
    await p.click('#run')
    assert.match(await p.innerText('aside'),/Unrestricted allow/)
    const downloaded=p.waitForEvent('download')
    await p.click('#export')
    const result=JSON.parse(fs.readFileSync(await (await downloaded).path(),'utf8'))
    assert.equal(result.format,'PAN-OS')
    await p.click('#manageRules')
    await p.setInputFiles('#importProfile','accuracy/segmentation-profile.json')
    await p.waitForFunction(()=>document.querySelector('#profileFields input').value==='Segmentation demo')
    await p.click('#riskList summary')
    assert.equal(await p.locator('#riskList article').count(),10)
    await p.click('#riskList article:nth-of-type(2) button')
    assert.equal(await p.locator('.customSetting [data-field=title]').count(),2)
    await p.click('#commit')
    await p.click('#import')
    await p.setInputFiles('dialog input','accuracy/segmentation.csv')
    await p.click('#run')
    await p.click('[data-view=matrix]')
    assert.match(await p.innerText('[data-pair="0"]'),/Fail/)
    assert.match(await p.innerText('[data-pair="1"]'),/Pass/)
    await p.click('[data-pair="0"]')
    await p.click('#pairDetail button:has-text("Violations")')
    assert.equal(await p.locator('#explorer tbody tr').count(),1)
    await p.click('[data-view=cleanup]')
    assert.match(await p.innerText('#cleanupRows'),/Old database access/)
    await p.click('[data-view=evidence]')
    const exportTest=p.waitForEvent('download')
    await p.click('#exportEvidence')
    assert.match(fs.readFileSync(await (await exportTest).path(),'utf8'),/Guest → Servers/)
    assert.deepEqual(errors,[])
    console.log('Browser tests passed')
  }finally{await browser.close()}
}
if(process.env.PLAYWRIGHT_CORE)browserTest()
