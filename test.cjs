const assert=require('node:assert/strict')
const fs=require('node:fs')
const {pathToFileURL}=require('node:url')
const {review,tracePolicy,comparePolicies,controlSummary,auditCSV,standardProfile,exceptionKey,forti,toCSV,parsePolicy,assess,firstMatchModel,excludeRanges,csvRows}=Function(
  ['engine.js','sets.js','device.js','fortigate.js','library.js','governance.js','review.js','audit.js'].map(f=>fs.readFileSync(f,'utf8')).join('\n')+
  '\nreturn {review,tracePolicy,comparePolicies,controlSummary,auditCSV,standardProfile,exceptionKey,forti,toCSV,parsePolicy,assess,firstMatchModel,excludeRanges,csvRows}')()
const sample=fs.readFileSync('sample.csv','utf8')
assert.deepEqual(review(sample).rules.map(r=>r.rank),[3,4,4,0,4,3,1,5,4])
assert.equal(review(sample).rules[5].findings[0].title,'Duplicate match')
assert.equal(review(sample.replace('Public web','"Public, web"')).rules[0].name,'Public, web')
const columns=['name','value']
assert.deepEqual(csvRows('\nName,Value\n"Row ""A"", continued\nhere",""\n , \nB,"end"""',columns),
  [{name:'Row "A", continued\nhere',value:''},{name:'B',value:'end"'}])
assert.throws(()=>csvRows('name,value\n"bad"suffix,1',columns),/Malformed CSV quoting/)
assert.throws(()=>csvRows('name,value\nA,"unterminated',columns),/Unclosed CSV field/)
assert.throws(()=>csvRows('name,value\nA,one\nB',columns),/Wrong field count in record 2/)
assert.throws(()=>csvRows('value,name\none,A',columns),/original order/)
assert.deepEqual(excludeRanges([[0,7],[10,12],[15,20],[24,30]],[[0,0],[3,16],[20,23],[27,31]]),[[1,2],[17,19],[24,26]])
assert.deepEqual(excludeRanges([[0,4294967295]],[[0,0],[4294967295,4294967295]]),[[1,4294967294]])
assert.deepEqual(excludeRanges([[1,1],[4,7]],[[0,12]]),[])
assert.deepEqual(excludeRanges([],[[1,5]]),[])
assert.equal(review(sample.replace('10.20.1.5','999.0.0.1')).warnings.length,1)
const asa=review(`access-list INSIDE extended permit tcp any 10.0.0.0 255.0.0.0 range 20 90
access-list INSIDE extended deny tcp any host 10.0.1.1 eq ssh
access-list OUTSIDE extended deny tcp any host 10.0.1.1 eq ssh
access-list OUTSIDE extended permit ip object-group GROUP any`)
assert.deepEqual(asa.rules.map(r=>r.rank),[4,4,0])
assert.equal(asa.warnings.length,1)
const mixed=review('access-list LAN extended deny tcp any host 10.0.0.1 eq 443\naccess-list LAN extended permit tcp any any eq 443')
assert.ok(mixed.rules[1].findings.some(f=>f.title==='Partial overlap'))
const fortiReport=review(`config firewall address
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
assert.deepEqual(fortiReport.rules.map(r=>r.rank),[4,0])
const fortiPolicy=(id,svc,dst='all')=>`edit ${id}
set srcintf "wan"
set dstintf "lan"
set srcaddr "all"
set dstaddr "${dst}"
set action accept
set service "${svc}"
set schedule "always"
set nat enable
set ippool enable
set poolname "out"
set port-preserve disable
set comments "first line
set status disable
last line"
next`
const exportText=`config firewall address
edit "all"
next
edit "site"
set type fqdn
set fqdn "example.invalid"
next
end
config firewall service custom
edit "echo"
set protocol ICMP
set icmptype 8
unset icmpcode
next
edit "icmp"
set protocol ICMP
unset icmptype
next
edit "ALL"
set protocol IP
next
edit "signal"
set sctp-portrange 80
next
end
config firewall policy
${fortiPolicy(1,'echo')}
${fortiPolicy(2,'icmp')}
${fortiPolicy(3,'echo')}
${fortiPolicy(4,'signal')}
${fortiPolicy(5,'HTTP')}
${fortiPolicy(6,'ALL')}
end`
const imported=review(exportText)
assert.equal(imported.rules.length,6)
assert.equal(imported.rules[0].enabled,'yes')
assert.equal(imported.rules[0].serviceLabel,'ICMP type 8')
assert.equal(imported.rules[1].relation,'Partial same-action coverage')
assert.equal(imported.rules[2].relation,'Duplicate')
assert.equal(imported.rules[4].relation,'No overlap')
assert.equal(imported.rules[5].rank,5)
assert.throws(()=>tracePolicy(imported,{...{policy:'Default',source:'192.0.2.1',destination:'192.0.2.2'},protocol:'icmp'}),/ICMP type/)
const limited=review(exportText.replace(/end$/,fortiPolicy(7,'HTTP','site')+'\nend'))
assert.equal(limited.coverage.partial[0].id,'7')
assert.match(limited.warnings[0],/FQDN/)
assert.equal(limited.rules.length,6)
assert.match(auditCSV(limited),/Not assessed.*FQDN/)
const dynamic=exportText.replace(/end$/,fortiPolicy(7,'HTTP','site')+'\nend')
const template=forti(dynamic,null,{})
assert.deepEqual(forti('config system global\nset hostname "test"\nend\n'+dynamic,null,{}),template)
const instant='2025-01-01T00:00:00Z'
const evidence=toCSV(template.map(([kind,key,ref,...rest])=>[kind,key,ref,...(
  kind==='dns'?['192.0.2.10 192.0.2.20','',instant]:key==='#1'?['0','30',instant]:rest)]))
const withEvidence=assess(parsePolicy(dynamic,evidence),'2026-01-01',standardProfile())
assert.equal(withEvidence.rules.length,7)
assert.equal(withEvidence.rules.at(-1).destinations.length,2)
assert.equal(withEvidence.rules[0].hits,0)
assert.equal(withEvidence.rules[1].hits,undefined)
assert.equal(controlSummary(withEvidence,90)[6].unavailable,true)
assert.deepEqual(controlSummary(withEvidence,30)[6].records,[1])
assert.equal(parsePolicy(dynamic).rules.length,6)
assert.equal(parsePolicy(dynamic,evidence.replace('192.0.2.10 192.0.2.20','192.0.2.50')).rules.at(-1).destination,'192.0.2.50')
assert.throws(()=>parsePolicy(dynamic,evidence.replace('example.invalid','other.invalid')),/Reference/)
assert.throws(()=>parsePolicy(dynamic,evidence.replace(instant,'2024-01-01T00:00:00Z')),/observation time/)
assert.throws(()=>parsePolicy(dynamic,evidence+'\n'+evidence.split('\n')[1]),/one row/)
assert.throws(()=>parsePolicy(dynamic,evidence.replace('192.0.2.10','any')),/IPv4/)
const enriched=`config system external-resource
edit "list"
set type address
next
end
config firewall vip
edit "edge"
set extip 192.0.2.3
set mappedip "10.0.0.3"
next
end
config firewall schedule recurring
edit "work"
set day monday
next
end
`+dynamic.replace('example.invalid','*.example.invalid').replace(/end$/,[
  fortiPolicy(8,'HTTP','list').replace('"always"','"work"'),
  fortiPolicy(9,'HTTP').replace('set dstaddr "all"','set internet-service enable\nset internet-service-name "cloud"').replace('set service "HTTP"',''),
  fortiPolicy(10,'HTTP','edge'),fortiPolicy(11,'HTTP','edge'),'end'].join('\n'))
const beforeContext=parsePolicy(enriched)
const missing=beforeContext.coverage.pending
assert.deepEqual(missing.map(x=>x[0]).sort(),['dns','feed','isdb','schedule'])
assert.match(beforeContext.coverage.partial.at(-1).notes.join(' '),/Same configured conditions.*VIP edge/)
const values={dns:'192.0.2.10',feed:'192.0.2.0/24 198.51.100.1',schedule:'active',isdb:'203.0.113.0/24|tcp/443 udp/53'}
const contextCSV=toCSV([template[0],...missing.map(([kind,key,ref])=>[kind,key,ref,values[kind],'',instant])])
const resolved=parsePolicy(enriched,contextCSV)
assert.equal(resolved.coverage.pending.length,0)
assert.equal(resolved.warnings.length,2)
assert.equal(resolved.rules.find(r=>r.id==='8').destinations.length,2)
assert.equal(resolved.rules.find(r=>r.id==='9').serviceSet.length,2)
assert.equal(parsePolicy(enriched,contextCSV.replace('"active"','"inactive"')).rules.some(r=>r.id==='8'),false)
assert.throws(()=>parsePolicy(enriched,contextCSV.replace('tcp/443','tcp/70000')),/Invalid port/)
// Compare indexed coverage with an independent first-match enumeration.
for(let seed=1;seed<=12;seed++){
  let state=seed
  const draw=n=>((state=Math.imul(1664525,state)+1013904223>>>0)>>>8)%n
  // Exercise the linear and spatial paths, including mixed enabled states.
  const rules=Array.from({length:seed%2?85:240},(_,index)=>{
    const points=n=>Array.from(new Set(Array.from({length:1+draw(n)},()=>draw(n))),x=>[x,x])
    return {index,enabled:draw(6)?'yes':'no',action:draw(2)?'Allow':'Deny',policy:'p'+draw(2),
      from:'any',to:'any',sources:points(12),destinations:points(9),protocol:'tcp',ports:[80,80]}
  })
  const model=firstMatchModel(rules),first=new Map()
  for(const r of rules){
    if(r.enabled==='no')continue
    const prior=new Set()
    let full=true
    for(const [src] of r.sources)for(const [dst] of r.destinations){
      const key=[r.policy,src,dst].join('/')
      if(first.has(key))prior.add(first.get(key))
      else{full=false;first.set(key,r.index)}
    }
    const match=model(r)
    assert.equal(match.full,full)
    assert.deepEqual(match.blockers.map(x=>x.index),[...prior].sort((a,b)=>a-b))
  }
}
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
assert.deepEqual(comparePolicies(review(fs.readFileSync('baseline.csv','utf8')),current).map(d=>d.type),['Modified','Added'])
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
    assert.equal(await p.evaluate(()=>new DOMParser().parseFromString(workbookXML(report).join(''),'application/xml').getElementsByTagName('Worksheet').length),4)
    await p.setViewportSize({width:390,height:800})
    assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
    await p.setViewportSize({width:1280,height:900})
    await p.click('#overview button:has-text("Any service")')
    assert.equal(await p.locator('#recordList tbody tr').count(),2)
    await p.click('[data-view=optimization]')
    assert.ok(await p.locator('#planGrid tbody tr').count())
    await p.click('[data-view=impact]')
    await p.click('#simulate button')
    await p.waitForSelector('#impactResults tbody tr')
    await p.click('[data-view=events]')
    await p.setInputFiles('#eventFile',{name:'sample.log',mimeType:'text/plain',buffer:Buffer.from('devname=demo type=traffic vd=root action=deny policyid=1 eventtime=1750000000 app=TestApp')})
    await p.click('#processEvents')
    await p.waitForSelector('#eventRows tbody tr')
    assert.match(await p.innerText('#eventRows'),/TestApp/)
    await p.click('[data-view=explorer]')
    await p.fill('#search','remote desktop')
    assert.equal(await p.locator('#explorer tbody tr').count(),1)
    await p.click('[data-view=controls]')
    await p.click('button:has-text("Zero hits in")')
    assert.equal(await p.locator('#explorer tbody tr').count(),2)
    await p.click('[data-view=usage]')
    await p.selectOption('#usageFilter',{label:'Zero hits'})
    assert.equal(await p.locator('#activity tbody tr').count(),2)
    await p.click('[data-view=traffic]')
    for(const key of ['source','destination','port'])await p.fill('#flow [name='+key+']',flow[key])
    await p.click('#flow button')
    assert.match(await p.innerText('#trace'),/Allow by record 2/)
    await p.click('[data-view=diff]')
    await p.setInputFiles('#baseline','baseline.csv')
    await p.click('#compare')
    await p.waitForSelector('#changes h2')
    assert.match(await p.innerText('#changes'),/2 changed records/)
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
    await p.setInputFiles('#ruleFile','accuracy/segmentation.csv')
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
    await p.click('#import')
    await p.fill('dialog textarea',dynamic)
    await p.click('#supplement summary')
    const templateDownload=p.waitForEvent('download')
    await p.click('#evidenceTemplate')
    assert.equal(fs.readFileSync(await (await templateDownload).path(),'utf8'),toCSV(template))
    await p.setInputFiles('#evidenceFile',{name:'context.csv',mimeType:'text/csv',buffer:Buffer.from(evidence)})
    await p.click('#run')
    await p.waitForSelector('dialog',{state:'hidden'})
    assert.match(await p.innerText('#quality'),/1 DNS entries/)
    assert.equal(await p.evaluate(()=>report.rules.length),7)
    await p.click('#import')
    await p.fill('dialog textarea',enriched)
    await p.click('#run')
    await p.waitForSelector('dialog',{state:'hidden'})
    await p.click('#inspectCoverage')
    const request=p.waitForEvent('download')
    await p.click('#pendingCSV')
    assert.equal(fs.readFileSync(await (await request).path(),'utf8'),toCSV([template[0],...missing]))
    await p.click('#import')
    await p.fill('dialog textarea',enriched)
    await p.setInputFiles('#evidenceFile',{name:'context.csv',mimeType:'text/csv',buffer:Buffer.from(contextCSV)})
    await p.click('#run')
    await p.waitForSelector('dialog',{state:'hidden'})
    assert.equal(await p.evaluate(()=>report.warnings.length),2)
    assert.deepEqual(errors,[])
    console.log('Browser tests passed')
  }finally{await browser.close()}
}
if(process.env.PLAYWRIGHT_CORE)browserTest()
