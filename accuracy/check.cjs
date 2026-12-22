const assert=require('node:assert/strict')
const path=require('node:path')
const {pathToFileURL}=require('node:url')
async function test(){
  const browser=await require(process.env.PLAYWRIGHT_CORE||'playwright-core').firefox.launch()
  try{
    const page=await browser.newPage()
    page.setDefaultTimeout(7000)
    await page.goto(pathToFileURL(path.resolve(__dirname,'../index.html')).href)
    for(const file of ['../sample.csv','clean.csv','incomplete.csv','cisco-asa.txt','fortigate.txt','pan-os.xml','combined.csv','nested-fortigate.txt']){
      await page.click('#import')
      await page.setInputFiles('dialog input',path.resolve(__dirname,file))
      await page.click('#run')
      await page.waitForSelector('dialog',{state:'hidden',timeout:3000})
      const data=await page.evaluate(()=>({label:report.source,skipped:report.warnings.length,ranks:report.rules.map(r=>r.rank),titles:report.rules.map(r=>r.findings.map(f=>f.title))}))
      assert.equal(data.label,path.basename(file))
      assert.equal(data.skipped,file==='incomplete.csv'?2:0)
      if(file==='../sample.csv')assert.deepEqual(data.ranks,[3,4,4,0,4,3,1,5,4])
      else if(file==='clean.csv')assert.deepEqual(data.ranks,[0,0,0])
      else if(file==='incomplete.csv'){
        assert.deepEqual(data.ranks,[0])
        assert.ok(await page.evaluate(()=>{try{tracePolicy(report,{});return false}catch(e){return e.message.includes('Incomplete')}}))
      }else if(file==='combined.csv'||file==='nested-fortigate.txt'){
        assert.deepEqual(data.titles[2],['Shadowed rule'])
        await page.click('#explorer tbody tr:nth-child(3)')
        assert.match(await page.innerText('aside'),/#1 Allow.*#2 Allow/)
        if(file==='nested-fortigate.txt'){
          await page.click('#deviceTab')
          assert.equal(await page.locator('#deviceResults tbody tr').count(),14)
          assert.match(await page.innerText('#deviceResults'),/Not Applicable/)
          assert.match(await page.innerText('#deviceResults'),/Unable to Determine/)
        }
      }else{
        assert.deepEqual(data.ranks,[0,3,4,3,1,0])
        assert.deepEqual(data.titles,[[],['Duplicate match'],['Shadowed rule'],['Any source'],['Disabled rule'],[]])
        const results=await page.evaluate(()=>[['192.0.2.7','443'],['203.0.113.8','443'],['192.0.2.7','80']].map(([source,port])=>{
          const first=tracePolicy(report,{source,destination:'198.51.100.10',port,policy:report.rules[0].policy,from:'lan',to:'dmz',protocol:'tcp'})[0]
          return [first.index,first.action]
        }))
        assert.deepEqual(results,[[1,'Allow'],[4,'Allow'],[6,'Deny']])
      }
      console.log('PASS',file)
    }
    await page.click('#openChecklist')
    page.on('dialog',dialog=>dialog.accept())
    await page.click('#catalogImport summary')
    await page.setInputFiles('#packFile',path.resolve(__dirname,'device-checklist.json'))
    await page.waitForSelector('#packLoad:enabled')
    assert.match(await page.innerText('#packPreview'),/Sample administrator review/)
    await page.click('#packRemember')
    assert.match(await page.textContent('#catalogChoice'),/Sample administrator review · 1.0/)
    await page.click('#catalogApply')
    await page.waitForSelector('#packWork',{timeout:3000})
    assert.match(await page.innerText('#packCounts'),/Pass 1 .*Fail 1/)
    await page.selectOption('#manualDecision','Pass')
    await page.fill('#manualNote','Reviewed ticket DEMO')
    await page.click('#manualReview button')
    assert.match(await page.innerText('#evidenceRows'),/Reviewed ticket DEMO/)
    assert.match(await page.innerText('#packCounts'),/Pass 2/)
    const xml='<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="sample"><title>Lab</title><version>1</version><plain-text id="release-info">Release: 4 Benchmark Date: 2026</plain-text><Group id="group"><Rule id="example"><title>Review &amp; confirm</title></Rule></Group></Benchmark>'
    await page.setInputFiles('#packFile',{name:'lab.xml',mimeType:'application/xml',buffer:Buffer.from(xml)})
    await page.click('#packLoad')
    await page.waitForFunction(()=>document.querySelector('#packName').textContent.includes('Lab'),null,{timeout:3000})
    assert.match(await page.innerText('#packName'),/Lab · 1 · Release 4/)
    assert.match(await page.innerText('#packCounts'),/Unable to Determine 1/)
    const oscal={catalog:{metadata:{title:'Example catalog',version:'3.2'},groups:[{controls:[{id:'ex-1',title:'First control'}]}]}}
    await page.setInputFiles('#packFile',{name:'wrong-name.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(oscal))})
    await page.waitForSelector('#packLoad:enabled')
    assert.match(await page.innerText('#packPreview'),/Example catalog/)
    await page.click('#packRemember')
    assert.match(await page.textContent('#catalogChoice'),/Example catalog · 3.2/)
    await page.setInputFiles('#packFile',{name:'v1.xml',mimeType:'application/xml',buffer:Buffer.from(xml.replace('<version>1</version>',''))})
    await page.waitForSelector('#packPreview:has-text("Missing checklist version")')
    assert.ok(await page.isDisabled('#packLoad'))
    assert.doesNotMatch(await page.innerText('#evidenceRows'),/Reviewed ticket DEMO/)
    const policy=require('node:fs').readFileSync(path.resolve(__dirname,'pan-os.xml'),'utf8')
    for(const family of ['10.2','11.1','11.2','8.1']){
      const input='<config version="'+family+'.3"><devices><entry><deviceconfig><system><service><disable-http>yes</disable-http><disable-telnet>no</disable-telnet></service></system><setting><management><idle-timeout>12</idle-timeout><admin-lockout><failed-attempts>7</failed-attempts><lockout-time>20</lockout-time></admin-lockout></management></setting></deviceconfig>'+policy+'</entry></devices></config>'
      const states=await page.evaluate(input=>review(input).device.controls.map(c=>c.result),input)
      if(family==='8.1')assert.ok(states.every(x=>x==='Unable to Determine'))
      else assert.deepEqual(states.slice(0,5),['Pass','Fail','Fail','Fail','Pass'])
    }
    console.log('PASS benchmark UI, XCCDF inventory and PAN-OS settings')
    await page.selectOption('#catalogSource','PolicyLens · automated')
    assert.doesNotMatch(await page.textContent('#catalogChoice'),/CIS|local v2 .*local v2/)
    await page.selectOption('#catalogSource','CIS · selected checks')
    assert.match(await page.textContent('#catalogChoice'),/CIS FortiGate 7\.4\.x Benchmark · v1\.0\.1/)
    assert.deepEqual(await page.evaluate(()=>[['Cisco ASA','9.18'],['PAN-OS','11.2'],['FortiGate','7.6']].map(([vendor,family])=>{
      const references=benchmarkRefs(vendor,family)
      return cisEditions({references,controls:references.map(r=>({id:r[2]}))}).map(c=>c.version)
    })),[['v1.1.0'],['v1.2.0'],[]])
    await page.click('#catalogApply')
    assert.equal(await page.evaluate(()=>report.device.checklist.version),'v1.0.1')
    assert.match(await page.innerText('#packName'),/CIS FortiGate 7\.4\.x Benchmark · v1\.0\.1/)
    assert.ok(await page.evaluate(()=>report.governance.evidence.some(c=>c.ref==='Checklist L1 2.4.4'&&c.detail.includes('v1.0.1'))))
    assert.match(await page.innerText('#packCounts'),/2 imported controls .*Pass 1 .*Fail 1/)
    await page.selectOption('#catalogSource','CIS · publisher downloads')
    assert.equal(await page.getAttribute('#catalogLink','href'),'https://www.cisecurity.org/benchmark/fortinet')
    assert.equal(await page.isVisible('#catalogApply'),false)
    await page.selectOption('#catalogSource','NIST SP 800-53 · manual')
    assert.equal(await page.locator('#catalogChoice option').count(),20)
    await page.click('#catalogApply')
    assert.match(await page.innerText('#packCounts'),/Unable to Determine 131/)
    assert.equal(await page.evaluate(()=>report.device.checklist.controls[0].id),'AC-1')
    await page.selectOption('#manualControl',String(await page.evaluate(()=>report.device.checklist.controls.findIndex(c=>c.id==='AC-4'))))
    assert.match(await page.innerText('#manualContext'),/Related observations only/)
    assert.equal(await page.evaluate(()=>publicCatalog.reduce((n,p)=>n+unpackChecklist(JSON.stringify({vendor:report.device.vendor,family:report.device.family,title:p.title,version:p.version,controls:p.entries.map(([id,title])=>({id,title}))}),report.device).controls.length,0)),1260)
    await page.selectOption('#catalogChoice',{index:2})
    await page.click('#catalogApply')
    assert.equal(await page.evaluate(()=>document.querySelector('#catalogChoice').selectedIndex),2)
    await page.fill('#manualNote','Reviewed with owner')
    await page.click('#manualReview button')
    assert.equal(await page.evaluate(()=>document.querySelector('#catalogChoice').selectedIndex),2)
    assert.match(await page.innerText('#packName'),/Audit and Accountability/)
    for(const [filename,count] of [['cisco-asa.txt',4],['pan-os.xml',3],['clean.csv',0]]){
      await page.click('#import')
      await page.setInputFiles('dialog input',path.resolve(__dirname,filename))
      await page.click('#run')
      await page.click('[data-view="evidence"]')
      if(count){
        await page.selectOption('#catalogSource','DISA STIG · manual')
        assert.equal(await page.locator('#catalogChoice option').count(),count)
      }else{
        assert.doesNotMatch(await page.textContent('#catalogSource'),/DISA/)
        await page.selectOption('#catalogSource','NIST SP 800-53 · manual')
      }
      await page.click('#catalogApply')
      assert.ok(await page.evaluate(()=>report.device.checklist.controls.every(c=>!c.checks.length)))
    }
    console.log('PASS offline publisher selection, manual controls and OS filtering')
  }finally{await browser.close()}
}
test()
