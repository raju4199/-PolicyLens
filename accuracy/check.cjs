const assert=require('node:assert/strict')
const path=require('node:path')
const {pathToFileURL}=require('node:url')
async function test(){
  const browser=await require(process.env.PLAYWRIGHT_CORE||'playwright-core').firefox.launch()
  try{
    const page=await browser.newPage()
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
    await page.setInputFiles('#packFile',path.resolve(__dirname,'device-checklist.json'))
    await page.click('#packLoad')
    await page.waitForSelector('#packWork',{timeout:3000})
    assert.match(await page.innerText('#packCounts'),/Pass 1 .*Fail 1/)
    await page.selectOption('#manualDecision','Pass')
    await page.fill('#manualNote','Reviewed ticket DEMO')
    await page.click('#manualReview button')
    assert.match(await page.innerText('#evidenceRows'),/Reviewed ticket DEMO/)
    assert.match(await page.innerText('#packCounts'),/Pass 2/)
    const xml='<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="sample"><title>Lab</title><version>1</version><Group id="group"><Rule id="example"><title>Review &amp; confirm</title></Rule></Group></Benchmark>'
    await page.setInputFiles('#packFile',{name:'lab.xml',mimeType:'application/xml',buffer:Buffer.from(xml)})
    await page.click('#packLoad')
    await page.waitForFunction(()=>document.querySelector('#packName').textContent.includes('Lab'),null,{timeout:3000})
    assert.match(await page.innerText('#packCounts'),/Unable to Determine 1/)
    assert.doesNotMatch(await page.innerText('#evidenceRows'),/Reviewed ticket DEMO/)
    const policy=require('node:fs').readFileSync(path.resolve(__dirname,'pan-os.xml'),'utf8')
    for(const family of ['10.2','11.1','11.2','8.1']){
      const input='<config version="'+family+'.3"><devices><entry><deviceconfig><system><service><disable-http>yes</disable-http><disable-telnet>no</disable-telnet></service></system><setting><management><idle-timeout>12</idle-timeout><admin-lockout><failed-attempts>7</failed-attempts><lockout-time>20</lockout-time></admin-lockout></management></setting></deviceconfig>'+policy+'</entry></devices></config>'
      const states=await page.evaluate(input=>review(input).device.controls.map(c=>c.result),input)
      if(family==='8.1')assert.ok(states.every(x=>x==='Unable to Determine'))
      else assert.deepEqual(states.slice(0,5),['Pass','Fail','Fail','Fail','Pass'])
    }
    console.log('PASS benchmark UI, XCCDF inventory and PAN-OS settings')
  }finally{await browser.close()}
}
test()
