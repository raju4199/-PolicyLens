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
          assert.equal(await page.locator('#deviceResults tbody tr').count(),7)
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
  }finally{await browser.close()}
}
test()
