const assert=require('node:assert/strict')
const fs=require('node:fs')
const {pathToFileURL}=require('node:url')
const review=Function(fs.readFileSync('engine.js','utf8')+'\n'+fs.readFileSync('review.js','utf8')+'\nreturn review')()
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
console.log('Core tests passed')
async function browserTest(){
  const browser=await require(process.env.PLAYWRIGHT_CORE).firefox.launch()
  try{
    const p=await browser.newPage()
    p.on('pageerror',console.error)
    await p.goto(pathToFileURL(require('node:path').resolve('index.html')).href)
    assert.equal(await p.locator('tbody tr').count(),9)
    await p.fill('#search','remote desktop')
    assert.equal(await p.locator('tbody tr').count(),1)
    await p.click('#import')
    await p.fill('textarea','<security><rules><entry name="Policy">'+['from','to','source','destination','service','application'].map(k=>'<'+k+'><member>any</member></'+k+'>').join('')+'<action>allow</action></entry></rules></security>')
    await p.click('#run')
    assert.match(await p.innerText('aside'),/Unrestricted allow/)
    const downloaded=p.waitForEvent('download')
    await p.click('#export')
    const result=JSON.parse(fs.readFileSync(await (await downloaded).path(),'utf8'))
    assert.equal(result.format,'PAN-OS')
    console.log('Browser tests passed')
  }finally{await browser.close()}
}
if(process.env.PLAYWRIGHT_CORE)browserTest()
