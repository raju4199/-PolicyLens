'use strict'
const fs=require('node:fs'),assert=require('node:assert/strict')
const {review,firstMatchModel}=Function(['engine','sets','device','fortigate','library','governance','review'].map(f=>fs.readFileSync(f+'.js','utf8')).join('\n')+'\nreturn {review,firstMatchModel}')()
function checkLargeComparisons(){
  const base={enabled:'yes',policy:'main',from:'any',to:'any',protocol:'tcp',ports:[443,443],action:'Allow',dst:[0,100]}
  const points=offset=>Array.from({length:4096},(_,i)=>[3*i+offset,3*i+offset])
  const target={...base,sources:points(0),action:'Deny'}
  // Two interleaved groups require over 30 million pair checks before the exact cover.
  const rules=[1,2,0].map((offset,index)=>({...base,index,sources:points(offset)}))
  const evaluate=firstMatchModel([...rules,target])
  rules.forEach(evaluate)
  const result=evaluate(target)
  assert.equal(result.relation,'Shadowed')
  assert.deepEqual(result.blockers.map(b=>b.index),[2])
  // Each destination cut adds a fragment for every source.
  const cuts={...base,src:[0,20000],destinations:[[1,1],[3,3],[5,5],[7,7],[9,9]]}
  const split=firstMatchModel([cuts,target])
  split(cuts)
  const partial=split(target)
  assert.equal(partial.remaining.length,4096*6)
  assert.equal(partial.blockers.length,1)
  // Identical bounds share one spatial leaf. Only the first rule is reachable.
  const repeated=Array.from({length:12000},(_,index)=>({...base,src:[0,255],index,action:index%2?'Deny':'Allow'}))
  const compare=firstMatchModel(repeated)
  for(const r of repeated){
    const match=compare(r)
    assert.equal(match.relation,!r.index?'No overlap':r.index%2?'Shadowed':'Duplicate')
    if(r.index)assert.deepEqual(match.blockers.map(b=>b.index),[0])
  }
}
function fixture(count){
  const rows=['id,name,source,destination,protocol,port,action,logging']
  for(let i=0;i<count-1;i++){
    const n=(i*65537)%16777216
    rows.push((i+1)+',Office web service '+i+',192.0.2.0/24,10.'+(n>>>16)+'.'+((n>>>8)&255)+'.'+(n&255)+',tcp,443,allow,yes')
  }
  rows.push(count+',Default,any,any,any,any,deny,yes')
  return rows.join('\n')
}
module.exports=fixture
if(require.main===module){
  checkLargeComparisons()
  const data=fixture(100000)
  const before=performance.now()
  const report=review(data)
  assert.equal(report.rules.length,100000)
  assert.equal(report.warnings.length,0)
  assert.equal(report.rules.at(-1).blockers.length,99999)
  assert.equal(report.rules.at(-1).rank,0)
  console.log(data.length+' bytes, 100000 rules, '+Math.round(performance.now()-before)+' ms')
  assert.throws(()=>review(data+'\n100001,Extra,any,any,any,any,deny,yes'),/100,000/)
  const parts=['source,destination,protocol,port,action']
  for(let i=0;i<256;i++)parts.push('192.0.2.'+i+',any,tcp,443,allow')
  parts.push('192.0.2.0/24,any,tcp,443,deny')
  assert.equal(review(parts.join('\n')).rules.at(-1).relation,'Shadowed')
}
