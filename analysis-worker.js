'use strict'
importScripts('engine.js','sets.js','device.js','fortigate.js','library.js','governance.js','review.js')
self.onmessage=({data:{input,profile,evidence}})=>{
  try{
    const parsed=typeof input==='string'?parsePolicy(input,evidence):input
    self.postMessage({result:assess(parsed,new Date().toISOString().slice(0,10),profile)})
  }catch(e){self.postMessage({error:e.message})}
}
