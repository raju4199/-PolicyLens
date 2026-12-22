'use strict'
const fs=require('node:fs')
const {execFileSync}=require('node:child_process')
const {X509Certificate}=require('node:crypto')
const {TLS_CERT:cert,TLS_KEY:key,CERT_IP:ip='127.0.0.1'}=process.env
if(process.argv[2]==='health'){
  require('node:https').get({
    hostname:'127.0.0.1',port:8834,path:'/health',ca:fs.readFileSync(cert),timeout:3500
  },res=>{res.resume();process.exitCode=res.statusCode===200?0:1})
    .on('timeout',()=>process.exit(1)).on('error',()=>process.exit(1))
}else{
  if(!require('node:net').isIPv4(ip)||ip==='0.0.0.0')throw Error('Use a specific management IPv4 address.')
  process.umask(0o077)
  if(!fs.existsSync(cert)&&!fs.existsSync(key)){
    const san='DNS:localhost,IP:127.0.0.1'+(ip==='127.0.0.1'?'':',IP:'+ip)
    execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:3072','-days','365',
      '-subj','/CN=PolicyLens','-addext','subjectAltName='+san,'-keyout',key,'-out',cert],{stdio:'ignore'})
  }
  const identity=new X509Certificate(fs.readFileSync(cert))
  console.log('Certificate SHA-256:',identity.fingerprint256)
  if(!identity.checkIP(ip))console.warn('Certificate lacks this management IP. Review the certificate steps in DEPLOY.md.')
  process.env.POLICYLENS_ALLOW_EMPTY='1'
  require('./server.cjs')
}
