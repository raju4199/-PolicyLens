'use strict'
if(document.documentElement.classList.contains('portal'))startPortal()
function startPortal(){
  let history=[],user,timer,selected,auditId,desk
  const root=document.documentElement.classList
  function error(e){
    $('#message').hidden=false
    $('#message').textContent=e.message
  }
  async function api(route,body){
    const res=await fetch('/api/'+route,body?{method:'POST',headers:{'Content-Type':'application/json','X-PolicyLens':'1'},body:JSON.stringify(body)}:{})
    if(res.status===401&&route!=='login')location.reload()
    if(res.status===500)throw Error('Portal error. Check server storage and logs.')
    const data=await res.json()
    if(!res.ok)throw Error(data.error)
    return data
  }
  function renderHistory(){
    const query=$('#findAudit').value.toLowerCase()
    const device=$('#historyDevice').value
    const items=history.filter(r=>(!device||String(r.deviceId)===device)&&[r.label,r.format,r.deviceName].join(' ').toLowerCase().includes(query))
    $('#totals').innerHTML=[['Saved audits',history.length],['Rules reviewed',history.reduce((s,r)=>s+r.rules,0)],['High or critical',history.reduce((s,r)=>s+r.high,0)],['Incomplete audits',history.filter(r=>r.skipped).length]].map(([title,n])=>'<div class="card">'+title+'<b>'+n+'</b></div>').join('')
    $('#history').innerHTML=items.length?'<div class="scroll"><table><thead><tr><th>Audit</th><th>Saved</th><th>Device</th><th>Format</th><th>Rules</th><th>High + critical</th><th>Skipped</th><th>Actions</th></tr></thead><tbody>'+items.map(r=>'<tr><td>'+esc(r.label)+'</td><td>'+esc(new Date(r.saved).toLocaleString())+'</td><td>'+esc(r.deviceName||'Unassigned')+'</td><td>'+esc(r.format)+'</td><td>'+r.rules+'</td><td>'+r.high+'</td><td>'+r.skipped+'</td><td><button data-open="'+r.id+'">Open</button> <button data-ask="'+r.id+'">Ask</button> <button data-remove="'+r.id+'">Delete</button></td></tr>').join('')+'</tbody></table></div>':'<p>'+(query?'No matching audits.':'No saved reports yet. Start a new audit or explore the sample policy.')+'</p>'
  }
  async function home(deviceId){
    if(!Number.isSafeInteger(deviceId))deviceId=null
    if(root.contains('reviewing')&&!selected&&!confirm('Leave this review without saving?'))return
    $('#message').hidden=true
    history=await api('audits')
    const filter=$('#historyDevice')
    filter.replaceChildren(new Option('All devices',''))
    const devices=new Map(history.filter(r=>r.deviceId).map(r=>[r.deviceId,r.deviceName]))
    for(const [id,name] of devices)filter.add(new Option(name,String(id)))
    filter.hidden=!devices.size
    filter.value=deviceId?String(deviceId):''
    $('#findAudit').value=''
    renderHistory()
    desk?.reset()
    auditChat.reset()
    root.remove('reviewing')
    $('#library').hidden=false
    $('#storeBar').hidden=true
    await desk?.dashboard()
    if(deviceId)$('#history').scrollIntoView({block:'center'})
  }
  async function enter(session){
    user=session.user
    $('#login').hidden=!!user
    if(!user)return
    auditChat.attach(api,()=>auditId,saveAudit)
    await initLibrary(api)
    await initChecklists(api)
    desk=await createDesk(api,user,()=>({history,auditId,selected}),home)
    $('#identity').textContent='Signed in as '+user
    $('#account').hidden=false
    $('#signout').textContent='Sign out'
    clearInterval(timer)
    timer=setInterval(async()=>{
      try{if((await api('session')).user!==user)location.reload()}catch{location.reload()}
    },30000)
    await home()
  }
  $('#auth').onsubmit=async e=>{
    e.preventDefault()
    $('#authError').textContent=''
    try{
      const session=await api('login',{user:$('#username').value,password:$('#password').value})
      $('#password').value=''
      await enter(session)
    }catch(e){$('#authError').textContent=e.message}
  }
  $('#signout').onclick=()=>api('logout',{}).then(()=>location.reload()).catch(error)
  $('#home').onclick=()=>home().catch(error)
  $('#newAudit').onclick=()=>$('#import').click()
  $('#demo').onclick=()=>$('#sample').click()
  $('#findAudit').oninput=renderHistory
  $('#historyDevice').onchange=renderHistory
  document.addEventListener('policyready',()=>{
    selected=false; auditId=null; desk?.reset()
    $('#message').hidden=$('#library').hidden=true
    root.add('reviewing')
    $('#storeBar').hidden=false
    $('#saveAudit').disabled=false
    $('#auditName').value=[report.coverage?.registration?.name,report.source].filter(Boolean).join(' / ').slice(0,120)
    $('#saveInfo').textContent='Unsaved · Saving sends the report and rule details to this VM.'
  })
  async function saveAudit(){
    if($('#saveAudit').disabled)return auditId
    const snapshot=report
    const label=$('#auditName').value.trim()
    if(!label){$('#saveInfo').textContent='Enter a name for this audit.';return}
    $('#saveAudit').disabled=true
    try{
      const saved=await api('audits',{label,report:snapshot})
      if(snapshot===report){auditId=saved.id;selected=true;auditChat.refresh();$('#saveInfo').textContent='Saved in My audits.';return auditId}
    }catch(e){$('#saveAudit').disabled=false;$('#saveInfo').textContent=e.message}
  }
  $('#saveAudit').onclick=saveAudit
  $('#history').onclick=async e=>{
    const {open,ask,remove}=e.target.dataset
    const item=history.find(r=>r.id===Number(open||ask||remove))
    if(!item)return
    try{
      if(open||ask){
        const result=await api('audits/'+item.id)
        displayPolicy(result,result.source)
        auditId=item.id;selected=true
        $('#auditName').value=item.label
        $('#saveInfo').textContent='Saved '+new Date(item.saved).toLocaleString()
        $('#saveAudit').disabled=true
        if(ask)auditChat.open()
      }else if(confirm('Permanently delete '+item.label+'?')){
        await api('remove',{id:item.id})
        await home()
      }
    }catch(e){error(e)}
  }
  api('session').then(enter).catch(error)
}
