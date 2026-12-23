'use strict'
let library={revision:0,profiles:[standardProfile()],active:'Standard'},libraryAPI
function currentProfile(){return library.profiles.find(p=>p.name===library.active)}
function runProfile(data){
  const result=assess(data,new Date().toISOString().slice(0,10),currentProfile())
  result.revision=library.revision
  return result
}
async function initLibrary(api){
  libraryAPI=api
  library=await api('library')
  updateActive()
}
function updateActive(){
  $('#librarySettings').textContent='Rule management · '+library.active
  $('#rerun').textContent='Reassess with '+library.active
}
function showProfile(data){
  updateActive()
  const p=data.profile
  $('#profileStatus').textContent=p?p.name+' · Revision '+data.revision+' · '+data.suppressed+' excepted':'Legacy audit · No profile recorded'
  if(!p)return
  const all=[...p.checks,...p.custom]
  const off=all.filter(c=>!c.enabled).map(c=>c.title)
  const activeCount=all.filter(c=>c.enabled&&c.id!=='PL-014').length
  $('#profileStatus').textContent+=' · '+activeCount+' rule checks enabled'
  if(!activeCount)$('#status').textContent+=' No rule-level checks enabled. Review coverage before interpreting the results.'
  const deny=p.checks.find(c=>c.id==='PL-014')
  const note=$('#checks').children[1]
  if(!deny?.enabled)note.textContent='Global deny review disabled.'
  else if(data.openPolicies.length)note.prepend(levels[deny.rank]+' · ')
  $('#checks').insertAdjacentHTML('beforeend','<p>'+esc($('#profileStatus').textContent)+' · Sensitive TCP ports '+esc(p.ports)+' · Minimum '+esc(p.minDays)+' days</p><p>Disabled checks: '+esc(off.join(', ')||'None')+'</p>')
}
$('#rerun').onclick=async()=>{
  if(!report)return
  const original=report,revision=library.revision
  const {format,total,rules,warnings,coverage,device,source}=report
  $('#rerun').disabled=true
  try{
    const next=await analyzeInput(structuredClone({format,total,rules,warnings,coverage,device,collection:original.collection,telemetry:original.telemetry}),currentProfile())
    next.revision=revision
    if(original===report)displayPolicy(next,source)
  }catch(e){$('#status').textContent=e.message}
  finally{$('#rerun').disabled=false}
}
function addExceptions(r){
  const panel=$('aside')
  for(const f of r.excepted||[]){
    panel.insertAdjacentHTML('beforeend','<article><b>Excepted · '+esc(f.title)+'</b><p>'+esc(f.reason)+' · Through '+esc(f.until)+'</p></article>')
  }
  if(!report.profile||report.profile.name!==library.active||report.revision!==library.revision)return
  for(const f of r.findings){
    const c=[...currentProfile().checks,...currentProfile().custom,...(currentProfile().matrix||[])].find(x=>x.id===f.id)
    if(!c)continue
    const b=document.createElement('button')
    b.textContent='Except '+c.title
    b.className='exceptButton'
    b.onclick=()=>editProfiles({id:c.id,label:(c.title+' · '+r.policy+' #'+r.id+' '+r.name).slice(0,200),match:exceptionKey(report.format,r,c,currentProfile()),reason:'',until:''})
    panel.append(b)
  }
}
$('#manageRules').onclick=$('#librarySettings').onclick=()=>editProfiles()
function editProfiles(exception,section){
  const modal=document.createElement('dialog')
  modal.id='editor'
  document.body.append(modal)
  modal.onclose=()=>modal.remove()
  let draft=structuredClone(library),index=draft.profiles.findIndex(p=>p.name===draft.active)
  let p=draft.profiles[index]
  if(exception)p.exceptions.unshift(exception)
  const field=(obj,key,label,kind='text',options=[])=>{
    const el=document.createElement('label')
    el.textContent=label
    const input=document.createElement(kind==='select'?'select':'input')
    input.dataset.field=key
    if(kind==='select'){
      options.forEach(([v,title])=>input.add(new Option(title,v)))
    }else input.type=kind
    if(kind==='checkbox')input.checked=obj[key]
    else input.value=obj[key]
    input.oninput=()=>{
      obj[key]=kind==='checkbox'?input.checked:kind==='number'||key==='rank'?Number(input.value):input.value
    }
    el.append(input)
    return el
  }
  function button(title,fn){
    const b=document.createElement('button')
    b.textContent=title;b.onclick=fn
    return b
  }
  const severity=c=>field(c,'rank','Severity','select',levels.slice(1).map((t,i)=>[i+1,t]))
  const choice=(c,k,t,opts)=>field(c,k,t,'select',opts.map(x=>[x,x]))
  function draw(){
    p=draft.profiles[index]
    p.matrix??=[]
    modal.innerHTML=`<div class="line"><h2>Rule management</h2><button class="push" id="discard">Cancel</button></div>
      <div class="line"><select aria-label="Profile" id="profilePick"></select><button id="newProfile">New baseline</button><button id="copyProfile">Clone</button><button id="removeProfile">Delete</button></div>
      <div id="profileFields"></div>
      <p>Settings apply to new audits. Reassess an existing report to create a new result. ${libraryAPI?'Saved privately to your account.':'Standalone changes last until reload. Export a copy to keep them.'}</p>
      <details id="exceptList"><summary>Exceptions (${p.exceptions.length})</summary><p>Select a finding in Rules to except its exact rule and check in this profile. Expiry includes the selected UTC date.</p></details>
      <details id="zoneList"><summary>Zone matrix (${p.matrix.length})</summary>
      <p>Use exact zone names. TCP or UDP permits only the listed ports of that protocol. Deny prohibits all access. Unlisted pairs remain unassessed. Applies to every policy in this profile.</p>
      <button id="addPair">Add zone pair</button></details>
      <details id="riskList"><summary>Risk library · 10 templates</summary><p>Add an editable check for configured allows from unrestricted sources. Review conditions and service identification before use.</p></details>
      <details id="customList"><summary>Custom checks (${p.custom.length})</summary>
      <p>All conditions must match an enabled rule. Use * for no restriction, any for an unrestricted address, or an IPv4/CIDR for overlap. Ports accept lists and ranges. Protocol and port checks include rules allowing all services. Policy and zone names match exactly.</p>
      <button id="addCustom">Add custom check</button></details>
      <details open id="builtin"><summary>Built-in checks</summary><p>Global deny is a policy-level coverage check. Data quality checks are optional. Minimum days applies to recorded zero hits and usage coverage.</p></details>
      <div class="line"><button id="exportProfile">Export profile</button><label>Import as new profile <input type="file" id="importProfile" accept=".json"></label></div>
      <div class="commit"><span id="profileError" role="alert"></span><button class="primary" id="commit">Save and activate</button></div>`
    $('#discard').onclick=()=>modal.close()
    $('#profileFields').append(field(p,'name','Organization / profile'),field(p,'ports','Sensitive TCP ports'),field(p,'minDays','Minimum days','number'))
    for(const [i,x] of draft.profiles.entries())$('#profilePick').add(new Option(x.name,i))
    $('#profilePick').value=index
    $('#profilePick').onchange=e=>{index=Number(e.target.value);draw()}
    function append(x){
      draft.profiles.push(x);index=draft.profiles.length-1;draw()
      $('#profileFields input').select()
    }
    $('#newProfile').onclick=()=>append({...standardProfile(),name:'Baseline '+(draft.profiles.length+1)})
    $('#copyProfile').onclick=()=>append({...structuredClone(p),name:p.name+' copy',exceptions:[]})
    $('#removeProfile').disabled=draft.profiles.length===1
    $('#removeProfile').onclick=()=>{
      if(confirm('Remove '+p.name+' from this library when saved?')){
        draft.profiles.splice(index,1);index=0;draw()
      }
    }
    for(const [i,edge] of p.matrix.entries()){
      const row=document.createElement('article')
      row.className='customSetting'
      const ports=field(edge,'ports','Permitted ports')
      const mode=choice(edge,'mode','Permitted traffic',['Deny','Allow','TCP','UDP'])
      const toggle=()=>{ports.hidden=['Deny','Allow'].includes(edge.mode)}
      mode.querySelector('select').addEventListener('change',toggle)
      toggle()
      row.append(field(edge,'from','From zone'),field(edge,'to','To zone'),mode,ports,severity(edge),button('Remove pair',()=>{
        p.matrix.splice(i,1);p.exceptions=p.exceptions.filter(e=>e.id!==edge.id);draw();$('#zoneList').open=true
      }))
      $('#zoneList').append(row)
    }
    $('#addPair').onclick=()=>{
      p.matrix.push({id:'Z-'+crypto.randomUUID(),from:'',to:'',mode:'Deny',rank:4,ports:'*'})
      draw();$('#zoneList').open=true
      $('#zoneList article:last-child input').focus()
    }
    for(const [title,protocol,ports,rank,detail] of riskTemplates){
      const row=document.createElement('article')
      row.className='line'
      const label=document.createElement('span')
      label.textContent=title+' · '+protocol.toUpperCase()+' '+ports
      const b=button('Add check',()=>{
        p.custom.push({id:'C-'+crypto.randomUUID(),title,enabled:true,rank,action:'Allow',protocol,ports,detail,source:'any',destination:'*',policy:'*',from:'*',to:'*'})
        draw();$('#customList').open=true;$('#customList article:last-child input').focus()
      })
      b.className='push';b.disabled=p.custom.some(c=>c.title===title)
      row.append(label,b);$('#riskList').append(row)
    }
    for(const c of p.checks){
      const row=document.createElement('div')
      row.className='ruleSetting'
      row.dataset.id=c.id
      row.append(field(c,'enabled',c.id+' · '+c.title,'checkbox'),severity(c))
      $('#builtin').append(row)
    }
    for(const [i,c] of p.custom.entries()){
      const row=document.createElement('article')
      row.className='customSetting'
      row.append(field(c,'enabled','Enabled','checkbox'),field(c,'title','Finding'),severity(c),
        choice(c,'action','Action',['Allow','Deny','*']),choice(c,'protocol','Protocol',['tcp','udp','icmp','sctp','*']),
        ...['source','destination','ports','policy','from','to','detail'].map(k=>field(c,k,k==='detail'?'Recommendation':k[0].toUpperCase()+k.slice(1))),
        button('Remove check',()=>{
          p.custom.splice(i,1);p.exceptions=p.exceptions.filter(e=>e.id!==c.id);draw();$('#customList').open=true
        }))
      $('#customList').append(row)
    }
    $('#addCustom').onclick=()=>{
      p.custom.push({id:'C-'+crypto.randomUUID(),title:'',enabled:true,rank:4,action:'Allow',protocol:'tcp',source:'any',destination:'*',ports:'*',policy:'*',from:'*',to:'*',detail:'Restrict access to approved clients and services.'})
      draw();$('#customList').open=true
      $('#customList article:last-child [data-field=title]').focus()
    }
    for(const [i,e] of p.exceptions.entries()){
      const row=document.createElement('article')
      const title=document.createElement('b')
      title.textContent=e.label+(e.until&&e.until<new Date().toISOString().slice(0,10)?' · Expired':'')
      row.append(title,field(e,'reason','Justification'),field(e,'until','Valid through','date'),button('Remove exception',()=>{
        p.exceptions.splice(i,1);draw();$('#exceptList').open=true
      }))
      $('#exceptList').append(row)
    }
    $('#exportProfile').onclick=()=>{
      try{
        validateProfile(p)
        const a=document.createElement('a')
        a.href=URL.createObjectURL(new Blob([JSON.stringify(p,null,2)],{type:'application/json'}))
        a.download='policylens-profile.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
      }catch(e){$('#profileError').textContent=e.message}
    }
    $('#importProfile').onchange=async e=>{
      try{
        const file=e.target.files[0]
        if(!file)return
        check(file.size<=1000000,'Profile too large.')
        const x=JSON.parse(await file.text())
        validateProfile(x)
        if(draft.profiles.some(a=>a.name===x.name))x.name+=' imported'
        append(x)
      }catch(err){$('#profileError').textContent=err.message}
    }
    $('#commit').onclick=async()=>{
      draft.active=p.name
      const commit=$('#commit')
      try{
        validateLibrary(draft)
        commit.disabled=true
        const updated=libraryAPI?await libraryAPI('library',draft):{...draft,revision:draft.revision+1}
        library=updated
        modal.close()
        updateActive()
        if(report&&(!libraryAPI||document.documentElement.classList.contains('reviewing'))){
          render()
          showProfileReminder()
        }
      }catch(e){commit.disabled=false;$('#profileError').textContent=e.message}
    }
  }
  draw()
  modal.showModal()
  if(section){$(section).open=true;$(section).scrollIntoView()}
  if(exception){$('#exceptList').open=true;$('#exceptList input').focus()}
}

function showProfileReminder(){
  const reminder=' · Reassess to apply changes'
  if(!$('#profileStatus').textContent.endsWith(reminder))$('#profileStatus').textContent+=reminder
}
