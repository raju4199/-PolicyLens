'use strict'
function deviceSetup({items,audits,space,send,open,home,run,button,add,getAudit,legacy}){
  const el=$('#bodyDesk'),canWrite=space.role!=='viewer'
  const byName=new Map(items.map(item=>[item.data.name,item.data]))
  const physical=items.filter(x=>!x.data.parent)
  const address=d=>d.parent?byName.get(d.parent)?.ip:d.ip
  const history=new Map()
  for(const a of audits)if(a.deviceId){
    if(!history.has(a.deviceId))history.set(a.deviceId,[])
    history.get(a.deviceId).push(a)
  }
  const message=value=>{$('#deskError').textContent=value}
  const pick=(select,values)=>select.replaceChildren(...values.map(([key,label])=>new Option(label||key,key)))
  const platformName=d=>d.platform==='CSV'?d.vendor+' · CSV':fleet.platforms[d.platform].label
  const head='<div class="deviceBar"><div><h2>Register a device</h2><p>Choose the vendor and scope, then import its policy export. Registration stores inventory details only.</p></div><button id="showDevices">View inventory</button></div>'
  function setup(item){
    if(!canWrite)return inventory()
    message('')
    el.innerHTML=item?'<div class="deviceBar"><h2>Edit device details</h2><button id="showDevices">Back to inventory</button></div>':
      head+'<div class="deviceTabs"><button id="addOne">Add manually</button><button id="addMany">Bulk import CSV</button></div>'
    $('#showDevices').onclick=run(()=>open('Device inventory'))
    const panel=document.createElement('div')
    el.append(panel)
    function switchMode(bulk){
      message('')
      if(!item){
        $('#addOne').setAttribute('aria-pressed',String(!bulk))
        $('#addMany').setAttribute('aria-pressed',String(bulk))
      }
      if(bulk)return batch(panel)
      manual(panel,item)
    }
    if(!item){
      $('#addOne').onclick=()=>switchMode(false)
      $('#addMany').onclick=()=>switchMode(true)
    }
    switchMode(false)
  }
  function manual(panel,item){
    const field=(key,label,hint='')=>'<label>'+label+'<input name="'+key+'" maxlength="80" placeholder="'+hint+'"></label>'
    const select=(key,label)=>'<label>'+label+'<select name="'+key+'"></select></label>'
    panel.innerHTML='<form id="deviceForm"><h2 class="wide">Device identity</h2>'+
      select('kind','Device type')+select('platform','Vendor / platform')+
      field('vendor','Vendor name','Enter vendor')+field('name','Device name','Unique inventory name')+
      '<div id="platformInfo" class="wide"></div><h2 class="wide">Management and scope</h2>'+
      select('virtual','Is this a virtual device?')+field('ip','Management IP address','IPv4 or IPv6')+
      select('parent','Root device')+field('domain','<span>Instance name</span>','Exact name in the export')+
      '<small class="wide" id="scopeHelp"></small><h2 class="wide">Inventory details <small>Optional</small></h2>'+
      field('model','Model / OS','Model or version')+field('site','Site','Location')+field('group','Device group','Team or network')+
      '<div class="wide deviceActions"><button class="primary" type="submit" id="saveDevice">'+(item?'Save details':'Add device')+'</button>'+
      (item?'':'<button type="submit" id="addAndImport">Add and import rules</button>')+'</div></form>'
    const form=$('#deviceForm'),f=form.elements
    const fieldState=(key,visible)=>{
      f[key].parentElement.hidden=!visible
      f[key].required=visible
    }
    pick(f.kind,[['Firewall'],['Router']])
    pick(f.virtual,[['no','No · Physical or standalone'],['yes','Yes · On a root device']])
    f.name.required=true
    function platforms(){
      pick(f.platform,Object.entries(fleet.platforms).filter(([k])=>f.kind.value==='Firewall'||k==='CSV').map(([k,v])=>[k,v.label]))
    }
    function scope(){
      const child=f.virtual.value==='yes',key=f.platform.value,spec=fleet.platforms[key]
      const parents=physical.filter(x=>x.data.kind===f.kind.value&&x.data.platform===key)
      const current=f.parent.value
      pick(f.parent,[['','Select a root device'],...parents.map(x=>[x.data.name,x.data.name+' · '+x.data.ip])])
      if(parents.some(x=>x.data.name===current))f.parent.value=current
      fieldState('vendor',key==='CSV'&&!child)
      fieldState('ip',!child)
      fieldState('domain',child)
      fieldState('parent',child)
      f.domain.parentElement.querySelector('span').textContent=spec.scope+' name'
      $('#platformInfo').textContent=spec.hint
      $('#scopeHelp').textContent=child?(parents.length?'The virtual device shares the root IP. Verify the scope of single-instance exports before importing.':'Register a physical root for this platform first.'):'The address identifies this device in inventory. PolicyLens will not connect to it.'
    }
    platforms()
    if(item){
      f.kind.value=item.data.kind
      platforms()
      f.virtual.value=item.data.parent?'yes':'no'
      f.platform.value=item.data.platform
      scope()
      for(const key of fleet.columns)f[key].value=item.data[key]
      for(const key of ['name','kind','platform','vendor','virtual','parent','domain'])f[key].disabled=true
    }
    scope()
    f.kind.onchange=()=>{platforms();scope()}
    f.platform.onchange=f.virtual.onchange=scope
    form.onsubmit=run(async event=>{
      const d=Object.fromEntries(fleet.columns.map(k=>[k,f[k].value.trim()]))
      const child=f.virtual.value==='yes'
      if(child)d.ip=''
      else d.parent=d.domain=''
      if(d.platform!=='CSV')d.vendor=''
      else if(child)d.vendor=byName.get(d.parent)?.vendor||''
      const devices=fleet.validate([d],items.filter(x=>x!==item).map(x=>x.data))
      const start=event.submitter?.id==='addAndImport'
      const controls=form.querySelectorAll('button')
      controls.forEach(b=>b.disabled=true)
      try{
        const answer=await send({op:item?'editDevice':'register',id:item?.id,devices})
        if(!form.isConnected)return
        await open('Device inventory')
        if(start&&$('#deviceList'))openImport(answer.ids[0])
      }finally{controls.forEach(b=>b.disabled=false)}
    })
  }
  function batch(panel){
    panel.innerHTML='<h2>Import device inventory</h2><p>Use the template columns. For virtual devices, enter the parent name and domain and leave the IP blank. The entire batch is validated before any device is saved.</p>'+
      '<div class="deviceActions"><button id="deviceTemplate">Download device template</button><input type="file" accept=".csv" id="deviceBatch" aria-label="Device CSV"></div>'+
      '<p>Use FortiGate, Cisco ASA, PAN-OS or CSV in the platform column. For a CSV platform, include the vendor name. Do not include passwords or tokens.</p><div id="devicePreview"></div>'
    $('#deviceTemplate').onclick=()=>downloadCSV(toCSV([fleet.columns,
      ['Edge','Firewall','FortiGate','','192.0.2.1','','','FortiOS','Branch','West'],
      ['Edge virtual','Firewall','FortiGate','','','Edge','root','','Branch','West'],
      ['Office','Firewall','Cisco ASA','','192.0.2.2','','','','HQ','West'],
      ['Campus','Firewall','PAN-OS','','192.0.2.3','','','','Campus','East'],
      ['Gateway','Router','CSV','Example','192.0.2.4','','','','HQ','West']]),'device-template')
    const preview=$('#devicePreview'),input=$('#deviceBatch')
    input.onchange=run(async()=>{
      preview.replaceChildren()
      const file=input.files[0]
      if(!file)return
      check(file.size<=1000000,'Device CSV exceeds 1 MB. Split the inventory into smaller batches.')
      const text=await file.text()
      if(file!==input.files[0]||!input.isConnected)return
      const rows=csvRows(text.replace(/^\uFEFF/,'').replace(/\r\n?/g,'\n'),fleet.columns)
      const devices=fleet.validate(rows,items.map(x=>x.data))
      const payload={op:'register',devices}
      check(new Blob([JSON.stringify(payload)]).size<=1000000,'Split the inventory into smaller batches.')
      preview.innerHTML='<h2>'+devices.length+' devices ready for review</h2>'+table(fleet.columns,devices.map(d=>fleet.columns.map(k=>d[k])))
      const confirm=button('Register devices',async()=>{
        confirm.disabled=input.disabled=true
        try{await send(payload);if(preview.isConnected)await open('Device inventory')}
        finally{confirm.disabled=input.disabled=false}
      },preview,true)
    })
  }
  function inventory(){
    message('')
    el.innerHTML='<div class="deviceBar"><div><h2>Registered devices</h2><p>Choose a device for the next audit. Activity reflects saved reports only.</p></div><div class="deviceActions" id="deviceActions"></div></div>'
    if(canWrite)button('+ Add device',()=>open('Add device'),$('#deviceActions'),true)
    if(!items.length){
      el.insertAdjacentHTML('beforeend','<div class="emptyFleet"><h2>No registered devices</h2><p>Add your first firewall or router manually, or import a device CSV. Existing one-time audits stay in My audits.</p></div>')
      legacy()
      return
    }
    button('Export inventory',()=>downloadCSV(toCSV([fleet.columns,...items.map(x=>fleet.columns.map(k=>x.data[k]))]),'device-inventory'),$('#deviceActions'))
    const n=items.filter(x=>history.has(x.id)).length
    el.insertAdjacentHTML('beforeend','<div class="deviceStats">'+[['Registered',items.length],['Virtual devices',items.length-physical.length],['With audits',n],['Awaiting audit',items.length-n]].map(([k,v])=>'<div><small>'+k+'</small><b>'+v+'</b></div>').join('')+
      '</div><div class="inputs"><label>Search<input id="deviceSearch" type="search" placeholder="Name, IP, vendor or site"></label><label>Platform<select id="platformFilter"></select></label><label>Group<select id="groupFilter"></select></label></div>'+
      '<div id="deviceList"></div><div id="devicePaging" class="deviceActions"></div><div id="deviceDetails"></div>')
    const filter=(key,id,all)=>pick($(id),[['',all],...[...new Set(items.map(x=>x.data[key]).filter(Boolean))].sort().map(k=>[k])])
    filter('platform','#platformFilter','All platforms')
    filter('group','#groupFilter','All groups')
    const detail=(item,saved)=>{
      const {id,data:d}=item,box=$('#deviceDetails')
      box.innerHTML='<h2>'+esc(d.name)+' · #'+id+'</h2><p>'+esc([d.kind,platformName(d),address(d),d.parent,d.domain,d.model,d.site,d.group].filter(Boolean).join(' / '))+'</p>'+
        '<p>'+esc(fleet.platforms[d.platform].hint)+'</p><div class="deviceActions"></div>'
      const actions=box.querySelector('.deviceActions')
      if(saved.length)button('View audit history',()=>home(id),actions)
      if(saved.length)button('Review trends',()=>timeline(box,saved,getAudit,run),actions)
      if(canWrite){
        button('Edit details',()=>setup(item),actions)
        if(!saved.length)button('Remove device',async()=>{
          if(confirm('Remove '+d.name+' from inventory?')){await send({op:'forget',id});await open('Device inventory')}
        },actions)
        if(space.gateways?.includes(id))button('Import from configured gateway',async()=>{
          if(!confirm('Read the approved HTTPS export for '+d.name+' now?'))return
          const result=await send({op:'connect',kind:'FIREWALL',registrationId:id})
          if(box.isConnected)await loadPolicy(result.config,'Firewall connector',undefined,undefined,fleet.context(fleet.binding(id,d)))
        },actions)
        else if(space.role==='admin')box.insertAdjacentHTML('beforeend','<p>File import is available. For gateway imports, map this device ID in PL_DEVICE_PATHS on the server. See DEPLOY.md.</p>')
      }
      if(saved.length)box.insertAdjacentHTML('beforeend',table(['Audit','Saved UTC','Modeled','High + critical','Excluded'],saved.slice(0,5).map(a=>[a.label,a.saved,a.rules,a.high,a.skipped])))
      box.scrollIntoView({block:'nearest'})
    }
    let offset=0
    function render(){
      const q=$('#deviceSearch').value.trim().toLowerCase(),group=$('#groupFilter').value,platform=$('#platformFilter').value
      const matches=items.filter(({data:d})=>(!group||d.group===group)&&(!platform||platform===d.platform)&&(!q||[...Object.values(d),address(d)].join(' ').toLowerCase().includes(q)))
      const list=$('#deviceList'),pager=$('#devicePaging')
      $('#deviceDetails').replaceChildren()
      pager.replaceChildren()
      if(!matches.length){list.innerHTML='<p>No matching devices.</p>';return}
      list.innerHTML='<div class="scroll"><table><thead><tr><th>Device</th><th>Platform</th><th>Management IP</th><th>Group / site</th><th>Audit history</th><th>Actions</th></tr></thead><tbody></tbody></table></div>'
      for(const item of matches.slice(offset,offset+50)){
        const {id,data:d}=item,saved=history.get(id)||[],latest=saved.reduce((a,b)=>!a||a.id<b.id?b:a,null)
        const row=list.querySelector('tbody').insertRow()
        const cell=(v,sub)=>{const td=row.insertCell();td.textContent=v||'—';if(sub){const note=document.createElement('small');note.textContent=sub;td.append(note)}return td}
        cell(d.name,d.parent?d.parent+' / '+d.domain:d.kind+' · #'+id)
        cell(platformName(d),d.model);cell(address(d));cell(d.group,d.site)
        cell(latest?saved.length+' saved':'Awaiting audit',latest?.saved.slice(0,10))
        const ops=row.insertCell()
        if(canWrite)button('New audit',()=>openImport(id),ops,true)
        button('Details',()=>detail(item,saved),ops)
      }
      pager.textContent=(offset+1)+'–'+Math.min(offset+50,matches.length)+' of '+matches.length
      if(offset)button('Previous',()=>{offset-=50;render()},pager)
      if(matches.length>offset+50)button('Next',()=>{offset+=50;render()},pager)
    }
    for(const k of ['#deviceSearch','#groupFilter','#platformFilter'])$(k).oninput=()=>{offset=0;render()}
    render()
    legacy()
  }
  if(add)setup()
  else inventory()
}
