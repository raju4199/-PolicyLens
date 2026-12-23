'use strict'
const auditChat=(()=>{
  const panel=document.querySelector('#chatPanel'),toggle=document.querySelector('#askLens')
  const find=id=>panel.querySelector('#'+id)
  let data,context,api,audit,save,version=0,flow,timer,expiry,accountExpiry,refreshId=0
  const labels={codex:'ChatGPT via Codex',claude:'Claude API',openai:'OpenAI API',anthropic:'Claude API (server)'}
  const recipient=p=>p==='openai'||p==='codex'?'OpenAI':'Anthropic'
  const clients={codex:'Codex',claude:'Claude Code',mcp:'MCP client'}
  function endFlow(){
    clearTimeout(timer)
    const old=flow
    flow=null
    if(old?.pending)api('chat/account',{provider:old.provider,action:'disconnect'}).catch(()=>{})
    if(old?.request)api('chat/link',{action:'cancel',request:old.request,audit:old.audit}).catch(()=>{})
    if(find('authStage')){
      find('authStage').hidden=true
      find('authStage').replaceChildren()
      find('clientChoices').hidden=false
      find('chatLink').hidden=false
    }
  }
  function reset(){
    version++
    clearTimeout(expiry)
    clearTimeout(accountExpiry)
    endFlow()
    data=context=undefined
    panel.replaceChildren()
    panel.hidden=true
    toggle.setAttribute('aria-expanded','false')
  }
  function attach(request,selected,saveReport){api=request;audit=selected;save=saveReport}
  function showLinks(list){
    clearTimeout(expiry)
    const active=list.filter(item=>item.until>Date.now()),container=find('chatLinks')
    container.replaceChildren()
    for(const item of active){
      const row=document.createElement('div'),info=document.createElement('span')
      row.className='accessGrant'
      const label=clients[item.client]||clients.mcp
      info.textContent=label+' \u00b7 Audit #'+item.audit+' \u00b7 Read access until '+new Date(item.until).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})
      row.append(info)
      chip(row,'Disconnect',()=>disconnect(item.ref))
      container.append(row)
    }
    find('disconnectChat').hidden=!active.length
    if(active.length)expiry=setTimeout(()=>{if(!panel.hidden)refresh()},Math.max(1000,Math.min(...active.map(l=>l.until))-Date.now()+100))
  }
  async function refresh(select){
    if(!api||panel.hidden)return
    const started=version,seq=++refreshId
    try{
      const config=await api('chat')
      if(started!==version||seq!==refreshId)return
      const provider=find('chatProvider'),id=audit()
      const previous=select||provider.value
      const accounts=config.accounts
      const sources=[...config.providers]
      const model=find('claudeModel'),selected=model.value
      model.replaceChildren()
      find('directChoices').hidden=!accounts
      clearTimeout(accountExpiry)
      find('providerLinks').replaceChildren()
      if(accounts){
        for(const value of accounts.models)model.add(new Option(value,value))
        if(accounts.models.includes(selected))model.value=selected
        const times=[]
        for(const kind of ['codex','claude']){
          const until=accounts[kind+'Until']
          find(kind+'Start').hidden=!!until||kind==='codex'&&!accounts.codexAvailable
          if(!until)continue
          sources.push(kind)
          times.push(until)
          const row=document.createElement('div')
          row.className='accessGrant'
          row.textContent=labels[kind]+' \u00b7 Connected until '+new Date(until).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})
          chip(row,'Disconnect',async()=>{
            try{await api('chat/account',{provider:kind,action:'disconnect'});refresh()}
            catch(e){if(started===version)find('chatLinkError').textContent=e.message}
          })
          find('providerLinks').append(row)
        }
        if(times.length)accountExpiry=setTimeout(()=>refresh(),Math.max(2000,Math.min(...times)-Date.now()+100))
      }
      provider.replaceChildren(new Option('Local evidence','local'))
      for(const p of sources)provider.add(new Option(labels[p],p))
      if(id&&sources.includes(previous))provider.value=previous
      provider.disabled=!id||!sources.length
      find('useConnected').hidden=!!id||!sources.length
      find('useConnected').onclick=()=>chooseProvider(sources[0],true)
      provider.onchange()
      find('accountConnect').hidden=!config.canLink
      find('chatShare').hidden=!id
      find('manualNote').textContent=id?'Run connect_policylens without arguments in your client. Enter only a code you requested. Approval shares limited audit evidence for up to 30 minutes.':'Save your audit to enter a client code.'
      find('chatScope').textContent=id?'Saved audit #'+id+' \u00b7 '+data.format:'Unsaved audit \u00b7 '+data.format
      showLinks(config.links)
    }catch{if(started===version)find('chatScope').textContent='Portal unavailable. Local evidence only.'}
  }
  const accountMarkup='<div id="accountConnect" hidden>'+
    '<div id="clientChoices"><div id="directChoices" hidden><h3>Chat in PolicyLens</h3><p>Connect for 30 minutes. Confirm each question before sending.</p>'+
    '<div id="providerLinks" role="status"></div>'+
    '<button id="codexStart" class="accountButton"><span class="codeMark" aria-hidden="true">&gt;_</span>Sign in with ChatGPT</button>'+
    '<button id="claudeStart" class="accountButton"><span class="claudeMark" aria-hidden="true">\u2733</span>Connect Claude API</button>'+
    '<button id="useConnected" hidden>Save audit to use AI</button></div>'+
    '<details id="mcpOptions"><summary>External chat via MCP</summary><p>Optional read access for a configured MCP client. Answers appear in that client.</p>'+
    '<button id="connectCodex">Connect Codex</button>'+
    '<button id="connectClaude">Connect Claude Code</button></details></div>'+
    '<div id="authStage" hidden></div><div id="chatLinks" role="status"></div><button hidden id="disconnectChat">Disconnect all for this login</button>'+
    '<details id="chatLink"><summary>Enter MCP code manually</summary><p id="manualNote"></p>'+
    '<form id="chatShare"><input id="chatCode" aria-label="MCP pairing code" placeholder="XXXX-XXXX-XXXX" maxlength="16" required autocomplete="off"><button class="primary">Approve read access</button></form>'+
    '<a href="/CHAT.md" target="_blank" rel="noopener">Setup guide</a></details><p id="chatLinkError" role="alert"></p></div>'
  async function disconnect(ref){
    const started=version
    if(!ref)endFlow()
    try{
      const result=await api('chat/link',{disconnect:true,ref})
      if(started===version){refreshId++;showLinks(result.links)}
    }catch(e){if(started===version)find('chatLinkError').textContent=e.message}
  }
  function renderStage(title,content){
    find('clientChoices').hidden=true
    find('chatLink').hidden=true
    const block=find('authStage')
    block.hidden=false
    block.innerHTML='<div class="stepLabel"><strong></strong><button id="authCancel" type="button">Cancel</button></div>'+content
    block.querySelector('strong').textContent=title
    find('authCancel').onclick=endFlow
  }
  function problem(f,message){
    if(f!==flow)return
    endFlow()
    find('chatLinkError').textContent=message
  }
  async function approve(f,code){
    const started=version
    if(f&&f!==flow)return
    const button=f?find('authApprove'):find('chatShare').querySelector('button')
    const id=audit()
    button.disabled=true
    if(f){clearTimeout(timer);find('authCancel').disabled=true}
    find('chatLinkError').textContent=''
    try{
      const result=await api('chat/link',{request:f?.request,code,audit:id,consent:true})
      if(started!==version||f&&f!==flow)return
      refreshId++
      if(f){
        f.request=null
        endFlow()
        bubble('Read access approved','Audit #'+id+' is available in '+clients[f.client]+'. Return to that chat and ask about the audit. The answer source here stays unchanged.')
      }
      find('chatCode').value=''
      find('chatLink').open=false
      showLinks(result.links)
    }catch(e){
      if(started===version){
        if(f)problem(f,e.message)
        else find('chatLinkError').textContent=e.message
      }
    }finally{button.disabled=false}
  }
  async function poll(f){
    if(f!==flow)return
    if(Date.now()>=f.expires)return problem(f,'This request expired. Choose your client to try again.')
    try{
      const result=await api('chat/link',{action:'poll',request:f.request,audit:f.audit})
      if(f!==flow)return
      if(result.match){
        renderStage('Confirm '+clients[f.client],'<p>Check this code against the one in your client.</p><div id="authMatch" role="status"></div>'+
          '<p>Allow read access to audit #'+f.audit+' for up to 30 minutes. Counts, numeric policy IDs and check results can reach the model provider. Raw configuration is excluded.</p>'+
          '<button id="authApprove" class="primary">Codes match \u00b7 Allow access</button>')
        find('authMatch').textContent=result.match
        find('authApprove').onclick=()=>approve(f,result.match)
        timer=setTimeout(()=>problem(f,'Code expired. Please start again.'),result.seconds*1000)
        return
      }
      find('authTime').textContent=Math.floor(result.seconds/60)+':'+String(result.seconds%60).padStart(2,'0')
      timer=setTimeout(()=>poll(f),2200)
    }catch(e){problem(f,e.message)}
  }
  async function begin(f){
    if(f!==flow)return
    f.audit=audit()
    renderStage(clients[f.client],'<p role="status">Preparing your connection\u2026</p>')
    try{
      const r=await api('chat/link',{action:'start',audit:f.audit,client:f.client})
      if(f!==flow){
        await api('chat/link',{action:'cancel',audit:f.audit,request:r.request})
        return
      }
      f.request=r.request
      f.expires=Date.now()+r.seconds*1000
      const prompt='Call connect_policylens with request "'+f.request+'". Show me the verification code and wait for approval.'
      renderStage(clients[f.client],'<p class="waitStatus">Waiting for client <span id="authTime">3:00</span></p>'+
        '<p>1. Sign in to '+clients[f.client]+' with the PolicyLens MCP server enabled.</p>'+
        '<p>2. Paste the request in the '+clients[f.client]+' chat and send it.</p>'+
        '<button id="copyConnect">Copy connection request</button><details><summary>Show request</summary><code id="authRequest"></code></details>'+
        '<p>3. Return here to compare codes and approve audit #'+f.audit+'.</p>')
      find('authRequest').textContent=prompt
      const copy=async()=>{
        const button=find('copyConnect')
        try{await navigator.clipboard.writeText(prompt);button.textContent='Copied \u00b7 Paste in '+clients[f.client]}
        catch{if(flow===f&&find('authRequest')){find('authRequest').parentElement.open=true;button.textContent='Select and copy below'}}
      }
      find('copyConnect').onclick=copy
      poll(f)
    }catch(e){problem(f,e.message)}
  }
  async function connected(f){
    if(f!==flow)return
    f.pending=false
    endFlow()
    await refresh(f.provider)
    if(find('chatProvider')?.value===f.provider){
      bubble(labels[f.provider],'Connected for this login. Ask a question here. You can review each request before it leaves PolicyLens.')
      find('chatQuestion').focus({preventScroll:true})
    }
  }
  async function deviceLogin(f){
    f.pending=true
    renderStage('ChatGPT','<p role="status">Requesting a device code\u2026</p>')
    const post=action=>api('chat/account',{provider:'codex',action})
    try{
      const {code,until}=await post('start')
      if(f!==flow)return
      renderStage('Sign in with ChatGPT','<p>Enter this code on OpenAI\u2019s sign-in page. Never share it in chat.</p>'+
        '<div id="deviceCode"></div><a class="launchCode" href="https://auth.openai.com/codex/device" target="_blank" rel="noopener noreferrer">Open OpenAI sign-in \u2197</a>'+
        '<p class="waitStatus" role="status">Waiting for sign-in</p><p>Return here after approval. Enable device code authorization in ChatGPT security settings if prompted.</p>')
      find('deviceCode').textContent=code
      const check=async()=>{
        if(f!==flow)return
        if(Date.now()>=until)return problem(f,'Code expired. Start sign-in again.')
        try{
          const status=await post('status')
          if(f!==flow)return
          if(status.ready)return connected(f)
          timer=setTimeout(check,2500)
        }catch(e){problem(f,e.message)}
      }
      timer=setTimeout(check,1800)
    }catch(e){problem(f,e.message)}
  }
  function claudeLogin(f){
    renderStage('Connect Claude API','<p>Use a <a href="https://platform.claude.com/settings/keys" target="_blank" rel="noopener noreferrer">Claude Console API key</a>. API usage is billed separately from Claude subscriptions.</p>'+
      '<p>Only use a trusted HTTPS portal. The server keeps the key in memory for this login for up to 30 minutes. Connecting requests available models from Anthropic.</p>'+
      '<form id="claudeForm" autocomplete="off"><label>Anthropic API key<input type="password" id="claudeKey" required maxlength="500" spellcheck="false" autocomplete="off"></label>'+
      '<button class="primary">Verify and connect</button></form>')
    find('claudeForm').onsubmit=async e=>{
      e.preventDefault()
      const input=find('claudeKey'),apiKey=input.value.trim()
      input.value=''
      e.currentTarget.querySelector('button').disabled=true
      f.pending=true
      try{
        await api('chat/account',{provider:'claude',action:'start',apiKey})
        await connected(f)
      }catch(err){problem(f,err.message)}
    }
  }
  function chooseProvider(provider,existing=false){
    prepare({provider},labels[provider],f=>existing?connected(f):provider==='codex'?deviceLogin(f):claudeLogin(f))
  }
  function choose(client){prepare({client},clients[client],begin)}
  function prepare(options,title,next){
    endFlow()
    const f=flow=options
    find('chatLinkError').textContent=''
    if(audit())return next(f)
    renderStage(title,'<p>Save this report to your PolicyLens account before connecting. You choose whether to share it after sign-in.</p><button class="primary" id="authSave">Save audit &amp; continue</button>')
    find('authSave').onclick=async e=>{
      e.currentTarget.disabled=true
      const id=audit()||await save()
      if(f!==flow)return
      if(!id)return problem(f,document.querySelector('#saveInfo').textContent||'Save the audit first.')
      await next(f)
    }
  }
  function bubble(who,text){
    const el=document.createElement('article')
    el.className=who==='You'?'chatMine':'chatReply'
    const title=document.createElement('b'),body=document.createElement('p')
    title.textContent=who;body.textContent=text
    el.append(title,body)
    const list=find('chatLog')
    list.append(el)
    while(list.childElementCount>40)list.firstElementChild.remove()
    list.scrollTop=list.scrollHeight
    return el
  }
  function chip(root,label,fn){
    const b=document.createElement('button')
    b.type='button';b.textContent=label;b.onclick=fn
    root.append(b)
  }
  function show(query,offset=0,question=''){
    const result=PolicyChat.answer(data,query,offset)
    const el=bubble('PolicyLens · Local evidence',PolicyChat.localText(result,question))
    const buttons=document.createElement('div')
    buttons.className='chatChoices'
    el.append(buttons)
    for(const r of result.examples)if(query.topic!=='rule'||result.totalMatches>1)
      chip(buttons,'#'+r.record+(r.id?' · ID '+r.id:''),()=>ask('Record #'+r.record,false))
    if(result.nextOffset!=null)chip(buttons,'Next records',()=>show(query,result.nextOffset))
    if(result.examples.some(r=>r.modeled))chip(buttons,'Inspect listed rules',()=>{
      drill({label:'Chat selection',records:result.examples.filter(r=>r.modeled).map(r=>r.record)})
      document.querySelector('#explorer').scrollIntoView({block:'start'})
    })
    if(result.summary.excluded&&(query.topic==='coverage'||result.examples.some(r=>!r.modeled)))chip(buttons,'See coverage',()=>document.querySelector('#inspectCoverage').click())
    find('chatLog').scrollTop=find('chatLog').scrollHeight
  }
  async function ask(question,external){
    question=question.trim()
    if(!question)return
    const q=PolicyChat.classify(question,context),previous=context?.topic==='rule'?(context.record?'record #'+context.record:'rule '+context.id):context?.topic
    const provider=find('chatProvider').value,started=version
    if(external&&provider!=='local'&&!confirm('Send this question and a limited summary of saved audit #'+audit()+' to '+recipient(provider)+'? Numeric policy IDs, counts and up to eight record examples may be included. Remove private details from your question.'))return
    context=q
    bubble('You',question)
    find('chatQuestion').value=''
    show(q,0,question)
    if(!external||provider==='local')return
    const button=find('chatSend')
    button.disabled=true;button.textContent='Waiting…'
    try{
      const model=provider==='claude'?find('claudeModel').value:undefined
      const response=await api('chat',{question,previous,provider,model,audit:audit(),consent:true})
      if(started===version)bubble(labels[provider]+' · Verify against local evidence',response.message)
    }catch(e){if(started===version){bubble('Model unavailable',e.message);refresh()}}
    finally{button.disabled=false;button.textContent='Ask'}
  }
  function start(){
    data=PolicyChat.snapshot(report)
    panel.innerHTML='<div class="chatHeading"><div><h2>Ask PolicyLens</h2><small id="chatScope"></small></div><button id="chatClear">Clear</button><button id="chatClose" aria-label="Close audit chat">Close</button></div>'+
      '<div class="chatGrid"><section><div id="chatLog" role="log" aria-label="Audit conversation" aria-live="polite"></div>'+
      '<div class="chatChoices" id="chatExamples"></div><form id="chatForm"><input id="chatQuestion" aria-label="Ask about the current audit" placeholder="Why were records skipped? Or ask about rule ID 102" required maxlength="600" autocomplete="off"><button class="primary" id="chatSend">Ask</button></form></section>'+
      '<div class="chatSettings"><label>Answer source<select id="chatProvider" disabled><option value="local">Local evidence</option></select></label><small id="chatHint"></small>'+
      '<label id="claudeChoice" hidden>Claude model<select id="claudeModel"></select></label>'+accountMarkup+'</div></div>'
    find('chatScope').textContent=data.format+' · Review '+(data.date||'date unknown')
    find('chatProvider').onchange=()=>{
      find('claudeChoice').hidden=find('chatProvider').value!=='claude'
      find('chatHint').textContent=find('chatProvider').value==='local'?
      'Local mode uses built-in checks for this audit. Ask in English or Hinglish. No question leaves this browser.':
      'Optional model explanation of a saved audit. You will confirm each external request. Quick questions use local evidence.'}
    find('chatProvider').onchange()
    find('chatForm').onsubmit=e=>{e.preventDefault();ask(find('chatQuestion').value,true)}
    find('chatClose').onclick=()=>{toggle.click();toggle.focus()}
    find('chatClear').onclick=()=>{reset();open()}
    for(const prompt of ['Why skipped?','High severity','Duplicate rules','Zero hits?','HA failover'])chip(find('chatExamples'),prompt,()=>ask(prompt,false))
    find('connectCodex').onclick=()=>choose('codex')
    find('connectClaude').onclick=()=>choose('claude')
    find('codexStart').onclick=()=>chooseProvider('codex')
    find('claudeStart').onclick=()=>chooseProvider('claude')
    find('chatShare').onsubmit=e=>{e.preventDefault();approve(null,find('chatCode').value.trim())}
    find('disconnectChat').onclick=()=>disconnect()
    bubble('PolicyLens · Local evidence',PolicyChat.answer(data,{topic:'summary'}).message)
  }
  function open(){
    panel.hidden=false
    toggle.setAttribute('aria-expanded','true')
    try{
      if(!data)start()
      refresh()
      find('chatQuestion').focus({preventScroll:true})
    }catch{panel.textContent='This audit is missing structured evidence. Reimport the original export before using chat.'}
    panel.scrollIntoView({block:'nearest'})
  }
  toggle.onclick=()=>{
    if(panel.hidden)return open()
    endFlow()
    panel.hidden=true
    toggle.setAttribute('aria-expanded','false')
  }
  document.addEventListener('policyready',reset)
  return {open,reset,attach,refresh}
})()
