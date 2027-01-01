(function(global){
'use strict';
let current=null;
function News(root){
  const english=!(document.documentElement.lang||'en').toLowerCase().startsWith('pl');
  const t=global.GadnetSecurityNewsCopy.create(english);
  const controller=new AbortController(),signal=controller.signal;
  const requests=new Set();let timer=null,disposed=false;
  const on=(target,event,handler)=>target.addEventListener(event,handler,{signal});
  let storageAvailable=true;
  const storage={getItem(name){try{return localStorage.getItem(name);}catch{storageAvailable=false;return null;}},setItem(name,value){try{localStorage.setItem(name,value);}catch{storageAvailable=false;el('news-announcement').textContent=t('This browser could not save the change.');}}};

  let storagePrefix='gadnet:security-news:',polishKey='';
  let packageKey='';
  let selectedPackage=english?'english':'polish',key='',revision=0;
  const polishDefaults=[],englishDefaults=[];
  const el=id=>root.querySelector('#gn-'+id);
  function closeMenu(returnFocus=false){el('news-source-menu').hidden=true;el('news-menu-toggle').setAttribute('aria-expanded','false');if(returnFocus)el('news-menu-toggle').focus();}
  on(el('news-menu-toggle'),'click',()=>{
    const open=el('news-source-menu').hidden;el('news-source-menu').hidden=!open;
    el('news-menu-toggle').setAttribute('aria-expanded',String(open));
    if(open){
      const menu=el('news-source-menu'),rect=el('news-menu-toggle').getBoundingClientRect();
      const below=innerHeight-rect.bottom-16,above=rect.top-16;
      const upwards=below<Math.min(menu.scrollHeight,240)&&above>below;
      menu.classList.toggle('open-up',upwards);
      menu.style.maxHeight=Math.max(130,Math.min(innerHeight*.7,upwards?above:below))+'px';
      el('source-icons').querySelector('button')?.focus({preventScroll:true});
    }
  });
  on(el('news-menu-close'),'click',()=>closeMenu(true));
  on(document,'pointerdown',event=>{if(!el('news-source-menu').hidden&&!event.target.closest('.news-menu-wrap'))closeMenu();});
  on(document,'keydown',event=>{if(event.key==='Escape'&&!el('news-source-menu').hidden){event.preventDefault();closeMenu(true);}});
  const node=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};
  const validUrl=value=>{const u=new URL(value);if(u.protocol!=='https:'||u.username||u.password||(u.port&&u.port!=='443'))throw new Error(t('Enter a public HTTPS URL without login credentials.'));u.hash='';return u.href;};
  const sources=[],results=new Map();let items=[],position=0;
  function configure(){
    revision++;results.clear();position=0;
    key=english?storagePrefix+'sources:en:'+selectedPackage:polishKey;
    let saved={};
    try{const raw=storage.getItem(key)||(english&&selectedPackage==='polish'?storage.getItem(polishKey):null);saved=JSON.parse(raw||'{}')||{};}catch{}
    const defaults=selectedPackage==='english'?englishDefaults:polishDefaults;
    sources.splice(0,sources.length,...defaults.map(s=>({...s,enabled:saved.enabled?.[s.id]!==false})));
    if(Array.isArray(saved.custom))saved.custom.slice(0,8).forEach((s,i)=>{
      try{const url=validUrl(s.url);if(sources.some(x=>x.url===url))return;sources.push({id:'custom-'+i,name:String(s.name||new URL(url).hostname).slice(0,40),icon:'RSS',url,custom:true,enabled:s.enabled!==false});}catch{}
    });
    el('news-package').value=selectedPackage;
    renderSources();renderNews();sources.filter(s=>s.enabled).forEach(load);
  }
  const read=new Set(),removed=new Set();
  let undo=null;
  function saveInbox(){try{storage.setItem(storagePrefix+'inbox',JSON.stringify({read:[...read].slice(-4000),removed:[...removed].slice(-4000)}));}catch{}}
  function rememberUndo(){undo={read:new Set(read),removed:new Set(removed)};}
  function feedback(text){el('news-feedback-text').textContent=t(text);el('news-feedback').hidden=false;el('news-undo').disabled=!undo;}
  function save(){try{storage.setItem(key,JSON.stringify({enabled:Object.fromEntries(sources.filter(s=>!s.custom).map(s=>[s.id,s.enabled])),custom:sources.filter(s=>s.custom).map(({name,url,enabled})=>({name,url,enabled}))}));}catch{el('news-announcement').textContent=t('The browser could not save your source preferences.');}}
  function renderSources(){
    const focused=document.activeElement;
    const restoreSource=focused?.dataset?.source,restoreAdd=focused?.classList?.contains('add-source');
    const wrap=el('source-icons');wrap.replaceChildren();
    sources.forEach(source=>{
      const button=node('button','source-button');button.type='button';button.dataset.source=source.id;
      button.setAttribute('aria-pressed',String(source.enabled));button.setAttribute('aria-label',source.name+' — '+(source.enabled?t('enabled, click to disable'):t('disabled, click to enable')));
      button.title=source.name+' · '+(source.enabled?t('Enabled'):t('Disabled'));
      const mark=node('span','source-monogram',source.icon);mark.setAttribute('aria-hidden','true');
      mark.appendChild(node('span','source-check',source.enabled?'✓':'−'));
      const shortNames={z3s:'Zaufana 3 Strona',bleeping:'BleepingComputer',thn:'The Hacker News',sans:'SANS ISC'};
      button.append(mark,node('span','source-name',source.custom?source.name:shortNames[source.id]||source.name));
      on(button,'click',()=>{source.enabled=!source.enabled;position=0;save();renderSources();renderNews();if(source.enabled)load(source);});
      wrap.appendChild(button);
    });
    const add=node('button','source-button add-source');add.type='button';add.setAttribute('aria-label',t('Add or remove a custom source'));add.setAttribute('aria-expanded',String(!el('source-editor').hidden));add.setAttribute('aria-controls','source-editor');
    add.append(node('span','source-monogram','+'),node('span','source-name',t('Add source')));
    on(add,'click',()=>{el('source-editor').hidden=!el('source-editor').hidden;renderSources();if(!el('source-editor').hidden)el('source-url').focus();});wrap.appendChild(add);
    el('sources-all').textContent=sources.some(s=>s.enabled)?t('Disable all'):t('Enable all');
    renderCustomList();
    if(restoreSource)Array.from(wrap.querySelectorAll('[data-source]')).find(b=>b.dataset.source===restoreSource)?.focus({preventScroll:true});
    else if(restoreAdd)add.focus({preventScroll:true});
  }
  function renderCustomList(){
    const list=el('custom-source-list');list.replaceChildren();
    sources.filter(s=>s.custom).forEach(source=>{
      const row=node('div','custom-source-row'),text=node('div');text.append(node('strong','',source.name),node('small','',source.url));
      const remove=node('button','text-button',t('Remove'));remove.type='button';remove.setAttribute('aria-label',t('Remove source ')+source.name);
      on(remove,'click',()=>{sources.splice(sources.indexOf(source),1);results.delete(source.id);position=0;save();renderSources();renderNews();});row.append(text,remove);list.appendChild(row);
    });
  }
  function renderNews(){
    const enabled=sources.filter(s=>s.enabled),news=[];
    enabled.forEach(source=>(results.get(source.id)?.items||[]).forEach(item=>news.push({...item,source:source.name,sourceId:source.id})));
    const unique=[...new Map(news.map(item=>[item.url,item])).values()];
    items=unique.filter(item=>!removed.has(item.url)).sort((a,b)=>(b.date||'').localeCompare(a.date||'')||a.source.localeCompare(b.source));
    position=items.length?Math.min(position,items.length-1):0;
    el('news-item').hidden=!items.length;el('news-empty').hidden=!!items.length;
    const pending=enabled.filter(s=>results.get(s.id)?.loading),errors=enabled.filter(s=>results.get(s.id)?.error),stale=enabled.filter(s=>results.get(s.id)?.stale);
    const empty=!enabled.length?t('News is disabled. Enable any source icon.'):pending.length?t('Loading articles from your selected sources…'):unique.length?t('All loaded articles have been removed from your list. Restore them from the menu.'):t('No articles from the selected sources. Check the status below or add a source.');
    el('news-empty').textContent=empty;
    el('news-position').textContent=items.length?(position+1)+' / '+items.length:'0 / 0';
    ['news-prev','news-next'].forEach(id=>el(id).disabled=items.length<2);
    if(items.length){
      const item=items[position],link=el('news-link');link.textContent=item.title+' ↗';link.href=item.url;
      el('news-source').textContent=item.source;el('news-category').textContent=t('News');el('news-item').dataset.category='news';
      const date=el('news-date');date.textContent=item.date?english?new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'short',year:'numeric',timeZone:'Europe/Warsaw'}).format(new Date(item.date+'T12:00:00Z')):item.date.split('-').reverse().join('.'):t('Date not provided');
      if(item.date)date.dateTime=item.date;else date.removeAttribute('datetime');
      const isRead=read.has(item.url);el('news-audience').textContent=t(isRead?'Read':'Unread');
      el('news-item').dataset.read=String(isRead);el('news-read').setAttribute('aria-pressed',String(isRead));
      const readLabel=t(isRead?'Mark as unread':'Mark as read');el('news-read').title=readLabel;el('news-read').setAttribute('aria-label',readLabel);
    }
    ['news-read','news-delete','news-read-all','news-delete-all'].forEach(id=>el(id).disabled=!items.length);
    el('news-restore').disabled=!removed.size;
    const status=el('news-fetch-status');
    if(!enabled.length)status.textContent=t('Source preferences saved in this browser.');
    else if(pending.length)status.textContent=t('Loading: ')+pending.map(s=>s.name).join(', ')+'.';
    else if(errors.length)status.textContent=errors.map(s=>s.name+': '+results.get(s.id).error).join(' ');
    else if(stale.length)status.textContent=t('Last successful copy — this source could not be refreshed.')+' '+stale.map(s=>s.name).join(', ');
    else {const dates=enabled.map(s=>results.get(s.id)?.fetched_at).filter(Boolean).sort();status.textContent=dates.length?t('Enabled sources: ')+enabled.length+' / '+sources.length+t(' · Fetched: ')+new Date(dates.at(-1)).toLocaleString(english?'en-GB':'pl-PL',{timeZone:'Europe/Warsaw'})+t(' · Saved locally.'):'';}
    if(!storageAvailable)status.textContent+=' '+t('This browser could not save the change.');
    status.classList.toggle('source-error',!!errors.length||!!stale.length||!storageAvailable);
    root.querySelectorAll('.source-button[data-source]').forEach(button=>{const error=results.get(button.dataset.source)?.error;button.dataset.error=error?'true':'false';});
  }
  async function load(source){
    if(results.get(source.id)?.loading)return;
    const requestRevision=revision;results.set(source.id,{loading:true});renderNews();
    const request=new AbortController();requests.add(request);
    try{
      const data=await global.APIClient.get('/security-news/feed?url='+encodeURIComponent(source.url),{signal:request.signal,timeout:25000,silentError:true,cache:'no-store'});
      if(disposed)return;
      if(!Array.isArray(data.items))throw new Error(t('The source did not return a valid feed.'));
      const safe=data.items.slice(0,20).filter(item=>{try{return typeof item.title==='string'&&!!validUrl(item.url);}catch{return false;}}).map(item=>({title:item.title.slice(0,240),url:validUrl(item.url),date:/^\d{4}-\d{2}-\d{2}$/.test(item.date)?item.date:null}));
      if(requestRevision===revision&&sources.includes(source))results.set(source.id,{items:safe,fetched_at:data.fetched_at,stale:data.stale===true});
    }catch(error){if(!disposed&&requestRevision===revision&&sources.includes(source))results.set(source.id,{items:[],error:t('Unable to load this source. Check its RSS URL.')});}
    finally{requests.delete(request);if(!disposed)renderNews();}
  }
  function move(delta){if(!items.length)return;position=(position+delta+items.length)%items.length;renderNews();el('news-announcement').textContent=items[position].title+(english?'. Publisher: ':'. Źródło: ')+items[position].source;}
  on(el('news-prev'),'click',()=>move(-1));on(el('news-next'),'click',()=>move(1));
  on(el('sources-all'),'click',()=>{const enabled=!sources.some(s=>s.enabled);sources.forEach(s=>s.enabled=enabled);position=0;save();renderSources();renderNews();if(enabled)sources.forEach(load);});
  on(el('source-editor-close'),'click',()=>{el('source-editor').hidden=true;renderSources();root.querySelector('.add-source').focus();});
  on(el('source-form'),'submit',event=>{
    event.preventDefault();el('source-form-error').hidden=true;
    try{
      const url=validUrl(el('source-url').value.trim());if(sources.some(s=>s.url===url))throw new Error(t('This source is already on your list.'));
      if(sources.filter(s=>s.custom).length>=8)throw new Error(t('You can add up to eight custom sources. Remove one to add another.'));
      const source={id:'custom-'+Date.now(),name:el('source-name').value.trim()||new URL(url).hostname.replace(/^www\./,''),icon:'RSS',url,custom:true,enabled:true};
      sources.push(source);save();el('source-form').reset();position=0;renderSources();load(source);
    }catch(error){el('source-form-error').textContent=error.message;el('source-form-error').hidden=false;}
  });
  on(el('news-read'),'click',()=>{const item=items[position];if(!item)return;rememberUndo();if(read.has(item.url))read.delete(item.url);else read.add(item.url);saveInbox();renderNews();});
  on(el('news-delete'),'click',()=>{if(!items[position])return;rememberUndo();removed.add(items[position].url);saveInbox();renderNews();feedback('Article removed from your list.');});
  on(el('news-read-all'),'click',()=>{if(!items.length)return;rememberUndo();items.forEach(item=>read.add(item.url));saveInbox();renderNews();closeMenu(true);feedback('All loaded articles marked as read.');});
  on(el('news-delete-all'),'click',()=>{if(!items.length)return;rememberUndo();items.forEach(item=>removed.add(item.url));saveInbox();renderNews();closeMenu(true);feedback('Articles removed from your list.');});
  on(el('news-restore'),'click',()=>{rememberUndo();removed.clear();saveInbox();renderNews();closeMenu(true);feedback('Removed articles restored.');});
  on(el('news-undo'),'click',()=>{if(!undo)return;read.clear();removed.clear();undo.read.forEach(url=>read.add(url));undo.removed.forEach(url=>removed.add(url));undo=null;saveInbox();renderNews();feedback('Last change undone.');});
  el('news-package-setting').hidden=!english;
  on(el('news-package'),'change',()=>{if(!english)return;save();selectedPackage=el('news-package').value==='polish'?'polish':'english';try{storage.setItem(packageKey,selectedPackage);}catch{}el('source-editor').hidden=true;el('news-feedback').hidden=true;configure();});
  function localize(){
    const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT),nodes=[];
    while(walker.nextNode())nodes.push(walker.currentNode);
    nodes.forEach(n=>{if(n.parentElement.closest('#gn-news-item'))return;const value=n.textContent.trim();if(value)n.textContent=n.textContent.replace(value,t(value));});
    root.querySelectorAll('[aria-label],[title],[placeholder]').forEach(n=>['aria-label','title','placeholder'].forEach(a=>{if(n.hasAttribute(a))n.setAttribute(a,t(n.getAttribute(a)));}));
    root.setAttribute('aria-label',english?'Security news':'Wiadomości ze świata bezpieczeństwa');
  }
  async function start(){
    root.hidden=false;root.setAttribute('aria-busy','true');el('news-menu-toggle').disabled=true;localize();el('news-empty').hidden=false;el('news-empty').textContent=t('Loading articles from your selected sources…');
    try{
      const catalog=await global.APIClient.get('/security-news/sources',{signal,timeout:15000,silentError:true,cache:'no-store'});
      if(disposed)return;
      if(!catalog.owner||!catalog.packages||!Array.isArray(catalog.packages.polish)||!Array.isArray(catalog.packages.english))throw new Error('Invalid catalog');
      storagePrefix+='v1:'+String(catalog.owner).slice(0,100)+':';polishKey=storagePrefix+'sources:pl';packageKey=storagePrefix+'package:en';
      polishDefaults.push(...catalog.packages.polish);englishDefaults.push(...catalog.packages.english);
      if(english)selectedPackage=storage.getItem(packageKey)==='polish'?'polish':'english';
      let inbox={};try{inbox=JSON.parse(storage.getItem(storagePrefix+'inbox')||'{}')||{};}catch{}
      if(Array.isArray(inbox.read))inbox.read.filter(x=>typeof x==='string').slice(-4000).forEach(x=>read.add(x));
      if(Array.isArray(inbox.removed))inbox.removed.filter(x=>typeof x==='string').slice(-4000).forEach(x=>removed.add(x));
      configure();
      el('news-menu-toggle').disabled=false;root.removeAttribute('aria-busy');
      timer=setInterval(()=>{if(!document.hidden&&!disposed)sources.filter(s=>s.enabled).forEach(load);},15*60*1000);
    }catch(error){if(!disposed){root.removeAttribute('aria-busy');el('news-item').hidden=true;el('news-empty').hidden=false;el('news-empty').textContent=t('News is temporarily unavailable.');}}
  }
  function destroy(){disposed=true;revision++;controller.abort();requests.forEach(r=>r.abort());requests.clear();clearInterval(timer);closeMenu();}
  start();return {destroy,root,get disposed(){return disposed;}};
}
global.GadnetSecurityNews={mount(root){if(!root)return null;if(current?.root===root&&!current.disposed)return current;current?.destroy();current=News(root);return current;},destroy(){current?.destroy();current=null;}};
})(window);
