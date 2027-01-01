const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const catalog = JSON.parse(read('router/api/data/security_news_sources.json'));
const flush = async () => { for (let i=0;i<10;i++) await new Promise(resolve=>setImmediate(resolve)); };

function fixture({lang='pl',owner='admin-one',stored={},failCatalog=false,deferFeeds=false}={}) {
  const dom = new JSDOM(`<html lang="${lang}"><body><div id="verdict-headline">REAL HOME STATUS</div>${read('router/api/templates/partials/security_news.html')}</body></html>`,{url:'https://admin.gadnet.lan:8443/admin/',runScripts:'outside-only',pretendToBeVisual:true});
  const w=dom.window,d=w.document,calls=[],timers=new Set(),deferred=[];
  Object.entries(stored).forEach(([key,value])=>w.localStorage.setItem(key,value));
  w.setInterval=fn=>{timers.add(fn);return fn;};w.clearInterval=fn=>timers.delete(fn);
  w.APIClient={get(endpoint,options={}){
    calls.push({endpoint,options});
    if(endpoint==='/security-news/sources')return failCatalog?Promise.reject(new Error('offline')):Promise.resolve({owner,packages:catalog});
    assert.ok(endpoint.startsWith('/security-news/feed?url='));
    const url=new URL(endpoint,'https://local.invalid').searchParams.get('url');
    const id=[...catalog.polish,...catalog.english].find(s=>new URL(s.url).href===url)?.id||'custom';
    const data={fetched_at:'2026-11-02T12:00:00Z',stale:false,items:[1,2,3].map(n=>({title:n===1?'<img src=x onerror=alert(1)> '+id:id+' headline '+n,url:`https://${id}.example.org/${n}`,date:'2026-11-02'}))};
    return deferFeeds?new Promise(resolve=>deferred.push(()=>resolve(data))):Promise.resolve(data);
  }};
  w.fetch=()=>{throw new Error('News must use the authenticated API client');};
  w.eval(read('router/api/static/js/security-news-copy.js'));w.eval(read('router/api/static/js/security-news.js'));
  const widget=w.GadnetSecurityNews.mount(d.getElementById('gn-security-news'));
  const click=id=>d.getElementById('gn-'+id).click();
  const store=()=>Object.fromEntries(Object.keys(w.localStorage).map(k=>[k,w.localStorage.getItem(k)]));
  const close=()=>{w.GadnetSecurityNews.destroy();dom.window.close();};
  return {w,d,calls,timers,deferred,widget,click,store,close};
}

(async()=>{
  let f=fixture();await flush();
  assert.equal(f.d.querySelectorAll('#gn-source-icons [data-source]').length,4);
  assert.equal(f.calls.length,5);assert.equal(f.d.getElementById('gn-news-package-setting').hidden,true);
  assert.equal(f.d.getElementById('verdict-headline').textContent,'REAL HOME STATUS');
  assert.equal(f.d.querySelector('.news-label img'),null);
  assert.equal(f.d.querySelector('#gn-news-item img'),null,'publisher titles are plain text');
  assert.match(f.d.getElementById('gn-news-link').textContent,/<img/);
  f.w.GadnetSecurityNews.mount(f.d.getElementById('gn-security-news'));await flush();assert.equal(f.calls.length,5,'mount is idempotent');
  f.click('news-read-all');assert.equal(f.d.getElementById('gn-news-audience').textContent,'Przeczytane');
  f.click('news-undo');assert.equal(f.d.getElementById('gn-news-audience').textContent,'Nieprzeczytane');
  f.click('news-delete');assert.equal(f.d.getElementById('gn-news-position').textContent,'1 / 11');
  f.click('news-undo');assert.equal(f.d.getElementById('gn-news-position').textContent,'1 / 12');
  f.click('news-delete-all');assert.equal(f.d.getElementById('gn-news-item').hidden,true);assert.equal(f.d.getElementById('gn-news-delete').disabled,true);
  const deleted=f.store();f.close();f=fixture({stored:deleted});await flush();
  assert.equal(f.d.getElementById('gn-news-item').hidden,true,'removal survives page reload');
  f.click('news-restore');assert.equal(f.d.getElementById('gn-news-position').textContent,'1 / 12');
  f.click('sources-all');assert.equal(f.d.getElementById('gn-news-item').hidden,true);
  assert.ok([...f.d.querySelectorAll('[data-source]')].every(b=>b.getAttribute('aria-pressed')==='false'));
  f.d.querySelector('[data-source=sekurak]').focus();f.d.querySelector('[data-source=sekurak]').click();await flush();
  assert.equal(f.d.getElementById('gn-news-source').textContent,'Sekurak');assert.equal(f.d.getElementById('gn-news-position').textContent,'1 / 3');
  assert.equal(f.d.activeElement.dataset.source,'sekurak','toggling preserves keyboard focus');
  const polishPreferences=f.store();const beforeTimers=f.timers.size;assert.equal(beforeTimers,1);
  f.widget.destroy();assert.equal(f.timers.size,0,'SPA teardown clears refresh');
  const remount=f.w.GadnetSecurityNews.mount(f.d.getElementById('gn-security-news'));assert.notEqual(remount,f.widget);await flush();
  assert.equal(f.d.getElementById('gn-news-source').textContent,'Sekurak');f.close();

  f=fixture({lang:'en',stored:polishPreferences});await flush();
  assert.equal(f.d.querySelectorAll('#gn-source-icons [data-source]').length,3);
  assert.equal(f.d.getElementById('gn-news-package-setting').hidden,false);
  assert.equal(f.d.getElementById('gn-news-menu-title').textContent,'News sources');
  f.d.getElementById('gn-news-package').value='polish';f.d.getElementById('gn-news-package').dispatchEvent(new f.w.Event('change'));await flush();
  assert.equal(f.d.querySelectorAll('#gn-source-icons [data-source]').length,4);
  assert.equal(f.d.getElementById('gn-news-source').textContent,'Sekurak','English Polish pack starts with saved Polish selections');
  f.d.querySelector('[data-source=cert]').click();await flush();
  assert.equal(f.store()['gadnet:security-news:v1:admin-one:sources:pl'],polishPreferences['gadnet:security-news:v1:admin-one:sources:pl'],'English package never changes PL preferences');
  const englishPreferences=f.store();f.close();
  f=fixture({lang:'en',stored:englishPreferences});await flush();assert.equal(f.d.getElementById('gn-news-package').value,'polish');f.close();
  f=fixture({owner:'another-admin',stored:polishPreferences});await flush();assert.equal(f.d.getElementById('gn-news-position').textContent,'1 / 12','different accounts do not share selections or inbox');f.close();

  f=fixture({lang:'en',deferFeeds:true});await flush();
  f.d.getElementById('gn-news-package').value='polish';f.d.getElementById('gn-news-package').dispatchEvent(new f.w.Event('change'));await flush();
  f.deferred.splice(0).forEach(resolve=>resolve());await flush();
  assert.equal(f.d.getElementById('gn-news-position').textContent,'1 / 12','late response from previous package is discarded');
  assert.ok(!['bleeping','thn','sans'].some(id=>f.d.getElementById('gn-news-link').href.includes(id+'.example.org')));
  f.close();

  f=fixture({deferFeeds:true});await flush();const pending=f.calls.filter(c=>c.endpoint.includes('/feed?'));
  f.widget.destroy();assert.ok(pending.every(c=>c.options.signal.aborted));f.deferred.forEach(resolve=>resolve());await flush();assert.equal(f.timers.size,0);f.close();
  f=fixture({failCatalog:true});await flush();assert.match(f.d.getElementById('gn-news-empty').textContent,/niedostępne/);assert.equal(f.d.getElementById('gn-news-item').hidden,true);f.close();

  f=fixture();await flush();f.click('news-menu-toggle');assert.equal(f.d.getElementById('gn-news-menu-toggle').getAttribute('aria-expanded'),'true');
  f.d.dispatchEvent(new f.w.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));assert.equal(f.d.getElementById('gn-news-source-menu').hidden,true);
  assert.equal(f.d.activeElement.id,'gn-news-menu-toggle');
  f.click('news-menu-toggle');f.d.querySelector('.add-source').click();
  f.d.getElementById('gn-source-name').value='<img src=x onerror=alert(1)>';
  f.d.getElementById('gn-source-url').value='https://custom.example.org/feed';
  f.d.getElementById('gn-source-form').dispatchEvent(new f.w.Event('submit',{cancelable:true,bubbles:true}));await flush();
  assert.equal(f.d.querySelectorAll('#gn-source-icons [data-source]').length,5);assert.equal(f.d.querySelector('#gn-source-icons img'),null);
  f.close();console.log('Security news: language/package isolation, read/remove/undo, persistence, account scope, text safety, custom RSS, focus and SPA cleanup passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
