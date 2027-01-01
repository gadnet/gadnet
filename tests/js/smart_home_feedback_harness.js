'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = fs.readFileSync('router/api/static/js/smart-home.js', 'utf8');
const flush = async () => { for (let i=0;i<20;i++) await Promise.resolve(); };
class El {
    constructor() { this.dataset={}; this.textContent=''; this.innerHTML=''; this.disabled=false; this.checked=false; this.value=''; this.isConnected=true; this.handlers={}; const classes=new Set(); this.classList={toggle:(name,on)=>on?classes.add(name):classes.delete(name),add:name=>classes.add(name),remove:name=>classes.delete(name),contains:name=>classes.has(name)}; }
    addEventListener(name,fn) { (this.handlers[name]??=[]).push(fn); }
    removeEventListener(name,fn) { this.handlers[name]=(this.handlers[name]||[]).filter(x=>x!==fn); }
    fire(name,event={}) { return Promise.all((this.handlers[name]||[]).map(fn=>fn({preventDefault(){},...event}))); }
    querySelectorAll() { return []; }
}
function setup({failReads=false,failKnobs=false,applied=true,delayedStatus=null}={}) {
    const ids={}; const el=id=>ids[id]??=(new El());
    const root=new El(); root.querySelector=selector=>el(selector.slice(1));
    const fields={avahi_log_level:new El(),mdns_filter_drop_log_limit:new El()};
    const form=el('smart-home-knobs-form'); form.elements=fields; form.reportValidity=()=>true;
    form.querySelectorAll=()=>Object.values(fields);
    const row=new El(); row.dataset.mac='aa:bb:cc:dd:ee:ff';
    const receiver=new El(), discoverer=new El(); receiver.closest=discoverer.closest=()=>row;
    receiver.matches=discoverer.matches=()=>true;
    row.querySelector=selector=>selector==='.cap-receiver'?receiver:discoverer;
    const tbody=el('smart-home-devices-tbody'); tbody.querySelectorAll=()=>[receiver,discoverer]; tbody.querySelector=()=>null;
    const calls=[]; const timers=new Map(); let serial=0; let bootstrap,cleanup,poll;
    const status={master_enabled:true,service_running:null,master_source:'system.conf',total_receivers:1,total_discoverers:0,counts_by_zone:[]};
    const knobs={avahi_log_level:'warn',mdns_filter_drop_log_limit:'5/min',cast_receiver_tcp_ports:'1234',cast_receiver_udp_ports:'5678',source:'system.conf'};
    const api={
        async get(path) { calls.push(['get',path]); if(failReads||(failKnobs&&path.endsWith('/knobs'))) throw Error('read failed'); if(path.endsWith('/status')) return delayedStatus?await delayedStatus:status; if(path.includes('/devices')) return {devices:[{device_name:'<unsafe>',device_mac:row.dataset.mac,zone_id:'iot'}]}; return knobs; },
        async put(path,payload) { calls.push(['put',path,payload]);return {success:true,applied}; },
        async post(path,payload) { calls.push(['post',path,payload]);status.master_enabled=payload.enabled;return {success:false}; }
    };
    const window={APIClient:api,HTMLSecurity:{escapeHtml:s=>String(s).replaceAll('<','&lt;').replaceAll('>','&gt;')},PageFreshness:{mark(){},markFailed(){}},registerPageBootstrap:(_key,fn)=>{bootstrap=fn;}};
    const context={window,document:{querySelector:()=>root,hidden:false},setTimeout:fn=>{timers.set(++serial,fn);return serial;},clearTimeout:id=>timers.delete(id),console};
    vm.runInNewContext(source,context);
    bootstrap({onCleanup:fn=>{cleanup=fn;},setInterval:fn=>{poll=fn;}});
    return {el,root,fields,form,tbody,row,receiver,discoverer,calls,timers,cleanup:()=>cleanup(),poll:()=>poll(),runTimers:()=>{const batch=[...timers.values()];timers.clear();batch.forEach(fn=>fn());}};
}
(async()=>{
    let s=setup({failReads:true}); await flush();
    assert(s.el('smart-home-master-toggle').disabled,'master disabled on failed read');
    assert(s.el('knobs-save-btn').disabled,'settings disabled on failed read');
    assert(s.fields.avahi_log_level.disabled,'unknown settings cannot be edited');
    assert(!s.el('smart-home-error').classList.contains('hidden'),'errors visible');
    assert(!s.el('smart-home-zones-tbody').innerHTML.includes('Loading'),'no permanent loading placeholder');
    s.cleanup();
    s=setup(); await flush();
    assert.equal(s.el('smart-home-master-headline').textContent,'Service status unavailable','configuration alone never claims a running service');
    assert(s.tbody.innerHTML.includes('&lt;unsafe&gt;'),'device names escaped');
    s.receiver.checked=true; await s.tbody.fire('change',{target:s.receiver});
    s.discoverer.checked=true; await s.tbody.fire('change',{target:s.discoverer});
    assert.equal(s.timers.size,1,'rapid changes coalesce');
    assert(s.el('smart-home-refresh').disabled,'refresh cannot overwrite pending edits');
    s.runTimers(); await flush();
    const writes=s.calls.filter(c=>c[0]==='put'); assert.equal(writes.length,1);
    assert(writes[0][2].cast_receiver&&writes[0][2].cast_discoverer,'both final flags reach API');
    assert.equal(s.el('smart-home-save-state').textContent,'Changes applied.');
    s.fields.mdns_filter_drop_log_limit.value='1/sec'; await s.form.fire('submit'); await flush();
    const saved=s.calls.filter(c=>c[0]==='put').at(-1)[2];
    assert.equal(saved.cast_receiver_tcp_ports,'1234','hidden settings preserved');
    s.cleanup();
    s=setup({applied:false}); await flush();
    await s.tbody.fire('change',{target:s.receiver}); s.runTimers(); await flush();
    assert(s.el('smart-home-error-detail').textContent.includes('not applied'),'partial save visibly fails');
    s.cleanup();
    s=setup({failKnobs:true}); await flush();
    await s.form.fire('submit');
    assert(!s.calls.some(c=>c[0]==='put'),'unknown settings never sent');
    s.cleanup();
    s=setup();await flush();await s.tbody.fire('change',{target:s.receiver});s.cleanup();s.runTimers();await flush();
    assert(!s.calls.some(c=>c[0]==='put'),'navigation cancels pending debounce');
    let resolve;const delayed=new Promise(r=>{resolve=r;});
    s=setup({delayedStatus:delayed});s.cleanup();resolve({master_enabled:true,service_running:true});await flush();
    assert.equal(s.el('smart-home-master-headline').textContent,'','late reads never touch disposed page');
    console.log('Smart Home UI: 17 behavioral assertions passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
