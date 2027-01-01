const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch { ({ JSDOM } = require(path.resolve(__dirname, '../../../gadnet-browser/node_modules/jsdom'))); }
const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'router/api/static/js/session-policy-manager.js'), 'utf8');
const days = ['monday','tuesday','wednesday','thursday','friday','saturday','sunday'];
function setup(search = '') {
    const dom = new JSDOM(`<div class="people-session-policy-manager main-content" data-default-work-start="09:00" data-default-work-end="17:00"><form id="policy-form">
        <input id="username" value="anna"><input id="device-name" value="Laptop"><input id="device-mac">
        <select id="session-mode"><option value="per_user_with_schedule">Schedule</option><option value="per_user">User</option></select>
        <select id="timeout-minutes"><option value="0">No timeout</option></select>
        <select id="unauthorized-action"><option value="block">Block</option></select>
        <select id="timezone"><option value="Europe/Warsaw">Warsaw</option></select>
        <select id="holiday-calendar"><option value="PL">Poland</option></select>
        <input type="checkbox" id="require-reauthentication"><input type="checkbox" id="respect-holidays">
        <input type="checkbox" name="zones" value="trusted" checked>
        <div id="schedule-section"><div id="schedule-days">${days.map(day=>`<input id="schedule-${day}">`).join('')}</div></div>
        <button id="policy-submit">Create</button><button id="btn-cancel" type="button">Cancel</button></form>
        <input id="filter-search"><div id="policies-content"></div><div id="policies-cards"></div>
        <div id="policies-live-region"></div><div id="policies-error" class="hidden"><p id="policies-error-detail"></p></div></div>`, { url:'https://admin.example/admin/session-policies' + search, runScripts:'outside-only' });
    const w=dom.window; let init, teardown; const calls=[],messages=[];
    w.HTMLSecurity={escapeHtml:s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))};
    w.DebugLogger={log(){},warn(){},error(){}};
    w.registerPageBootstrap=(key,start,stop)=>{init=start;teardown=stop;};
    w.DOMBuilder={confirm:async()=>true};
    w.Toast=Object.fromEntries(['info','success','error','warning'].map(type=>[type,msg=>messages.push({type,msg})]));
    w.extractError=e=>({message:e.detail});
    w.Response=Response;w.Option=w.Option;
    w.ConfigOptions={getDefaults:async()=>({timeout_minutes:0}),populateSelect:async()=>{},populateCheckboxGroup:async()=>{}};
    w.AdminTableManager=class {constructor(){this.selectedItems=new Set();} init(){} setOnChipRemove(){} setOnClearFilters(){} updateFilterChips(){} clearStaleSelections(){} sortData(data){return data;} getAriaSort(){return 'none';} getSortIndicator(){return '';} isSelected(){return false;} attachSortListeners(){} };
    w.fetch=async(url,opts={})=>{calls.push({url,opts});return new Response(JSON.stringify({policies:[]}),{status:200});};
    w.eval(source);
    return {w,dom,calls,messages,start:()=>init(),stop:()=>teardown(),api:w.GadnetSessionPolicyManager};
}
test('reads each day, multiple intervals, blank blocked days and rejects overlaps',()=>{
    const x=setup();x.w.document.getElementById('schedule-monday').value='08:00-12:00, 14:00-18:00';
    let schedule=x.api.readSchedule();assert.equal(schedule.monday.length,2);assert.equal(schedule.sunday.length,0);assert.equal(schedule.timezone,'Europe/Warsaw');
    x.w.document.getElementById('schedule-monday').value='09:00-12:00, 11:00-13:00';assert.equal(x.api.readSchedule(),null);
    x.dom.window.close();
});
test('HTTP failure preserves existing policy data and reports failed refresh',async()=>{
    const x=setup();x.w.fetch=async()=>new Response(JSON.stringify({policies:[{policy_id:'a',username:'anna',session_mode:'per_user',allowed_zones:[]}]}));
    await x.api.loadPolicies(true);assert.match(x.w.document.getElementById('policies-content').textContent,/anna/);
    x.w.fetch=async()=>new Response('{"detail":"Forbidden"}',{status:403});await x.api.loadPolicies(true);
    assert.match(x.w.document.getElementById('policies-content').textContent,/anna/);assert.equal(x.w.document.getElementById('policies-error').classList.contains('hidden'),false);
    x.dom.window.close();
});
test('failed delete never announces success',async()=>{
    const x=setup();x.w.fetch=async()=>new Response('{}',{status:403});await x.api.deletePolicy('p1');
    assert.equal(x.messages.filter(m=>m.type==='success').length,0);assert.equal(x.messages.filter(m=>m.type==='error').length,1);x.dom.window.close();
});
test('editing uses PUT, preserves date restrictions, sends reauthentication and prevents duplicate submit',async()=>{
    const x=setup();const policy={policy_id:'p1',username:'anna',device_name:'Laptop',session_mode:'per_user_with_schedule',timeout_minutes:0,allowed_zones:['trusted'],require_reauthentication:false,unauthorized_action:'block',schedule:{timezone:'Europe/Warsaw',monday:[{start:'10:00',end:'12:00'}]},calendar_restrictions:{blocked_dates:['2026-12-01'],respect_holidays:true,holiday_calendar:'PL'}};
    x.w.fetch=async()=>new Response(JSON.stringify({policies:[policy]}));await x.api.loadPolicies(true);x.api.editPolicy('p1');
    assert.equal(x.w.document.getElementById('username').readOnly,true);assert.equal(x.w.document.getElementById('schedule-monday').value,'10:00-12:00');
    let finish; x.w.fetch=async(url,opts)=>{x.calls.push({url,opts});return new Promise(resolve=>{finish=resolve;});};
    const e={preventDefault(){}};const pending=x.api.handleSubmit(e);await x.api.handleSubmit(e);
    assert.equal(x.calls.length,1);assert.equal(x.calls[0].opts.method,'PUT');
    const body=JSON.parse(x.calls[0].opts.body);assert.equal(body.require_reauthentication,false);assert.equal(body.timeout_minutes,0);assert.deepEqual(body.calendar_restrictions.blocked_dates,['2026-12-01']);
    finish(new Response('{"detail":"Rejected"}',{status:422}));await pending;assert.equal(x.w.document.getElementById('policy-submit').disabled,false);x.dom.window.close();
});
test('links from a user or device profile only show policies for that target', async () => {
    const records = [
        { policy_id: 'a', username: 'anna', device_name: 'Tablet', device_mac: 'aa:bb:cc:dd:ee:01' },
        { policy_id: 'b', username: 'annabel', device_name: 'Laptop', device_mac: 'aa:bb:cc:dd:ee:02' }
    ];
    for (const search of ['?user=anna', '?device=aa%3Abb%3Acc%3Add%3Aee%3A01']) {
        const x = setup(search);
        try {
            x.w.fetch = async () => new Response(JSON.stringify({ policies: records }));
            await x.start();
            const content = x.w.document.getElementById('policies-content');
            assert.match(content.textContent, /Tablet/);
            assert.doesNotMatch(content.textContent, /Laptop/);

            const filter = x.w.document.getElementById('filter-search');
            filter.value = 'ann';
            filter.dispatchEvent(new x.w.Event('input'));
            await new Promise(resolve => setTimeout(resolve, 350));
            assert.match(content.textContent, /Laptop/);
        } finally {
            x.dom.window.close();
        }
    }
});
test('teardown aborts in-flight read before it can paint another page',async()=>{
    const x=setup();await x.start();let finish;x.w.fetch=async()=>new Promise(resolve=>{finish=resolve;});const pending=x.api.loadPolicies(true);x.stop();
    finish(new Response('{"policies":[{"username":"stale"}]}'));await pending;
    assert.doesNotMatch(x.w.document.getElementById('policies-content').textContent,/stale/);x.dom.window.close();
});
function credentialSetup() {
    const dom = new JSDOM('<html lang="pl"><div class="credentials-page"><h1>Poświadczenia</h1><button id="refresh-credentials-btn"><img src="refresh.png">Odśwież</button></div></html>',{url:'https://admin.example/',runScripts:'outside-only'});
    const w=dom.window;w.registerPageBootstrap=()=>{};w.DebugLogger={log(){},error(){}};
    w.eval(fs.readFileSync(path.join(root,'router/api/static/js/credentials-manager.js'),'utf8')+'\nwindow.TestManager=CredentialsManager;');
    const manager=new w.TestManager();manager._isMockMode=()=>false;manager._applyCredentials=()=>{};manager.renderError=()=>{};
    return {dom,w,manager,button:w.document.getElementById('refresh-credentials-btn')};
}
test('credential refresh bypasses cache, blocks duplicates and restores button with icon',async()=>{
    const x=credentialSetup();let finish;const calls=[];x.w.APIClient={get:async(p,o)=>{calls.push({p,o});return new Promise(resolve=>finish=resolve);}};
    const loading=x.manager.loadCredentials(true);assert.equal(x.button.disabled,true);assert.equal(x.button.getAttribute('aria-busy'),'true');
    await x.manager.loadCredentials(true);assert.equal(calls.length,1);assert.equal(calls[0].o.swrForce,true);
    finish({credentials:[]});await loading;assert.equal(x.button.disabled,false);assert.equal(x.button.hasAttribute('aria-busy'),false);assert.ok(x.button.querySelector('img'));x.dom.window.close();
});
test('credential refresh failure marks stale data and releases busy button',async()=>{
    const x=credentialSetup();let failed=0;x.w.PageFreshness={markFailed(){failed++;}};x.w.APIClient={get:async()=>{throw Error('network');}};
    await x.manager.loadCredentials(true);assert.equal(failed,1);assert.equal(x.button.disabled,false);assert.equal(x.button.hasAttribute('aria-busy'),false);x.dom.window.close();
});
