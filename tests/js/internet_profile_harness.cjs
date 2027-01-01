'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,'../../router/api/static/js/internet-access.js'),'utf8');
function fixture() {
    const fields = new Map();
    const $ = id => {
        if (!fields.has(id)) fields.set(id,{value:'',disabled:false,classList:{add(){},remove(){}},close(){this.closed=true;}});
        return fields.get(id);
    };
    let applied=true;
    const calls=[]; const tabs=[];
    const invalidated = [];
    const state={editingProfile:null};
    const context=vm.createContext({$,state,document:{querySelectorAll:()=>[]},encodeURIComponent,
        window: { InstantCache: { invalidate: key => invalidated.push(key) } },
        lines:id=>$(id).value.split(/[\n,]+/).map(s=>s.trim()).filter(Boolean),
        t:(_key,fallback)=>fallback,refreshAll:async()=>{},toast(){},switchTab:name=>tabs.push(name),errorText:e=>e.message,
        api:async(method,route,body)=>{calls.push({method,route,body});return {applied,profile:{profile_id:'0123456789abcdef',...body}};}});
    const start=source.indexOf('    async function saveProfile(event)');
    const end=source.indexOf('    async function deleteProfile(',start);
    const invalidateStart = source.indexOf('    function invalidateCache()');
    const invalidateEnd = source.indexOf('    async function loadPolicy()', invalidateStart);
    vm.runInContext(source.match(/const CACHE_KEY = [^;]+;/)[0] + source.slice(invalidateStart, invalidateEnd), context);
    vm.runInContext(source.slice(start,end),context);
    $('inet-profile-name').value='Updates'; $('inet-profile-domains').value='updates.example.com'; $('inet-profile-ports').value='80,443';
    return {$,state,calls,tabs,invalidated,setApplied:v=>{applied=v;},save:()=>context.saveProfile({preventDefault(){}})};
}

test('Add Profile sends destinations and ports and returns to Profiles',async()=>{
    const f=fixture();await f.save();assert.equal(f.calls[0].method,'POST');assert.equal(f.calls[0].route,'/internet-access/profiles');
    assert.deepEqual(Array.from(f.calls[0].body.ports),['80','443']);assert.equal(f.$('inet-profile-modal').closed,true);assert.deepEqual(f.tabs,['profiles']);
    assert.deepEqual(f.invalidated, ['internet-access:policy']);
});
test('Retry after a pending new profile updates the saved ID',async()=>{
    const f=fixture();f.setApplied(false);await f.save();assert.equal(f.$('inet-profile-modal').closed,undefined);
    assert.match(f.$('inet-profile-error').textContent,/not applied yet/);assert.equal(f.$('btn-save-inet-profile').disabled,false);
    f.setApplied(true);await f.save();assert.equal(f.calls[1].method,'PUT');assert.equal(f.calls[1].route,'/internet-access/profiles/0123456789abcdef');
    assert.equal(f.$('inet-profile-modal').closed,true);
});
test('An empty profile never reaches the API',async()=>{
    const f=fixture();f.$('inet-profile-domains').value='';await f.save();assert.equal(f.calls.length,0);assert.match(f.$('inet-profile-error').textContent,/at least one/);
});
