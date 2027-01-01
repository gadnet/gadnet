'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const vm = require('vm');
const elements = new Map();
function element(id) {
    const classes = new Set(id === 'cameras-error' ? ['hidden'] : []);
    const node = {id, textContent:'', value:'', hidden:false, disabled:false,
        classList:{add:x=>classes.add(x),remove:x=>classes.delete(x),contains:x=>classes.has(x),toggle(){}},
        addEventListener(){},reportValidity:()=>true,focus(){},scrollIntoView(){}};
    elements.set(id,node); return node;
}
['cameras-error','cameras-error-detail','cameras-stat-mode','cameras-stat-source',
 'cameras-stat-cameras','cameras-stat-recorders','cameras-grid-section',
 'cameras-no-recorder','cameras-discover-btn','cameras-runtime',
 'cameras-cred-mac','cameras-cred-user','cameras-cred-pass','cameras-cred-delete',
 'cameras-cred-result','cameras-cred-save','cameras-cred-form'].forEach(element);
const radios = [{disabled:false},{disabled:false},{disabled:false}];
const probe = {disabled:false};
function domNode(tag) {
    return {tagName:tag,children:[],dataset:{},events:{},textContent:'',hidden:false,disabled:false,
        classList:{toggle(){}},setAttribute(name,value){this[name]=value;},
        addEventListener(name,fn){this.events[name]=fn;},
        appendChild(child){child.parentNode=this;this.children.push(child);return child;},
        replaceWith(next){const siblings=this.parentNode.children;siblings.splice(siblings.indexOf(this),1,next);next.parentNode=this.parentNode;}};
}
const doc = {cookie:'csrf_token=test',hidden:false,readyState:'complete',
    createElement:domNode,
    getElementById:id=>elements.get(id)||null,
    querySelector:()=>null,
    querySelectorAll:selector=>selector.includes('input[name=')?radios:selector==='[data-camera-probe]'?[probe]:[],
    addEventListener(){},removeEventListener(){}};
let status={mode:'disabled',mode_source:'override',camera_count:2,recorder_count:0,
    service_ready:true,grid_max:8,snapshot_interval_sec:5,pinhole_ports:['554']};
let modeSuccess=true;
let configured=true;
let statusGate=null;
const calls=[];
const fetch=async(url,options)=>{
    calls.push({url,options});
    if(url.endsWith('/status') && statusGate) await statusGate;
    let data={success:true};
    if(url.endsWith('/status')) data={...status};
    else if(url.includes('/devices?')) data={success:true,devices:[]};
    else if(url.endsWith('/mode')) {
        if(modeSuccess) status.mode=JSON.parse(options.body).mode;
        data={success:modeSuccess,message:'firewall restore failed'};
    } else if(url.endsWith('/credentials')) {
        if(options.method==='DELETE') configured=false;
        if(options.method==='PUT') configured=true;
        data={success:true,configured,username:configured?'camera-user':''};
    } else if(url.endsWith('/web-panel')) {
        data={success:true,url:'http://192.168.50.21/login',message:'Web interface answered'};
    }
    return {ok:true,json:async()=>data};
};
const win={registerPageBootstrap(){},addEventListener(){},removeEventListener(){}};
let source=fs.readFileSync('router/api/static/js/admin-cameras.js','utf8');
source=source.replace(/\}\)\(\);\s*$/, 'window.testCameras={refreshStatus,setMode,prefillCredentialForm,loadCredentialStatus,deleteCredential,saveCredential,deviceRow,refreshAll,teardown};})();');
vm.runInNewContext(source,{window:win,document:doc,fetch,CSS:{escape:x=>x},DOMException,URL,
    setInterval:()=>1,clearInterval(){},console});
const api=win.testCameras;
let passed=0;
function check(value,message){assert(value,message);passed++;}
(async()=>{
    await api.refreshStatus();
    check(elements.get('cameras-no-recorder').hidden,'Off mode does not claim missing-recorder containment');
    check(elements.get('cameras-discover-btn').disabled,'Discovery is unavailable in Off mode');
    check(probe.disabled,'Probe is unavailable outside preview mode');
    await api.setMode('preview');
    check(!probe.disabled&&!elements.get('cameras-grid-section').hidden,'Verified mode enables preview actions');
    modeSuccess=false;
    await api.setMode('disabled');
    check(elements.get('cameras-error-detail').textContent==='firewall restore failed'
        &&!elements.get('cameras-error').classList.contains('hidden'),'A failed change remains visible after status refresh');
    check(status.mode==='preview','Failed transition retains the server mode');
    status.service_ready=false;
    await api.refreshStatus();
    check(radios.every(r=>r.disabled)&&probe.disabled,'Unavailable service disables mode changes and probes');
    elements.get('cameras-cred-pass').value='old-camera-secret';
    await api.prefillCredentialForm({device_mac:'AA:BB:CC:DD:EE:01'});
    check(elements.get('cameras-cred-pass').value==='','Selecting a camera clears any other camera password');
    check(elements.get('cameras-cred-user').value==='camera-user'&&!elements.get('cameras-cred-delete').disabled,'Saved credential status is loaded without returning the password');
    await api.deleteCredential();
    check(!configured&&elements.get('cameras-cred-delete').disabled,'Credential deletion refreshes the saved state');
    elements.get('cameras-cred-pass').value='new-secret';
    await api.saveCredential({preventDefault(){}});
    check(calls.some(c=>c.options.method==='PUT'&&c.url.endsWith('/aa%3Abb%3Acc%3Add%3Aee%3A01/credentials')),'Hardware address is normalized to the API format');
    check(elements.get('cameras-cred-pass').value===''&&!elements.get('cameras-cred-delete').disabled,'Save clears the password and enables credential removal');
    const row=api.deviceRow({device_mac:'aa:bb:cc:dd:ee:01',device_name:'Camera',current_ip:'192.168.50.21',
        camera_target:true,camera_recorder:false,is_active:true,zone_id:'isolation',detected_type:'unknown'});
    const action=row.children.at(-1);
    const webButton=action.children.find(n=>n.textContent==='Check web panel');
    check(!!webButton,'Web panel check is a separate action from preview credentials');
    check(action.children.some(n=>n.textContent==='Preview credentials'),'Preview credential action states what it edits');
    const recognition=row.children[1].children[0];
    check(recognition.children.some(n=>n.textContent==='Brand unknown')&&recognition.children.some(n=>n.textContent==='Detected type: Unknown'),'Assigned camera role never fabricates brand or detected type');
    await webButton.events.click();
    check(action.children.some(n=>n.tagName==='a'&&n.href==='http://192.168.50.21/login'&&n.target==='_blank'),'A responding device produces a real web-panel link');
    const withoutIp=api.deviceRow({device_mac:'aa:bb:cc:dd:ee:02',camera_target:false,is_active:true});
    check(withoutIp.children.at(-1).children[0].disabled,'Missing current address disables web-panel checks');
    elements.set('cameras-devices-body',domNode('tbody'));
    status.mode='disabled';
    let releaseStatus;
    statusGate=new Promise(resolve=>{releaseStatus=resolve;});
    const before=calls.length;
    const pending=api.refreshAll();
    const duplicate=api.refreshAll();
    check(pending===duplicate,'Overlapping refreshes share the existing cycle');
    check(calls.slice(before).some(c=>c.url.includes('/devices?')),
        'Devices start while status is still pending');
    check(calls.slice(before).filter(c=>c.url.endsWith('/status')).length===1,
        'A pending refresh never starts a second status request');
    releaseStatus();
    await pending;
    statusGate=null;
    await api.refreshAll();
    check(calls.slice(before).filter(c=>c.url.endsWith('/status')).length===2,
        'A completed refresh permits the next cycle');
    console.log(`${passed} passed, 0 failed`);
})().catch(error=>{console.error(error);process.exitCode=1;});
