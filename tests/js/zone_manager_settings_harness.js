'use strict';
const fs = require('fs');
const vm = require('vm');
const assert = require('assert/strict');
class Element {
    constructor(tag='div') { this.tagName=tag; this.children=[]; this.value=''; this.checked=false; this.disabled=false; this.readOnly=false; this.required=false; this._text=''; this.dataset={}; const names=new Set(); this.classList={add:n=>names.add(n),remove:n=>names.delete(n),contains:n=>names.has(n),toggle:(n,on)=>{if(on===undefined) on=!names.has(n);on?names.add(n):names.delete(n);}}; }
    set textContent(s){this._text=String(s);this.children=[];}
    get textContent(){return this._text+this.children.map(c=>c.textContent||'').join(' ');}
    get firstChild(){return this.children[0]||null;}
    appendChild(c){this.children.push(c);return c;}
    append(...cs){cs.forEach(c=>this.appendChild(c));}
    removeChild(c){this.children.splice(this.children.indexOf(c),1);}
    replaceChildren(...cs){this.children=cs;}
    setAttribute(k,v){this[k]=v;}
    addEventListener(){}
    closest(){return this.group||(this.group=new Element());}
    querySelector(){return new Element();}
}
const els={}; const get=id=>els[id]||(els[id]=new Element());
let checkboxes=[];
const doc={readyState:'loading', getElementById:get,createElement:tag=>new Element(tag),createTextNode:s=>({textContent:s}),createDocumentFragment:()=>new Element(),addEventListener(){},querySelectorAll:()=>checkboxes};
const context={document:doc,window:{extractError:e=>({message:e.message}),GadnetLogger:{warn(){},error(){},log(){}}},GadnetLogger:{warn(){},error(){},log(){}},console,setTimeout,clearTimeout};
vm.createContext(context);
vm.runInContext(fs.readFileSync('router/api/static/js/zone-qos-assistant.js','utf8'),context);
vm.runInContext(fs.readFileSync('router/api/static/js/zone-manager.js','utf8')+'\nglobalThis.TestZoneManager=ZoneManager;',context);
const manager=Object.create(context.TestZoneManager.prototype);
manager.zones=[{zone_id:'guest',zone_name:'Guest',subnet:'192.168.1.0/24'},{zone_id:'iot',zone_name:'IoT'}];
manager.networkMode='flat'; manager.editingZoneId=null;
for(const [id,value] of Object.entries({'zone-id':'lab','zone-name':'Lab','zone-type':'custom','subnet':'192.168.1.0/24','flat-range-start':'192.168.1.160','flat-range-end':'192.168.1.170','dhcp-range-start':'10.0.0.20','dhcp-range-end':'10.0.0.40','dns-servers':'10.0.0.53, 10.0.0.54','dhcp-lease-time':'30m','dhcp-domain':'devices.lan','subnet-v6':'fd00:1::/64','gateway-v6':'fd00:1::1','qos-priority':'3','bandwidth-limit':'','vlan-id':'42','dhcp-max-leases':'25'}))get(id).value=value;
get('ipv6-enabled').checked=true;get('dhcp-enabled').checked=true;
checkboxes=[{value:'guest',checked:true},{value:'iot',checked:false}];
let passed=0; const check=(cond,msg)=>{assert(cond,msg);passed++;};
manager.editingZoneId = 'guest';
manager._updateInterZoneCheckboxes({guest: false, iot: true});
const accessGroup = get('inter-zone-access');
const [accessOption] = accessGroup.children;
check(accessGroup.children.length === 1 && accessOption.className === 'zone-access-option',
    'edit renders one styled checkbox label per other zone');
const [accessCheckbox, accessLabel] = accessOption.children;
check(accessCheckbox.type === 'checkbox' && accessCheckbox.value === 'iot' && accessCheckbox.checked,
    'the checkbox retains its target and saved state');
check(accessLabel.tagName === 'span' && accessLabel.textContent === 'IoT',
    'the checkbox and wrappable label stay in the same click target');
manager.editingZoneId = null;
const payload=manager._getFormData();
check(payload.inter_zone_access.guest===true&&payload.inter_zone_access.iot===false,'all targets, including denies, reach the API');
check(payload.flat_mode_ip_start==='192.168.1.160'&&!('dhcp_range_start' in payload),'flat zone identity is separate from DHCP ranges');
check(!('vlan_id' in payload)&&!('dhcp_max_leases' in payload),'flat requests omit VLAN-only options');
check(payload.ipv6_enabled&&payload.subnet_v6==='fd00:1::/64'&&payload.gateway_v6==='fd00:1::1','IPv6 fields survive serialization');
check(payload.dns_servers.length===2&&payload.dhcp_lease_time==='30m','DNS and custom lease time survive serialization');
manager._configureFormMode();
check(get('vlan-id').disabled&&!get('vlan-id').required,'flat creation never demands a VLAN');
check(get('flat-range-start').required&&get('subnet-v6').required,'flat creation requires its address range and IPv6 subnet');
manager.editingZoneId='isolation';manager._configureFormMode();
check(get('dhcp-enabled').disabled,'onboarding DHCP is read-only in the flat isolation zone');
check(!get('subnet-v6').required&&get('subnet').readOnly,'editing preserves legacy empty IPv6 fields and locks shared subnet');
manager.networkMode='vlan';manager.editingZoneId='guest';manager._configureFormMode();
const vlan=manager._getFormData();
check(vlan.vlan_id===42&&vlan.dhcp_max_leases===25&&vlan.dhcp_range_start==='10.0.0.20','VLAN controls remain available');
check(!get('dhcp-enabled').disabled,'DHCP can be edited outside shared onboarding');
manager.networkMode='vlan';
const card=manager._createZoneCard({zone_id:'lab',zone_name:'Lab',zone_type:'custom',status:'active',subnet:'10.0.0.0/16',dhcp_range_start:'10.0.1.10',dhcp_range_end:'10.0.2.20',inter_zone_access:{guest:true,iot:false},is_default:true,dns_servers:[],qos_priority:0});
check(card.textContent.includes('Guest')&&!card.textContent.includes('IoT'),'object-shaped access renders allowed targets only');
check(card.textContent.includes('10.0.1.10 - 10.0.2.20'),'DHCP ranges retain both full IPv4 endpoints across /24 boundaries');
check(card.textContent.includes('Full configuration')&&card.textContent.includes('IPv6 subnet'),'full configuration is inspectable');
check(card.children.at(-1).children.at(-1).disabled,'system zone deletion is disabled');
check(manager._slugify('Guest Network With Long Name').length<=10,'generated IDs fit the server and kernel limit');
(async()=>{
    get('qos-measured-download').value='100';get('qos-measured-upload').value='20';get('qos-headroom').value='10';
    manager._suggestQosLimits();
    check(get('bandwidth-limit').value==='90'&&get('upload-bandwidth-limit').value==='18','assistant preserves asymmetric directions');
    check(!get('upload-bandwidth-limit').disabled,'assistant enables the upload override after setting download');
    check(manager._getFormData().upload_bandwidth_limit_mbps===18,'upload limit survives serialization');
    get('qos-measured-upload').value='0';manager._suggestQosLimits();
    check(get('upload-bandwidth-limit').value==='18'&&get('qos-suggestion').textContent.includes('Enter download'),'invalid measurements do not overwrite limits');
    get('bandwidth-limit').value='';
    check(manager._getFormData().upload_bandwidth_limit_mbps===null,'removing download removes upload override');
    for(const values of [[NaN,20,10],[100,Infinity,10],[1,20,10],[100,20,40],['',20,10]]){
        assert.throws(()=>context.window.ZoneQoSAssistant.recommend(...values));
    }
    check(context.window.ZoneQoSAssistant.recommend(50.5,10.5,20).upload===8,'fractional measurements are rounded down');
    manager.editingZoneId='guest';manager.networkMode='flat';
    get('zone-id').value='guest';
    const current=manager._getFormData();manager.zones=[current,{zone_id:'iot',zone_name:'IoT'}];
    let saved=null,closed=false;
    manager.updateZone=async(id,changes)=>{saved=changes;}; manager._closeModal=()=>{closed=true;};manager.elements={zoneModal:new Element()};
    get('zone-name').value='Visitors';
    await manager._handleSubmit({preventDefault(){},target:{checkValidity:()=>true}});
    check(saved&&Object.keys(saved).join(',')==='zone_name','edit sends only changed fields; legacy empty IPv6 is not cleared');
    check(closed,'successful edit closes the dialog');
    console.log(`${passed} passed, 0 failed`);
})().catch(e=>{console.error(e);process.exitCode=1;});
