'use strict';
const assert = require('node:assert/strict');
function node(tag) {
    return {
        tagName: tag, children: [], own: '', classList: { add() {} },
        appendChild(child) { this.children.push(child); return child; },
        replaceChildren(...children) { this.children = children; this.own = ''; },
        get textContent() { return this.own + this.children.map(c => c.textContent).join(' '); },
        set textContent(value) { this.own = String(value); this.children = []; }
    };
}
global.window = global;
global.document = { createElement: node };
require('../../router/api/static/js/shared/device-label.js');
require('../../router/api/static/js/devices-actions.js');
const actions = new DevicesActions({});
const device = { hostname: 'workstation', os: 'Windows 11', device_type: 'laptop', vendor: 'Lenovo', nic_vendor: 'Intel' };
const fingerprint = { dhcp_vendor_class: 'MSFT 5.0', dhcp_param_list: '1,3,6,15', dhcp_fp: 'stable-dhcp-hash' };
let text = actions._buildKnownIdentity({ ...device, fingerprint }, device).textContent;
assert.ok(text.includes('stable-dhcp-hash'), 'the API fingerprint hash must be visible');
assert.ok(text.includes('MSFT 5.0') && text.includes('1,3,6,15'), 'DHCP evidence remains visible');
text = actions._buildKnownIdentity(device, { ...device, fingerprint }).textContent;
assert.ok(text.includes('stable-dhcp-hash'), 'device-record evidence survives an identity response without fingerprint fields');
text = actions._buildKnownIdentity(device, device).textContent;
assert.ok(text.includes('No DHCP fingerprint reported'), 'missing evidence is explained even when all identity facts match');
assert.ok(text.includes('not the device brand'), 'NIC vendor must not be presented as device manufacturer');
text = actions._buildKnownIdentity(null, { hostname: 'unknown', device_type: 'unknown' }).textContent;
assert.ok(text.includes('Nothing identified'), 'unknown devices must not acquire invented identity');
const refreshed = actions._mergeDeviceIdentity({ ...device, identity_source: 'user_agent', identity_confidence: 0.95 }, {
    identity: { os: 'Windows 11 24H2', identity_source: 'nmap', confidence: 0.97 }
});
assert.equal(refreshed.os, 'Windows 11 24H2', 'fresh scan identity replaces the old overview OS');
assert.equal(refreshed.identity_confidence, 0.97, 'fresh confidence accompanies the scan identity');
assert.equal(refreshed.vendor, 'Lenovo', 'partial scan identity preserves device manufacturer');
assert.equal(device.os, 'Windows 11', 'rendering does not mutate the cached device record');
const partial = actions._mergeDeviceIdentity({ ...device, identity_source: 'user_agent', identity_confidence: 0.95 }, {
    identity: { os: 'Windows 11 24H2', identity_source: 'nmap' }
});
assert.equal(partial.identity_confidence, undefined, 'a new OS must not inherit old browser confidence');
const scanSummary = actions._buildKnownIdentity({ ...device, fingerprint }, device, {
    alwaysOs: true, fingerprints: false
}).textContent;
assert.ok(scanSummary.includes('Windows 11'), 'scan summary keeps the identified OS visible as in the reference');
assert.ok(!scanSummary.includes('stable-dhcp-hash'), 'raw fingerprints stay separate from the scan summary');
actions._getStatusLabel = status => status;
const details = actions._buildDeviceInfoSection({
    ...device, mac_address: 'aa:bb:cc:dd:ee:01',
    zone_application: {
        state: 'failed', desired_zone: 'iot', configured_zone: 'trusted',
        attempts: 5, retry_limit: 5, retry_exhausted: true,
        error: '<img src=x onerror=alert(1)>'
    }
});
assert.ok(details.textContent.includes('Configuration failed'), 'failed application stays visible');
assert.ok(details.textContent.includes('iot') && details.textContent.includes('trusted'), 'requested and last applied zone are distinct');
assert.ok(details.textContent.includes('<img src=x'), 'error is rendered as text');
assert.ok(details.textContent.includes('5/5'), 'retry attempts are visible');
assert.ok(details.textContent.includes('Retry limit reached'), 'operator sees when automatic recovery stopped');
console.log('18 passed, 0 failed');
