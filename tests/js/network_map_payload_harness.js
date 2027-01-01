'use strict';

const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

globalThis.window = globalThis;
globalThis.document = { addEventListener() {}, readyState: 'complete' };
globalThis.HTMLSecurity = { escapeHtml: (s) => String(s) };
globalThis.GadnetAuth = function GadnetAuth() {};
globalThis.GadnetAuth.apiCall = async () => ({});
globalThis.DebugLogger = { log() {}, warn() {}, error() {} };
globalThis.t = (key) => key;

let CONNECTION_RULE_FIELDS;
try {
    const mod = path.resolve(root, 'router/api/static/js/connection-builder.js');
    const fs = require('fs');
    const source = fs.readFileSync(mod, 'utf8');
    // eslint-disable-next-line no-new-func
    CONNECTION_RULE_FIELDS = new Function(
        `${source}\nreturn typeof CONNECTION_RULE_FIELDS !== 'undefined' ? CONNECTION_RULE_FIELDS : null;`
    )();
} catch (err) {
    emit({ loadError: `connection-builder.js: ${(err && err.message) || err}` });
}
if (!Array.isArray(CONNECTION_RULE_FIELDS)) {
    emit({ loadError: 'CONNECTION_RULE_FIELDS is not defined as an array' });
}

let guardDropsUnknownFields = null;
try {
    const fs = require('fs');
    const source = fs.readFileSync(
        path.resolve(root, 'router/api/static/js/connection-builder.js'), 'utf8');
    // eslint-disable-next-line no-new-func
    const pick = new Function(
        `${source}
return ConnectionBuilder.prototype._pickAcceptedFields;`)();
    const out = pick.call({}, {
        from_device: 'aa:bb:cc:11:22:33',
        rule_type: 'block_communication',
        traffic_scope: 'all',
        bandwidth_limit: 10,
    });
    guardDropsUnknownFields = {
        kept: Object.keys(out).sort(),
        droppedTrafficScope: !('traffic_scope' in out),
        droppedTypeSettings: !('bandwidth_limit' in out),
    };
} catch (err) {
    guardDropsUnknownFields = { error: String((err && err.message) || err) };
}

let deviceEditorAlwaysSendsTags = null;
try {
    require(path.resolve(root, 'router/api/static/js/device-editor.js'));
    const DeviceEditor = globalThis.DeviceEditor;
    const inst = Object.create(DeviceEditor.prototype);
    const fresh = inst.getFormTags();
    inst.deviceTags = ['server'];
    const populated = inst.getFormTags();
    deviceEditorAlwaysSendsTags = {
        freshIsArray: Array.isArray(fresh),
        freshLength: fresh.length,
        populated,
        survivesSerialization: 'tags' in JSON.parse(JSON.stringify({ tags: fresh })),
    };
} catch (err) {
    deviceEditorAlwaysSendsTags = { error: String((err && err.message) || err) };
}

void (async () => {
let zoneGoesThroughAssignZone = null;
try {
    const DeviceEditor = globalThis.DeviceEditor;
    const calls = [];
    globalThis.GadnetAuth.apiCall = async (url, opts) => {
        calls.push({ url, method: opts && opts.method, body: opts && opts.body });
        return {};
    };
    const inst = Object.create(DeviceEditor.prototype);
    inst.currentDevice = {
        mac_address: 'aa:bb:cc:11:22:33',
        device_uuid: 'uuid-1234',
        name: 'Printer',
        zone: 'trusted',
    };
    await inst.assignZone('guest');
    zoneGoesThroughAssignZone = {
        calls,
        zoneOnDevice: inst.currentDevice.zone,
    };
} catch (err) {
    zoneGoesThroughAssignZone = { error: String((err && err.message) || err) };
}

console.log(JSON.stringify({
    connectionRuleFields: CONNECTION_RULE_FIELDS,
    guardDropsUnknownFields,
    deviceEditorAlwaysSendsTags,
    zoneGoesThroughAssignZone,
}));
})();
