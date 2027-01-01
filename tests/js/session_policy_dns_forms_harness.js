'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = process.argv[2];
const elements = new Map();
function element(tag) {
    return {
        tag, children: [], value: '', checked: false,
        get firstChild() { return this.children[0]; },
        appendChild(child) { this.children.push(child); return child; },
        removeChild(child) { this.children.splice(this.children.indexOf(child), 1); },
        replaceChildren(fragment) { this.children = fragment.children; },
    };
}
globalThis.window = globalThis;
globalThis.document = {
    readyState: 'loading', addEventListener() {},
    createElement: element,
    createTextNode: text => ({ textContent: text }),
    createDocumentFragment: () => element('fragment'),
    getElementById(id) {
        if (!elements.has(id)) elements.set(id, element('div'));
        return elements.get(id);
    },
    querySelectorAll: () => [],
};
globalThis.registerPageBootstrap = () => {};
globalThis.HTMLSecurity = { escapeHtml: value => String(value) };
function load(file, transform = source => source) {
    vm.runInThisContext(transform(fs.readFileSync(path.join(root, file), 'utf8')), { filename: file });
}
async function main() {
    load('router/api/static/js/config-options.js');
    const loader = new ConfigOptionsLoader();
    loader.load = async () => ({ zones: [{ value: 'admin', label: 'Admin' }, { value: 'trusted', label: 'Trusted' }] });
    await loader.populateCheckboxGroup('session-zones', 'zones', { name: 'zones', excludeValues: ['admin'] });
    const policyZones = document.getElementById('session-zones').children.map(label => label.children[0].value);
    await loader.populateCheckboxGroup('other-zones', 'zones', { name: 'zones' });
    const otherZones = document.getElementById('other-zones').children.map(label => label.children[0].value);
    load('router/api/static/js/dns-filter.js', source => source + '\nglobalThis.TestDNSFilterManager = DNSFilterManager;');
    const manager = Object.create(TestDNSFilterManager.prototype);
    const select = element('select');
    manager._fillSafeSearchSelect(select, [], []);
    const empty = { text: select.children[0].textContent, disabled: select.children[0].disabled, value: select.children[0].value };
    manager._fillSafeSearchSelect(select, [{ value: 'member', text: 'Member' }], ['member']);
    const chosen = { count: select.children.length, selected: select.children[0].selected };
    load('router/api/static/js/roles.js', source => {
        const target = 'window.GadnetRolesPage = {';
        if (!source.includes(target)) throw new Error('Role editor test export missing');
        return source.replace(target, target + 'readDefaultsForm, fillDefaultsForm,');
    });
    const session = {
        session_mode: 'per_user_with_schedule', timeout_minutes: 120,
        allowed_zones: ['guest'], require_reauthentication: false,
        schedule: { timezone: 'Europe/Warsaw', monday: [{ start: '08:00', end: '16:00' }] },
        calendar_restrictions: { respect_holidays: true, holiday_calendar: 'PL' },
    };
    GadnetRolesPage.fillDefaultsForm({ session_policy: session });
    document.getElementById('role-session-timeout').value = '30';
    const edited = GadnetRolesPage.readDefaultsForm().session_policy;
    GadnetRolesPage.fillDefaultsForm(null);
    document.getElementById('role-session-enabled').checked = true;
    const fresh = GadnetRolesPage.readDefaultsForm().session_policy;
    console.log(JSON.stringify({ policyZones, otherZones, empty, chosen, edited, fresh }));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
