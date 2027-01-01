'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

class Element {
    constructor() {
        this.children = []; this.events = {}; this.value = ''; this.textContent = '';
        this.checked = false; this.disabled = false; this.attrs = {};
        this.classList = { add() {}, toggle() {} };
    }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute(key, value) { this.attrs[key] = value; }
    addEventListener(name, fn) { this.events[name] = fn; }
    querySelectorAll(selector) {
        const result = [];
        for (const child of this.children) {
            if (selector === '.geoblock-flow' && String(child.className || '').startsWith('geoblock-flow ')) result.push(child);
            if (child.querySelectorAll) result.push(...child.querySelectorAll(selector));
        }
        return result;
    }
    focus() {}
}

async function main() {
    const ids = ['settings-geoblock', 'geoblock-enabled-toggle', 'geoblock-countries',
        'geoblock-direction', 'geoblock-csv-status', 'geoblock-feedback', 'geoblock-country-list',
        'geoblock-country-count', 'geoblock-country-empty', 'geoblock-country-dirty',
        'geoblock-country-savebar', 'geoblock-all-directions', 'geoblock-apply',
        'geoblock-firewall-status', 'geoblock-firewall-rules', 'geoblock-firewall-refresh', 'geoblock-csv-badge',
        'geoip-account-id', 'geoip-license-key', 'geoip-update-interval', 'geoip-mmdb-status', 'geoblock-mmdb-badge',
        'geoip-update-save', 'geoip-update-forget', 'geoip-update-status', 'geoip-saved-credentials', 'geoip-saved-account'];
    const nodes = Object.fromEntries(ids.map(id => [id, new Element()]));
    let bootstrap, resolveSave, rejectSave, payload, sent = 0, getFailure = false;
    let auto = {enabled: false, interval_hours: 12};
    let confirmForget = true;
    const autoRequests = [];
    let saved = { enabled: true, countries: ['RU'], direction: 'both', country_directions: { RU: 'both' },
        csv_available: true, csv_modified_at: 1760000000, firewall: { available: true, active: true, matches_config: true,
            packets: 8, bytes: 512, rules: [{ country: 'RU', family: 'ipv4', direction: 'dst', prefixes: 2, packets: 8 }] } };
    const window = {
        registerPageBootstrap(name, fn) { bootstrap = fn; },
        confirm() { return confirmForget; },
        APIClient: {
            async get(url) {
                if (url === '/admin/api/geoip/updates') return {data: auto};
                if (url === '/admin/api/geoip/status') {
                    return {data: {available: true, db_exists: true, db_modified_at: 1760000000}};
                }
                if (getFailure) throw new Error('read unavailable');
                return {data: saved};
            },
            put(url, body, options) {
                if (url === '/admin/api/geoip/updates') {
                    autoRequests.push({...body});
                    auto = {enabled: true, interval_hours: body.interval_hours, account_id: body.account_id ?? auto.account_id};
                    return Promise.resolve({data: auto});
                }
                assert.equal(url, '/admin/api/geoblock/config');
                assert.equal(options.timeout, 180000);
                payload = body; sent++;
                return new Promise((yes, no) => { resolveSave = yes; rejectSave = no; });
            },
            async delete(url) {
                assert.equal(url, '/admin/api/geoip/updates');
                auto = {enabled: false, interval_hours: 12};
                return {data: auto};
            },
        },
    };
    const context = { window, Intl, document: {
        documentElement: { lang: 'en' }, getElementById: id => nodes[id] || null,
        createElement: () => new Element(), createTextNode: text => ({ textContent: text }),
    } };
    vm.runInNewContext(fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/admin-geoblock.js'), 'utf8'), context);
    bootstrap({ signal: new AbortController().signal });
    await new Promise(resolve => setImmediate(resolve));
    assert.match(nodes['geoblock-firewall-status'].textContent, /blocking is active/);
    assert.equal(nodes['geoblock-csv-badge'].attrs['data-state'], 'ready');
    assert.match(nodes['geoblock-csv-badge'].textContent, /CSV loaded · updated/);
    assert.equal(nodes['geoblock-mmdb-badge'].attrs['data-state'], 'ready');
    assert.match(nodes['geoblock-mmdb-badge'].textContent, /MMDB active · updated/);
    assert.match(nodes['geoblock-firewall-status'].textContent, /Dropped packets: 8/);
    assert.equal(nodes['geoblock-firewall-rules'].children.length, 1);
    assert.equal(nodes['geoblock-country-list'].querySelectorAll('.geoblock-flow').length, 2);

    nodes['geoblock-country-list'].querySelectorAll('.geoblock-flow')[0].events.click();
    nodes['geoblock-enabled-toggle'].checked = false;
    await nodes['geoblock-firewall-refresh'].events.click();
    assert.equal(nodes['geoblock-enabled-toggle'].checked, false, 'refresh must preserve unsaved edits');
    const save = nodes['geoblock-apply'].events.click();
    assert.equal(payload.country_directions.RU, 'src');
    assert.equal(payload.enabled, false);
    await nodes['geoblock-apply'].events.click();
    assert.equal(sent, 1, 'pending save must not be sent twice');
    saved = { ...saved, enabled: false, country_directions: { RU: 'src' },
        last_apply: { applied: false },
        firewall: { available: true, active: false, matches_config: true, packets: 0, bytes: 0, rules: [] } };
    resolveSave({ data: saved });
    await save;
    assert.match(nodes['geoblock-feedback'].textContent, /blocks removed from the firewall/);
    assert.match(nodes['geoblock-firewall-status'].textContent, /No active country blocks/);
    assert.equal(nodes['geoblock-firewall-rules'].children.length, 0);

    const failed = nodes['geoblock-apply'].events.click();
    saved = { ...saved, firewall: { available: true, active: true, matches_config: false,
        packets: 10, bytes: 640, rules: [] } };
    rejectSave(new Error('firewall update failed'));
    await failed;
    assert.match(nodes['geoblock-feedback'].textContent, /firewall update failed/);
    assert.match(nodes['geoblock-firewall-status'].textContent, /blocking is active/);
    assert.match(nodes['geoblock-firewall-status'].textContent, /not been fully applied/);
    assert.equal(nodes['geoblock-apply'].disabled, false);

    getFailure = true;
    await nodes['geoblock-firewall-refresh'].events.click();
    assert.match(nodes['geoblock-firewall-status'].textContent, /status is unknown/);
    assert.equal(nodes['geoblock-csv-badge'].attrs['data-state'], 'unknown');
    console.log('GeoLite2 state: direction payloads, confirmed unblock, failed disable, unknown status, refresh and duplicate save pass');

    assert.equal(nodes['geoip-update-forget'].hidden, true);
    assert.equal(nodes['geoip-saved-credentials'].hidden, true);
    assert.equal(nodes['geoip-update-interval'].value, '12');
    nodes['geoip-account-id'].value = '12345';
    nodes['geoip-license-key'].value = 'example-key';
    nodes['geoip-update-interval'].value = '6';
    await nodes['geoip-update-save'].events.click();
    assert.deepEqual(autoRequests[0], {interval_hours: 6, account_id: '12345', license_key: 'example-key'});
    assert.equal(nodes['geoip-license-key'].value, '');
    assert.equal(nodes['geoip-saved-credentials'].hidden, false);
    assert.equal(nodes['geoip-saved-account'].textContent, '12345');
    nodes['geoip-update-interval'].value = '24';
    await nodes['geoip-update-save'].events.click();
    assert.deepEqual(autoRequests[1], {interval_hours: 24});
    assert.equal(nodes['geoip-saved-account'].textContent, '12345');
    confirmForget = false;
    await nodes['geoip-update-forget'].events.click();
    assert.equal(auto.enabled, true);
    confirmForget = true;
    await nodes['geoip-update-forget'].events.click();
    assert.equal(nodes['geoip-update-forget'].hidden, true);
    assert.equal(nodes['geoip-saved-credentials'].hidden, true);
    assert.equal(nodes['geoip-saved-account'].textContent, '');
    assert.match(nodes['geoip-update-status'].textContent, /Automatic updates off/);
    console.log('GeoIP updates: explicit opt-in, changing the interval and forgetting the key pass');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
