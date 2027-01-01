'use strict';

const path = require('path');

const modulePath = process.argv[2];
if (!modulePath) {
    console.log(JSON.stringify({ loadError: 'no module path given' }));
    process.exit(0);
}

globalThis.window = globalThis;

let CO;
try {
    require(path.resolve(modulePath));
    CO = globalThis.ConfigOptions;
} catch (err) {
    console.log(JSON.stringify({ loadError: String((err && err.message) || err) }));
    process.exit(0);
}

const out = { cases: {} };
const rec = (name, value) => { out.cases[name] = value; };

rec('default_zone', CO.DEFAULT_ZONE);
rec('canonical_isolated', CO.canonicalZone('isolated'));
rec('canonical_quarantine', CO.canonicalZone('quarantine'));
rec('canonical_null', CO.canonicalZone(null));
rec('canonical_mixed_case', CO.canonicalZone(' Trusted '));
rec('is_isolation_isolated', CO.isIsolationZone('isolated'));
rec('is_isolation_isolation', CO.isIsolationZone('isolation'));
rec('is_isolation_guest', CO.isIsolationZone('guest'));
rec('label_uncached_isolation', CO.zoneLabelSync('isolation'));
rec('color_uncached_isolated', CO.zoneColorSync('isolated'));
rec('tone_isolation', CO.zoneBadgeTone('isolation'));
rec('tone_unknown', CO.zoneBadgeTone('dmz'));
rec('css_key_isolation', CO.zoneCssKey('isolation'));
rec('css_key_guest', CO.zoneCssKey('guest'));

CO.options = {
    zones: [
        { value: 'isolation', label: 'Kwarantanna', color: '#abcdef' },
        { value: 'guest', label: 'Goście', color: '#123456' },
    ],
};
CO.loaded = true;
CO.lastLoadTime = Date.now();
rec('label_cached_isolated_alias', CO.zoneLabelSync('isolated'));
rec('color_cached_isolation', CO.zoneColorSync('isolation'));
rec('label_cached_guest', CO.zoneLabelSync('guest'));
rec('zones_sync_count', CO.getZonesSync().length);

console.log(JSON.stringify(out));
