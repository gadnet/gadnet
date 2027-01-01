'use strict';

const path = require('path');

const modulePath = process.argv[2];
if (!modulePath) {
    console.log(JSON.stringify({ loadError: 'no module path given' }));
    process.exit(0);
}

const store = new Map();
globalThis.localStorage = {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
};

let DC;
try {
    require(path.resolve(modulePath));
    DC = globalThis.DashboardConfig;
} catch (err) {
    console.log(JSON.stringify({ loadError: String((err && err.message) || err) }));
    process.exit(0);
}

if (!DC) {
    console.log(JSON.stringify({ loadError: 'DashboardConfig was not exported' }));
    process.exit(0);
}

const card = (over) => Object.assign({ size: '1x1', col: 1, order: 0 }, over || {});
const env = (over) => Object.assign({ schema_version: '1' }, over || {});

const cases = {};
const run = (name, fn) => {
    try {
        cases[name] = fn();
    } catch (err) {
        cases[name] = { threw: String((err && err.message) || err) };
    }
};

run('valid', () => DC.validateImport(env({
    cards: { system: card({ size: '2x1', col: 2, order: 3 }) },
    density: 'dense',
    autoRefreshMs: 30000,
})));

run('cards_only', () => DC.validateImport(env({ cards: { system: card() } })));
run('density_only', () => DC.validateImport(env({ density: 'compact' })));

run('proto_key', () => DC.validateImport(
    JSON.parse('{"schema_version":"1","cards":{"__proto__":{"size":"1x1","col":1,"order":0}}}')
));
run('constructor_key', () => DC.validateImport(
    JSON.parse('{"schema_version":"1","cards":{"constructor":{"size":"1x1","col":1,"order":0}}}')
));
run('proto_not_polluted', () => ({ polluted: {}.size !== undefined }));

run('bad_version', () => DC.validateImport(env({ schema_version: '2', cards: {} })));
run('missing_version', () => DC.validateImport({ cards: { a: card() } }));
run('not_an_object', () => DC.validateImport([1, 2, 3]));
run('null_input', () => DC.validateImport(null));
run('empty_envelope', () => DC.validateImport(env()));

run('col_too_high', () => DC.validateImport(env({ cards: { a: card({ col: 9 }) } })));
run('col_zero', () => DC.validateImport(env({ cards: { a: card({ col: 0 }) } })));
run('col_float', () => DC.validateImport(env({ cards: { a: card({ col: 1.5 }) } })));
run('col_string', () => DC.validateImport(env({ cards: { a: card({ col: '1' }) } })));
run('size_two_rows', () => DC.validateImport(env({ cards: { a: card({ size: '2x2' }) } })));
run('size_junk', () => DC.validateImport(env({ cards: { a: card({ size: '../../x' }) } })));
run('order_negative', () => DC.validateImport(env({ cards: { a: card({ order: -1 }) } })));
run('bad_card_id', () => DC.validateImport(env({ cards: { 'a b/c': card() } })));
run('bad_density', () => DC.validateImport(env({ density: 'huge' })));
run('bad_refresh', () => DC.validateImport(env({ autoRefreshMs: 999999999 })));
run('refresh_zero_ok', () => DC.validateImport(env({ autoRefreshMs: 0 })));

run('too_many_cards', () => {
    const cards = {};
    for (let i = 0; i < 200; i++) cards['c' + i] = card();
    return DC.validateImport(env({ cards }));
});

run('bad_json', () => DC.parseAndValidate('{not json'));
run('too_large', () => DC.parseAndValidate('x'.repeat(DC.MAX_IMPORT_BYTES + 1)));
run('parse_valid', () => DC.parseAndValidate(
    JSON.stringify(env({ cards: { system: card() } }))
));

run('round_trip', () => {
    store.clear();
    store.set('bento-layout', JSON.stringify({ system: card({ col: 3, order: 2 }) }));
    store.set('gadnet-density', 'dense');
    store.set('dashboard_auto_refresh', '60000');

    const exported = DC.collect();
    const reimported = DC.validateImport(JSON.parse(JSON.stringify(exported)));

    store.clear();
    if (reimported.ok) DC.applyConfig(reimported.value);

    return {
        exported,
        reimportOk: reimported.ok,
        error: reimported.error,
        persisted: {
            layout: store.get('bento-layout'),
            density: store.get('gadnet-density'),
            refresh: store.get('dashboard_auto_refresh'),
        },
    };
});

run('extra_fields_dropped', () => DC.validateImport(env({
    cards: { a: Object.assign(card(), { evil: 'x', row: 4 }) },
    somethingElse: { nested: true },
})));

run('export_to_file', () => {
    store.clear();
    store.set('bento-layout', JSON.stringify({ system: card({ col: 2, order: 1 }) }));
    store.set('gadnet-density', 'comfortable');

    const observed = { blobParts: null, blobType: null, clicked: 0, revoked: 0 };
    const anchor = {
        href: '', download: '',
        click() { observed.clicked += 1; },
    };

    globalThis.Blob = function (parts, opts) {
        observed.blobParts = parts;
        observed.blobType = opts && opts.type;
    };
    globalThis.URL = {
        createObjectURL: () => 'blob:stub-url',
        revokeObjectURL: () => { observed.revoked += 1; },
    };
    globalThis.document = {
        createElement: (tag) => (tag === 'a' ? anchor : {}),
        body: { appendChild() {}, removeChild() {} },
    };

    DC.exportToFile();

    return {
        clicked: observed.clicked,
        revoked: observed.revoked,
        blobType: observed.blobType,
        download: anchor.download,
        href: anchor.href,
        body: JSON.parse(observed.blobParts[0]),
    };
});

run('import_from_file', async () => {
    store.clear();

    const payload = JSON.stringify(env({
        cards: { system: card({ col: 3, order: 0 }) },
        density: 'dense',
    }));

    globalThis.FileReader = function () {
        this.readAsText = (file) => {
            this.result = file._text;
            setTimeout(() => this.onload(), 0);
        };
    };

    const ok = await DC.importFromFile({ size: payload.length, _text: payload });
    const persistedAfterOk = store.get('bento-layout');

    store.clear();
    const tooBig = await DC.importFromFile({
        size: DC.MAX_IMPORT_BYTES + 1,
        _text: payload,
    });

    return {
        ok: ok.ok,
        persisted: persistedAfterOk,
        tooBig: tooBig,
        wroteOnRefusal: store.size > 0,
        noFile: await DC.importFromFile(null),
    };
});

(async () => {
    for (const key of Object.keys(cases)) {
        if (cases[key] && typeof cases[key].then === 'function') {
            try {
                cases[key] = await cases[key];
            } catch (err) {
                cases[key] = { threw: String((err && err.message) || err) };
            }
        }
    }
    console.log(JSON.stringify({ cases }));
})();
