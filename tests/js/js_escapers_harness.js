'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const JS = path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js');
let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}

const ctx = { window: {}, console: console };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(JS, 'security-utils.js'), 'utf8'), ctx);
const esc = ctx.window.HTMLSecurity.escapeHtml;
const hostile = { toString() { return '<img src=x onerror=alert(1)>'; } };
ok(esc(hostile).indexOf('<') === -1, 'object with hostile toString is escaped');
ok(esc(0) === '0', '0 keeps its text');
ok(esc(false) === 'false', 'false keeps its text');
ok(esc(null) === '' && esc(undefined) === '', 'null/undefined become empty');
ok(!/["'<>]/.test(esc('"\'<>&')), 'string quotes and brackets are escaped');

function extract(file, re) {
    const src = fs.readFileSync(path.join(JS, file), 'utf8');
    const m = re.exec(src);
    if (!m) { throw new Error('escaper not found in ' + file); }
    return m[0];
}
for (const file of ['install-ca.js', 'mobile-certificate.js']) {
    const fnSrc = extract(file, /function escapeText\(value\) \{[\s\S]*?\n    \}/);
    const fn = vm.runInNewContext('(' + fnSrc + ')');
    const out = fn('<a href="x" title=\'y\'>&</a>');
    ok(!/[<>"']/.test(out), file + ' escapes < > " \'');
    ok(out.indexOf('&amp;') !== -1, file + ' escapes &');
    ok(fn(undefined) === '', file + ' maps undefined to empty');
}
{
    const mapSrc = extract('printing.js', /const ESC_MAP = \{[^\n]*\};/);
    const escSrc = extract('printing.js', /const esc = \(v\) =>[\s\S]*?;\n/);
    const sandbox = { window: {} };
    vm.createContext(sandbox);
    vm.runInContext(mapSrc + '\n' + escSrc + '\nthis.esc = esc;', sandbox);
    const out = sandbox.esc('<b title="a" data-x=\'b\'>&</b>');
    ok(!/[<>"']/.test(out), 'printing.js fallback escapes < > " \'');
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
