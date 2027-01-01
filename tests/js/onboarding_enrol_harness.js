'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const source = fs.readFileSync(path.join(root, 'router/api', 'static', 'js', 'onboarding.js'), 'utf8');
const BASE = 'https://gadnet.lan:8445/auth/enrol/';
const SIGN_IN = 'https://gadnet.lan:8445/auth/member-login';

function run(hash, base = BASE) {
    const section = { hidden: true, dataset: { enrolBase: base }, scrollIntoView() {} };
    const button = { href: SIGN_IN };
    const heading = { focused: false, focus() { this.focused = true; } };
    const byId = { 'enrol-steps': section, 'enrol-continue': button, 'enrol-title': heading };
    const sandbox = {
        document: { readyState: 'complete', getElementById: (id) => byId[id] || null },
        window: { location: { hash }, addEventListener() {} },
    };
    vm.runInNewContext(source, sandbox);
    return { hidden: section.hidden, href: button.href, focused: heading.focused };
}

const token = 'Ab3_-xYz0123456789Ab3_-xYz0123456789Ab3_-xY';
console.log(JSON.stringify({
    with_token: run('#enrol=' + token),
    no_fragment: run(''),
    injected: run('#enrol=abc"><script>alert(1)</script>'),
    other_fragment: run('#notifications'),
    non_https_base: run('#enrol=' + token, 'http://evil.example/'),
    token: token,
    base: BASE,
    sign_in: SIGN_IN,
}));
