'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const window = {};
for (const name of ['wp-agent-alerts.js', 'wp-agent-owasp.js']) {
    vm.runInNewContext(fs.readFileSync(
        path.resolve(__dirname, '..', '..', 'router/api/static/js', name), 'utf8'), { window });
}
const report = JSON.parse(fs.readFileSync(0, 'utf8'));
const owasp = window.GadnetWpAgentOwasp;
console.log(JSON.stringify({
    codes: owasp.CODES, categories: owasp.build(report),
    summary: owasp.summary(report, '0.4.0'), limits: owasp.limitsText(), attempts: owasp.attemptsText(report) }));
