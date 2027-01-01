'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'router/api/static/js/wp-agent-alerts.js'), 'utf8');
const window = {};
vm.runInNewContext(source, { window });
const alerts = JSON.parse(fs.readFileSync(0, 'utf8'));
console.log(JSON.stringify(window.GadnetWpAgentAlerts.group(alerts).map((g) => ({
    ...g, alerts: g.alerts.length, facts: window.GadnetWpAgentAlerts.changeFacts(g.alerts[0]) }))));
