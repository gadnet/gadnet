'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

function fixture() {
    const source = fs.readFileSync(path.join(__dirname, '../../router/api/static/js/users.js'), 'utf8');
    const start = source.indexOf('    async function editUser(username) {');
    const end = source.indexOf('    async function disableUser(username) {', start);
    const requests = [];
    let currentForm;
    class Form {
        constructor(name = '') {
            this.fields = {
                '#edit-display-name': { value: name },
                '#edit-policy-roles': { selectedOptions: [] }
            };
            this.listeners = {};
        }
        cloneNode() { return new Form(this.fields['#edit-display-name'].value); }
        replaceWith(next) { currentForm = next; }
        querySelector(selector) { return this.fields[selector] || null; }
        addEventListener(type, handler) { this.listeners[type] = handler; }
    }
    currentForm = new Form();
    const modal = { close() {} };
    const users = [
        { username: 'ania', display_name: 'Ania', policy_roles: ['child', 'custom-role'] },
        { username: 'kuba', display_name: 'Kuba', policy_roles: ['teen'] }
    ];
    const context = {
        allUsers: users,
        document: { getElementById(id) {
            if (id === 'edit-user-form') return currentForm;
            if (id === 'edit-user-modal') return modal;
            return currentForm.querySelector('#' + id);
        } },
        loadPolicyRoles: async () => {},
        fillPolicyRoleSelect(select, roles) {
            select.selectedOptions = roles.map(value => ({ value }));
        },
        selectedValues: select => select.selectedOptions.map(option => option.value),
        apiCall: async (url, options) => {
            const payload = JSON.parse(options.body);
            requests.push({ url, payload });
            return { ok: true };
        },
        API_BASE: '/admin/api',
        showToast() {}, invalidateUserCaches() {}, loadUsers() {},
        bindCloseButtons() {}, openDialog() {}, loadUserBrowsers() {},
        _: (key, fallback) => fallback,
        console
    };
    vm.createContext(context);
    vm.runInContext(source.slice(start, end), context);
    return {
        open: username => context.editUser(username),
        form: () => currentForm,
        submit: () => currentForm.listeners.submit({ preventDefault() {} }),
        requests
    };
}

test('submits the visible edited name and preserves unchanged role selections', async () => {
    const page = fixture();
    await page.open('ania');
    page.form().querySelector('#edit-display-name').value = 'Ania Nowa';
    await page.submit();
    assert.deepEqual(page.requests, [{
        url: '/admin/api/users/ania',
        payload: { display_name: 'Ania Nowa', policy_roles: ['child', 'custom-role'] }
    }]);
});

test('reopening for another person submits only their current fields', async () => {
    const page = fixture();
    await page.open('ania');
    await page.open('kuba');
    page.form().querySelector('#edit-display-name').value = 'Kuba Nowy';
    page.form().querySelector('#edit-policy-roles').selectedOptions = [{ value: 'adult' }];
    await page.submit();
    assert.deepEqual(page.requests, [{
        url: '/admin/api/users/kuba',
        payload: { display_name: 'Kuba Nowy', policy_roles: ['adult'] }
    }]);
});
