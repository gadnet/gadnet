'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../../router/api/static/js/users.js'), 'utf8');
const users = { users: [{ username: 'ania', display_name: 'Ania', roles: ['user'] }] };
const flush = () => new Promise(resolve => setImmediate(resolve));

function fixture(requestUsers, issueCode, requestRoles = async () => ({ roles: [] })) {
    let mount;
    let unmount;
    let view;
    let activeElement;
    const focusedHeaders = [];
    const notices = [];
    let browserCodeClick;
    const browserCodeButton = {
        dataset: { action: 'browser-code', username: 'ania' },
        addEventListener(_type, listener) { browserCodeClick = listener; },
        closest() { return { classList: { add() {} } }; },
    };
    const window = {
        location: { search: '' },
        addEventListener() {},
        registerPageBootstrap(_page, init, teardown) {
            mount = init;
            unmount = teardown;
        },
        APIClient: {
            get: async () => ({}),
            request: async (method, endpoint, options) => {
                if (endpoint === '/roles') return requestRoles();
                if (endpoint.endsWith('/browser-code')) return issueCode(method, endpoint, options);
                return requestUsers(options, endpoint);
            },
        },
        Toast: { apiError: error => notices.push(error) },
    };
    class AdminTableManager {
        constructor() {
            this.sortColumn = 'username';
            this.sortDirection = 'asc';
        }
        init() { view['users-content'].tableManager = this; }
        setOnChipRemove() {}
        setOnClearFilters() {}
        updateFilterChips() {}
        clearStaleSelections() {}
        attachSortListeners() {}
        getAriaSort(column) {
            if (column !== this.sortColumn) return 'none';
            return this.sortDirection === 'asc' ? 'ascending' : 'descending';
        }
        getSortIndicator() { return ''; }
        sortData(rows) { return rows; }
        isSelected() { return false; }
    }

    vm.runInNewContext(source, {
        window, console, AbortController, URLSearchParams, AdminTableManager,
        HTMLSecurity: { escapeHtml: String },
        DOMBuilder: { confirm: async () => true },
        document: {
            get activeElement() { return activeElement; },
            getElementById: id => view?.[id] || null,
            addEventListener() {},
            createElement: () => ({}),
        },
        setInterval: () => 1,
        clearInterval() {},
    });

    return {
        async mount() {
            activeElement = null;
            view = Object.fromEntries(['users-content', 'users-cards'].map(id => [
                id, {
                    innerHTML: '',
                    contains: element => element === activeElement,
                    querySelectorAll(selector) {
                        if (selector === '.dropdown-item[data-action]') return [browserCodeButton];
                        if (selector === '.sortable') return [{
                            dataset: { sortColumn: 'display_name' },
                            focus: () => focusedHeaders.push('display_name'),
                        }];
                        return [];
                    },
                    appendChild() {},
                },
            ]));
            mount();
            await flush();
            return view;
        },
        unmount,
        load: window.GadnetUsers.loadUsers,
        sortBy: (column, direction) => {
            activeElement = { dataset: { sortColumn: column } };
            const manager = view['users-content'].tableManager;
            manager.sortColumn = column;
            manager.sortDirection = direction;
            manager.onFilter();
        },
        focusedHeaders,
        requestBrowserCode: () => browserCodeClick({ stopPropagation() {} }),
        notices,
    };
}

test('returning to Users paints unchanged data in both fresh containers', async () => {
    const page = fixture(async () => users);
    const first = await page.mount();
    assert.match(first['users-content'].innerHTML, /data-username="ania"/);
    page.unmount();

    const next = await page.mount();
    assert.notEqual(first['users-content'], next['users-content']);
    assert.match(next['users-content'].innerHTML, /data-username="ania"/);
    assert.match(next['users-cards'].innerHTML, /data-username="ania"/);
});

test('all pages are loaded before rendering or exposing accounts', async () => {
    const endpoints = [];
    const firstPage = Array.from({ length: 100 }, (_, index) => ({ username: `member${index}` }));
    const page = fixture(async (_options, endpoint) => {
        endpoints.push(endpoint);
        if (endpoint === '/users') return { users: firstPage, total: 101, has_more: true };
        assert.equal(endpoint, '/users?offset=100');
        return { users: users.users, total: 101, has_more: false };
    });

    const view = await page.mount();
    assert.deepEqual(endpoints, ['/users', '/users?offset=100']);
    assert.match(view['users-content'].innerHTML, /data-username="member99"/);
    assert.match(view['users-content'].innerHTML, /data-username="ania"/);
});

test('a sort change updates the header when the visible rows are unchanged', async () => {
    const page = fixture(async () => users);
    const view = await page.mount();
    page.sortBy('display_name', 'desc');

    assert.match(view['users-content'].innerHTML, /data-sort-column="username" aria-sort="none"/);
    assert.match(view['users-content'].innerHTML, /data-sort-column="display_name" aria-sort="descending"/);
    assert.deepEqual(page.focusedHeaders, ['display_name']);
});

test('users and roles start together and an empty role registry is cached', async () => {
    let finishRoles;
    let roleCalls = 0;
    let userCalls = 0;
    const page = fixture(async () => {
        userCalls++;
        return users;
    }, undefined, () => {
        roleCalls++;
        return new Promise(resolve => { finishRoles = resolve; });
    });

    const view = await page.mount();
    const userCallsBeforeRoles = userCalls;
    assert.match(view['users-content'].innerHTML, /data-username="ania"/);
    finishRoles({ roles: [] });
    await flush();
    const reload = page.load();
    await flush();
    finishRoles({ roles: [] });
    await reload;

    assert.equal(userCallsBeforeRoles, 1);
    assert.equal(roleCalls, 1);
    assert.equal(userCalls, 2);
});

test('role labels update after an already rendered user list', async () => {
    let finishRoles;
    const page = fixture(async () => ({
        users: [{ ...users.users[0], policy_roles: ['child'] }],
    }), undefined, () => new Promise(resolve => { finishRoles = resolve; }));

    const view = await page.mount();
    assert.match(view['users-content'].innerHTML, /title="child">child</);
    finishRoles({ roles: [{ slug: 'child', name: 'Child account' }] });
    await flush();

    assert.match(view['users-content'].innerHTML, /title="child">Child account</);
    assert.match(view['users-cards'].innerHTML, /title="child">Child account</);
});

test('issuing a pairing code submits an explicit empty JSON object', async () => {
    const requests = [];
    const page = fixture(async () => users, (method, endpoint, options) => {
        requests.push({ method, endpoint, body: JSON.stringify(options.body) });
        return {};
    });
    await page.mount();
    page.requestBrowserCode();
    await flush();

    assert.deepEqual(requests, [{ method: 'POST', endpoint: '/users/ania/browser-code', body: '{}' }]);
});

test('a replacement list request renders even while the cancelled request settles', async () => {
    let pending;
    const page = fixture(({ signal, allowDuplicate }) => {
        if (pending) return allowDuplicate ? Promise.resolve(users) : pending;
        pending = new Promise((_, reject) => {
            signal.addEventListener('abort', () => {
                queueMicrotask(() => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
            }, { once: true });
        });
        return pending;
    });
    const view = await page.mount();
    await page.load();
    await flush();

    assert.match(view['users-content'].innerHTML, /data-username="ania"/);
    assert.deepEqual(page.notices, []);
});

test('a late second page cannot overwrite a replacement refresh', async () => {
    let finishSecondPage;
    let refreshes = 0;
    const page = fixture(async (_options, endpoint) => {
        if (endpoint.startsWith('/users?')) {
            return new Promise(resolve => { finishSecondPage = resolve; });
        }
        if (++refreshes === 1) return { users: [{ username: 'stale' }], has_more: true };
        return users;
    });

    const view = await page.mount();
    assert.doesNotMatch(view['users-content'].innerHTML, /data-username="stale"/);
    await page.load();
    finishSecondPage({ users: [{ username: 'outdated' }], has_more: true });
    await flush();

    assert.match(view['users-content'].innerHTML, /data-username="ania"/);
    assert.doesNotMatch(view['users-content'].innerHTML, /data-username="(?:stale|outdated)"/);
    assert.deepEqual(page.notices, []);
});
