'use strict';

(function (global) {
    const t = (key, fallback, params) => {
        if (global.i18n && typeof global.i18n.t === 'function') return global.i18n.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    };

    const AUTHOR_TYPES = ['youtube_channel', 'youtube_video', 'social_handle'];
    const MODES = ['block', 'allow'];
    const CHANNEL_ID = /(^|\|)UC[\w-]{22}(\||$)/;
    const RESOLVE_MAX = 25;

    function api() {
        return global.APIClient;
    }

    function el(tag, attrs = {}, text) {
        const node = document.createElement(tag);
        Object.entries(attrs).forEach(([k, v]) => {
            if (k === 'className') node.className = v;
            else node.setAttribute(k, v);
        });
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function entryLabel(entry) {
        if (entry.entry_type === 'youtube_channel') {
            return `${t('creatorLists.kind.channel', 'Channel')}: ${entry.value.split('|').join(' · ')}`;
        }
        if (entry.entry_type === 'youtube_video') {
            return `${t('creatorLists.kind.video', 'Video')}: ${entry.value}`;
        }
        const [platform, ...rest] = entry.value.split(':');
        const name = rest.join(':');
        const platforms = {
            instagram: 'Instagram', tiktok: 'TikTok', x: 'X', facebook: 'Facebook',
            snapchat: 'Snapchat', reddit: 'Reddit', threads: 'Threads', twitch: 'Twitch'
        };
        return `${platforms[platform] || platform}: ${name.startsWith('@') ? name : '@' + name}`;
    }

    const base = (ctx) => `/dns-filter/creators/${encodeURIComponent(ctx.scope)}/${encodeURIComponent(ctx.target)}`;

    async function load(ctx) {
        return api().get(base(ctx), { silentError: true });
    }

    async function classify(text) {
        const lines = String(text || '').split(/\s+/).map((l) => l.trim()).filter(Boolean).slice(0, 500);
        if (!lines.length) return { accepted: [], refused: [] };
        const data = await api().post('/dns-filter/entries/parse', { lines }, { silentError: true });
        const accepted = [];
        const refused = [];
        ((data && data.entries) || []).forEach((e) => {
            if (e.value && AUTHOR_TYPES.includes(e.entry_type)) accepted.push({ entry_type: e.entry_type, value: e.value });
            else refused.push(e.input);
        });
        return { accepted, refused };
    }

    function sameEntry(a, b) {
        if (a.entry_type !== b.entry_type) return false;
        if (a.entry_type === 'youtube_video') return a.value === b.value;
        return a.value.toLowerCase() === b.value.toLowerCase();
    }

    function sayIn(host, text) {
        const shown = host.querySelector('[role="status"]');
        if (shown) shown.textContent = text || '';
    }

    function refocus(host, selector) {
        const target = host.querySelector(selector);
        if (target) target.focus();
    }

    function renderMode(host, state, mode) {
        const box = el('div', { className: 'creator-lists__mode' });
        box.appendChild(el('h4', { className: 'creator-lists__title' }, mode === 'block'
            ? t('creatorLists.blocked.title', 'Blocked')
            : t('creatorLists.only.title', 'Only these')));
        box.appendChild(el('p', { className: 'form-hint' }, mode === 'block'
            ? t('creatorLists.blocked.hint', 'Never opened. Their videos and posts are blocked, their cards and comments are hidden everywhere on the site.')
            : t('creatorLists.only.hint', 'On each site named here, the GADNET Browser opens only these channels and profiles - everything else on that site is blocked or hidden. Other sites are not affected.')));

        const chips = el('ul', { className: 'blocked-words__terms' });
        const entries = state[mode];
        if (!entries.length) {
            chips.appendChild(el('li', { className: 'text-muted' }, mode === 'block'
                ? t('creatorLists.blocked.empty', 'Nothing blocked yet.')
                : t('creatorLists.only.empty', 'Not used: every channel and profile is open unless blocked.')));
        }
        entries.forEach((entry, i) => {
            const label = entryLabel(entry);
            const li = el('li', { className: 'blocked-words__term' });
            li.appendChild(el('span', {}, label));
            const rm = el('button', {
                type: 'button',
                className: 'btn btn-icon btn-sm',
                'data-mode': mode,
                'data-index': String(i),
                'aria-label': t('creatorLists.remove', 'Remove {item}', { item: label })
            }, '×');
            rm.addEventListener('click', () => {
                state[mode].splice(i, 1);
                state.dirty = true;
                render(host, state);
                const next = Math.min(i, state[mode].length - 1);
                refocus(host, next >= 0
                    ? `button[data-mode="${mode}"][data-index="${next}"]`
                    : `input[data-mode="${mode}"]`);
            });
            li.appendChild(rm);
            chips.appendChild(li);
        });
        box.appendChild(chips);

        const addRow = el('div', { className: 'blocked-words__add' });
        const input = el('input', {
            type: 'text',
            maxlength: '4000',
            'data-mode': mode,
            placeholder: t('creatorLists.placeholder', 'Paste a link, @channel or tiktok:name'),
            'aria-label': mode === 'block'
                ? t('creatorLists.blocked.add', 'Add a blocked channel or profile')
                : t('creatorLists.only.add', 'Add an allowed channel or profile')
        });
        const addBtn = el('button', { type: 'button', className: 'btn btn-sm btn-secondary' }, t('common.add', 'Add'));
        const add = async () => {
            if (!input.value.trim()) return;
            addBtn.disabled = true;
            try {
                const { accepted, refused } = await classify(input.value);
                accepted.forEach((e) => {
                    if (!state[mode].some((have) => sameEntry(have, e))) state[mode].push(e);
                });
                if (accepted.length) state.dirty = true;
                render(host, state);
                const again = host.querySelector(`input[data-mode="${mode}"]`);
                if (again && refused.length) again.value = refused.join(' ');
                if (again) again.focus();
                sayIn(host, refused.length
                    ? t('creatorLists.refused', 'Not a channel, video or profile: {lines}', { lines: refused.join(', ') })
                    : '');
            } catch (_) {
                sayIn(host, t('creatorLists.parseFailed', 'Could not check the links.'));
                addBtn.disabled = false;
            }
        };
        addBtn.addEventListener('click', add);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                add();
            }
        });
        addRow.append(input, addBtn);
        box.appendChild(addRow);
        return box;
    }

    async function resolveChannels(state) {
        const todo = [];
        MODES.forEach((mode) => state[mode].forEach((e) => {
            if (e.entry_type === 'youtube_channel' && !CHANNEL_ID.test(e.value)) todo.push(e);
        }));
        let found = 0;
        let failed = 0;
        for (const entry of todo.slice(0, RESOLVE_MAX)) {
            try {
                const data = await api().post('/dns-filter/entries/resolve-channel', { value: entry.value }, { silentError: true });
                if (data && data.found && data.entry) {
                    entry.value = data.entry;
                    state.dirty = true;
                    found += 1;
                }
            } catch (_) {
                failed += 1;
            }
        }
        return { found, failed, total: Math.min(todo.length, RESOLVE_MAX) };
    }

    function render(host, state) {
        host.replaceChildren();
        host.classList.add('creator-lists');
        host.appendChild(el('p', { className: 'form-hint' }, t(
            'creatorLists.hint',
            'YouTube channels and videos and social media profiles, pasted as links or names. They work in the GADNET Browser only - DNS filtering and other apps do not see them.'
        )));

        const status = el('p', { className: 'form-hint', role: 'status', 'aria-live': 'polite' });
        MODES.forEach((mode) => host.appendChild(renderMode(host, state, mode)));

        if (state.others.length) {
            host.appendChild(el('p', { className: 'form-hint' }, t(
                'creatorLists.others',
                'Also applied, from lists on the DNS filtering page:'
            )));
            const ul = el('ul', { className: 'creator-lists__others form-hint' });
            state.others.forEach((o) => ul.appendChild(el('li', {}, t('creatorLists.otherLine', '{name} - {mode}, {count} entries', {
                name: o.name,
                mode: o.mode === 'allow' ? t('creatorLists.only.title', 'Only these') : t('creatorLists.blocked.title', 'Blocked'),
                count: o.count
            }))));
            host.appendChild(ul);
        }

        const actions = el('div', { className: 'blocked-words__action' });
        const hasHandles = MODES.some((m) => state[m].some((e) => e.entry_type === 'youtube_channel' && !CHANNEL_ID.test(e.value)));
        if (hasHandles) {
            const resolveBtn = el('button', { type: 'button', className: 'btn btn-sm btn-secondary' }, t('creatorLists.resolve', 'Look up channel ids'));
            resolveBtn.addEventListener('click', async () => {
                resolveBtn.disabled = true;
                sayIn(host, t('creatorLists.resolving', 'Looking up channels...'));
                const { found, failed, total } = await resolveChannels(state);
                render(host, state);
                sayIn(host, failed === total
                    ? t('creatorLists.resolveFailed', 'Could not look up the channels.')
                    : t('creatorLists.resolved', 'Channel ids found for {found} of {total}. Save to keep them.', { found, total }));
            });
            actions.appendChild(resolveBtn);
        }
        const saveBtn = el('button', { type: 'button', className: 'btn btn-sm btn-primary' }, t('creatorLists.save', 'Save channels and profiles'));
        saveBtn.disabled = !state.dirty;
        saveBtn.addEventListener('click', async () => {
            saveBtn.disabled = true;
            try {
                const refused = [];
                for (const mode of MODES) {
                    const res = await api().put(base(state.ctx), {
                        mode,
                        entries: state[mode].map((e) => ({ entry_type: e.entry_type, value: e.value }))
                    });
                    state[mode] = (res && res.saved) || [];
                    refused.push(...((res && res.rejected) || []));
                }
                state.dirty = false;
                render(host, state);
                sayIn(host, refused.length
                    ? `${t('creatorLists.saved', 'Saved.')} ${t('creatorLists.refused', 'Not a channel, video or profile: {lines}', { lines: refused.join(', ') })}`
                    : t('creatorLists.saved', 'Saved.'));
            } catch (_) {
                sayIn(host, t('creatorLists.saveFailed', 'Could not save the channels and profiles.'));
                saveBtn.disabled = false;
            }
        });
        actions.appendChild(saveBtn);
        host.append(actions, status);
    }

    const CreatorLists = {
        async mount(host, ctx) {
            if (!host || !ctx || !ctx.target || !api()) return;
            const seq = String(Number(host.dataset.creatorSeq || 0) + 1);
            host.dataset.creatorSeq = seq;
            host.replaceChildren(el('span', { className: 'text-muted' }, t('creatorLists.loading', 'Loading...')));
            let data = null;
            try {
                data = await load(ctx);
            } catch (_) {
                data = null;
            }
            if (host.dataset.creatorSeq !== seq) return;
            if (!data) {
                host.replaceChildren(el('p', { className: 'info-box info-box-danger', role: 'alert' },
                    t('creatorLists.loadFailed', 'Could not load the channels and profiles.')));
                return;
            }
            render(host, {
                ctx,
                block: data.block || [],
                allow: data.allow || [],
                others: data.other_lists || [],
                dirty: false
            });
        }
    };

    global.CreatorLists = CreatorLists;
})(typeof window !== 'undefined' ? window : this);
