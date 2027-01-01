'use strict';

(function (global) {
    const mounts = new WeakMap();
    const t = (key, fallback, params) => {
        if (global.i18n && typeof global.i18n.t === 'function') return global.i18n.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    };

    const MATCH = [
        ['url', () => t('blockedWords.match.url', 'Address (URL)')],
        ['metadata', () => t('blockedWords.match.metadata', 'Page title and description')],
        ['text', () => t('blockedWords.match.text', 'Page content (hides the post or card)')]
    ];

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

    async function findList(scope, target) {
        const path = scope === 'role'
            ? `/dns-filter/roles/${encodeURIComponent(target)}/lists`
            : `/dns-filter/users/${encodeURIComponent(target)}/lists`;
        const data = await api().get(path, { silentError: true });
        const hit = (data && data.assignments || []).find(
            a => a.list_kind === 'named' && a.entry_type === 'keyword' && a.list_id
        );
        if (!hit) return null;
        const detail = await api().get(`/dns-filter/lists/${encodeURIComponent(hit.list_id)}`, { silentError: true });
        return detail && detail.list ? detail.list : null;
    }

    async function save(state, scope, target, label) {
        const payload = {
            domains: state.terms,
            keyword_match: state.match,
            keyword_action: state.action,
            keyword_matching: state.matching
        };
        if (state.list) {
            const res = await api().put(`/dns-filter/lists/${encodeURIComponent(state.list.list_id)}`, payload);
            return res && res.list;
        }
        const created = await api().post('/dns-filter/lists', {
            name: `${t('blockedWords.listName', 'Blocked words')} - ${label || target}`.slice(0, 100),
            list_type: 'blacklist',
            entry_type: 'keyword',
            ...payload
        });
        const list = created && created.list;
        if (!list) return null;
        await api().post('/dns-filter/list-assignments', {
            list_id: list.list_id,
            scope,
            action: 'block',
            priority: 100,
            enabled: true,
            ...(scope === 'role' ? { role: target } : { username: target })
        });
        return list;
    }

    function render(host, state, ctx) {
        const renderId = state.renderId = (state.renderId || 0) + 1;
        host.replaceChildren();
        host.classList.add('blocked-words');

        host.appendChild(el('p', { className: 'form-hint' }, t(
            'blockedWords.hint',
            'Words, names or phrases the GADNET Browser hides or blocks for this person. They work in the GADNET Browser only - DNS filtering and other apps do not see them.'
        )));

        const chips = el('ul', { className: 'blocked-words__terms' });
        if (!state.terms.length) {
            chips.appendChild(el('li', { className: 'text-muted' }, t('blockedWords.empty', 'No words yet.')));
        }
        state.terms.forEach((term, i) => {
            const li = el('li', { className: 'blocked-words__term' }, term + ' ');
            const rm = el('button', { type: 'button', className: 'btn btn-icon btn-sm', 'aria-label': t('blockedWords.removeTerm', 'Remove {term}', { term }) }, '×');
            rm.addEventListener('click', () => {
                state.terms.splice(i, 1);
                state.dirty = true;
                render(host, state, ctx);
            });
            li.appendChild(rm);
            chips.appendChild(li);
        });
        host.appendChild(chips);

        const addRow = el('div', { className: 'blocked-words__add' });
        const input = el('input', {
            type: 'text',
            maxlength: '64',
            placeholder: t('blockedWords.placeholder', 'e.g. a creator name or topic'),
            'aria-label': t('blockedWords.add', 'Add a word')
        });
        const addBtn = el('button', { type: 'button', className: 'btn btn-sm btn-secondary' }, t('common.add', 'Add'));
        const add = () => {
            const value = input.value.trim();
            if (!value) return;
            const folded = value.toLocaleLowerCase();
            if (!state.terms.some(x => x.toLocaleLowerCase() === folded)) {
                state.terms.push(value);
                state.dirty = true;
            }
            input.value = '';
            render(host, state, ctx);
            host.querySelector('.blocked-words__add input')?.focus();
        };
        addBtn.addEventListener('click', add);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); add(); }
        });
        addRow.append(input, ' ', addBtn);
        host.appendChild(addRow);

        const modeRow = el('label', { className: 'form-group blocked-words__mode' });
        modeRow.appendChild(document.createTextNode(t('blockedWords.mode', 'Word matching')));
        const modeSelect = el('select', { 'aria-label': t('blockedWords.mode', 'Word matching') });
        for (const [value, name] of [
            ['exact', t('blockedWords.mode.exact', 'Exact words')],
            ['inflections', t('blockedWords.mode.inflections', 'Words and inflections')],
            ['fuzzy', t('blockedWords.mode.fuzzy', 'Inflections and typos')]
        ]) modeSelect.appendChild(el('option', { value }, name));
        modeSelect.value = state.matching;
        modeRow.appendChild(modeSelect);
        host.appendChild(modeRow);
        const modeHint = el('p', { className: 'form-hint' });
        host.appendChild(modeHint);
        if (state.list && !state.list.keyword_matching) host.appendChild(el('p', { className: 'form-hint' }, t(
            'blockedWords.legacy', 'This list still uses the previous matching rules. Saving applies the selected new mode.'
        )));

        const preview = el('section', { className: 'blocked-words__preview' });
        preview.appendChild(el('h4', {}, t('blockedWords.preview.title', 'Recognized forms')));
        const wordLabel = el('label', { className: 'form-group' });
        wordLabel.appendChild(document.createTextNode(t('blockedWords.preview.word', 'Show forms of')));
        const wordSelect = el('select', { 'aria-label': t('blockedWords.preview.word', 'Show forms of') });
        wordLabel.appendChild(wordSelect);
        const forms = el('ul', { className: 'blocked-words__forms' });
        const previewStatus = el('p', { className: 'form-hint', role: 'status', 'aria-live': 'polite' });
        const dictionaryHint = el('p', { className: 'form-hint' }, t('blockedWords.preview.dictionaryHint',
            'Inflections come from the local Polish dictionary. Other languages and unknown names may have only the entered form. Matching ignores case and accents; it does not distinguish meanings.'));
        preview.append(wordLabel, forms, previewStatus, dictionaryHint);
        const sentenceLabel = el('label', { className: 'form-group' });
        sentenceLabel.appendChild(document.createTextNode(t('blockedWords.test.sentence', 'Test a sentence')));
        const sentence = el('textarea', { rows: '3', maxlength: '4000',
            placeholder: t('blockedWords.test.placeholder', 'e.g. Czytam o zamku i bawię się z kotem.'),
            'aria-label': t('blockedWords.test.sentence', 'Test a sentence') });
        sentence.value = state.sentence || '';
        sentenceLabel.appendChild(sentence);
        const testButton = el('button', { type: 'button', className: 'btn btn-sm btn-secondary' }, t('blockedWords.test.run', 'Test matching'));
        testButton.disabled = true;
        const testResult = el('div', { className: 'blocked-words__test-result', role: 'status', 'aria-live': 'polite' });
        preview.append(sentenceLabel, testButton, el('p', { className: 'form-hint' }, t('blockedWords.test.hint',
            'The test uses the current unsaved words and mode. Text is checked on your router and is not saved. Choose where to look and what to block below.')), testResult);
        host.appendChild(preview);

        let previewEntries = [], requestId = 0;
        const currentMount = () => host.isConnected && mounts.get(host) === state.mount && state.renderId === renderId;
        const current = id => currentMount() && id === requestId;
        const showForms = () => {
            state.previewTerm = wordSelect.value;
            const entry = previewEntries.find(item => item.term === wordSelect.value);
            forms.replaceChildren(...(entry?.variants || []).map(value => el('li', {}, value)));
            previewStatus.textContent = !entry ? t('blockedWords.preview.addFirst', 'Add a word to see its forms.')
                : state.matching === 'exact' ? t('blockedWords.preview.exact', 'Only this word or phrase, with word boundaries.')
                : !entry.dictionary_found ? t('blockedWords.preview.unknown', 'Not all words were found in the dictionary. Unknown words keep their entered form.')
                : t('blockedWords.preview.count', '{n} dictionary forms recognized.', { n: entry.variants.length });
        };
        async function updatePreview() {
            const id = ++requestId;
            testResult.replaceChildren(); testButton.disabled = true; wordSelect.disabled = true;
            forms.replaceChildren();
            modeHint.textContent = state.matching === 'exact'
                ? t('blockedWords.mode.exactHint', 'Matches whole words and phrases. Inflections and typos do not match.')
                : state.matching === 'inflections'
                    ? t('blockedWords.mode.inflectionsHint', 'Matches the entered word and its Polish dictionary forms, for example zamek and zamku.')
                    : t('blockedWords.mode.fuzzyHint', 'Also accepts one missing, extra or changed letter, or two swapped adjacent letters. Typos apply only to single Latin-alphabet words of at least 6 letters; short words and phrases use dictionary forms.');
            if (!state.terms.length) { previewEntries = []; wordSelect.replaceChildren(); showForms(); return; }
            previewStatus.textContent = t('blockedWords.preview.loading', 'Preparing dictionary forms...');
            try {
                const data = await api().post('/dns-filter/keywords/preview', { terms: state.terms, matching: state.matching });
                if (!current(id)) return;
                previewEntries = data.entries || [];
                wordSelect.replaceChildren(...previewEntries.map(entry => el('option', { value: entry.term }, entry.term)));
                if (previewEntries.some(entry => entry.term === state.previewTerm)) wordSelect.value = state.previewTerm;
                wordSelect.disabled = !previewEntries.length || !!state.saving;
                testButton.disabled = !previewEntries.length || !!state.saving;
                showForms();
                if (data.rejected?.length) previewStatus.textContent = t('blockedWords.preview.refused', 'Some entries are invalid. Use words or phrases of 2–64 characters.');
            } catch (_) { if (current(id)) previewStatus.textContent = t('blockedWords.preview.failed', 'Could not prepare forms. Try fewer words or a shorter phrase.'); }
        }
        wordSelect.addEventListener('change', showForms);
        modeSelect.addEventListener('change', () => { state.matching = modeSelect.value; state.dirty = true; updatePreview(); });
        sentence.addEventListener('input', () => { state.sentence = sentence.value; testResult.replaceChildren(); });
        testButton.addEventListener('click', async () => {
            if (!sentence.value.trim()) {
                testResult.textContent = t('blockedWords.test.empty', 'Enter a sentence to test.');
                sentence.focus(); return;
            }
            const id = ++requestId, testedSentence = sentence.value;
            state.sentence = testedSentence;
            testButton.disabled = true; testResult.replaceChildren();
            try {
                const data = await api().post('/dns-filter/keywords/preview', { terms: state.terms, matching: state.matching, sentence: testedSentence });
                if (!current(id) || sentence.value !== testedSentence) return;
                if (!(data.hits || []).length) testResult.textContent = t('blockedWords.test.noHit', 'No matching words found.');
                else {
                    testResult.appendChild(el('strong', {}, t('blockedWords.test.hit', 'These entries would match:')));
                    const hits = el('ul');
                    for (const hit of data.hits) {
                        const kind = hit.kind === 'typo' ? t('blockedWords.test.typo', 'typo')
                            : hit.kind === 'inflection' ? t('blockedWords.test.inflection', 'inflection') : t('blockedWords.test.exact', 'exact match');
                        hits.appendChild(el('li', {}, `${hit.term} → „${hit.matched}” (${kind})`));
                    }
                    testResult.appendChild(hits);
                }
            } catch (_) { if (current(id)) testResult.textContent = t('blockedWords.test.failed', 'The test failed. Try again.'); }
            finally { if (current(id)) testButton.disabled = !!state.saving; }
        });
        updatePreview();

        const fs = el('fieldset', { className: 'blocked-words__match' });
        fs.appendChild(el('legend', {}, t('blockedWords.lookIn', 'Look for the words in')));
        MATCH.forEach(([value, label]) => {
            const lab = el('label', { className: 'checkbox-label' });
            const cb = el('input', { type: 'checkbox', value });
            cb.checked = state.match.includes(value);
            cb.addEventListener('change', () => {
                state.match = MATCH.map(([v]) => v).filter(v =>
                    v === value ? cb.checked : state.match.includes(v));
                state.dirty = true;
            });
            lab.append(cb, ' ', label());
            fs.appendChild(lab);
        });
        host.appendChild(fs);

        const actionRow = el('label', { className: 'blocked-words__action' });
        actionRow.appendChild(document.createTextNode(t('blockedWords.onHit', 'When a word is found') + ' '));
        const sel = el('select');
        [['block_page', t('blockedWords.action.block', 'Block the whole page')],
         ['hide_element', t('blockedWords.action.hide', 'Hide only the matching post or card')]]
            .forEach(([v, label]) => {
                const o = el('option', { value: v }, label);
                if (state.action === v) o.selected = true;
                sel.appendChild(o);
            });
        sel.addEventListener('change', () => { state.action = sel.value; state.dirty = true; });
        actionRow.appendChild(sel);
        host.appendChild(actionRow);

        const status = el('p', { className: 'form-hint blocked-words__save-status', role: 'status', 'aria-live': 'polite' });
        const saveBtn = el('button', { type: 'button', className: 'btn btn-sm btn-primary' }, t('blockedWords.save', 'Save words'));
        saveBtn.addEventListener('click', async () => {
            if (state.saving) return;
            state.saving = true;
            const controls = Array.from(host.querySelectorAll('input, select, textarea, button')).map(node => [node, node.disabled]);
            controls.forEach(([node]) => { node.disabled = true; });
            try {
                const list = await save(state, ctx.scope, ctx.target, ctx.label);
                if (!currentMount()) return;
                if (list) {
                    state.list = list;
                    state.terms = list.domains || [];
                    state.dirty = false;
                    state.saving = false;
                    render(host, state, ctx);
                    const refused = (list.rejected_domains || []).length;
                    const msg = refused
                        ? `${t('blockedWords.saved', 'Saved.')} ${t('blockedWords.refusedCount', '{n} entries were refused (2-64 characters, no < > / characters).', { n: refused })}`
                        : t('blockedWords.saved', 'Saved.');
                    const shown = host.querySelector('.blocked-words__save-status');
                    if (shown) shown.textContent = msg;
                }
            } catch (err) {
                if (currentMount()) status.textContent = t('blockedWords.saveFailed', 'Could not save the words.');
            } finally {
                state.saving = false;
                if (currentMount()) {
                    controls.forEach(([node, disabled]) => { node.disabled = disabled; });
                    wordSelect.disabled = !previewEntries.length;
                    testButton.disabled = !previewEntries.length;
                }
            }
        });
        host.append(saveBtn, status);
    }

    const BlockedWords = {
        async mount(host, ctx) {
            if (!host || !ctx || !ctx.target || !api()) return;
            const mount = {};
            mounts.set(host, mount);
            host.replaceChildren(el('span', { className: 'text-muted' }, t('blockedWords.loading', 'Loading...')));
            let list = null;
            try {
                list = await findList(ctx.scope, ctx.target);
            } catch (_) {
                if (mounts.get(host) !== mount || !host.isConnected) return;
                host.replaceChildren(el('p', { className: 'form-hint', role: 'status' }, t('blockedWords.loadFailed', 'Could not load the word list. Reopen this view to try again.')));
                return;
            }
            if (mounts.get(host) !== mount || !host.isConnected) return;
            const state = {
                mount,
                list,
                terms: list ? [...(list.domains || [])] : [],
                match: (list && list.keyword_match) || ctx.defaultMatch || ['url', 'metadata'],
                action: (list && list.keyword_action) || 'hide_element',
                matching: (list && list.keyword_matching) || 'inflections',
                dirty: false
            };
            render(host, state, ctx);
        }
    };

    global.BlockedWords = BlockedWords;
})(typeof window !== 'undefined' ? window : this);
