(function () {
    'use strict';

    function hasValue(v) {
        return v !== null && v !== undefined;
    }

    function buildInput(field, idPrefix, labels) {
        const inputId = `${idPrefix}-${field.key}`;
        let el;
        if (field.field_type === 'bool') {
            el = document.createElement('input');
            el.type = 'checkbox';
            el.checked = field.current_value === true || field.current_value === 'true';
        } else if (field.field_type === 'enum') {
            el = document.createElement('select');
            const names = (labels && labels[field.key]) || {};
            (field.choices || []).forEach((c) => {
                const opt = document.createElement('option');
                opt.value = c;
                opt.textContent = names[c] || c;
                if (String(c) === String(field.current_value)) opt.selected = true;
                el.appendChild(opt);
            });
        } else if (field.field_type === 'int') {
            el = document.createElement('input');
            el.type = 'number';
            el.inputMode = 'numeric';
            if (hasValue(field.min_value)) el.min = field.min_value;
            if (hasValue(field.max_value)) el.max = field.max_value;
            el.value = hasValue(field.current_value) ? field.current_value : '';
        } else {
            el = document.createElement('input');
            el.type = 'text';
            el.value = hasValue(field.current_value) ? String(field.current_value) : '';
        }
        el.id = inputId;
        el.dataset.fieldKey = field.key;
        el.dataset.fieldType = field.field_type;
        return el;
    }

    function readValue(input) {
        if (input.type === 'checkbox') return !!input.checked;
        if (input.dataset.fieldType === 'int') {
            const v = input.value.trim();
            return v === '' ? '' : Number(v);
        }
        return input.value;
    }

    function rangeHint(field, tr) {
        if (field.field_type !== 'int' || !hasValue(field.min_value) || !hasValue(field.max_value)) return '';
        return tr('settings.range', 'Allowed: {min}-{max}', { min: field.min_value, max: field.max_value });
    }

    const DURATION_UNITS = [
        [86400, 'settings.duration.days', '{n} d'],
        [3600, 'settings.duration.hours', '{n} h'],
        [60, 'settings.duration.minutes', '{n} min'],
        [1, 'settings.duration.seconds', '{n} s'],
    ];

    function durationText(value, tr) {
        let left = Number(value);
        if (!Number.isFinite(left) || left < 60) return '';
        const parts = [];
        for (const [size, key, fallback] of DURATION_UNITS) {
            if (left >= size && parts.length < 2) {
                const n = Math.floor(left / size);
                parts.push(tr(key, fallback, { n }));
                left -= n * size;
            }
        }
        return '= ' + parts.join(' ');
    }

    function isSeconds(field) {
        return field.field_type === 'int' && /_(SECONDS|SEC)$/.test(field.key);
    }

    function buildField(field, lock, idPrefix, tr, labels) {
        const wrap = document.createElement('div');
        wrap.className = 'settings-field';
        wrap.dataset.fieldWrap = field.key;
        const input = buildInput(field, idPrefix, labels);
        const helpId = `${idPrefix}-${field.key}-help`;
        const errId = `${idPrefix}-${field.key}-err`;

        const label = document.createElement('label');
        label.htmlFor = input.id;
        label.textContent = field.label;
        if (field.requires_restart) {
            const pill = document.createElement('span');
            pill.className = 'restart-required-pill';
            pill.textContent = tr('settings.requiresRestart', 'restart');
            label.appendChild(pill);
        }

        if (input.type === 'checkbox') {
            wrap.classList.add('settings-field--check');
            const row = document.createElement('div');
            row.className = 'settings-check-row';
            row.append(input, label);
            wrap.appendChild(row);
        } else if (isSeconds(field)) {
            const row = document.createElement('div');
            row.className = 'settings-duration-row';
            const readout = document.createElement('span');
            readout.className = 'settings-duration';
            readout.setAttribute('aria-live', 'polite');
            const sync = () => { readout.textContent = durationText(input.value, tr); };
            input.addEventListener('input', sync);
            sync();
            row.append(input, readout);
            wrap.append(label, row);
        } else {
            wrap.append(label, input);
        }

        const help = document.createElement('p');
        help.className = 'field-help';
        help.id = helpId;
        help.textContent = [field.description, rangeHint(field, tr)].filter(Boolean).join(' ');
        if (help.textContent) wrap.appendChild(help);

        if (lock) {
            const lockInput = buildInput(lock, idPrefix, labels);
            const lockLabel = document.createElement('label');
            lockLabel.className = 'settings-lock';
            lockLabel.htmlFor = lockInput.id;
            const icon = document.createElement('img');
            icon.src = '/static/images/icons/18/lock.png';
            icon.alt = '';
            icon.className = 'icon-png icon-sm';
            icon.setAttribute('aria-hidden', 'true');
            const text = document.createElement('span');
            text.textContent = lock.label;
            lockLabel.append(lockInput, icon, text);
            wrap.appendChild(lockLabel);
        }

        const err = document.createElement('p');
        err.className = 'field-error';
        err.id = errId;
        err.setAttribute('aria-live', 'polite');
        wrap.appendChild(err);
        input.setAttribute('aria-describedby', help.textContent ? `${helpId} ${errId}` : errId);
        return wrap;
    }

    function render(section, grid, idPrefix, options) {
        const opts = options || {};
        const tr = opts.tr || ((k, f) => f);
        const fields = section.fields || [];
        const locks = {};
        fields.forEach((f) => { if (f.lock_for) locks[f.lock_for] = f; });
        const present = new Set(fields.map((f) => f.key));
        let currentGroup = null;
        let target = grid;
        fields.forEach((field) => {
            if (field.lock_for && present.has(field.lock_for)) return;
            if ((field.group || null) !== currentGroup) {
                currentGroup = field.group || null;
                if (currentGroup) {
                    const fs = document.createElement('fieldset');
                    fs.className = 'settings-group';
                    const legend = document.createElement('legend');
                    legend.className = 'settings-group-title';
                    legend.textContent = currentGroup;
                    const inner = document.createElement('div');
                    inner.className = 'settings-form-grid';
                    fs.append(legend, inner);
                    grid.appendChild(fs);
                    target = inner;
                } else {
                    target = grid;
                }
            }
            target.appendChild(buildField(field, locks[field.key], idPrefix, tr, opts.labels));
        });
    }

    window.GadnetSettingsFields = { buildInput, readValue, render };
})();
