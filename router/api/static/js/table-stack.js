(function () {
    'use strict';

    const TABLES = [
        'table.admin-table',
        'table.data-table',
        'table.td-table',
        'table.network-devices-table',
        'table.bridge-listener-table',
        'table.scan-ports-table',
        'table.scan-results-table',
    ].join(', ');
    const SKIP = '.sortable-table, .catalog-stack, .cert-table, .details-table, [data-stack="off"]';
    const WRAPPERS = '.table-responsive, .td-table-wrap, .table-container';
    const MIN_COLUMNS = 4;

    function markWrapper(table, stacked) {
        const wrap = table.closest(WRAPPERS);
        if (!wrap) return;
        if (stacked) {
            wrap.setAttribute('data-has-stacked', '');
        } else if (!wrap.querySelector('table[data-stacked]')) {
            wrap.removeAttribute('data-has-stacked');
        }
    }

    function headerLabels(table) {
        const head = table.tHead && table.tHead.rows[0];
        if (!head) return null;
        const labels = [];
        for (const th of head.cells) {
            const text = th.textContent.replace(/\s+/g, ' ').trim();
            for (let i = 0; i < (th.colSpan || 1); i++) labels.push(text);
        }
        return labels;
    }

    function labelRow(row, labels) {
        let col = 0;
        for (const cell of row.cells) {
            const span = cell.colSpan || 1;
            if (!cell.hasAttribute('data-label')) {
                cell.setAttribute('data-label', span > 1 ? '' : (labels[col] || ''));
            }
            col += span;
        }
    }

    function apply(table) {
        if (table.matches(SKIP)) return;
        const labels = headerLabels(table);
        if (!labels) return;
        const forced = table.dataset.stack === 'on';
        if (!forced && labels.length < MIN_COLUMNS) {
            table.removeAttribute('data-stacked');
            markWrapper(table, false);
            return;
        }
        table.setAttribute('data-stacked', '');
        markWrapper(table, true);
        for (const body of table.tBodies) {
            for (const row of body.rows) labelRow(row, labels);
        }
    }

    function scan(root) {
        const scope = root && root.querySelectorAll ? root : document;
        if (scope !== document && scope.matches && scope.matches(TABLES)) apply(scope);
        scope.querySelectorAll(TABLES).forEach(apply);
    }

    const pending = new Set();
    let scheduled = false;

    function flush() {
        scheduled = false;
        const tables = Array.from(pending);
        pending.clear();
        tables.forEach((t) => { if (t.isConnected) apply(t); });
    }

    function queue(table) {
        pending.add(table);
        if (!scheduled) {
            scheduled = true;
            (window.requestAnimationFrame || setTimeout)(flush);
        }
    }

    function onAdded(node) {
        if (node.nodeType !== 1) return;
        const table = node.closest ? node.closest('table') : null;
        if (table) {
            if (table.matches(TABLES)) queue(table);
            return;
        }
        scan(node);
    }

    function start() {
        scan(document);
        if (typeof MutationObserver === 'function') {
            new MutationObserver((records) => {
                for (const r of records) r.addedNodes.forEach(onAdded);
            }).observe(document.body, { childList: true, subtree: true });
        }
        window.addEventListener('admin:page-ready', () => scan(document));
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
