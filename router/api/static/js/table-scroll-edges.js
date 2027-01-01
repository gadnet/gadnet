(function () {
    'use strict';

    const SELECTOR = '.table-responsive, .td-table-wrap, .table-container, .settings-updates__table-wrap';
    const tracked = new WeakSet();

    function update(el) {
        const max = el.scrollWidth - el.clientWidth;
        let edges = '';
        if (max > 1) {
            const left = el.scrollLeft > 1;
            const right = el.scrollLeft < max - 1;
            edges = left && right ? 'both' : (right ? 'right' : (left ? 'left' : ''));
        }
        if (el.getAttribute('data-scroll-edges') !== edges) {
            el.setAttribute('data-scroll-edges', edges);
        }
    }

    const resizeObserver = (typeof ResizeObserver === 'function')
        ? new ResizeObserver((entries) => entries.forEach((e) => update(e.target)))
        : null;

    function track(el) {
        if (tracked.has(el)) return;
        tracked.add(el);
        if (resizeObserver) {
            resizeObserver.observe(el);
            const table = el.querySelector('table');
            if (table) resizeObserver.observe(table);
        }
        update(el);
    }

    function scan(root) {
        const scope = root && root.querySelectorAll ? root : document;
        scope.querySelectorAll(SELECTOR).forEach(track);
    }

    document.addEventListener('scroll', (e) => {
        const el = e.target;
        if (el && el.nodeType === 1 && el.matches && el.matches(SELECTOR)) update(el);
    }, true);

    function start() {
        scan(document);
        if (typeof MutationObserver === 'function') {
            new MutationObserver((records) => {
                for (const r of records) {
                    r.addedNodes.forEach((n) => {
                        if (n.nodeType !== 1) return;
                        if (n.matches && n.matches(SELECTOR)) track(n);
                        scan(n);
                    });
                }
            }).observe(document.body, { childList: true, subtree: true });
        }
        window.addEventListener('admin:page-ready', () => scan(document));
        window.addEventListener('resize', () => {
            document.querySelectorAll(SELECTOR).forEach(update);
        }, { passive: true });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
