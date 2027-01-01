(function() {
    'use strict';

    function _(key, fallback) {
        if (typeof window.t === 'function') return window.t(key, fallback);
        return String(fallback);
    }

    function execCopyFallback(text) {
        try {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.left = '-9999px';
            ta.style.top = '0';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            ta.setSelectionRange(0, text.length);
            const ok = document.execCommand('copy');
            document.body.removeChild(ta);
            return ok === true;
        } catch (_e) {
            return false;
        }
    }

    function copyTextToClipboard(text) {
        return new Promise(function(resolve) {
            if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
                try {
                    navigator.clipboard.writeText(text).then(
                        function() { resolve(true); },
                        function() { resolve(execCopyFallback(text)); }
                    );
                    return;
                } catch (_e) {
                }
            }
            resolve(execCopyFallback(text));
        });
    }

    function selectNodeContents(node) {
        try {
            const range = document.createRange();
            range.selectNodeContents(node);
            const sel = window.getSelection();
            sel.removeAllRanges();
            sel.addRange(range);
        } catch (_e) {
        }
    }

    function initCopyTargets(root) {
        const scope = root || document;
        scope.querySelectorAll('button[data-copy-target]').forEach(function(btn) {
            if (btn.id === 'copy-setup-url-btn') return;
            if (btn.hasAttribute('data-copy-wired')) return;
            btn.setAttribute('data-copy-wired', '');

            btn.addEventListener('click', function() {
                const targetId = btn.getAttribute('data-copy-target');
                const defaultLabel = btn.getAttribute('data-copy-default-label') || _('portal.http.copy', 'Copy');
                const doneLabel = btn.getAttribute('data-copy-done-label') || _('setup.copiedBtn', 'Copied!');
                const manualLabel = btn.getAttribute('data-copy-manual-label') || _('portal.http.copyManually', 'Select & copy manually');
                const node = targetId ? document.getElementById(targetId) : null;
                const text = node ? node.textContent.trim() : '';
                const labelEl = btn.querySelector('.portal-copy-btn-label') || btn;

                function flash(label, ms) {
                    labelEl.textContent = label;
                    setTimeout(function() {
                        if (labelEl.textContent === label) labelEl.textContent = defaultLabel;
                    }, ms);
                }

                copyTextToClipboard(text).then(function(ok) {
                    if (ok) {
                        flash(doneLabel, 2000);
                        return;
                    }
                    if (node) selectNodeContents(node);
                    flash(manualLabel, 3000);
                });
            });
        });
    }

    window.GadnetCopy = {
        copyText: copyTextToClipboard,
        selectNodeContents: selectNodeContents,
        initCopyTargets: initCopyTargets
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function() { initCopyTargets(); });
    } else {
        initCopyTargets();
    }
})();
