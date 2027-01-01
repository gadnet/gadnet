'use strict';

class LoadingManager {
    static _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    constructor() {
        this._overlay = null;
        this._textEl = null;
        this._activeLoaders = new Set();
        this._initialized = false;
    }

    _init() {
        if (this._initialized) return;

        this._overlay = document.createElement('div');
        this._overlay.id = 'global-loading-overlay';
        this._overlay.style.cssText = `
            position: fixed; top: 0; left: 0; right: 0; bottom: 0;
            background: rgba(0, 0, 0, 0.5); z-index: 1000;
            display: none; align-items: center; justify-content: center;
            backdrop-filter: blur(2px);
        `;

        const loadingContent = document.createElement('div');
        loadingContent.className = 'loading-content';
        loadingContent.setAttribute('role', 'status');
        loadingContent.setAttribute('aria-live', 'polite');
        loadingContent.setAttribute('aria-atomic', 'true');

        const spinner = document.createElement('div');
        spinner.className = 'loading-spinner';
        spinner.setAttribute('aria-hidden', 'true');
        loadingContent.appendChild(spinner);

        const text = document.createElement('div');
        text.className = 'loading-text';
        loadingContent.appendChild(text);
        this._textEl = text;

        this._overlay.appendChild(loadingContent);

        if (!document.getElementById('loading-manager-styles')) {
            const style = document.createElement('style');
            style.id = 'loading-manager-styles';
            style.textContent = `
                .loading-content {
                    background: rgba(255, 255, 255, 0.95);
                    padding: 30px; border-radius: 12px;
                    text-align: center; color: #333;
                    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.3);
                }
                .loading-spinner {
                    width: 40px; height: 40px; margin: 0 auto 15px;
                    border: 4px solid #f3f3f3;
                    border-top: 4px solid #3498db;
                    border-radius: 50%; animation: spin 1s linear infinite;
                }
                .loading-text {
                    font-size: 16px; font-weight: 500;
                }
                @keyframes spin {
                    0% { transform: rotate(0deg); }
                    100% { transform: rotate(360deg); }
                }
                /* Dark theme support */
                [data-theme="dark"] .loading-content {
                    background: rgba(30, 41, 59, 0.95);
                    color: #e2e8f0;
                }
            `;
            document.head.appendChild(style);
        }

        document.body.appendChild(this._overlay);
        this._initialized = true;
    }

    show(id, message = LoadingManager._('action.loading', 'Loading...'), opts) {
        this._init();
        this._activeLoaders.add(id);

        const textElement = this._textEl;
        if (textElement) {
            textElement.textContent = message;
        }

        this._overlay.style.display = 'flex';
        document.documentElement.setAttribute('aria-busy', 'true');

        const timeoutMs = (opts && typeof opts.timeoutMs === 'number')
            ? opts.timeoutMs
            : 10_000;
        if (this._stuckTimers && this._stuckTimers[id]) {
            clearTimeout(this._stuckTimers[id]);
        }
        if (timeoutMs > 0) {
            this._stuckTimers = this._stuckTimers || {};
            this._stuckTimers[id] = setTimeout(() => {
                if (this._activeLoaders.has(id) && textElement) {
                    textElement.textContent = (opts && opts.fallbackMessage)
                        || LoadingManager._('loading.stuck', 'This is taking longer than expected - refresh the page if it does not finish soon.');
                }
            }, timeoutMs);
        }
    }

    hide(id) {
        this._activeLoaders.delete(id);
        if (this._stuckTimers && this._stuckTimers[id]) {
            clearTimeout(this._stuckTimers[id]);
            delete this._stuckTimers[id];
        }

        if (this._activeLoaders.size === 0 && this._overlay) {
            this._overlay.style.display = 'none';
            document.documentElement.removeAttribute('aria-busy');
        }
    }

    isLoading() {
        return this._activeLoaders.size > 0;
    }

}

const loadingManager = new LoadingManager();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = loadingManager;
}

if (typeof window !== 'undefined') {
    window.LoadingManager = loadingManager;
}

(function wireInlineLoadingTimeouts() {
    if (typeof document === 'undefined') return;
    const fallbackText =
        (window.GadnetI18n && window.GadnetI18n.t &&
            window.GadnetI18n.t('Couldn’t load. Refresh the page to try again.')) ||
        LoadingManager._('loading.timedOut', 'Couldn’t load. Refresh the page to try again.');

    function wire(el) {
        const ms = parseInt(el.dataset.loadingTimeout || '', 10);
        if (!ms || ms <= 0) return;
        const original = el.textContent;
        setTimeout(() => {
            if (el.textContent === original && el.isConnected) {
                el.textContent = fallbackText;
                el.setAttribute('data-loading-timed-out', '1');
            }
        }, ms);
    }

    function init() {
        document.querySelectorAll('[data-loading-timeout]').forEach(wire);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})();
