'use strict';

(function () {
    if (window.registerPageBootstrap) {
        return;
    }

    function logError() {
        if (typeof console !== 'undefined' && console.error) {
            console.error.apply(console, arguments);
        }
    }

    var activeLeaveFns = new Set();

    window.__disposeActivePages = function __disposeActivePages() {
        var fns = Array.prototype.slice.call(activeLeaveFns);
        fns.forEach(function (fn) {
            try { fn(); } catch (e) { logError('[page-bootstrap] early-dispose', e); }
        });
    };

    var I18N_WAIT_MS = 1500;
    var i18nSettled = false;

    function whenI18nReady(cb) {
        if (i18nSettled) {
            cb();
            return;
        }
        var ready = window.i18nReady;
        if (!ready || typeof ready.then !== 'function') {
            i18nSettled = true;
            cb();
            return;
        }
        var done = false;
        var timer = null;
        var finish = function () {
            if (done) { return; }
            done = true;
            i18nSettled = true;
            if (timer !== null) {
                try { clearTimeout(timer); } catch (e) { }
            }
            cb();
        };
        timer = setTimeout(finish, I18N_WAIT_MS);
        ready.then(finish, finish);
    }

    function makeCtx(pageKey) {
        var intervals = [];
        var timeouts = [];
        var listeners = [];
        var disposables = [];
        var cleanups = [];
        var ac = null;
        try {
            ac = new AbortController();
        } catch (e) {
            ac = null;
        }

        return {
            signal: ac ? ac.signal : undefined,

            setInterval: function (fn, ms) {
                var id = setInterval(fn, ms);
                intervals.push(id);
                return id;
            },
            setTimeout: function (fn, ms) {
                var id = setTimeout(fn, ms);
                timeouts.push(id);
                return id;
            },
            addEventListener: function (target, type, handler, opts) {
                if (!target || typeof target.addEventListener !== 'function') {
                    return;
                }
                target.addEventListener(type, handler, opts);
                listeners.push([target, type, handler, opts]);
            },
            trackEventSource: function (es) {
                if (es) { disposables.push(es); }
                return es;
            },
            trackDisposable: function (obj) {
                if (obj) { disposables.push(obj); }
                return obj;
            },
            onCleanup: function (fn) {
                if (typeof fn === 'function') { cleanups.push(fn); }
            },

            _dispose: function () {
                intervals.forEach(function (id) {
                    try { clearInterval(id); } catch (e) { }
                });
                timeouts.forEach(function (id) {
                    try { clearTimeout(id); } catch (e) { }
                });
                listeners.forEach(function (l) {
                    try { l[0].removeEventListener(l[1], l[2], l[3]); } catch (e) { }
                });
                disposables.forEach(function (d) {
                    try {
                        var stop = d.close || d.destroy || d.disconnect || d.stop;
                        if (typeof stop === 'function') { stop.call(d); }
                    } catch (e) {
                        logError('[page-bootstrap] dispose', pageKey, e);
                    }
                });
                cleanups.forEach(function (fn) {
                    try { fn(); } catch (e) {
                        logError('[page-bootstrap] cleanup', pageKey, e);
                    }
                });
                if (ac) {
                    try { ac.abort(); } catch (e) { }
                }
                intervals = []; timeouts = []; listeners = [];
                disposables = []; cleanups = [];
            }
        };
    }

    window.registerPageBootstrap = function registerPageBootstrap(pageKey, bootstrap, teardown) {
        if (typeof bootstrap !== 'function') {
            return;
        }

        var active = false;
        var ctx = null;
        var startSeq = 0;

        function start() {
            var seq = ++startSeq;
            whenI18nReady(function () {
                if (seq !== startSeq) {
                    return;
                }
                run();
            });
        }

        function run() {
            if (ctx) {
                ctx._dispose();
                ctx = null;
            }
            ctx = makeCtx(pageKey);
            active = true;
            activeLeaveFns.add(leave);
            try {
                bootstrap(ctx);
            } catch (err) {
                logError('[page-bootstrap]', pageKey, err);
            }
        }

        function leave() {
            startSeq++;
            if (!active) {
                return;
            }
            active = false;
            activeLeaveFns.delete(leave);
            if (ctx) {
                ctx._dispose();
                ctx = null;
            }
            if (typeof teardown === 'function') {
                try {
                    teardown();
                } catch (err) {
                    logError('[page-bootstrap] teardown', pageKey, err);
                }
            }
        }

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', start, { once: true });
        } else {
            start();
        }

        window.addEventListener('admin:page-ready', function (event) {
            var page = event && event.detail && event.detail.page;
            if (page === pageKey) {
                start();
            } else {
                leave();
            }
        });
    };
})();
