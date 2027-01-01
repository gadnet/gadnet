'use strict';

(function () {
    function requireKeys(obj, keys) {
        if (!obj || typeof obj !== 'object') return false;
        for (let i = 0; i < keys.length; i++) {
            if (!(keys[i] in obj)) return false;
        }
        return true;
    }

    function syncDashboardData(admin, mutator) {
        if (admin && admin.dashboardData) {
            try {
                mutator(admin.dashboardData);
            } catch (err) {
                if (window.GadnetLogger) {
                    window.GadnetLogger.warn('dashboardData mutator failed:', err);
                }
            }
        }
    }

    function syncDeviceTotals(admin, payload) {
        syncDashboardData(admin, (d) => {
            d.device_stats = d.device_stats || {};
            d.device_stats.total_devices = payload.total_devices;
            if ('online_devices' in payload) {
                d.device_stats.online_devices = payload.online_devices;
            }
            if ('blocked_today' in payload) {
                d.blocked_today = payload.blocked_today;
            }
        });
    }

    function buildHandlers() {
        return {
            device_added(admin, payload) {
                if (!requireKeys(payload, ['total_devices'])) return false;
                syncDeviceTotals(admin, payload);
                return false;
            },

            device_removed(admin, payload) {
                if (!requireKeys(payload, ['total_devices'])) return false;
                syncDeviceTotals(admin, payload);
                return false;
            },

            device_authorized(admin, payload) {
                if (!requireKeys(payload, ['total_devices'])) return false;
                syncDeviceTotals(admin, payload);
                return false;
            },

            device_blocked(admin, payload) {
                if (!requireKeys(payload, ['blocked_today'])) return false;
                syncDashboardData(admin, (d) => {
                    d.blocked_today = payload.blocked_today;
                });
                return false;
            },

            firewall_rule_added(admin, payload) {
                if (!requireKeys(payload, ['total_rules'])) return false;
                return false;
            },

            firewall_rule_removed(admin, payload) {
                if (!requireKeys(payload, ['total_rules'])) return false;
                return false;
            },

            cert_issued(admin, payload) {
                if (!requireKeys(payload, ['total_active'])) return false;
                return false;
            },

            cert_revoked(admin, payload) {
                if (!requireKeys(payload, ['total_active'])) return false;
                return false;
            },
        };
    }

    function registerDashboardPatches(_eventBus, admin) {
        const handlers = buildHandlers();
        return {
            tryPatch(name, payload) {
                const handler = handlers[name];
                if (typeof handler !== 'function') return false;
                const _pt = (window.perfTracer && typeof window.perfTracer.mark === 'function')
                    ? window.perfTracer
                    : null;
                const startMark = 'sse_patch_' + name + '_start';
                const endMark = 'sse_patch_' + name + '_end';
                if (_pt) { try { _pt.mark(startMark); } catch (_) { } }
                try {
                    return handler(admin, payload || {}) === true;
                } catch (err) {
                    if (window.GadnetLogger) {
                        window.GadnetLogger.warn('Patch handler "' + name + '" threw:', err);
                    }
                    return false;
                } finally {
                    if (_pt) {
                        try {
                            _pt.mark(endMark);
                            if (typeof _pt.measure === 'function') {
                                _pt.measure('sse_patch_' + name + '_duration', startMark, endMark);
                            }
                        } catch (_) { }
                    }
                }
            },
        };
    }

    if (typeof window !== 'undefined') {
        window.registerDashboardPatches = registerDashboardPatches;
    }

    const STORYLINE_CHANNEL_BY_EVENT = {
        device_added: 'devices',
        device_removed: 'devices',
        device_updated: 'devices',
        device_authorized: 'devices',
        device_blocked: 'devices',
        firewall_rule_added: 'firewall',
        firewall_rule_removed: 'firewall',
        zone_changed: 'zones',
        cert_revoked: 'certs',
        cert_issued: 'certs',
        cert_expiring: 'certs',
        audit_event: 'audit',
        snapshot_updated: 'system',
    };

    const STORYLINE_CHANNELS = ['devices', 'firewall', 'certs', 'zones', 'audit', 'system', 'unknown'];

    const _ = function (s) { return s; };

    const STORYLINE_CHANNEL_LABELS = {
        devices: _('Devices'),
        firewall: _('Firewall'),
        certs: _('Certs'),
        zones: _('Zones'),
        audit: _('Audit'),
        system: _('System'),
        unknown: _('Unknown'),
    };

    const STORYLINE_EVENT_LABELS = {
        device_added: _('Device added'),
        device_removed: _('Device removed'),
        device_updated: _('Device updated'),
        device_authorized: _('Device authorized'),
        device_blocked: _('Device blocked'),
        firewall_rule_added: _('Firewall rule added'),
        firewall_rule_removed: _('Firewall rule removed'),
        zone_changed: _('Zone changed'),
        cert_revoked: _('Certificate revoked'),
        cert_issued: _('Certificate issued'),
        cert_expiring: _('Certificate expiring'),
        audit_event: _('Audit event'),
        snapshot_updated: _('Snapshot updated'),
    };

    const FEED_EXCLUDED_EVENTS = new Set(['snapshot_updated']);

    function createStorylineStrip(opts) {
        const containerSelector = (opts && opts.containerSelector) || '#storyline-ticks';
        const feedSelector = (opts && opts.feedSelector) || '#storyline-feed';
        const countersSelector = (opts && opts.countersSelector) || '#storyline-counters';
        const recentActivitySelector = (opts && opts.recentActivitySelector) || '#recent-activity';
        const retentionMs = (opts && opts.retentionMs) || 5 * 60 * 1000;
        const recencyMs = (opts && opts.recencyMs) || 60 * 1000;
        const counterWindowMs = (opts && opts.counterWindowMs) || 60 * 1000;
        const feedMaxRows = (opts && opts.feedMaxRows) || 8;
        const bucketWindowSec = (opts && opts.bucketWindowSec) || 5;
        const maxIndividual = (opts && opts.maxIndividual) || 24;
        const maxBucketed = (opts && opts.maxBucketed) || 18;

        const events = [];
        const blockTimestamps = [];
        const certWatchlist = new Map();
        const subscribers = new Set();

        let renderPending = false;
        let firstTickReported = false;
        let containerCache = null;
        let feedCache = null;
        let countersCache = null;
        let cleanupTimer = null;

        function tr(key) {
            return window.t ? window.t(key) : key;
        }

        function _getContainer() {
            if (!containerCache || !containerCache.isConnected) {
                containerCache = document.querySelector(containerSelector);
            }
            return containerCache;
        }

        function _getFeed() {
            if (!feedCache || !feedCache.isConnected) {
                feedCache = document.querySelector(feedSelector);
            }
            return feedCache;
        }

        function _getCounters() {
            if (!countersCache || !countersCache.isConnected) {
                countersCache = document.querySelector(countersSelector);
            }
            return countersCache;
        }

        function _scheduleRender() {
            if (renderPending) return;
            renderPending = true;
            const run = () => {
                renderPending = false;
                _render();
                subscribers.forEach(function (fn) {
                    try { fn(); } catch (e) { }
                });
            };
            if (typeof requestAnimationFrame === 'function') {
                requestAnimationFrame(run);
            } else {
                setTimeout(run, 16);
            }
        }

        function _formatHMS(ts) {
            const d = new Date(ts);
            const hh = String(d.getHours()).padStart(2, '0');
            const mm = String(d.getMinutes()).padStart(2, '0');
            const ss = String(d.getSeconds()).padStart(2, '0');
            return hh + ':' + mm + ':' + ss;
        }

        function _humanize(name) {
            if (!name) return '';
            return String(name)
                .replace(/_/g, ' ')
                .replace(/^./, function (c) { return c.toUpperCase(); });
        }

        function _eventLabel(eventName, payload) {
            const base = STORYLINE_EVENT_LABELS[eventName];
            const text = base ? tr(base) : _humanize(eventName);
            if (!payload) return text;
            let detail = '';
            if (eventName === 'cert_expiring' || eventName === 'cert_revoked' || eventName === 'cert_issued') {
                detail = payload.subject || payload.name || payload.cn || '';
            } else if (eventName === 'device_added' || eventName === 'device_removed'
                || eventName === 'device_updated' || eventName === 'device_authorized'
                || eventName === 'device_blocked') {
                detail = payload.hostname || payload.ip || payload.mac || '';
            } else if (eventName === 'firewall_rule_added' || eventName === 'firewall_rule_removed') {
                detail = payload.rule || payload.name || '';
            } else if (eventName === 'zone_changed') {
                detail = payload.zone || payload.name || '';
            }
            return detail ? text + ' · ' + String(detail) : text;
        }

        function _renderTicks(now) {
            const c = _getContainer();
            if (!c) return;
            const sorted = events.slice().sort(function (a, b) { return b.ts - a.ts; });
            const fresh = [];
            const older = [];
            for (let i = 0; i < sorted.length; i++) {
                if ((now - sorted[i].ts) <= recencyMs) {
                    if (fresh.length < maxIndividual) fresh.push(sorted[i]);
                } else {
                    older.push(sorted[i]);
                }
            }

            const bucketMap = new Map();
            for (let i = 0; i < older.length; i++) {
                const e = older[i];
                const bucketKey = Math.floor(e.ts / (bucketWindowSec * 1000));
                const existing = bucketMap.get(bucketKey);
                if (!existing) {
                    bucketMap.set(bucketKey, {
                        channel: e.channel, eventName: e.eventName,
                        eventId: e.eventId, ts: e.ts, count: 1
                    });
                } else {
                    existing.count += 1;
                    if (e.ts > existing.ts) {
                        existing.ts = e.ts;
                        existing.eventName = e.eventName;
                        existing.eventId = e.eventId;
                        existing.channel = e.channel;
                    }
                }
            }
            const bucketed = [];
            const it = bucketMap.values();
            let step = it.next();
            while (!step.done && bucketed.length < maxBucketed) {
                bucketed.push(step.value);
                step = it.next();
            }

            const visible = fresh.concat(bucketed);

            if (visible.length === 0) {
                const empty = document.createElement('li');
                empty.className = 'storyline-empty';
                empty.textContent = tr(_('Waiting for events…'));
                c.replaceChildren(empty);
                return;
            }

            const frag = document.createDocumentFragment();
            for (let i = 0; i < visible.length; i++) {
                const e = visible[i];
                const li = document.createElement('li');
                li.className = 'storyline__tick';
                li.dataset.channel = e.channel || 'unknown';
                li.dataset.eventName = e.eventName;
                if (e.eventId) li.dataset.eventId = e.eventId;
                li.dataset.ts = String(e.ts);
                const ageSec = Math.floor((now - e.ts) / 1000);
                li.dataset.ageBucket = ageSec < 60 ? '0' : ageSec < 300 ? '1-5' : '5-plus';
                li.tabIndex = 0;
                li.setAttribute('role', 'button');
                li.title = e.eventName + ' · ' + _formatHMS(e.ts)
                    + (e.count && e.count > 1 ? ' (×' + e.count + ')' : '');
                frag.appendChild(li);
            }
            c.replaceChildren(frag);
        }

        function _renderFeed(now) {
            const f = _getFeed();
            if (!f) return;
            const sorted = events
                .filter(function (e) { return !FEED_EXCLUDED_EVENTS.has(e.eventName); })
                .sort(function (a, b) { return b.ts - a.ts; });
            const rows = sorted.slice(0, feedMaxRows);
            if (rows.length === 0) {
                const empty = document.createElement('li');
                empty.className = 'storyline__feed-empty';
                empty.textContent = tr(_('No recent events'));
                f.replaceChildren(empty);
                return;
            }
            const frag = document.createDocumentFragment();
            for (let i = 0; i < rows.length; i++) {
                const e = rows[i];
                const li = document.createElement('li');
                li.className = 'storyline__feed-row';
                li.dataset.channel = e.channel || 'unknown';
                if (e.eventId) li.dataset.eventId = e.eventId;
                li.dataset.ts = String(e.ts);

                const dot = document.createElement('span');
                dot.className = 'storyline__feed-dot';
                dot.setAttribute('aria-hidden', 'true');
                li.appendChild(dot);

                const label = document.createElement('span');
                label.className = 'storyline__feed-label';
                label.textContent = _eventLabel(e.eventName, e.payload);
                li.appendChild(label);

                const time = document.createElement('time');
                time.className = 'storyline__feed-time';
                time.dateTime = new Date(e.ts).toISOString();
                time.textContent = _formatHMS(e.ts);
                li.appendChild(time);

                frag.appendChild(li);
            }
            f.replaceChildren(frag);
        }

        function _renderCounters(now) {
            const c = _getCounters();
            if (!c) return;
            const cutoff = now - counterWindowMs;
            const counts = Object.create(null);
            for (let i = 0; i < STORYLINE_CHANNELS.length; i++) counts[STORYLINE_CHANNELS[i]] = 0;
            for (let i = 0; i < events.length; i++) {
                if (events[i].ts < cutoff) continue;
                const ch = events[i].channel || 'unknown';
                if (counts[ch] === undefined) counts[ch] = 0;
                counts[ch] += 1;
            }
            const frag = document.createDocumentFragment();
            for (let i = 0; i < STORYLINE_CHANNELS.length; i++) {
                const ch = STORYLINE_CHANNELS[i];
                const n = counts[ch] || 0;
                if (n === 0 && ch !== 'devices' && ch !== 'firewall' && ch !== 'certs' && ch !== 'system') {
                    continue;
                }
                const li = document.createElement('li');
                li.className = 'storyline__counter';
                li.dataset.channel = ch;
                if (n === 0) li.dataset.empty = 'true';

                const dot = document.createElement('span');
                dot.className = 'storyline__counter-dot';
                dot.setAttribute('aria-hidden', 'true');
                li.appendChild(dot);

                const label = document.createElement('span');
                label.className = 'storyline__counter-label';
                label.textContent = tr(STORYLINE_CHANNEL_LABELS[ch] || _humanize(ch));
                li.appendChild(label);

                const value = document.createElement('span');
                value.className = 'storyline__counter-value';
                value.textContent = String(n);
                li.appendChild(value);

                frag.appendChild(li);
            }
            c.replaceChildren(frag);
        }

        function _render() {
            const c = _getContainer();
            if (!c) return;
            const _pt = (window.perfTracer && typeof window.perfTracer.mark === 'function')
                ? window.perfTracer
                : null;
            if (_pt) { try { _pt.mark('storyline_render_start'); } catch (_) { } }
            const now = Date.now();

            _renderTicks(now);
            _renderFeed(now);
            _renderCounters(now);

            if (!firstTickReported && window.perfTracer
                && typeof window.perfTracer.mark === 'function') {
                firstTickReported = true;
                try { window.perfTracer.mark('storyline_first_tick'); } catch (_) { }
            }

            if (_pt) {
                try {
                    _pt.mark('storyline_render_end');
                    if (typeof _pt.measure === 'function') {
                        _pt.measure('storyline_render_duration', 'storyline_render_start', 'storyline_render_end');
                    }
                } catch (_) { }
            }
        }

        function _cleanup() {
            const now = Date.now();
            const cutoff = now - retentionMs;
            for (let i = events.length - 1; i >= 0; i--) {
                if (events[i].ts < cutoff) events.splice(i, 1);
            }
            const blockCutoff = now - recencyMs;
            while (blockTimestamps.length && blockTimestamps[0] < blockCutoff) {
                blockTimestamps.shift();
            }
            const expiredKeys = [];
            certWatchlist.forEach(function (val, key) {
                if (val.expiresAt && val.expiresAt < now) expiredKeys.push(key);
            });
            expiredKeys.forEach(function (k) { certWatchlist.delete(k); });
            _scheduleRender();
        }

        function onSseEvent(eventName, payload) {
            if (typeof eventName !== 'string') return;
            const channel = STORYLINE_CHANNEL_BY_EVENT[eventName] || 'unknown';
            const ts = Date.now();
            const eventId = (payload && (payload.event_id || payload.id)) || null;
            events.push({ channel: channel, eventName: eventName, eventId: eventId, ts: ts, payload: payload || null });

            if (eventName === 'device_blocked') {
                blockTimestamps.push(ts);
            }

            if (eventName === 'cert_expiring' && payload) {
                const key = String(payload.subject || payload.name || payload.cn || '');
                if (key) {
                    let days = Number(payload.days_remaining);
                    if (!Number.isFinite(days)) days = Number(payload.days);
                    if (!Number.isFinite(days)) days = 0;
                    let expiresAt = null;
                    if (payload.expires_at) {
                        const parsed = Date.parse(payload.expires_at);
                        if (Number.isFinite(parsed)) expiresAt = parsed;
                    }
                    if (expiresAt === null && days > 0) {
                        expiresAt = ts + days * 86400 * 1000;
                    }
                    certWatchlist.set(key, {
                        name: key, daysRemaining: days, expiresAt: expiresAt
                    });
                }
            }
            if ((eventName === 'cert_revoked' || eventName === 'cert_issued') && payload) {
                const key = String(payload.subject || payload.name || payload.cn || '');
                if (key) certWatchlist.delete(key);
            }

            _scheduleRender();
        }

        function getRecentBlocks(windowSec) {
            const w = (windowSec || 60) * 1000;
            const cutoff = Date.now() - w;
            let count = 0;
            for (let i = blockTimestamps.length - 1; i >= 0; i--) {
                if (blockTimestamps[i] >= cutoff) count++;
                else break;
            }
            return count;
        }

        function getCertWatchlist(maxDays) {
            const cutoff = Number.isFinite(maxDays) ? maxDays : 30;
            const out = [];
            certWatchlist.forEach(function (val) {
                if (val.daysRemaining <= cutoff) out.push(val);
            });
            out.sort(function (a, b) { return a.daysRemaining - b.daysRemaining; });
            return out;
        }

        function subscribe(fn) {
            subscribers.add(fn);
            return function () { subscribers.delete(fn); };
        }

        function destroy() {
            if (cleanupTimer) clearInterval(cleanupTimer);
            cleanupTimer = null;
            subscribers.clear();
            document.removeEventListener('click', _onDocumentClick);
            document.removeEventListener('keydown', _onDocumentKeydown);
        }

        const _onDocumentClick = function (evt) {
            const tick = evt.target && evt.target.closest
                && evt.target.closest('.storyline__tick');
            if (!tick) return;
            const eventId = tick.dataset.eventId;
            if (!eventId) return;
            const activity = document.querySelector(recentActivitySelector);
            if (!activity) return;
            let entry = null;
            try {
                entry = activity.querySelector('[data-event-id="' + CSS.escape(eventId) + '"]');
            } catch (_) {
                entry = activity.querySelector('[data-event-id="' + eventId + '"]');
            }
            if (entry && entry.scrollIntoView) {
                entry.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                entry.classList.add('storyline-target-flash');
                setTimeout(function () {
                    entry.classList.remove('storyline-target-flash');
                }, 1200);
            }
        };
        document.addEventListener('click', _onDocumentClick);

        const _onDocumentKeydown = function (evt) {
            if (evt.key !== 'Enter' && evt.key !== ' ') return;
            const tick = evt.target && evt.target.classList
                && evt.target.classList.contains('storyline__tick') ? evt.target : null;
            if (!tick) return;
            evt.preventDefault();
            tick.click();
        };
        document.addEventListener('keydown', _onDocumentKeydown);

        cleanupTimer = setInterval(_cleanup, 30_000);
        _scheduleRender();

        return {
            onSseEvent: onSseEvent,
            getRecentBlocks: getRecentBlocks,
            getCertWatchlist: getCertWatchlist,
            subscribe: subscribe,
            destroy: destroy,
            _eventsForTest: events,
        };
    }

    if (typeof window !== 'undefined') {
        window.createStorylineStrip = createStorylineStrip;
    }
})();
