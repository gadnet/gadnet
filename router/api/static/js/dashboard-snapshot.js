(function (global) {
    'use strict';
    const panels = ['system_info', 'environment', 'dns_summary', 'security_summary',
        'ai_summary', 'traffic_summary', 'crypto_summary', 'internet_connectivity', 'health_checks'];
    const object = value => value && typeof value === 'object' && !Array.isArray(value);
    const number = value => typeof value === 'number' && Number.isFinite(value) && value >= 0;
    const copy = value => value === undefined ? undefined : JSON.parse(JSON.stringify(value));
    function usable(name, value) {
        if (!object(value) || value.unavailable || !Object.keys(value).length) return false;
        if (name === 'health_checks') return object(value.checks) && Object.keys(value.checks).length > 0;
        if (name === 'internet_connectivity') return ['online', 'offline', 'degraded'].includes(value.status);
        if (name === 'dns_summary') return number(value.queries_24h) || number(value.blocked_24h);
        if (name === 'system_info') return object(value.cpu) || object(value.memory);
        if (name === 'security_summary') return value.metrics_available === true || value.anomaly_available === true;
        if (name === 'environment') return Object.values(value).some(v => v !== null && v !== undefined && v !== '');
        if (name === 'crypto_summary') return !['PENDING', 'UNKNOWN'].includes(value.pqc_verdict);
        return true;
    }
    class Snapshot {
        constructor() { this.last = new Map(); }
        failed(input) {
            const data = { ...(input || {}) };
            for (const name of panels) if (Object.hasOwn(data, name)) data[name] = { unavailable: true };
            if (Object.hasOwn(data, 'blocked_today')) data.blocked_today = null;
            return this.accept(data);
        }
        accept(input, now = Date.now()) {
            const data = { ...(input || {}) }, previousMeta = data._data_freshness || {};
            const meta = {}, retained = [];
            const age = Math.max(0, Number(data._meta?.age_seconds) || 0);
            const observed = now - age * 1000;
            for (const name of [...panels, 'blocked_today']) {
                let value = data[name], stale = false;
                const previous = this.last.get(name);
                let at = previousMeta[name]?.last_success_at || observed;
                const valid = name === 'blocked_today' ? number(value) : usable(name, value);
                if (!valid) {
                    if (!previous) continue;
                    value = copy(previous.value); at = previous.at; stale = true;
                } else {
                    value = copy(value);
                    if (name === 'security_summary' && previous) {
                        const old = previous.value;
                        if (value.anomaly_available === false && old.anomaly_available === true) {
                            for (const key of Object.keys(old)) {
                                if (key.startsWith('anomaly_') || key.startsWith('ml_')) value[key] = copy(old[key]);
                            }
                            stale = true;
                        }
                        if (value.metrics_available === false && old.metrics_available === true) {
                            value.metrics_available = true;
                            value.failed_auth_24h = old.failed_auth_24h;
                            stale = true;
                        }
                        if (stale) at = previous.at;
                    }
                    stale = stale || value?._stale === true || previousMeta[name]?.stale === true;
                    if (object(value) && number(value._age_seconds)) at = now - value._age_seconds * 1000;
                    if (previous && name === 'health_checks') {
                        const missing = Object.keys(previous.value.checks || {}).filter(key => !value.checks[key]);
                        if (missing.length) {
                            value.checks = { ...previous.value.checks, ...value.checks };
                            stale = true; at = previous.at;
                        }
                    }
                    const numericFields = name === 'dns_summary' ? ['queries_24h', 'blocked_24h']
                        : name === 'ai_summary' && value.enabled === true ? ['queries_today', 'blocked_today'] : [];
                    for (const key of numericFields) {
                        if (!number(value[key]) && number(previous?.value[key])) {
                            value[key] = previous.value[key]; stale = true; at = previous.at;
                        }
                    }
                    if (previous && name === 'system_info') {
                        for (const key of ['cpu', 'memory']) {
                            if (!number(value[key]?.usage_percent) && number(previous.value[key]?.usage_percent)) {
                                value[key] = copy(previous.value[key]); stale = true; at = previous.at;
                            }
                        }
                    }
                    this.last.set(name, { value: copy(value), at });
                }
                if (object(value) && stale) value._stale = true;
                data[name] = value;
                meta[name] = { last_success_at: at, stale };
                if (stale) retained.push(name);
            }
            data._data_freshness = meta;
            data._retained_panels = retained;
            return data;
        }
    }
    global.GadnetDashboardSnapshot = Snapshot;
})(typeof window !== 'undefined' ? window : globalThis);
