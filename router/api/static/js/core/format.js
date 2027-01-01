'use strict';

(function () {
    const UNIX_TS_RE = /^\d{10,}$/;

    function getLocale() {
        const lang = document.documentElement.lang || 'en';
        if (lang === 'en') return 'en-US';
        if (lang === 'pl') return 'pl-PL';
        return lang;
    }

    function getTimeZone() {
        const tz = (typeof window !== 'undefined') ? window.GADNET_TIMEZONE : null;
        return (typeof tz === 'string' && tz.trim()) ? tz.trim() : null;
    }

    function withTz(options, force24h) {
        const merged = Object.assign({}, options);
        const tz = getTimeZone();
        if (tz) merged.timeZone = tz;
        if (force24h) merged.hour12 = false;
        return merged;
    }

    function _toDate(value) {
        if (value instanceof Date) return value;
        if (typeof value === 'number') return new Date(value);
        if (typeof value === 'string') {
            const n = Number(value);
            if (!Number.isNaN(n) && UNIX_TS_RE.test(value)) {
                return new Date(value.length === 10 ? n * 1000 : n);
            }
            return new Date(value);
        }
        return new Date(NaN);
    }

    function dateTime(value, options) {
        const date = _toDate(value);
        if (Number.isNaN(date.getTime())) return '-';
        const opts = withTz(options || { dateStyle: 'medium', timeStyle: 'short' }, true);
        return new Intl.DateTimeFormat(getLocale(), opts).format(date);
    }

    function date(value, options) {
        const d = _toDate(value);
        if (Number.isNaN(d.getTime())) return '-';
        const opts = withTz(options || { dateStyle: 'medium' }, false);
        return new Intl.DateTimeFormat(getLocale(), opts).format(d);
    }

    function time(value, options) {
        const d = _toDate(value);
        if (Number.isNaN(d.getTime())) return '-';
        const opts = withTz(options || { timeStyle: 'short' }, true);
        return new Intl.DateTimeFormat(getLocale(), opts).format(d);
    }

    function number(value, options) {
        if (typeof value !== 'number' || Number.isNaN(value)) return '-';
        return new Intl.NumberFormat(getLocale(), options).format(value);
    }

    function relative(value) {
        const d = _toDate(value);
        if (Number.isNaN(d.getTime())) return '-';
        const seconds = Math.round((d.getTime() - Date.now()) / 1000);
        const fmt = new Intl.RelativeTimeFormat(getLocale(), { numeric: 'auto' });
        const abs = Math.abs(seconds);
        if (abs < 60) return fmt.format(seconds, 'second');
        if (abs < 3600) return fmt.format(Math.round(seconds / 60), 'minute');
        if (abs < 86400) return fmt.format(Math.round(seconds / 3600), 'hour');
        return fmt.format(Math.round(seconds / 86400), 'day');
    }

    window.GadnetFormat = { dateTime, date, time, number, relative, getLocale };
})();
