(function () {
    'use strict';

    const HEX6_RE = /^#?([0-9a-f]{6})$/i;

    function accent() {
        try {
            const v = getComputedStyle(document.documentElement)
                .getPropertyValue('--bento-accent');
            return (v && v.trim()) || '#119DA4';
        } catch (e) {
            return '#119DA4';
        }
    }

    function prepCanvas(canvas, cssW, cssH) {
        const dpr = window.devicePixelRatio || 1;
        canvas.width = Math.round(cssW * dpr);
        canvas.height = Math.round(cssH * dpr);
        canvas.style.width = cssW + 'px';
        canvas.style.height = cssH + 'px';
        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, cssW, cssH);
        return ctx;
    }

    function toValues(points) {
        if (!Array.isArray(points)) { return []; }
        return points
            .map(function (p) {
                if (p == null) { return null; }
                if (typeof p === 'number') { return p; }
                return typeof p.v === 'number' ? p.v : null;
            })
            .filter(function (v) { return v !== null && !Number.isNaN(v); });
    }

    function toTimes(points, expected) {
        if (!Array.isArray(points)) { return null; }
        const times = [];
        for (let i = 0; i < points.length; i += 1) {
            const p = points[i];
            if (p == null || typeof p === 'number') { return null; }
            if (typeof p.v !== 'number' || Number.isNaN(p.v)) { continue; }
            if (typeof p.t !== 'number') { return null; }
            times.push(p.t);
        }
        return times.length === expected ? times : null;
    }

    function render(canvas, points, opts) {
        if (!canvas || !canvas.getContext) { return false; }
        opts = opts || {};
        const values = toValues(points);
        const wrap = canvas.parentElement;
        const cssW = Math.max(
            40, opts.width || canvas.clientWidth || (wrap ? wrap.clientWidth : 160)
        );
        const cssH = Math.max(20, opts.height || canvas.clientHeight || 44);

        if (values.length < 2) {
            prepCanvas(canvas, cssW, cssH);
            return false;
        }

        const color = opts.color || accent();
        const ctx = prepCanvas(canvas, cssW, cssH);

        const lo = typeof opts.min === 'number' ? opts.min : Math.min(...values);
        let hi = typeof opts.max === 'number' ? opts.max : Math.max(...values);
        if (hi === lo) { hi = lo + 1; }

        const padY = 3;
        const usableH = cssH - padY * 2;
        const stepX = cssW / (values.length - 1);
        const times = toTimes(points, values.length);
        const span = (typeof opts.from === 'number' && typeof opts.to === 'number')
            ? opts.to - opts.from : 0;
        const timed = span > 0 && times !== null;

        function x(i) {
            if (!timed) { return i * stepX; }
            const f = (times[i] - opts.from) / span;
            return Math.min(cssW, Math.max(0, f * cssW));
        }
        function y(v) { return padY + (1 - (v - lo) / (hi - lo)) * usableH; }

        if (opts.fill !== false) {
            const grad = ctx.createLinearGradient(0, padY, 0, cssH);
            grad.addColorStop(0, hexToRgba(color, 0.28));
            grad.addColorStop(1, hexToRgba(color, 0.02));
            ctx.beginPath();
            ctx.moveTo(x(0), cssH);
            values.forEach(function (v, i) { ctx.lineTo(x(i), y(v)); });
            ctx.lineTo(x(values.length - 1), cssH);
            ctx.closePath();
            ctx.fillStyle = grad;
            ctx.fill();
        }

        ctx.beginPath();
        values.forEach(function (v, i) {
            if (i === 0) { ctx.moveTo(x(i), y(v)); } else { ctx.lineTo(x(i), y(v)); }
        });
        ctx.lineWidth = 2;
        ctx.strokeStyle = color;
        ctx.lineJoin = 'round';
        ctx.lineCap = 'round';
        ctx.stroke();

        const lastV = values[values.length - 1];
        ctx.beginPath();
        ctx.arc(x(values.length - 1), y(lastV), 2.8, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
        return true;
    }

    function donut(canvas, segments, opts) {
        if (!canvas || !canvas.getContext) { return false; }
        opts = opts || {};
        segments = (segments || []).filter(function (s) { return s && s.value > 0; });
        const wrap = canvas.parentElement;
        const size = Math.max(80, opts.size || Math.min(
            wrap ? wrap.clientWidth : 140, opts.maxSize || 160
        ));
        const ctx = prepCanvas(canvas, size, size);

        const total = segments.reduce(function (a, s) { return a + s.value; }, 0);
        const cx = size / 2;
        const cy = size / 2;
        const thickness = opts.thickness || Math.max(8, size * 0.14);
        const radius = size / 2 - thickness / 2 - 1;

        ctx.beginPath();
        ctx.arc(cx, cy, radius, 0, Math.PI * 2);
        ctx.lineWidth = thickness;
        ctx.strokeStyle = 'rgba(255,255,255,0.08)';
        ctx.stroke();

        if (total > 0) {
            let start = -Math.PI / 2;
            segments.forEach(function (s) {
                const angle = (s.value / total) * Math.PI * 2;
                ctx.beginPath();
                ctx.arc(cx, cy, radius, start, start + angle);
                ctx.lineWidth = thickness;
                ctx.lineCap = 'butt';
                ctx.strokeStyle = s.color || accent();
                ctx.stroke();
                start += angle;
            });
        }

        if (opts.centerText) {
            ctx.fillStyle = opts.centerColor || '#ffffff';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.font = '600 ' + Math.round(size * 0.18) + 'px system-ui, -apple-system, "Segoe UI", sans-serif';
            ctx.fillText(String(opts.centerText), cx, cy - (opts.centerSub ? size * 0.06 : 0));
            if (opts.centerSub) {
                ctx.fillStyle = 'rgba(255,255,255,0.6)';
                ctx.font = Math.round(size * 0.1) + 'px system-ui, -apple-system, "Segoe UI", sans-serif';
                ctx.fillText(String(opts.centerSub), cx, cy + size * 0.12);
            }
        }
        return total > 0;
    }

    function hexToRgba(hex, alpha) {
        const m = HEX6_RE.exec((hex || '').trim());
        if (!m) { return hex; }
        const n = parseInt(m[1], 16);
        return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + alpha + ')';
    }

    function delta(points) {
        const values = toValues(points);
        if (values.length < 8) { return null; }
        const q = Math.floor(values.length / 4);
        const lastQ = values.slice(values.length - q);
        const prevQ = values.slice(values.length - 2 * q, values.length - q);
        const mean = function (arr) {
            return arr.reduce(function (a, v) { return a + v; }, 0) / arr.length;
        };
        const current = mean(lastQ);
        const previous = mean(prevQ);
        let pct;
        if (previous === 0) {
            pct = current === 0 ? 0 : 100;
        } else {
            pct = ((current - previous) / Math.abs(previous)) * 100;
        }
        const dir = Math.abs(pct) < 10 ? 'flat' : (pct > 0 ? 'up' : 'down');
        return { current: current, previous: previous, pct: pct, dir: dir };
    }

    window.Sparkline = { render: render, donut: donut, delta: delta };
})();
