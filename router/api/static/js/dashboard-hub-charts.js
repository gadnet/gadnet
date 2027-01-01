'use strict';

(() => {
    const SVG_NS = 'http://www.w3.org/2000/svg';
    let gradSeq = 0;

    function svgEl(tag, attrs = {}) {
        const node = document.createElementNS(SVG_NS, tag);
        for (const [k, v] of Object.entries(attrs)) {
            if (v !== undefined && v !== null) node.setAttribute(k, String(v));
        }
        return node;
    }

    function domEl(tag, className = '', ...children) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        for (const child of children) {
            if (child === undefined || child === null || child === false) continue;
            if (child instanceof Node) node.append(child);
            else node.append(document.createTextNode(String(child)));
        }
        return node;
    }

    function smoothPath(coords) {
        if (!coords.length) return '';
        if (coords.length === 1) return `M${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
        let d = `M${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
        for (let i = 0; i < coords.length - 1; i++) {
            const [x0, y0] = coords[i];
            const [x1, y1] = coords[i + 1];
            const cx = (x0 + x1) / 2;
            d += ` C${cx.toFixed(1)},${y0.toFixed(1)} ${cx.toFixed(1)},${y1.toFixed(1)} ${x1.toFixed(1)},${y1.toFixed(1)}`;
        }
        return d;
    }

    function createAreaGradient(svg, color, topOpacity = 0.28) {
        const id = `hub-grad-${++gradSeq}`;
        const defs = svgEl('defs');
        const grad = svgEl('linearGradient', { id, x1: '0', y1: '0', x2: '0', y2: '1' });
        grad.append(
            svgEl('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': String(topOpacity) }),
            svgEl('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': '0' })
        );
        defs.append(grad);
        svg.append(defs);
        return `url(#${id})`;
    }

    function monotonePath(coords) {
        const n = coords.length;
        const fmt = v => v.toFixed(2);
        if (n < 2) return n ? `M${fmt(coords[0][0])},${fmt(coords[0][1])}` : '';
        const slope = coords.slice(1).map(([x, y], i) => (y - coords[i][1]) / (x - coords[i][0]));
        const tangent = coords.map((_, i) => {
            if (i === 0) return slope[0];
            if (i === n - 1) return slope[n - 2];
            const [a, b] = [slope[i - 1], slope[i]];
            return a * b <= 0 ? 0 : (2 * a * b) / (a + b);
        });
        let d = `M${fmt(coords[0][0])},${fmt(coords[0][1])}`;
        for (let i = 0; i < n - 1; i++) {
            const [x0, y0] = coords[i];
            const [x1, y1] = coords[i + 1];
            const third = (x1 - x0) / 3;
            d += ` C${fmt(x0 + third)},${fmt(y0 + tangent[i] * third)} ${fmt(x1 - third)},${fmt(y1 - tangent[i + 1] * third)} ${fmt(x1)},${fmt(y1)}`;
        }
        return d;
    }

    function renderSparkline(container, points, options = {}) {
        if (!container) return;
        const pts = Array.isArray(points) ? points : [];
        const known = pts.filter(p => p.v !== null);
        if (known.length < 2) {
            container.replaceChildren(domEl('p', 'hub-muted', options.emptyText || '—'));
            return;
        }
        const color = options.color || 'var(--chart-green)';
        const top = 6;
        const peak = Math.max(...known.map(p => p.v));
        const at = (p, idx) => [
            (idx / (pts.length - 1)) * 100,
            100 - (p.v / Math.max(1, peak)) * (100 - top),
        ];

        const svg = svgEl('svg', { viewBox: '0 0 100 100', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
        const fill = createAreaGradient(svg, color, 0.2);
        const runs = [[]];
        pts.forEach((p, idx) => {
            if (p.v === null) runs.push([]);
            else runs.at(-1).push(at(p, idx));
        });
        for (const run of runs.filter(r => r.length)) {
            const line = run.length > 1 ? monotonePath(run) : `${monotonePath(run)} h0.01`;
            svg.append(
                svgEl('path', { d: `${line} L${run.at(-1)[0]},100 L${run[0][0]},100 Z`, fill }),
                svgEl('path', {
                    d: line, fill: 'none', stroke: color, 'stroke-width': '1.5',
                    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke',
                })
            );
        }

        const plot = domEl('div', 'hub-spark-plot', svg);
        plot.setAttribute('role', 'img');
        plot.setAttribute('aria-label', `${options.ariaLabel || ''}. ${options.peakLabel || 'Peak'}: ${peak}`);
        const dot = domEl('span', 'hub-spark-dot');
        dot.style.background = color;
        const cursor = domEl('span', 'hub-spark-cursor');
        const tip = domEl('div', 'hub-chart-tooltip hub-spark-tip');
        plot.append(cursor, dot, tip);

        const place = idx => {
            const p = pts[idx];
            dot.hidden = p.v === null;
            if (p.v === null) return;
            const [x, y] = at(p, idx);
            dot.style.left = `${x}%`;
            dot.style.top = `${y}%`;
        };
        const rest = () => {
            cursor.hidden = true;
            tip.hidden = true;
            place(pts.length - 1);
        };
        plot.addEventListener('pointermove', evt => {
            const box = plot.getBoundingClientRect();
            const frac = Math.min(1, Math.max(0, (evt.clientX - box.left) / box.width));
            const idx = Math.round(frac * (pts.length - 1));
            const x = (idx / (pts.length - 1)) * 100;
            place(idx);
            cursor.style.left = `${x}%`;
            tip.style.left = `${x}%`;
            tip.style.transform = `translateX(-${x}%)`;
            tip.textContent = `${pts[idx].label ? `${pts[idx].label} · ` : ''}${pts[idx].v ?? (options.gapText || '—')}`;
            cursor.hidden = false;
            tip.hidden = false;
        });
        plot.addEventListener('pointerleave', rest);
        rest();

        const peakAt = pts.find(p => p.v === peak);
        container.replaceChildren(plot, domEl('div', 'hub-spark-axis',
            domEl('span', '', pts[0].label || ''),
            domEl('span', '', `${options.peakLabel || 'Peak'}: ${peak}${peakAt.label ? ` (${peakAt.label})` : ''}`),
            domEl('span', '', options.nowLabel || 'Now')
        ));
    }

    function renderProportionalBar(container, segments, onSelect) {
        if (!container) return;
        const valid = (segments || []).filter(s => Number(s.value) > 0);
        const total = valid.reduce((sum, s) => sum + Number(s.value), 0);
        if (!total) {
            container.replaceChildren(domEl('p', 'hub-muted', '—'));
            return;
        }
        const track = domEl('div', 'hub-segbar-track');
        const legend = domEl('div', 'hub-segbar-legend');
        for (const seg of valid) {
            const pct = (Number(seg.value) / total) * 100;
            const part = domEl('button', 'hub-segbar-part');
            part.type = 'button';
            part.style.width = `${Math.max(3, pct).toFixed(2)}%`;
            part.style.background = seg.color || 'var(--aura-accent-btn)';
            part.title = `${seg.label}: ${seg.value} (${Math.round(pct)}%)`;
            part.setAttribute('aria-label', `${seg.label}: ${seg.value}`);
            if (onSelect) part.addEventListener('click', () => onSelect(seg));
            track.append(part);

            const item = domEl('button', 'hub-segbar-item');
            item.type = 'button';
            const dot = domEl('span', 'hub-zone-dot');
            dot.style.background = seg.color || 'var(--aura-accent-btn)';
            const label = domEl('span', '', `${seg.label}: `);
            const strong = domEl('strong', '', `${seg.value}`);
            item.append(dot, label, strong);
            if (onSelect) item.addEventListener('click', () => onSelect(seg));
            legend.append(item);
        }
        container.replaceChildren(track, legend);
    }

    function renderBarBreakdown(container, segments, options = {}) {
        if (!container) return;
        const valid = (segments || []).filter(s => Number(s.value) > 0);
        const total = valid.reduce((sum, s) => sum + Number(s.value), 0);
        if (!total) {
            container.replaceChildren(domEl('p', 'hub-muted', '—'));
            return;
        }

        const sorted = [...valid].sort((a, b) => Number(b.value) - Number(a.value));
        const maxItems = options.maxItems || 0;
        let rows = sorted;
        if (maxItems && sorted.length > maxItems) {
            const priorityIds = new Set(options.priorityIds || []);
            const priority = sorted.filter(s => priorityIds.has(s.id));
            const others = sorted.filter(s => !priorityIds.has(s.id));
            const topSlots = Math.max(1, maxItems - 1 - priority.length);
            const chosen = [...others.slice(0, topSlots), ...priority];
            const chosenSet = new Set(chosen);
            const rest = sorted.filter(s => !chosenSet.has(s));
            if (rest.length) {
                const restTotal = rest.reduce((sum, s) => sum + Number(s.value), 0);
                const otherLabel = typeof options.otherLabel === 'function'
                    ? options.otherLabel(rest.length)
                    : `Pozostałe (${rest.length})`;
                rows = [
                    ...chosen,
                    { id: '__other__', label: otherLabel, value: restTotal, color: '#7c879b' },
                ];
            } else {
                rows = chosen;
            }
        }

        const list = domEl('div', 'hub-bar-list');
        for (const seg of rows) {
            const pct = (Number(seg.value) / total) * 100;
            const clickable = typeof options.onSelect === 'function' && (!options.selectable || options.selectable(seg));
            const row = domEl(clickable ? 'button' : 'div', 'hub-bar-row');
            if (clickable) {
                row.type = 'button';
                row.addEventListener('click', () => options.onSelect(seg));
            }
            const head = domEl('div', 'hub-bar-row-head');
            const left = domEl('span', 'hub-bar-row-label');
            const dot = domEl('span', 'hub-zone-dot');
            dot.style.background = seg.color || 'var(--aura-accent-btn)';
            left.append(dot, domEl('span', '', seg.label));

            const valText = options.formatValue ? options.formatValue(seg.value, pct) : options.showPercent
                ? `${seg.value} · ${Math.round(pct)}%`
                : `${seg.value}`;
            const right = domEl('span', 'hub-bar-row-val', valText);
            head.append(left, right);

            const track = domEl('div', 'hub-bar-track');
            const fill = domEl('div', 'hub-bar-fill');
            fill.style.width = `${Math.max(4, pct).toFixed(1)}%`;
            fill.style.background = seg.color || 'var(--aura-accent-btn)';
            track.append(fill);

            row.append(head, track);
            if (seg.note) row.append(domEl('small', 'hub-bar-row-note', seg.note));
            list.append(row);
        }
        container.replaceChildren(list);
    }

    function renderTrendChart(container, points, options = {}) {
        if (!container) return;
        const rows = Array.isArray(points) ? points : [];
        const secondaryRows = Array.isArray(options.secondaryPoints) ? options.secondaryPoints : [];
        const hasSecondary = secondaryRows.length === rows.length && secondaryRows.length >= 2;
        if (rows.length < 2) {
            container.replaceChildren(domEl('p', 'hub-muted', options.emptyText || 'Brak danych do wykresu.'));
            return;
        }

        const w = 520;
        const h = options.height || 170;
        const padL = 42;
        const padR = 14;
        const padT = 14;
        const padB = 26;
        const values = rows.map(p => Number(p.v));
        const secValues = hasSecondary ? secondaryRows.map(p => Number(p.v)) : [];
        const allValues = hasSecondary ? [...values, ...secValues] : values;
        const max = options.max ?? Math.max(...allValues, 1);
        const min = options.min ?? Math.min(...allValues, 0);
        const span = Math.max(1, max - min);
        const color = options.color || 'var(--aura-accent-text)';
        const secColor = options.secondaryColor || '#4470d6';
        const unit = options.unit || '';

        const svg = svgEl('svg', {
            viewBox: `0 0 ${w} ${h}`,
            class: 'hub-svg-chart',
            role: 'img',
            'aria-label': options.ariaLabel || 'Wykres trendu',
        });

        for (let step = 0; step <= 3; step++) {
            const frac = step / 3;
            const y = padT + (1 - frac) * (h - padT - padB);
            const val = min + frac * span;
            svg.append(
                svgEl('line', {
                    x1: padL, y1: y, x2: w - padR, y2: y,
                    stroke: 'var(--aura-track-bg)',
                    'stroke-dasharray': step === 0 ? undefined : '2 4',
                })
            );
            const label = svgEl('text', {
                x: padL - 7, y: y + 4,
                'text-anchor': 'end', 'font-size': '10.5',
                'font-family': 'inherit', 'font-variant-numeric': 'tabular-nums',
                fill: 'var(--aura-muted)',
            });
            label.textContent = `${Math.round(val)}${unit}`;
            svg.append(label);
        }

        const toCoords = (series) => series.map((pt, idx) => {
            const x = padL + (idx / (series.length - 1)) * (w - padL - padR);
            const y = padT + (1 - (Number(pt.v) - min) / span) * (h - padT - padB);
            return [x, y, pt];
        });

        const drawSeries = (seriesCoords, strokeColor, fillOpacity, strokeWidth, dashArray) => {
            const lineD = smoothPath(seriesCoords.map(([x, y]) => [x, y]));
            if (fillOpacity > 0) {
                const fillUrl = createAreaGradient(svg, strokeColor, fillOpacity);
                const bottomY = h - padB;
                const areaD = `${lineD} L${seriesCoords.at(-1)[0].toFixed(1)},${bottomY} L${seriesCoords[0][0].toFixed(1)},${bottomY} Z`;
                svg.append(svgEl('path', { d: areaD, fill: fillUrl }));
            }
            svg.append(
                svgEl('path', {
                    d: lineD, fill: 'none', stroke: strokeColor,
                    'stroke-width': String(strokeWidth), 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
                    'stroke-dasharray': dashArray,
                })
            );
        };

        const coords = toCoords(rows);
        const secCoords = hasSecondary ? toCoords(secondaryRows) : [];
        if (hasSecondary) {
            drawSeries(secCoords, secColor, 0, 2.1, '5 4');
        }
        drawSeries(coords, color, hasSecondary ? 0.08 : 0.10, 2.3);

        const labelIndices = [0, Math.floor(coords.length / 2), coords.length - 1];
        for (const idx of labelIndices) {
            const c = coords[idx];
            if (!c) continue;
            const text = svgEl('text', {
                x: c[0], y: h - 6,
                'text-anchor': idx === 0 ? 'start' : idx === coords.length - 1 ? 'end' : 'middle',
                'font-size': '10.5',
                'font-family': 'inherit', 'font-variant-numeric': 'tabular-nums',
                fill: 'var(--aura-muted)',
            });
            text.textContent = c[2].label || '';
            svg.append(text);
        }

        const tooltip = domEl('div', 'hub-chart-tooltip');
        tooltip.hidden = true;

        const stride = Math.max(1, Math.floor(coords.length / 10));
        coords.forEach(([cx, cy, pt], idx) => {
            if (idx % stride !== 0 && idx !== coords.length - 1) return;
            const secPt = hasSecondary ? secondaryRows[idx] : null;
            const secC = hasSecondary ? secCoords[idx] : null;
            if (secC) {
                svg.append(svgEl('circle', {
                    cx: secC[0].toFixed(1), cy: secC[1].toFixed(1), r: '2.8',
                    fill: 'var(--aura-surface)', stroke: secColor, 'stroke-width': '1.8',
                }));
            }
            const tipPrimary = `${Math.round(pt.v * 10) / 10}${unit}`;
            const tipSecondary = secPt ? ` · ${options.secondaryLabel || 'B'}: ${Math.round(secPt.v * 10) / 10}${unit}` : '';
            const tipPrefix = options.primaryLabel ? `${options.primaryLabel}: ` : '';
            const dot = svgEl('circle', {
                cx: cx.toFixed(1), cy: cy.toFixed(1), r: '3.2',
                fill: 'var(--aura-surface)', stroke: color, 'stroke-width': '2',
                tabindex: '0', role: 'button',
                'aria-label': `${pt.label || ''}: ${tipPrimary}${tipSecondary}`,
            });
            const showTip = () => {
                tooltip.textContent = `${pt.label ? pt.label + ' · ' : ''}${tipPrefix}${tipPrimary}${tipSecondary}`;
                tooltip.style.left = `${Math.min(78, Math.max(8, (cx / w) * 100))}%`;
                tooltip.style.top = `${Math.max(4, (cy / h) * 100 - 18)}%`;
                tooltip.hidden = false;
            };
            const hideTip = () => { tooltip.hidden = true; };
            dot.addEventListener('mouseenter', showTip);
            dot.addEventListener('focus', showTip);
            dot.addEventListener('mouseleave', hideTip);
            dot.addEventListener('blur', hideTip);
            svg.append(dot);
        });

        const children = [];
        if (options.showHud) {
            const hud = domEl('div', 'hub-hud-bar');
            if (hasSecondary && (options.primaryLabel || options.secondaryLabel)) {
                for (const [dotColor, lbl] of [
                    [color, options.primaryLabel || 'Seria A'],
                    [secColor, options.secondaryLabel || 'Seria B'],
                ]) {
                    const legendItem = domEl('span', 'hub-hud-stat');
                    const dot = domEl('span', 'hub-hud-dot');
                    dot.style.background = dotColor;
                    legendItem.append(dot, domEl('span', '', lbl));
                    hud.append(legendItem);
                }
            }
            const peak = Math.max(...values);
            const avg = values.reduce((a, b) => a + b, 0) / values.length;
            const latest = values.at(-1);
            for (const [lbl, val] of [
                [options.peakLabel || 'Szczyt', `${Math.round(peak)}${unit}`],
                [options.avgLabel || 'Średnia', `${Math.round(avg)}${unit}`],
                [options.nowLabel || 'Ostatni', `${Math.round(latest)}${unit}`],
            ]) {
                const stat = domEl('span', 'hub-hud-stat');
                stat.append(domEl('span', '', lbl), domEl('strong', '', val));
                hud.append(stat);
            }
            children.push(hud);
        }
        children.push(svg, tooltip);
        container.replaceChildren(...children);
    }

    function renderGaugeRing(container, value, max, caption, tone = 'ok') {
        if (!container) return;
        const size = 116;
        const cx = size / 2;
        const cy = size / 2;
        const r = 39;
        const tickR1 = 49;
        const tickR2 = 53;
        const circ = 2 * Math.PI * r;
        const num = parseFloat(String(value)) || 0;
        const pct = Math.max(0, Math.min(1, num / Math.max(1, Number(max))));
        const colorMap = {
            ok: 'var(--aura-ok)',
            warn: 'var(--aura-amber)',
            danger: 'var(--aura-danger)',
        };
        const stroke = colorMap[tone] || 'var(--aura-accent-text)';
        const svg = svgEl('svg', {
            width: size, height: size, viewBox: `0 0 ${size} ${size}`,
            role: 'img', 'aria-label': `${value} — ${caption}`,
        });

        for (let i = 0; i < 24; i++) {
            const ang = (i / 24) * Math.PI * 2 - Math.PI / 2;
            const x1 = cx + Math.cos(ang) * tickR1;
            const y1 = cy + Math.sin(ang) * tickR1;
            const x2 = cx + Math.cos(ang) * tickR2;
            const y2 = cy + Math.sin(ang) * tickR2;
            const lit = i / 24 <= pct;
            svg.append(svgEl('line', {
                x1: x1.toFixed(1), y1: y1.toFixed(1),
                x2: x2.toFixed(1), y2: y2.toFixed(1),
                stroke: lit ? stroke : 'var(--aura-border)',
                'stroke-width': lit ? '1.8' : '1.2',
                'stroke-opacity': lit ? '0.85' : '0.65',
                'stroke-linecap': 'round',
            }));
        }

        svg.append(
            svgEl('circle', {
                cx, cy, r, fill: 'none',
                stroke: 'var(--aura-border)', 'stroke-width': '7',
            }),
            svgEl('circle', {
                cx, cy, r, fill: 'none', stroke,
                'stroke-width': '11', 'stroke-opacity': '0.16',
                'stroke-linecap': 'round',
                'stroke-dasharray': circ.toFixed(1),
                'stroke-dashoffset': (circ * (1 - pct)).toFixed(1),
                transform: `rotate(-90 ${cx} ${cy})`,
            }),
            svgEl('circle', {
                cx, cy, r, fill: 'none', stroke,
                'stroke-width': '7', 'stroke-linecap': 'round',
                'stroke-dasharray': circ.toFixed(1),
                'stroke-dashoffset': (circ * (1 - pct)).toFixed(1),
                transform: `rotate(-90 ${cx} ${cy})`,
            })
        );

        const centerText = svgEl('text', {
            x: cx, y: cy + 3,
            'text-anchor': 'middle', 'font-size': '15.5', 'font-weight': '700',
            'font-family': 'inherit', 'font-variant-numeric': 'tabular-nums',
            fill: 'var(--aura-ink)',
        });
        centerText.textContent = String(value);
        const subText = svgEl('text', {
            x: cx, y: cy + 17,
            'text-anchor': 'middle', 'font-size': '9', 'font-weight': '700',
            'letter-spacing': '0.06em',
            fill: 'var(--aura-muted)',
        });
        subText.textContent = String(caption).toUpperCase();
        svg.append(centerText, subText);
        container.replaceChildren(svg);
    }

    function parseMinutes(hhmm) {
        const [h, m] = String(hhmm || '00:00').split(':').map(n => parseInt(n, 10) || 0);
        if (h === 23 && m >= 59) return 1440;
        return Math.max(0, Math.min(1440, h * 60 + m));
    }

    function formatMinutes(mins) {
        const clamped = ((Math.round(mins) % 1440) + 1440) % 1440;
        const h = Math.floor(clamped / 60);
        const m = clamped % 60;
        return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`;
    }

    function getTzClock() {
        const tz = (typeof window !== 'undefined' && window.GADNET_TIMEZONE) || 'Europe/Warsaw';
        const parts = new Intl.DateTimeFormat('en-US', {
            timeZone: tz,
            weekday: 'long',
            hour: '2-digit',
            minute: '2-digit',
            hourCycle: 'h23',
        }).formatToParts(new Date());
        const byType = Object.fromEntries(parts.map(p => [p.type, p.value]));
        const dayKey = String(byType.weekday || 'monday').toLowerCase();
        const hh = Number(byType.hour === '24' ? '0' : byType.hour || 0);
        const mm = Number(byType.minute || 0);
        const nowMins = Math.max(0, Math.min(1440, hh * 60 + mm));
        const nowLabel = `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`;
        return { dayKey, nowMins, nowLabel };
    }

    function resolveRuleDaySlots(rule, dayKey) {
        if (!rule?.schedule || typeof rule.schedule !== 'object') return [];
        if (Array.isArray(rule.schedule.days)) {
            const days = new Set(rule.schedule.days.map(d => String(d).toLowerCase()));
            if (days.has(dayKey) || days.has(dayKey.slice(0, 3))) {
                const s = rule.schedule.start || '21:30';
                const e = rule.schedule.end || '06:30';
                return s <= e
                    ? [{ start: s, end: e }]
                    : [{ start: '00:00', end: e }, { start: s, end: '23:59' }];
            }
            return [];
        }
        return Array.isArray(rule.schedule[dayKey]) ? rule.schedule[dayKey] : [];
    }

    function extractRuleRange(rule, dayKey) {
        const weekdays = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];
        let slots = resolveRuleDaySlots(rule, dayKey);
        if (!slots.length && rule?.schedule) {
            if (Array.isArray(rule.schedule.days) && rule.schedule.start && rule.schedule.end) {
                return {
                    startMin: parseMinutes(rule.schedule.start) % 1440,
                    endMin: parseMinutes(rule.schedule.end) % 1440,
                };
            }
            for (const wd of weekdays) {
                if (Array.isArray(rule.schedule[wd]) && rule.schedule[wd].length) {
                    slots = rule.schedule[wd];
                    break;
                }
            }
        }
        if (slots.length >= 2 && parseMinutes(slots[0].start) === 0 && parseMinutes(slots[1].end) >= 1435) {
            return {
                startMin: parseMinutes(slots[1].start) % 1440,
                endMin: parseMinutes(slots[0].end) % 1440,
            };
        }
        if (slots.length >= 1) {
            return {
                startMin: parseMinutes(slots[0].start) % 1440,
                endMin: parseMinutes(slots[0].end) % 1440,
            };
        }
        return rule?.mode === 'block_all'
            ? { startMin: 22 * 60, endMin: 6 * 60 }
            : { startMin: 8 * 60, endMin: 15 * 60 };
    }

    function renderDayTimeline24h(container, rules, options = {}) {
        if (!container) return;
        const { dayKey, nowMins, nowLabel } = getTzClock();
        const isPl = (document.documentElement.lang || 'pl').toLowerCase().startsWith('pl');
        const tr = options.tr || ((pl, en) => (isPl ? pl : en));

        const singleEditable = Boolean(
            options.editable
            && Array.isArray(rules)
            && rules.length === 1
            && typeof options.onSaveRange === 'function'
            && rules[0]?.schedule
        );

        const segments = [];
        for (const r of rules || []) {
            if (r.enabled === false || !r.schedule || typeof r.schedule !== 'object') continue;
            if (r.mode !== 'block_all' && r.mode !== 'allowlist') continue;
            for (const slot of resolveRuleDaySlots(r, dayKey)) {
                if (!slot?.start || !slot?.end) continue;
                const sMin = parseMinutes(slot.start);
                const eMin = parseMinutes(slot.end);
                if (eMin <= sMin) continue;
                segments.push({
                    mode: r.mode,
                    start: slot.start,
                    end: slot.end,
                    sMin,
                    eMin,
                    note: r.note || '',
                });
            }
        }

        const wrap = domEl('div', 'hub-day-timeline');
        const track = domEl('div', 'hub-day-track' + (singleEditable ? ' is-editable' : ''));
        if (!singleEditable) {
            track.setAttribute('role', 'img');
            track.setAttribute('aria-label', tr('Oś doby 24h harmonogramu dostępu', '24-hour internet schedule timeline'));
        }

        const segLayer = domEl('div');
        track.append(segLayer);

        const pin = domEl('span', 'hub-day-now-pin');
        pin.style.left = `${((nowMins / 1440) * 100).toFixed(2)}%`;
        pin.title = `${tr('Teraz', 'Now')}: ${nowLabel}`;
        const pinTag = domEl('span', 'hub-day-now-tag', `${tr('TERAZ', 'NOW')} ${nowLabel}`);
        pin.append(pinTag);
        track.append(pin);

        const ticks = domEl('div', 'hub-day-ticks');
        for (const hr of ['00', '06', '12', '18', '24']) {
            ticks.append(domEl('span', '', hr));
        }

        const captionEl = domEl('div', 'hub-day-caption');

        const paintStaticSegments = () => {
            const nodes = segments.map(seg => {
                const segEl = domEl('span', 'hub-day-seg');
                segEl.dataset.mode = seg.mode;
                segEl.style.left = `${((seg.sMin / 1440) * 100).toFixed(2)}%`;
                segEl.style.width = `${Math.max(1.2, ((seg.eMin - seg.sMin) / 1440) * 100).toFixed(2)}%`;
                segEl.style.background = seg.mode === 'block_all' ? '#d2473a' : '#4470d6';
                const modeText = seg.mode === 'block_all'
                    ? tr('Blokada internetu', 'Internet blocked')
                    : tr('Tylko wybrane usługi', 'Approved services only');
                segEl.title = `${modeText}: ${seg.start}–${seg.end}${seg.note ? ' · ' + seg.note : ''}`;
                return segEl;
            });
            segLayer.replaceChildren(...nodes);

            const activeNow = segments.find(s => s.sMin <= nowMins && nowMins < s.eMin);
            const nextSeg = segments.filter(s => s.sMin > nowMins).sort((a, b) => a.sMin - b.sMin)[0];
            let captionText = tr('Teraz: pełny dostęp', 'Now: full access');
            if (activeNow) {
                captionText = activeNow.mode === 'block_all'
                    ? tr(`Teraz: blokada do ${activeNow.end}`, `Now: blocked until ${activeNow.end}`)
                    : tr(`Teraz: tryb wybranych usług do ${activeNow.end}`, `Now: allowlist until ${activeNow.end}`);
            } else if (nextSeg) {
                captionText += nextSeg.mode === 'block_all'
                    ? tr(` · Blokada od ${nextSeg.start}`, ` · Blocks at ${nextSeg.start}`)
                    : tr(` · Limit od ${nextSeg.start}`, ` · Allowlist at ${nextSeg.start}`);
            } else if (!segments.length) {
                captionText = tr('Dziś: pełny dostęp przez całą dobę', 'Today: full 24h access');
            }
            captionEl.textContent = captionText;
        };

        if (!singleEditable) {
            paintStaticSegments();
            wrap.append(track, ticks, captionEl);
            container.replaceChildren(wrap);
            return;
        }

        const rule = rules[0];
        const initial = extractRuleRange(rule, dayKey);
        const draft = {
            startMin: initial.startMin,
            endMin: initial.endMin,
            origStart: initial.startMin,
            origEnd: initial.endMin,
        };

        const makeHandle = (edge, labelPl, labelEn) => {
            const btn = domEl('button', 'hub-day-handle');
            btn.type = 'button';
            btn.dataset.edge = edge;
            btn.setAttribute('role', 'slider');
            btn.setAttribute('aria-label', tr(labelPl, labelEn));
            btn.setAttribute('aria-valuemin', '0');
            btn.setAttribute('aria-valuemax', '1439');
            const tip = domEl('span', 'hub-day-handle-tip', formatMinutes(edge === 'start' ? draft.startMin : draft.endMin));
            btn.append(tip);
            return { btn, tip };
        };

        const startHandle = makeHandle('start', 'Początek okna reguły', 'Rule window start');
        const endHandle = makeHandle('end', 'Koniec okna reguły', 'Rule window end');
        track.append(startHandle.btn, endHandle.btn);

        const editor = domEl('div', 'hub-day-editor');
        const startInput = domEl('input', 'hub-day-time-input');
        startInput.type = 'time';
        startInput.step = '300';
        startInput.dataset.edge = 'start';
        const endInput = domEl('input', 'hub-day-time-input');
        endInput.type = 'time';
        endInput.step = '300';
        endInput.dataset.edge = 'end';

        const startLbl = domEl('label', 'hub-day-time-label', domEl('span', '', tr('Od', 'From')), startInput);
        const endLbl = domEl('label', 'hub-day-time-label', domEl('span', '', tr('Do', 'To')), endInput);

        const saveBtn = domEl('button', 'hub-btn hub-btn-xs hub-btn-primary', tr('Zapisz godziny', 'Save hours'));
        saveBtn.type = 'button';
        const resetBtn = domEl('button', 'hub-btn hub-btn-xs hub-btn-ghost', tr('Cofnij zmianę', 'Reset'));
        resetBtn.type = 'button';
        resetBtn.hidden = true;

        editor.append(startLbl, endLbl, saveBtn, resetBtn);

        const syncEditableUI = () => {
            const sStr = formatMinutes(draft.startMin);
            const eStr = formatMinutes(draft.endMin);
            const color = rule.mode === 'block_all' ? '#d2473a' : '#4470d6';
            const modeLabel = rule.mode === 'block_all'
                ? tr('Blokada internetu', 'Internet blocked')
                : tr('Tylko wybrane usługi', 'Approved services only');

            const segRanges = draft.startMin < draft.endMin
                ? [[draft.startMin, draft.endMin]]
                : draft.startMin > draft.endMin
                    ? [[0, draft.endMin], [draft.startMin, 1440]]
                    : [];

            segLayer.replaceChildren(...segRanges.map(([a, b]) => {
                const segEl = domEl('span', 'hub-day-seg');
                segEl.dataset.mode = rule.mode;
                segEl.style.left = `${((a / 1440) * 100).toFixed(2)}%`;
                segEl.style.width = `${Math.max(1.2, ((b - a) / 1440) * 100).toFixed(2)}%`;
                segEl.style.background = color;
                segEl.title = `${modeLabel}: ${sStr}–${eStr}`;
                return segEl;
            }));

            startHandle.btn.style.left = `${((draft.startMin / 1440) * 100).toFixed(2)}%`;
            startHandle.btn.setAttribute('aria-valuenow', String(draft.startMin));
            startHandle.btn.setAttribute('aria-valuetext', sStr);
            startHandle.btn.title = `${tr('Początek', 'Start')}: ${sStr}`;
            startHandle.tip.textContent = sStr;

            endHandle.btn.style.left = `${((draft.endMin / 1440) * 100).toFixed(2)}%`;
            endHandle.btn.setAttribute('aria-valuenow', String(draft.endMin));
            endHandle.btn.setAttribute('aria-valuetext', eStr);
            endHandle.btn.title = `${tr('Koniec', 'End')}: ${eStr}`;
            endHandle.tip.textContent = eStr;

            if (document.activeElement !== startInput) startInput.value = sStr;
            if (document.activeElement !== endInput) endInput.value = eStr;

            const dirty = draft.startMin !== draft.origStart || draft.endMin !== draft.origEnd;
            const valid = draft.startMin !== draft.endMin;
            saveBtn.disabled = !dirty || !valid;
            resetBtn.hidden = !dirty;

            captionEl.textContent = valid
                ? `${modeLabel}: ${sStr}–${eStr}${draft.startMin > draft.endMin ? ' (' + tr('przez noc', 'overnight') + ')' : ''}${dirty ? ' · ' + tr('niezapisano', 'unsaved') : ''}`
                : tr('Godzina początku i końca nie mogą być takie same', 'Start and end time must differ');
        };

        const bindHandleEvents = (handleObj, edge) => {
            const setEdgeMinutes = mins => {
                const clamped = Math.max(0, Math.min(1425, Math.round(mins / 15) * 15));
                if (edge === 'start') draft.startMin = clamped;
                else draft.endMin = clamped;
                syncEditableUI();
            };

            handleObj.btn.addEventListener('pointerdown', ev => {
                ev.preventDefault();
                ev.stopPropagation();
                handleObj.btn.classList.add('is-dragging');
                handleObj.btn.setPointerCapture?.(ev.pointerId);

                const onMove = moveEv => {
                    const rect = track.getBoundingClientRect();
                    if (!rect.width) return;
                    const ratio = Math.max(0, Math.min(1, (moveEv.clientX - rect.left) / rect.width));
                    setEdgeMinutes(ratio * 1440);
                };
                const onUp = () => {
                    handleObj.btn.classList.remove('is-dragging');
                    window.removeEventListener('pointermove', onMove);
                    window.removeEventListener('pointerup', onUp);
                    window.removeEventListener('pointercancel', onUp);
                };
                window.addEventListener('pointermove', onMove);
                window.addEventListener('pointerup', onUp);
                window.addEventListener('pointercancel', onUp);
            });

            handleObj.btn.addEventListener('keydown', ev => {
                const step = ev.shiftKey ? 60 : 15;
                if (ev.key === 'ArrowRight' || ev.key === 'ArrowUp') {
                    ev.preventDefault();
                    setEdgeMinutes((edge === 'start' ? draft.startMin : draft.endMin) + step);
                } else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowDown') {
                    ev.preventDefault();
                    setEdgeMinutes((edge === 'start' ? draft.startMin : draft.endMin) - step);
                }
            });
        };

        bindHandleEvents(startHandle, 'start');
        bindHandleEvents(endHandle, 'end');

        const bindTimeInput = (inputEl, edge) => {
            const applyVal = () => {
                if (!/^\d{2}:\d{2}$/.test(inputEl.value)) return;
                const [hh, mm] = inputEl.value.split(':').map(n => parseInt(n, 10));
                const mins = Math.max(0, Math.min(1439, hh * 60 + mm));
                if (edge === 'start') draft.startMin = mins;
                else draft.endMin = mins;
                syncEditableUI();
            };
            inputEl.addEventListener('input', applyVal);
            inputEl.addEventListener('change', applyVal);
            inputEl.addEventListener('keydown', ev => {
                if (ev.key === 'Enter') {
                    ev.preventDefault();
                    applyVal();
                    if (!saveBtn.disabled) saveBtn.click();
                }
            });
        };

        bindTimeInput(startInput, 'start');
        bindTimeInput(endInput, 'end');

        resetBtn.addEventListener('click', () => {
            draft.startMin = draft.origStart;
            draft.endMin = draft.origEnd;
            syncEditableUI();
        });

        saveBtn.addEventListener('click', () => {
            if (draft.startMin === draft.endMin) return;
            options.onSaveRange(formatMinutes(draft.startMin), formatMinutes(draft.endMin), saveBtn);
        });

        syncEditableUI();
        wrap.append(track, ticks, captionEl, editor);
        container.replaceChildren(wrap);
    }

    function renderActivityHudTimeline(container, events, options = {}) {
        if (!container) return;
        const { dayKey, nowMins, nowLabel } = getTzClock();
        const isPl = (document.documentElement.lang || 'pl').toLowerCase().startsWith('pl');
        const tr = options.tr || ((pl, en) => (isPl ? pl : en));
        const list = Array.isArray(events) ? events : [];

        const catOrder = ['block', 'auth', 'shield', 'device'];
        const catLabels = {
            block: tr('Blokada', 'Block'),
            auth: tr('Logowanie', 'Login'),
            shield: tr('Tarcza', 'Shield'),
            device: tr('Urządzenie', 'Device'),
        };
        const catColors = {
            block: '#d2473a',
            auth: '#4470d6',
            shield: '#2f8c58',
            device: '#c07a10',
        };

        const parsed = list.map((ev, idx) => {
            const mins = typeof ev.minutes === 'number' ? Math.max(0, Math.min(1439, ev.minutes)) : 600;
            const timeStr = ev.timeLabel || formatMinutes(mins);
            const hour = Math.max(0, Math.min(23, Math.floor(mins / 60)));
            const cat = catColors[ev.cat] ? ev.cat : 'auth';
            return { ...ev, idx, mins, timeStr, hour, cat };
        }).sort((a, b) => (b.mins - a.mins) || String(b.timestamp || '').localeCompare(String(a.timestamp || '')));

        const buckets = Array.from({ length: 24 }, () => []);
        for (const ev of parsed) {
            buckets[ev.hour].push(ev);
        }
        const maxBucketCount = Math.max(1, ...buckets.map(b => b.length));
        const activeHours = [];
        for (let h = 0; h < 24; h++) {
            if (buckets[h].length > 0) activeHours.push(h);
        }

        const railWrap = domEl('div', 'hub-hud-rail-wrap');
        const rail = domEl('div', 'hub-hud-rail');
        const slotBtns = new Map();

        for (let h = 0; h < 24; h++) {
            const b = buckets[h];
            const slot = domEl('button', 'hub-hud-slot');
            slot.type = 'button';
            slot.dataset.hour = String(h);
            const hPad = String(h).padStart(2, '0');
            if (!b.length) {
                slot.disabled = true;
                slot.title = `${hPad}:00–${hPad}:59 · ${tr('brak zdarzeń', 'no events')}`;
                slot.setAttribute('aria-label', `${hPad}:00 ${tr('brak zdarzeń', 'no events')}`);
            } else {
                slot.title = `${hPad}:00–${hPad}:59 · ${b.length} ${tr('zdarzeń', 'events')}`;
                slot.setAttribute('aria-label', `${hPad}:00–${hPad}:59 · ${b.length}`);
            }

            const bar = domEl('span', 'hub-hud-slot-bar');
            if (b.length) {
                const totalH = Math.round(6 + (b.length / maxBucketCount) * 20);
                bar.style.height = `${totalH}px`;
                const countsByCat = {};
                for (const item of b) countsByCat[item.cat] = (countsByCat[item.cat] || 0) + 1;
                for (const cat of catOrder) {
                    const cnt = countsByCat[cat] || 0;
                    if (!cnt) continue;
                    const seg = domEl('span', 'hub-hud-slot-seg');
                    seg.dataset.cat = cat;
                    seg.style.height = `${Math.max(2, Math.round((cnt / b.length) * totalH))}px`;
                    bar.append(seg);
                }
            } else {
                bar.style.height = '3px';
            }

            slot.append(bar);
            rail.append(slot);
            slotBtns.set(h, slot);
        }

        const schedStrip = domEl('div', 'hub-hud-sched-strip');
        for (const r of options.scheduleRules || []) {
            if (r.enabled === false) continue;
            for (const slot of resolveRuleDaySlots(r, dayKey)) {
                const sMin = parseMinutes(slot.start);
                const eMin = parseMinutes(slot.end);
                if (eMin <= sMin) continue;
                const band = domEl('div', 'hub-hud-band');
                band.style.left = `${((sMin / 1440) * 100).toFixed(2)}%`;
                band.style.width = `${Math.max(1, ((eMin - sMin) / 1440) * 100).toFixed(2)}%`;
                band.style.background = r.mode === 'block_all' ? '#d2473a' : '#4470d6';
                schedStrip.append(band);
            }
        }
        const nowPin = domEl('div', 'hub-hud-now');
        nowPin.style.left = `${((nowMins / 1440) * 100).toFixed(2)}%`;
        nowPin.title = `${tr('Teraz', 'Now')}: ${nowLabel}`;
        nowPin.append(domEl('span', 'hub-day-now-tag', `${tr('TERAZ', 'NOW')} ${nowLabel}`));
        schedStrip.append(nowPin);

        const ticks = domEl('div', 'hub-hud-ticks');
        for (const hr of ['00:00', '06:00', '12:00', '18:00', '24:00']) {
            ticks.append(domEl('span', '', hr));
        }
        railWrap.append(rail, schedStrip, ticks);

        const readout = domEl('div', 'hub-hud-single-readout');
        if (!parsed.length) {
            readout.append(
                domEl('div', 'hub-hud-readout-main',
                    domEl('span', 'hub-muted', tr('Brak zdarzeń w tym filtrze osi doby.', 'No events matching this timeline filter.'))
                )
            );
            container.replaceChildren(railWrap, readout);
            return;
        }

        let selectedHour = activeHours.reduce((best, h) => {
            if (best === null) return h;
            if (buckets[h].length > buckets[best].length) return h;
            if (buckets[h].length === buckets[best].length && h > best) return h;
            return best;
        }, activeHours[0]);
        let eventPos = 0;

        const paintSingleReadout = () => {
            for (const [h, sb] of slotBtns) {
                sb.classList.toggle('is-selected', h === selectedHour);
            }
            const bucket = buckets[selectedHour] || parsed;
            if (eventPos >= bucket.length) eventPos = 0;
            if (eventPos < 0) eventPos = bucket.length - 1;
            const ev = bucket[eventPos];

            const dot = domEl('span', 'hub-hud-dot');
            dot.dataset.cat = ev.cat;
            const badge = domEl('span', 'hub-pill-tag', catLabels[ev.cat] || 'Info');
            badge.dataset.tone = ev.cat === 'block' ? 'danger' : ev.cat === 'shield' ? 'ok' : ev.cat === 'device' ? 'warn' : 'info';
            const titleEl = domEl('strong', '', ev.title);
            titleEl.title = `${ev.timeStr} · ${ev.title}${ev.detail ? ' — ' + ev.detail : ''}`;

            const main = domEl('div', 'hub-hud-readout-main',
                dot,
                domEl('span', 'hub-hud-time-badge', ev.timeStr),
                badge,
                titleEl
            );

            const controls = domEl('div', 'hub-hud-readout-controls');
            if (bucket.length > 1) {
                const prevBtn = domEl('button', 'hub-btn hub-btn-xs hub-btn-ghost', '←');
                prevBtn.type = 'button';
                prevBtn.title = tr('Poprzednie zdarzenie w tej godzinie', 'Previous event in hour');
                prevBtn.addEventListener('click', () => {
                    eventPos = (eventPos - 1 + bucket.length) % bucket.length;
                    paintSingleReadout();
                });

                const nextBtn = domEl('button', 'hub-btn hub-btn-xs hub-btn-ghost', '→');
                nextBtn.type = 'button';
                nextBtn.title = tr('Następne zdarzenie w tej godzinie', 'Next event in hour');
                nextBtn.addEventListener('click', () => {
                    eventPos = (eventPos + 1) % bucket.length;
                    paintSingleReadout();
                });

                controls.append(
                    prevBtn,
                    domEl('span', 'hub-hud-counter', `${eventPos + 1}/${bucket.length}`),
                    nextBtn
                );
            }

            if (typeof options.onAction === 'function') {
                const actBtn = domEl('button', 'hub-btn hub-btn-xs hub-btn-ghost', ev.actionLabel || tr('Szczegóły →', 'Details →'));
                actBtn.type = 'button';
                actBtn.addEventListener('click', () => options.onAction(ev));
                controls.append(actBtn);
            }

            if (typeof options.onOpenLog === 'function') {
                const logBtn = domEl('button', 'hub-btn hub-btn-xs hub-btn-ghost', tr('Dziennik →', 'Log →'));
                logBtn.type = 'button';
                logBtn.addEventListener('click', () => options.onOpenLog());
                controls.append(logBtn);
            }

            readout.replaceChildren(main, controls);
        };

        for (const h of activeHours) {
            slotBtns.get(h)?.addEventListener('click', () => {
                selectedHour = h;
                eventPos = 0;
                paintSingleReadout();
            });
        }

        paintSingleReadout();
        container.replaceChildren(railWrap, readout);
    }

    window.GadnetHubCharts = {
        renderSparkline,
        renderProportionalBar,
        renderBarBreakdown,
        renderTrendChart,
        renderGaugeRing,
        renderDayTimeline24h,
        renderActivityHudTimeline,
    };
})();
