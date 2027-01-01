(() => {
    'use strict';

    const LAYER_VERSION = new URL(document.currentScript?.src || location.href).searchParams.get('v');
    const layerQuery = LAYER_VERSION ? `?v=${encodeURIComponent(LAYER_VERSION)}` : '';

    const MASCOT_LIVELY_MS = 20000;
    const BLINK_MS = 560;
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const mascot = { figures: new Set(), motion: 'calm', mood: 'idle', calmTimer: 0, blinkTimer: 0, woken: false, greeted: false };

    const mountedMascots = new WeakSet();
    function mascotFigures() {
        for (const f of mascot.figures) {
            if (f.isConnected) mountedMascots.add(f);
            else if (mountedMascots.has(f)) mascot.figures.delete(f);
        }
        return [...mascot.figures];
    }

    function visibleMascot() {
        return mascotFigures().find(f => f.offsetParent);
    }

    function el(tag, cls) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        return node;
    }

    const PARTS = ['eyes', 'pupil-far', 'pupil-near', 'lids-top', 'lids-bottom', 'tail', 'body', 'forearm', 'arm', 'shoulder'];
    const PERCH_PARTS = ['tail', 'body', 'eyes', 'pupil-far', 'pupil-near', 'lids-top', 'lids-bottom', 'head'];

    let gazeSpots = () => [];

    function buildMascot(variant = 'stand') {
        const base = document.body.dataset.mascotBase || '';
        const perch = variant === 'perch';
        const figure = el('div', perch ? 'hub-mascot hub-mascot--perch' : 'hub-mascot');
        figure.setAttribute('aria-hidden', 'true');
        figure.dataset.motion = mascot.motion;
        figure.dataset.mood = mascot.mood;
        const layer = part => {
            if (part === 'body') return bodyCanvas(figure, `${base}/chameleon-${perch ? 'perch-' : ''}body.png${layerQuery}`, perch);
            const img = el('img', `hub-mascot-${part}`);
            img.src = `${base}/chameleon-${perch ? 'perch-' : ''}${part}.png${layerQuery}`;
            img.alt = '';
            img.width = perch ? 286 : 240;
            img.height = perch ? 176 : 288;
            img.decoding = 'async';
            return img;
        };
        const rig = el('div', 'hub-mascot-rig');
        if (perch) {
            const skull = el('div', 'hub-mascot-skull');
            skull.append(...PERCH_PARTS.slice(2).map(layer));
            rig.append(...PERCH_PARTS.slice(0, 2).map(layer), skull);
        } else {
            rig.append(...PARTS.map(layer));
        }
        figure.append(rig);
        mascot.figures.add(figure);
        if (!mascot.woken) {
            mascot.woken = true;
            wakeMascot();
        }
        if (!perch && !mascot.greeted) {
            mascot.greeted = true;
            greetOnce(figure);
        }
        ensureMascotGaze();
        return figure;
    }

    const PUFF = {
        stand: { size: [480, 576], from: 0.41, to: 0.86, fixed: 0.42, grow: 0.16, peak: 2 },
        perch: { size: [572, 352], from: 0.22, to: 0.88, fixed: 0.66, grow: 0.12, peak: 1 },
    };
    const PUFF_IN_MS = 420;
    const PUFF_OUT_MS = 620;
    const ALERT_PUFF_MS = 3500;
    const air = { level: 0, until: 0, raf: 0, last: 0 };
    const bodies = new WeakMap();

    function bodyCanvas(figure, src, perch) {
        const shape = perch ? PUFF.perch : PUFF.stand;
        const canvas = el('canvas', 'hub-mascot-body');
        [canvas.width, canvas.height] = shape.size;
        const image = new Image();
        bodies.set(figure, { canvas, image, shape, perch, painted: -1 });
        image.addEventListener('load', () => paintBody(figure, true));
        image.src = src;
        return canvas;
    }

    function paintBody(figure, force = false) {
        const body = bodies.get(figure);
        if (!body?.image.complete || !body.image.naturalWidth) return;
        if (!force && !figure.offsetParent) return;
        if (!force && Math.abs(body.painted - air.level) < 0.001) return;
        const { canvas, image, shape, perch } = body;
        const [w, h] = shape.size;
        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, w, h);
        const lines = perch ? w : h;
        const step = 2;
        for (let i = 0; i < lines; i += step) {
            const span = Math.min(step, lines - i);
            const t = ((i + span / 2) / lines - shape.from) / (shape.to - shape.from);
            const k = 1 + (t > 0 && t < 1 ? shape.grow * air.level * Math.sin(Math.PI * t) ** shape.peak : 0);
            if (perch) {
                const belly = Math.round(h * shape.fixed);
                ctx.drawImage(image, i, 0, span, belly, i, belly * (1 - k), span, belly * k);
                ctx.drawImage(image, i, belly, span, h - belly, i, belly, span, h - belly);
            } else {
                ctx.drawImage(image, 0, i, w, span, w * shape.fixed * (1 - k), i, w * k, span);
            }
        }
        body.painted = air.level;
        figure.style.setProperty('--puff', air.level.toFixed(3));
    }

    function airWanted(now) {
        if (reduceMotion.matches) return 0;
        if (now < air.until) return 1;
        const f = visibleMascot();
        if (!f) return 0;
        if (f.classList.contains('is-hovered') || f.closest('button')?.matches(':focus-visible')) {
            return 0.38;
        }
        return 0.14 * (Number(f.style.getPropertyValue('--near')) || 0);
    }

    function tickAir(now) {
        air.raf = 0;
        const dt = air.last ? Math.min(64, now - air.last) : 16;
        air.last = now;
        const wanted = airWanted(now);
        const left = wanted - air.level;
        air.level += left * (1 - Math.exp(-dt / (left > 0 ? PUFF_IN_MS : PUFF_OUT_MS)));
        const settled = Math.abs(left) < 0.004;
        if (settled) air.level = wanted;
        for (const f of mascotFigures()) {
            if (f.offsetParent) paintBody(f);
        }
        const holding = mascot.motion === 'lively' && wanted > 0.8;
        if (!settled || holding || now < air.until) air.raf = requestAnimationFrame(tickAir);
        else air.last = 0;
    }

    function ensureAir() {
        if (!air.raf) air.raf = requestAnimationFrame(tickAir);
    }

    function greetOnce(figure) {
        try {
            if (sessionStorage.getItem('gadnet-hub-mascot-greeted')) return;
            sessionStorage.setItem('gadnet-hub-mascot-greeted', '1');
        } catch (_) {}
        setTimeout(() => waveMascot(figure), 500);
    }

    function waveMascot(figure) {
        if (!figure) return;
        const cls = figure.classList.contains('hub-mascot--perch') ? 'is-wagging' : 'is-waving';
        playOnce(cls, ACTS[cls], [figure]);
    }

    function setMascotMotion(motion) {
        mascot.motion = reduceMotion.matches ? 'calm' : motion;
        for (const f of mascotFigures()) f.dataset.motion = mascot.motion;
        scheduleBlink();
        ensureMascotGaze();
    }

    function wakeMascot() {
        clearTimeout(mascot.calmTimer);
        setMascotMotion('lively');
        mascot.calmTimer = setTimeout(() => setMascotMotion('calm'), MASCOT_LIVELY_MS);
    }

    function setMascotMood(mood) {
        if (mascot.mood === mood) return;
        mascot.mood = mood;
        for (const f of mascotFigures()) f.dataset.mood = mood;
        if (mood === 'alert' && !reduceMotion.matches) {
            air.until = performance.now() + ALERT_PUFF_MS;
            ensureAir();
        }
        if (mood !== 'thinking') wakeMascot();
        ensureMascotGaze();
    }

    const ACTS = { 'is-waving': 2800, 'is-tickled': 1800, 'is-wagging': 2600, 'is-happy': 2000 };
    const acting = new WeakMap();

    function playOnce(cls, ms, figures = mascotFigures()) {
        if (reduceMotion.matches) return;
        for (const f of figures) {
            clearTimeout(acting.get(f));
            f.classList.remove(...Object.keys(ACTS));
            void f.offsetWidth;
            f.classList.add(cls);
            acting.set(f, setTimeout(() => f.classList.remove(cls), ms));
        }
    }

    function celebrateMascot() {
        if (reduceMotion.matches) return;
        playOnce('is-happy', ACTS['is-happy']);
        wakeMascot();
    }

    function blinkMascot(twice = false) {
        const f = visibleMascot();
        if (!f || reduceMotion.matches || f.classList.contains('is-blinking') || f.classList.contains('is-stroked')) return;
        f.classList.add('is-blinking');
        setTimeout(() => {
            f.classList.remove('is-blinking');
            if (twice) setTimeout(() => blinkMascot(false), 220);
        }, BLINK_MS);
    }

    function scheduleBlink() {
        clearTimeout(mascot.blinkTimer);
        if (mascot.motion !== 'lively') return;
        mascot.blinkTimer = setTimeout(() => {
            blinkMascot(Math.random() < 0.15);
            scheduleBlink();
        }, 2000 + Math.random() * 5000);
    }

    reduceMotion.addEventListener?.('change', () => {
        if (reduceMotion.matches) {
            cancelAnimationFrame(air.raf);
            air.raf = 0;
            air.last = 0;
            air.until = 0;
            air.level = 0;
            leaveMascot();
            for (const f of mascotFigures()) {
                clearTimeout(acting.get(f));
                f.classList.remove(...Object.keys(ACTS), 'is-blinking');
                clearFigurePlay(f);
                for (const eye of EYES) {
                    const pupil = f.querySelector(`.hub-mascot-${eye.part}`);
                    if (pupil) pupil.style.translate = '';
                }
                paintBody(f, true);
            }
            for (const eye of EYES) {
                eye.x = eye.y = eye.aimX = eye.aimY = 0;
                eye.fast = false;
            }
        }
        setMascotMotion(reduceMotion.matches ? 'calm' : mascot.motion);
    });

    const GAZE_POINTER_HOLD_MS = 3500;
    let lookTarget = null;
    const gaze = { pointer: null, lastInput: 0, scanAt: 0, scanIdx: 0, apart: false, raf: 0, wake: 0, last: 0 };
    const EYES = [
        { part: 'pupil-near', stand: [0.4, 0.23, 2.6, 1.9], perch: [0.257, 0.365, 2.2, 2.9], x: 0, y: 0, aimX: 0, aimY: 0, fast: false },
        { part: 'pupil-far', stand: [0.155, 0.212, 1.3, 1.6], perch: [0.053, 0.335, 1.05, 2.5], x: 0, y: 0, aimX: 0, aimY: 0, fast: false },
    ];
    for (const type of ['pointermove', 'pointerdown']) {
        window.addEventListener(type, e => {
            if (reduceMotion.matches || !mascot.figures.size) return;
            gaze.pointer = { x: e.clientX, y: e.clientY };
            gaze.lastInput = performance.now();
            ensureMascotGaze();
        }, { passive: true });
    }
    for (const type of ['scroll', 'resize']) {
        window.addEventListener(type, () => { if (mascot.figures.size) ensureMascotGaze(); }, { passive: true });
    }

    function gazeTargetPoint(now, eye, far) {
        const still = reduceMotion.matches;
        const scan = (hold, spread) => {
            if (now <= gaze.scanAt) return;
            gaze.scanIdx += 1;
            gaze.scanAt = now + hold + Math.random() * spread;
            gaze.apart = Math.random() < 0.35;
        };
        if (mascot.mood === 'thinking' && !still) {
            scan(1300, 900);
            return { x: eye.x + (gaze.scanIdx % 2 ? 220 : -90), y: eye.y - 240 };
        }
        if (!still && lookTarget && lookTarget.isConnected && lookTarget.offsetParent) {
            const r = lookTarget.getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        }
        if (!still && gaze.pointer && now - gaze.lastInput < GAZE_POINTER_HOLD_MS) return gaze.pointer;
        const spots = gazeSpots().filter(Boolean);
        if (!spots.length) return null;
        let spot = spots[spots.length - 1];
        if (!still && mascot.motion === 'lively') {
            scan(2200, 1600);
            spot = spots[(gaze.scanIdx + (far && gaze.apart ? 1 : 0)) % spots.length];
        }
        const r = spot.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    }

    function nextGazeChange(now) {
        if (reduceMotion.matches) return 0;
        if (gaze.pointer && now - gaze.lastInput < GAZE_POINTER_HOLD_MS) return gaze.lastInput + GAZE_POINTER_HOLD_MS;
        if (mascot.mood === 'thinking' || mascot.motion === 'lively') return gaze.scanAt;
        return 0;
    }

    function moveEye(eye, figure, box, now, dt) {
        const pupil = figure.querySelector(`.hub-mascot-${eye.part}`);
        if (!pupil) return 0;
        const [cx, cy, reachX, reachY] = figure.classList.contains('hub-mascot--perch') ? eye.perch : eye.stand;
        const at = { x: box.left + box.width * cx, y: box.top + box.height * cy };
        const target = gazeTargetPoint(now, at, eye === EYES[1]);
        let tx = 0;
        let ty = 0;
        if (target) {
            const dx = target.x - at.x;
            const dy = target.y - at.y;
            const dist = Math.hypot(dx, dy) || 1;
            const reach = Math.min(1, dist / 140);
            tx = (dx / dist) * reach;
            ty = (dy / dist) * reach;
        }
        if (Math.hypot(tx - eye.aimX, ty - eye.aimY) > 0.5) {
            eye.fast = true;
            if (eye === EYES[0] && Math.random() < 0.3) blinkMascot();
        }
        eye.aimX = tx;
        eye.aimY = ty;
        const tau = reduceMotion.matches ? 0 : (eye.fast ? 35 : 110);
        const k = tau ? 1 - Math.exp(-dt / tau) : 1;
        eye.x += (tx - eye.x) * k;
        eye.y += (ty - eye.y) * k;
        const err = Math.hypot(tx - eye.x, ty - eye.y);
        if (err < 0.05) eye.fast = false;
        pupil.style.translate = `${(eye.x * reachX).toFixed(3)}% ${(eye.y * reachY).toFixed(3)}%`;
        return err;
    }

    function tickMascotGaze(now) {
        gaze.raf = 0;
        const figure = visibleMascot();
        const rig = figure?.querySelector('.hub-mascot-rig');
        if (!rig) {
            gaze.last = 0;
            return;
        }
        const dt = gaze.last ? Math.min(64, now - gaze.last) : 16;
        gaze.last = now;
        const box = rig.getBoundingClientRect();
        const err = Math.max(...EYES.map(eye => moveEye(eye, figure, box, now, dt)));
        if (err > 0.003) {
            gaze.raf = requestAnimationFrame(tickMascotGaze);
            return;
        }
        gaze.last = 0;
        const wakeAt = nextGazeChange(now);
        if (wakeAt) gaze.wake = setTimeout(ensureMascotGaze, Math.max(16, wakeAt - now));
    }

    function ensureMascotGaze() {
        const f = visibleMascot();
        if (f) paintBody(f);
        clearTimeout(gaze.wake);
        if (!gaze.raf) gaze.raf = requestAnimationFrame(tickMascotGaze);
    }

    const NEAR_PX = 170;
    const HELLO_EVERY_MS = 15000;
    const STROKE_PX = 65;
    const STROKE_REST_MS = 900;
    const TOUCH_REST_MS = 1500;
    const play = { figure: null, zone: '', travelled: 0, helloAt: -HELLO_EVERY_MS, actAt: 0, x: 0, y: 0, raf: 0, event: null, strokeTimer: 0, touchTimer: 0 };

    function zoneAt(figure, fx, fy) {
        if (figure.classList.contains('hub-mascot--perch')) {
            if (fx < 0.42 && fy < 0.75) return 'head';
            return fx > 0.72 ? 'tail' : 'belly';
        }
        if (fx < 0.24 && fy > 0.35 && fy < 0.62) return 'hand';
        if (fy < 0.46) return fx < 0.6 ? 'head' : '';
        return fx > 0.64 ? 'tail' : 'belly';
    }

    function stroke(figure) {
        figure.classList.add('is-stroked');
        clearTimeout(play.strokeTimer);
        play.strokeTimer = setTimeout(() => figure.classList.remove('is-stroked'), STROKE_REST_MS);
    }

    function clearFigurePlay(figure) {
        if (!figure) return;
        figure.classList.remove('is-hovered', 'is-stroked');
        figure.style.removeProperty('--near');
        figure.style.removeProperty('--lean');
    }

    function leaveMascot() {
        clearTimeout(play.touchTimer);
        const f = play.figure;
        play.figure = null;
        play.zone = '';
        f?.classList.remove('is-hovered', 'is-stroked');
        ensureAir();
    }

    function arriveAt(figure, now) {
        leaveMascot();
        play.figure = figure;
        play.travelled = 0;
        figure.classList.add('is-hovered');
        wakeMascot();
        ensureAir();
        if (now - play.helloAt < HELLO_EVERY_MS) return;
        play.helloAt = now;
        react(figure, figure.classList.contains('hub-mascot--perch') ? 'tail' : 'hand', now);
    }

    function react(figure, zone, now = performance.now()) {
        if (reduceMotion.matches || !figure) return;
        if (zone === 'head') {
            stroke(figure);
            return;
        }
        const cls = { hand: 'is-waving', belly: 'is-tickled', tail: 'is-wagging' }[zone];
        if (!cls) return;
        if (figure.classList.contains(cls) && now - play.actAt < ACTS[cls]) return;
        play.actAt = now;
        playOnce(cls, ACTS[cls], [figure]);
    }

    function followPointer(now) {
        play.raf = 0;
        const e = play.event;
        const figure = visibleMascot();
        if (play.figure && play.figure !== figure) {
            clearFigurePlay(play.figure);
            leaveMascot();
        }
        if (!e || !figure || reduceMotion.matches) {
            if (play.figure) {
                clearFigurePlay(play.figure);
                leaveMascot();
            }
            return;
        }
        const box = figure.getBoundingClientRect();
        const dx = Math.max(box.left - e.x, 0, e.x - box.right);
        const dy = Math.max(box.top - e.y, 0, e.y - box.bottom);
        const near = e.touch ? 0 : Math.max(0, 1 - Math.hypot(dx, dy) / NEAR_PX);
        const side = Math.max(-1, Math.min(1, (e.x - box.left - box.width / 2) / box.width));
        const host = figure.closest('button') || figure;
        const inside = e.target instanceof Node && host.contains(e.target);
        const isPerch = figure.classList.contains('hub-mascot--perch');
        const lean = (!inside && isPerch && near > 0 && Math.abs(side) >= 0.25) ? near * side * 0.5 : 0;
        figure.style.setProperty('--near', near.toFixed(3));
        figure.style.setProperty('--lean', lean.toFixed(3));
        if (Math.abs(airWanted(now) - air.level) > 0.004) ensureAir();
        if (!inside) {
            if (play.figure) leaveMascot();
            return;
        }
        if (play.figure !== figure) arriveAt(figure, now);
        else play.travelled += Math.hypot(e.x - play.x, e.y - play.y);
        play.x = e.x;
        play.y = e.y;
        const zone = zoneAt(figure, (e.x - box.left) / box.width, (e.y - box.top) / box.height);
        if (zone !== play.zone) {
            play.zone = zone;
            play.travelled = 0;
        }
        if ((zone === 'head' || zone === 'tail') && play.travelled > STROKE_PX) {
            play.travelled = 0;
            react(figure, zone, now);
        }
        if (e.touch) {
            clearTimeout(play.touchTimer);
            play.touchTimer = setTimeout(leaveMascot, TOUCH_REST_MS);
        }
    }

    for (const type of ['pointermove', 'pointerdown']) {
        window.addEventListener(type, e => {
            if (reduceMotion.matches || !mascot.figures.size) return;
            play.event = { x: e.clientX, y: e.clientY, target: e.target, touch: e.pointerType === 'touch' };
            if (!play.raf) play.raf = requestAnimationFrame(followPointer);
        }, { passive: true });
    }
    document.documentElement.addEventListener('pointerleave', () => {
        play.event = null;
        leaveMascot();
        for (const f of mascotFigures()) clearFigurePlay(f);
        ensureAir();
    });
    for (const type of ['focusin', 'focusout']) {
        window.addEventListener(type, () => { if (mascot.figures.size) ensureAir(); });
    }

    window.GadnetHubMascot = Object.freeze({
        parts: PARTS,
        build: buildMascot,
        wake: wakeMascot,
        calm: () => { clearTimeout(mascot.calmTimer); setMascotMotion('calm'); },
        setMood: setMascotMood,
        celebrate: celebrateMascot,
        blink: blinkMascot,
        wave: () => waveMascot(visibleMascot()),
        react: zone => react(visibleMascot(), zone),
        ensureGaze: ensureMascotGaze,
        setLookTarget: node => {
            lookTarget = (typeof Element !== 'undefined' && node instanceof Element) ? node : null;
            ensureMascotGaze();
        },
        setGazeSpots: fn => { gazeSpots = typeof fn === 'function' ? fn : () => []; },
        state: () => ({ motion: mascot.motion, mood: mascot.mood, reducedMotion: reduceMotion.matches }),
    });
})();
