'use strict';

const assert = require('node:assert/strict');
global.window = global;
require('../../router/api/static/js/admin-dashboard.js');
global.getComputedStyle = card => ({
    getPropertyValue: name => name === '--bento-col-span' ? String(card.span) : String(card.start || '')
});

const cards = [400, 100, 150, 80, 200, 90, 120].map(height => ({
    height, span: 1, dataset: {}, style: {},
    classList: { contains: name => name === 'bento-card' },
    getBoundingClientRect() { return { height: this.height }; }
}));
const manager = Object.create(BentoCardManager.prototype);
manager.gridElement = { children: cards, offsetParent: {}, style: {} };
manager._masonryInit = true;
let columns = 3;
let colWidth = 200;
manager._readGridMetrics = () => ({
    colCount: columns, colWidth, contentWidth: columns * colWidth + (columns - 1) * 20,
    gap: 20, padLeft: 16, padTop: 12, padBottom: 12
});

function layout() {
    manager._applyMasonry();
    const visible = cards.filter(card => !card.hidden);
    for (const [i, card] of visible.entries()) {
        for (const other of visible.slice(i + 1)) {
            const x = parseFloat(card.style.left), y = parseFloat(card.style.top);
            const ox = parseFloat(other.style.left), oy = parseFloat(other.style.top);
            assert.ok(x + parseFloat(card.style.width) <= ox || ox + parseFloat(other.style.width) <= x ||
                y + card.height <= oy || oy + other.height <= y, 'cards must never overlap');
        }
    }
    return visible.map(card => card.dataset.col);
}

for (columns of [3, 2, 3]) {
    for (const span of [1, 2, 3]) {
        cards[2].span = span;
        cards[4].start = 2;
        const before = layout();
        for (const height of [40, 900, 175]) {
            cards[0].height = height;
            cards[1].height = 1000 - height;
            colWidth = 260 - height / 10;
            assert.deepEqual(layout(), before, 'height and wrapping must not change columns');
        }
        cards[5].hidden = true;
        const hidden = layout();
        cards[0].height = 600;
        assert.deepEqual(layout(), hidden);
        cards[5].hidden = false;
        assert.deepEqual(layout(), before);
    }
}
columns = 1;
manager._applyMasonry();
assert.ok(cards.every(card => card.style.left === '' && card.style.top === '' && card.style.width === ''));
assert.equal(manager.gridElement.style.height, '');
columns = 3;
layout();
console.log('PASS: stable columns across height, width, spans, saved placement, visibility and mobile changes');
