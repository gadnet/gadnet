'use strict';

(function(global) {

    const HEALTHY_STATUSES = new Set(['healthy', 'ok', 'pass']);
    const OPTIONAL_CHECKS = new Set(['wifi', 'unbound_resolver']);
    const isFailingCheck = (c) => !c || !HEALTHY_STATUSES.has(c.status);
    const checkNeedsAttention = ([name, c]) => !(c && OPTIONAL_CHECKS.has(name)
        && ['not_available', 'disabled'].includes(c.status)) && isFailingCheck(c);
    const PROTECTION_PANELS = new Set(['health_checks', 'internet_connectivity', 'crypto_summary', 'security_summary', 'dns_summary']);
    const CORE_CHECKS = ['firewall', 'bridges', 'redis', 'security_monitor', 'unbound', 'dnsmasq'];

    const HEALTH_CHECK_ORDER = ['firewall', 'bridges', 'redis', 'security_monitor', 'wifi', 'unbound', 'unbound_resolver', 'dnsmasq'];

    const tHealth = (key, fallback, params) => (
        window.t ? window.t(key, fallback, params || {}) : fallback
    );
    const _ = (key, fallback, params) => (
        typeof window.t === 'function'
            ? window.t(key, fallback, params)
            : String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m))
    );
    const healthCheckLabel = (key) => tHealth('health.check.' + key, key);

    const ISOLATED_DEVICES_URL = '/admin/devices?zone=isolation';
    const healthReasonText = (check) => {
        if (!check) return '';
        if (!check.reason) return check.message || check.error || '';
        return tHealth('health.reason.' + check.reason, check.message || '', check.details);
    };
    const healthFixText = (check) => {
        if (!check || !check.reason) return '';
        return tHealth('health.fix.' + check.reason, check.remediation || '', check.details);
    };

    const ATTENTION_RANK = { critical: 0, warning: 1, info: 2 };
    const ATTENTION_ORDER = [
        'wan_switch_pending', 'dns_failopen', 'service_down', 'wan_down', 'internet_degraded', 'failing_checks', 'monitoring_unverified', 'update_failed', 'under_voltage',
        'cert_expiring', 'high_temperature', 'pending_devices', 'ips_isolated',
        'guardian_requests', 'zone_mismatch', 'reboot_pending',
        'service_restarted', 'guard_reboot', 'backup_failed', 'backup_stale',
        'offsite_backup_failed', 'offsite_backup_stale',
        'restore_test_failed', 'restore_test_stale', 'ports_waiting', 'port_no_driver', 'packages_failed', 'throttled', 'update_available',
        'isolated_devices', 'update_installing', 'restore_test_missing', 'passkey_missing',
    ];
    const ATTENTION_CTA = {
        dns_failopen: 'attention.cta.dns',
        wan_switch_pending: 'attention.cta.ports',
        ports_waiting: 'attention.cta.ports',
        port_no_driver: 'attention.cta.ports',
        service_down: 'attention.cta.maintenance',
        service_restarted: 'attention.cta.maintenance',
        guard_reboot: 'attention.cta.maintenance',
        under_voltage: 'attention.cta.maintenance',
        high_temperature: 'attention.cta.maintenance',
        throttled: 'attention.cta.maintenance',
        backup_failed: 'attention.cta.maintenance',
        backup_stale: 'attention.cta.maintenance',
        offsite_backup_failed: 'attention.cta.maintenance',
        offsite_backup_stale: 'attention.cta.maintenance',
        restore_test_failed: 'attention.cta.maintenance',
        restore_test_stale: 'attention.cta.maintenance',
        restore_test_missing: 'attention.cta.maintenance',
        update_failed: 'attention.cta.updates',
        update_installing: 'attention.cta.updates',
        update_available: 'attention.cta.updates',
        reboot_pending: 'attention.cta.updates',
        packages_failed: 'attention.cta.updates',
        wan_down: 'attention.cta.network',
        internet_degraded: 'attention.cta.network',
        monitoring_unverified: 'attention.cta.maintenance',
        guardian_requests: 'attention.cta.guardian',
        ips_isolated: 'attention.cta.threats',
        cert_expiring: 'nextAction.cta.renew',
        pending_devices: 'nextAction.cta.review',
        isolated_devices: 'nextAction.cta.reviewDevices',
        failing_checks: 'nextAction.cta.viewChecks',
        zone_mismatch: 'nextAction.cta.viewDevice',
        passkey_missing: 'nextAction.cta.addPasskey',
    };
    const ATTENTION_SNOOZE_PREFIX = 'gadnet:attention:snooze:';
    const ATTENTION_SNOOZE_MS = 24 * 60 * 60 * 1000;

    const attentionRankOf = (item) => [
        ATTENTION_RANK[item.severity] ?? 9,
        ATTENTION_ORDER.indexOf(item.id) === -1 ? ATTENTION_ORDER.length : ATTENTION_ORDER.indexOf(item.id),
    ];
    const sortAttention = (items) => items.sort((a, b) => {
        const ra = attentionRankOf(a);
        const rb = attentionRankOf(b);
        return ra[0] - rb[0] || ra[1] - rb[1];
    });
    const attentionSignature = (item) => item.id + '|' + JSON.stringify(item.params || {});
    function attentionSnoozed(item) {
        if (item.severity === 'critical') return false;
        try {
            const raw = localStorage.getItem(ATTENTION_SNOOZE_PREFIX + item.id);
            if (!raw) return false;
            const saved = JSON.parse(raw);
            return saved && saved.sig === attentionSignature(item) && Number(saved.until) > Date.now();
        } catch (_) {
            return false;
        }
    }
    function snoozeAttention(item) {
        try {
            localStorage.setItem(ATTENTION_SNOOZE_PREFIX + item.id, JSON.stringify({
                sig: attentionSignature(item),
                until: Date.now() + ATTENTION_SNOOZE_MS,
            }));
        } catch (_) { }
    }

    function formatClock(value) {
        const when = new Date(value);
        if (Number.isNaN(when.getTime())) return '';
        const lang = (document.documentElement && document.documentElement.lang) || undefined;
        const sameDay = when.toDateString() === new Date().toDateString();
        try {
            return when.toLocaleString(lang, sameDay
                ? { hour: '2-digit', minute: '2-digit' }
                : { weekday: 'short', hour: '2-digit', minute: '2-digit' });
        } catch (_) {
            return when.toISOString().slice(11, 16);
        }
    }

    function attentionServiceLabel(name) {
        const key = String(name || '').replace(/[^a-z0-9]+/gi, '_').toLowerCase();
        return _('attention.service.' + key, String(name || ''));
    }

    function attentionSentence(item, tr) {
        if (item.id === 'monitoring_unverified' && item.params?.last_read) {
            return snapshotCopy('Pokazuję ostatnie odczyty z ', 'Showing the last readings from ') + formatClock(item.params.last_read) + snapshotCopy('. Czekam na nowy wynik kontroli.', '. Waiting for the next check result.');
        }
        if (item.id === 'monitoring_unverified') return snapshotCopy('Nowy wynik kontroli jeszcze nie dotarł. Dane odświeżą się automatycznie; bieżący stan ochrony nie jest jeszcze potwierdzony.', 'The next check result has not arrived. Data will refresh automatically; the current protection status is not yet confirmed.');
        const p = Object.assign({}, item.params || {});
        const n = Number(p.count || 0);
        switch (item.id) {
            case 'update_failed':
                return tr(p.rolled_back ? 'attention.update_failed.rolledBack' : 'attention.update_failed.failed', p);
            case 'update_available':
                return tr(p.security ? 'attention.update_available.security'
                    : (p.scheduled ? 'attention.update_available.scheduled' : 'attention.update_available.feature'), p);
            case 'reboot_pending':
                p.time = p.at ? formatClock(p.at) : '';
                return tr(p.time ? 'attention.reboot_pending.at' : 'attention.reboot_pending.needed', p);
            case 'guard_reboot':
                p.time = formatClock(Number(p.at) * 1000);
                return tr('attention.guard_reboot', p);
            case 'service_down':
            case 'service_restarted':
                p.service = attentionServiceLabel(p.service);
                return tr('attention.' + item.id, p);
            case 'ports_waiting':
                return tr(n === 1 ? 'attention.ports_waiting.one' : 'attention.ports_waiting.many', p);
            case 'guardian_requests':
                return tr(n === 1 ? 'attention.guardian_requests.one' : 'attention.guardian_requests.many', p);
            case 'ips_isolated':
                return tr(n === 1 ? 'attention.ips_isolated.one' : 'attention.ips_isolated.many', p);
            case 'cert_expiring':
                p.name = (p.name === 'server' || p.name === 'household')
                    ? tr('attention.cert.' + p.name) : (p.name || '?');
                return tr('nextAction.certExpiring', p);
            case 'pending_devices':
                return tr(n === 1 ? 'nextAction.pendingDevices1' : 'nextAction.pendingDevicesN', p);
            case 'isolated_devices':
                return tr(n === 1 ? 'nextAction.isolatedDevices1' : 'nextAction.isolatedDevicesN', p);
            case 'failing_checks':
                if (n === 1) {
                    return tr(p.reason ? 'nextAction.failingCheck1Reason' : 'nextAction.failingCheck1', p);
                }
                return tr('nextAction.failingCheckN', p);
            case 'packages_failed': {
                const labels = {
                    parse_error: ['parseError', 'Failed — the upgrade list could not be read'],
                    no_rollback_material: ['noRollback', 'Skipped — no rollback copies could be downloaded'],
                    rolled_back: ['rolledBack', 'Rolled back after a failed health check'],
                    rollback_failed: ['rollbackFailed', 'Rollback failed — the package set may be inconsistent'],
                    upgrade_failed: ['upgradeFailed', 'Failed — the package upgrade did not complete'],
                };
                const label = labels[p.result];
                p.result = label
                    ? _('updates.packages.result.' + label[0], label[1])
                    : _('updates.packages.result.unrecognised', 'Failed — unrecognised result "{result}"', { result: p.result || '?' });
                return tr(p.error ? 'attention.packages_failed.error' : 'attention.packages_failed.result', p);
            }
            case 'zone_mismatch':
                return tr('nextAction.zoneMismatch', p);
            case 'passkey_missing':
                return tr('nextAction.passkeyMissing', p);
            default:
                return tr('attention.' + item.id, p);
        }
    }

    const attentionCtaLabel = (item, tr) => tr(ATTENTION_CTA[item.id] || 'nextAction.cta.review');
    const snapshotCopy = (pl, en) => (document.documentElement?.lang || '').startsWith('pl') ? pl : en;
    const attentionTitle = (item, tr) => item.id === 'monitoring_unverified' ? snapshotCopy('Czekam na dane monitorowania', 'Waiting for monitoring data') : tr('attention.title.' + item.id);

    function openAttention(item) {
        if (typeof item.onClick === 'function') {
            item.onClick();
        } else if (item.href) {
            window.location.href = item.href;
        }
    }

    function revealSystemChecks() {
        const details = document.querySelector('.system-checks-detail');
        if (details) {
            details.setAttribute('open', '');
            details.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
    }

    function blockedTodayTotal(data) {
        const dns = (data && data.dns_summary) || {};
        if (!data || data.blocked_today == null || dns.unavailable || dns.blocked_24h == null) return null;
        return Number(data.blocked_today) + Number(dns.blocked_24h);
    }

    const DASH_THRESHOLDS = {
        cpu_temp: [65, 75],
        cpu_percent: [80, 90],
        ram_percent: [80, 92],
        disk_percent: [80, 90],
        failed_auth_24h: [1, 11],
    };

    function thresholdStatus(metric, value) {
        const t = DASH_THRESHOLDS[metric];
        if (!t || typeof value !== 'number' || Number.isNaN(value)) { return 'ok'; }
        if (value >= t[1]) { return 'error'; }
        if (value >= t[0]) { return 'warn'; }
        return 'ok';
    }

    const STATUS_RANK = { error: 4, warn: 3, pending: 2, stale: 1, ok: 0 };
    function worstStatus(list) {
        let worst = 'ok';
        (list || []).forEach(function (s) {
            if (STATUS_RANK[s] > STATUS_RANK[worst]) { worst = s; }
        });
        return worst;
    }

    class GridOccupancyMap {
        static MAX_GRID_ROWS = 20;

        constructor(columns = 4) {
            this.columns = columns;
            this.cells = new Map();
        }

        release(cardId) {
            for (const [key, id] of this.cells) {
                if (id === cardId) this.cells.delete(key);
            }
        }

    }

    global.GridOccupancyMap = GridOccupancyMap;

    class BentoCardManager {
        constructor() {
            this.cards = [];
            this.activePopup = null;
            this.draggedCard = null;
            this.dragOverCard = null;
            this.isMobile = window.innerWidth <= 600;

            this.currentPopupCardId = null;
            this.hoveredSize = { cols: 1 };

            this.grid = null;
            this.gridElement = null;
            this.cellWidth = 0;
            this.cellHeight = 140;
            this.dropZone = null;

            this._layoutLoaded = false;
            this._masonryInit = false;
            this._masonryRAF = null;
            this._resizeObserver = null;
            this._masonryContentHeight = 0;

            this.init();
        }

        init() {
            if (document.getElementById('gadnet-home')) return;
            this.cards = Array.from(document.querySelectorAll('.bento-card[data-card-id]'))
                .filter(card => !document.getElementById('gadnet-home') || card.dataset.cardId !== 'next-action');
            const detailsButton = document.getElementById('dashboard-details-toggle');
            if (detailsButton) {
                const basic = new Set(['next-action', 'system', 'device-pulse', 'zones', 'security-threats', 'recent-activity']);
                const setDetails = (expanded) => {
                    this.cards.forEach((card) => {
                        card.dataset.technical = String(!basic.has(card.dataset.cardId));
                        card.hidden = !expanded && !basic.has(card.dataset.cardId);
                        card.classList.toggle('hidden', card.hidden);
                        card.style.removeProperty('--bento-col-start');
                    });
                    detailsButton.setAttribute('aria-expanded', String(expanded));
                    detailsButton.textContent = _('dashboard.details.' + (expanded ? 'hide' : 'show'), expanded ? 'Hide technical details' : 'Show technical details');
                    this._scheduleMasonry();
                };
                this._detailsButton = detailsButton;
                this._onDetailsToggleClick = () => setDetails(detailsButton.getAttribute('aria-expanded') !== 'true');
                detailsButton.addEventListener('click', this._onDetailsToggleClick);
                setDetails(false);
            }

            if (this.cards.length === 0) {
                return;
            }

            this.gridElement = document.querySelector('.bento-grid');

            if (!this.gridElement) {
                GadnetLogger.log('Bento grid not found. BentoCardManager will run in fallback/static mode.');
                return;
            }

            this.gridElement.classList.add('bento-grid--masonry');

            this.loadLayout();

            if (!this._layoutLoaded) {
                this._initializeGrid();
            }

            this._setupResizeButtons();
            this._setupDragAndDrop();
            this._setupWindowResize();
            this._setupMasonryObserver();

            this._onDensityChange = () => this._scheduleMasonry();
            document.addEventListener('densitychange', this._onDensityChange);

            GadnetLogger.log('BentoCardManager initialized with', this.cards.length, 'cards');
        }

        _initializeGrid() {
            this._calculateCellDimensions();

            this.cards.forEach((card) => {
                const size = card.dataset.size || '1x1';
                const [width] = size.split('x').map(Number);
                card.style.setProperty('--bento-col-span', width);

                const col = parseInt(card.dataset.col) || 0;
                if (col) {
                    card.style.setProperty('--bento-col-start', col);
                }
            });

            this._applyMasonry();
        }

        _calculateCellDimensions() {
            if (!this.gridElement) return;

            const gap = 16;

            const computedStyle = getComputedStyle(this.gridElement);
            const columns = computedStyle.gridTemplateColumns.split(' ');

            if (columns.length > 0 && columns[0]) {
                this.cellWidth = parseFloat(columns[0]);
            }

            const sampleCard = this.gridElement.querySelector('.bento-card.bento-1x1');
            if (sampleCard) {
                this.cellHeight = sampleCard.getBoundingClientRect().height;
            } else {
                const firstCard = this.cards[0];
                if (firstCard) {
                    const cardRect = firstCard.getBoundingClientRect();
                    const size = firstCard.dataset.size || '1x1';
                    const [, cardHeight] = size.split('x').map(Number);
                    this.cellHeight = (cardRect.height - gap * (cardHeight - 1)) / cardHeight;
                }
            }
        }

        _setCardPosition(card, col, row, width, height) {
            card.dataset.col = col;
            card.style.setProperty('--bento-col-start', col);
            card.style.setProperty('--bento-col-span',  width);
        }

        _getDropPosition(e) {
            if (!this.gridElement) return { col: 1, insertBeforeCard: null };

            const { colCount, colWidth, gap, padLeft } = this._readGridMetrics();
            const rect = this.gridElement.getBoundingClientRect();

            const x = e.clientX - rect.left - padLeft;
            const col = Math.max(1, Math.min(colCount, Math.floor(x / (colWidth + gap)) + 1));

            const cards = Array.from(this.gridElement.children).filter(
                el => el.classList && el.classList.contains('bento-card') && el !== this.draggedCard
            );
            let insertBeforeCard = null;
            for (const card of cards) {
                const r = card.getBoundingClientRect();
                if (e.clientY < r.top + r.height / 2) {
                    insertBeforeCard = card;
                    break;
                }
            }

            return { col, insertBeforeCard };
        }

        _setupResizeButtons() {
            this.cards.forEach(card => {
                const resizeBtn = card.querySelector('.bento-resize-btn');
                if (!resizeBtn) return;

                resizeBtn.addEventListener('click', (e) => {
                    e.stopPropagation();
                    const cardId = card.dataset.cardId;
                    this.toggleSizePopup(card, cardId);
                });
            });

            this._onDocumentClick = (e) => {
                if (this.activePopup && !e.target.closest('.bento-size-popup') && !e.target.closest('.bento-resize-btn')) {
                    this.closeSizePopup();
                }
            };
            document.addEventListener('click', this._onDocumentClick);

            this._onDocumentKeydown = (e) => {
                if (e.key === 'Escape' && this.activePopup) {
                    this.closeSizePopup();
                }
            };
            document.addEventListener('keydown', this._onDocumentKeydown);
        }

        toggleSizePopup(card, cardId) {
            if (this.isMobile) return;

            if (this.activePopup && this.currentPopupCardId === cardId) {
                this.closeSizePopup();
                return;
            }

            this.closeSizePopup();

            this.currentPopupCardId = cardId;
            this._createSizePopup(card);
        }

        _createSizePopup(card) {
            const popup = document.createElement('div');
            popup.className = 'bento-size-popup active';

            const tr = (key, fallback, params) =>
                (window.t ? window.t(key, fallback, params) : fallback);

            const header = document.createElement('div');
            header.className = 'bento-size-popup-header';
            header.textContent = tr('dashboard.bento.sizeTitle', 'Card width');
            popup.appendChild(header);

            const grid = document.createElement('div');
            grid.className = 'bento-size-grid';
            for (let col = 1; col <= 3; col++) {
                const cell = document.createElement('div');
                cell.className = 'bento-size-cell';
                cell.dataset.col = col;
                grid.appendChild(cell);
            }
            popup.appendChild(grid);

            const label = document.createElement('div');
            label.className = 'bento-size-label';
            label.textContent = '1';
            popup.appendChild(label);

            card.appendChild(popup);
            this.activePopup = popup;

            this._setupGridCellInteractions(popup, card);
        }

        _setupGridCellInteractions(popup, card) {
            const cells = popup.querySelectorAll('.bento-size-cell');
            const label = popup.querySelector('.bento-size-label');
            const cardId = card.dataset.cardId;

            cells.forEach(cell => {
                const col = parseInt(cell.dataset.col, 10);

                cell.addEventListener('mouseenter', () => {
                    this.hoveredSize = { cols: col };
                    this._updateGridHighlight(popup, col);
                    if (label) {
                        label.textContent = String(col);
                    }
                });

                cell.addEventListener('click', (e) => {
                    e.stopPropagation();
                    this.setCardSize(cardId, col);
                    this.closeSizePopup();
                });
            });

            popup.querySelector('.bento-size-grid').addEventListener('mouseleave', () => {
                this._updateGridHighlight(popup, 0);
                if (label) {
                    label.textContent = '--';
                }
            });
        }

        _updateGridHighlight(popup, maxCol) {
            const cells = popup.querySelectorAll('.bento-size-cell');
            cells.forEach(cell => {
                const col = parseInt(cell.dataset.col, 10);
                cell.classList.toggle('highlighted', col <= maxCol);
            });
        }

        closeSizePopup() {
            if (this.activePopup) {
                this.activePopup.remove();
                this.activePopup = null;
                this.currentPopupCardId = null;
            }
        }

        destroy() {
            if (this._onDocumentClick) {
                document.removeEventListener('click', this._onDocumentClick);
            }
            if (this._onDocumentKeydown) {
                document.removeEventListener('keydown', this._onDocumentKeydown);
            }
            if (this._detailsButton && this._onDetailsToggleClick) {
                this._detailsButton.removeEventListener('click', this._onDetailsToggleClick);
                this._detailsButton = null;
                this._onDetailsToggleClick = null;
            }
            if (this._resizeObserver) {
                this._resizeObserver.disconnect();
                this._resizeObserver = null;
            }
            if (this._masonryRAF) {
                cancelAnimationFrame(this._masonryRAF);
                this._masonryRAF = null;
            }
            if (this._onDensityChange) {
                document.removeEventListener('densitychange', this._onDensityChange);
                this._onDensityChange = null;
            }
            this._stopDragAutoScroll();
            this.closeSizePopup();
        }

        setCardSize(cardId, cols) {
            const card = document.querySelector(`.bento-card[data-card-id="${cardId}"]`);
            if (!card) return;

            const colCount = this._currentColumnCount();
            const span = Math.max(1, Math.min(cols, colCount));

            const size = `${cols}x1`;
            card.dataset.size = size;

            card.classList.remove('bento-1x1', 'bento-2x1', 'bento-3x1', 'bento-1x2', 'bento-2x2', 'bento-3x2');
            card.classList.add(`bento-${size}`);
            card.style.setProperty('--bento-col-span', span);

            let col = parseInt(card.dataset.col) || 1;
            if (col + span - 1 > colCount) {
                col = Math.max(1, colCount - span + 1);
                card.dataset.col = col;
                card.style.setProperty('--bento-col-start', col);
            }

            this._applyMasonry();
            this.saveLayout();

            if (window.Toast) {
                window.Toast.info(
                    window.t
                        ? window.t('dashboard.bento.resized', 'Card width: {cols}', { cols })
                        : `Card width: ${cols}`
                );
            }

            GadnetLogger.log(`Card ${cardId} resized to ${size}`);
        }

        _showDropZone(col, insertBeforeCard, width) {
            if (!this.gridElement) return;

            if (!this.dropZone) {
                this.dropZone = document.createElement('div');
                this.dropZone.className = 'bento-drop-zone';
                this.gridElement.appendChild(this.dropZone);
            }

            const { colCount, colWidth, gap, padLeft, padTop } = this._readGridMetrics();
            const span = Math.max(1, Math.min(width || 1, colCount));
            const c = Math.max(0, Math.min(col - 1, colCount - span));

            let top;
            let height;
            if (insertBeforeCard) {
                const r = insertBeforeCard.getBoundingClientRect();
                const gr = this.gridElement.getBoundingClientRect();
                top = r.top - gr.top;
                height = r.height;
            } else {
                top = padTop + (this._masonryContentHeight || 0) + gap;
                height = 140;
            }

            this.dropZone.style.left = (padLeft + c * (colWidth + gap)) + 'px';
            this.dropZone.style.top = top + 'px';
            this.dropZone.style.width = (span * colWidth + (span - 1) * gap) + 'px';
            this.dropZone.style.height = height + 'px';
            this.dropZone.style.display = 'block';
            this.dropZone.classList.remove('bento-drop-zone--invalid');
        }

        _hideDropZone() {
            if (this.dropZone) {
                this.dropZone.style.display = 'none';
            }
        }

        _readGridMetrics() {
            const cs = getComputedStyle(this.gridElement);
            const tracks = cs.gridTemplateColumns.split(' ').filter(Boolean);
            const colCount = tracks.length;
            const gap = parseFloat(cs.columnGap || cs.gap) || 16;
            const padLeft = parseFloat(cs.paddingLeft) || 0;
            const padRight = parseFloat(cs.paddingRight) || 0;
            const rect = this.gridElement.getBoundingClientRect();
            const contentWidth = rect.width - padLeft - padRight;
            const colWidth =
                colCount > 0 ? (contentWidth - (colCount - 1) * gap) / colCount : 0;
            return {
                colCount,
                colWidth,
                contentWidth,
                gap,
                padLeft,
                padTop: parseFloat(cs.paddingTop) || 0,
                padBottom: parseFloat(cs.paddingBottom) || 0,
            };
        }

        _currentColumnCount() {
            if (!this.gridElement) return 3;
            return getComputedStyle(this.gridElement).gridTemplateColumns.split(' ').filter(Boolean).length;
        }

        _bestFitColumn(colRows, span) {
            let best = 0;
            let bestVal = Infinity;
            for (let c = 0; c + span <= colRows.length; c++) {
                const val = Math.max(...colRows.slice(c, c + span));
                if (val < bestVal) { bestVal = val; best = c; }
            }
            return best;
        }

        _applyMasonry() {
            if (!this.gridElement) return;

            const cards = Array.from(this.gridElement.children).filter(
                el => el.classList && el.classList.contains('bento-card') && !el.hidden
            );
            if (cards.length === 0) return;

            const { colCount, colWidth, contentWidth, gap, padLeft, padTop, padBottom } = this._readGridMetrics();

            if (contentWidth <= 0 || this.gridElement.offsetParent === null) {
                return;
            }

            if (colCount <= 1) {
                cards.forEach(card => {
                    card.style.left = '';
                    card.style.top = '';
                    card.style.width = '';
                });
                this.gridElement.style.height = '';
                this._masonryContentHeight = 0;
                return;
            }

            const firstPass = !this._masonryInit;
            if (firstPass) {
                this.gridElement.classList.add('bento-grid--no-anim');
            }

            const colBottoms = new Array(colCount).fill(0);
            const colRows = new Array(colCount).fill(0);
            cards.forEach(card => {
                const ccs = getComputedStyle(card);
                let span = parseInt(ccs.getPropertyValue('--bento-col-span'), 10) || 1;
                span = Math.max(1, Math.min(span, colCount));

                let c = parseInt(ccs.getPropertyValue('--bento-col-start'), 10);
                c = Number.isFinite(c) ? c - 1 : NaN;
                if (!Number.isFinite(c) || c < 0 || c + span > colCount) {
                    c = this._bestFitColumn(colRows, span);
                }
                card.dataset.col = String(c + 1);

                const top = Math.max(...colBottoms.slice(c, c + span));
                const left = padLeft + c * (colWidth + gap);
                const width = span * colWidth + (span - 1) * gap;

                card.style.left = left + 'px';
                card.style.top = (padTop + top) + 'px';
                card.style.width = width + 'px';

                const h = card.getBoundingClientRect().height;
                const bottom = top + h + gap;
                const nextRow = Math.max(...colRows.slice(c, c + span)) + 1;
                for (let k = c; k < c + span; k++) {
                    colBottoms[k] = bottom;
                    colRows[k] = nextRow;
                }
            });

            const maxBottom = Math.max(0, ...colBottoms);
            const contentHeight = maxBottom > 0 ? maxBottom - gap : 0;
            this._masonryContentHeight = contentHeight;
            this.gridElement.style.height = (padTop + contentHeight + padBottom) + 'px';

            if (firstPass) {
                this._masonryInit = true;
                requestAnimationFrame(() => {
                    if (this.gridElement) {
                        this.gridElement.classList.remove('bento-grid--no-anim');
                    }
                });
            }
        }

        _scheduleMasonry() {
            if (this._masonryRAF) return;
            this._masonryRAF = requestAnimationFrame(() => {
                this._masonryRAF = null;
                this._applyMasonry();
            });
        }

        _setupMasonryObserver() {
            if (typeof ResizeObserver === 'undefined') return;
            this._resizeObserver = new ResizeObserver(() => this._scheduleMasonry());
            this.cards.forEach(card => this._resizeObserver.observe(card));
            if (this.gridElement) {
                this._resizeObserver.observe(this.gridElement);
            }
        }

        _setupDragAndDrop() {
            if (this.isMobile) return;

            this.cards.forEach(card => {
                const header = card.querySelector('.bento-header');
                if (!header) return;

                header.addEventListener('dragstart', (e) => this._onDragStart(e, card));
                header.addEventListener('dragend', (e) => this._onDragEnd(e, card));

                header.addEventListener('keydown', (e) => this._onHeaderKeydown(e, card));
            });

            if (this.gridElement) {
                this.gridElement.addEventListener('dragover', (e) => this._onGridDragOver(e));
                this.gridElement.addEventListener('dragleave', (e) => this._onGridDragLeave(e));
                this.gridElement.addEventListener('drop', (e) => this._onGridDrop(e));
            }
        }

        _onHeaderKeydown(e, card) {
            const reorderKeys = ['ArrowLeft', 'ArrowUp', 'ArrowRight', 'ArrowDown', 'Home', 'End'];
            if (!reorderKeys.includes(e.key)) return;

            const allCards = Array.from(this.gridElement.children).filter(
                el => el.classList && el.classList.contains('bento-card')
            );
            const idx = allCards.indexOf(card);
            if (idx === -1) return;

            let targetIdx = idx;
            if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
                targetIdx = Math.max(0, idx - 1);
            } else if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
                targetIdx = Math.min(allCards.length - 1, idx + 1);
            } else if (e.key === 'Home') {
                targetIdx = 0;
            } else if (e.key === 'End') {
                targetIdx = allCards.length - 1;
            }

            if (targetIdx === idx) return;

            e.preventDefault();

            const target = allCards[targetIdx];
            if (targetIdx < idx) {
                this.gridElement.insertBefore(card, target);
            } else {
                this.gridElement.insertBefore(card, target.nextSibling);
            }

            const header = card.querySelector('.bento-header');
            if (header) {
                header.focus();
            }

            const announcer = document.getElementById('storyline-announcer');
            if (announcer) {
                const titleEl = card.querySelector('.bento-title');
                const title = titleEl ? titleEl.textContent.trim() : (card.dataset.cardId || 'Card');
                const tr = (key, params) => (window.t ? window.t(key, params) : null);
                const announcement = tr('bento.reorder.moved', { title, position: targetIdx + 1, total: allCards.length })
                    || `Moved ${title} to position ${targetIdx + 1} of ${allCards.length}`;
                announcer.textContent = announcement;
            }

            this._applyMasonry();
            this.saveLayout();

            if (typeof this._persistOrder === 'function') {
                try {
                    this._persistOrder();
                } catch (err) {
                    GadnetLogger.warn('Bento order persist failed:', err);
                }
            }
        }

        _onDragStart(e, card) {
            this.draggedCard = card;

            this._calculateCellDimensions();

            e.dataTransfer.effectAllowed = 'move';
            e.dataTransfer.setData('text/plain', card.dataset.cardId);

            setTimeout(() => {
                card.classList.add('dragging');
            }, 0);

            GadnetLogger.log('Drag started:', card.dataset.cardId);
        }

        _onDragEnd(e, card) {
            card.classList.remove('dragging');
            this.draggedCard = null;
            this.dragOverCard = null;

            this._stopDragAutoScroll();

            this._hideDropZone();

            this.cards.forEach(c => c.classList.remove('drag-over'));
        }

        _handleDragAutoScroll(e) {
            const scrollThreshold = 80;
            const scrollSpeed = 15;

            const viewportHeight = window.innerHeight;
            const mouseY = e.clientY;

            this._stopDragAutoScroll();

            let direction = 0;
            if (mouseY < scrollThreshold) {
                direction = -1;
            } else if (mouseY > viewportHeight - scrollThreshold) {
                direction = 1;
            }

            if (direction !== 0) {
                const scroll = () => {
                    window.scrollBy(0, direction * scrollSpeed);
                    this._autoScrollRAF = requestAnimationFrame(scroll);
                };
                this._autoScrollRAF = requestAnimationFrame(scroll);
            }
        }

        _stopDragAutoScroll() {
            if (this._autoScrollRAF) {
                cancelAnimationFrame(this._autoScrollRAF);
                this._autoScrollRAF = null;
            }
        }

        _onGridDragOver(e) {
            if (!this.draggedCard) return;

            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';

            this._handleDragAutoScroll(e);

            const pos = this._getDropPosition(e);
            const draggedSize = this.draggedCard.dataset.size || '1x1';
            const [width] = draggedSize.split('x').map(Number);

            this._showDropZone(pos.col, pos.insertBeforeCard, width);
        }

        _onGridDragLeave(e) {
            if (!this.gridElement.contains(e.relatedTarget)) {
                this._hideDropZone();
                this._stopDragAutoScroll();
            }
        }

        _onGridDrop(e) {
            e.preventDefault();

            if (!this.draggedCard) {
                this._hideDropZone();
                return;
            }

            const pos = this._getDropPosition(e);
            const size = this.draggedCard.dataset.size || '1x1';
            const [width] = size.split('x').map(Number);

            const colCount = this._currentColumnCount();
            const span = Math.max(1, Math.min(width, colCount));
            let col = Math.min(pos.col, colCount - span + 1);
            if (col < 1) col = 1;

            if (pos.insertBeforeCard && pos.insertBeforeCard !== this.draggedCard) {
                this.gridElement.insertBefore(this.draggedCard, pos.insertBeforeCard);
            } else if (!pos.insertBeforeCard) {
                this.gridElement.appendChild(this.draggedCard);
            }
            if (this.dropZone) {
                this.gridElement.appendChild(this.dropZone);
            }

            this.draggedCard.dataset.col = col;
            this.draggedCard.style.setProperty('--bento-col-start', col);

            this._hideDropZone();
            this.draggedCard.classList.remove('dragging');

            this._applyMasonry();
            this.saveLayout();

            if (window.Toast) {
                window.Toast.info(
                    window.t ? window.t('dashboard.bento.moved', 'Card moved') : 'Card moved'
                );
            }

            this.draggedCard = null;
            this.dragOverCard = null;
        }

        _setupWindowResize() {
            let resizeTimeout;
            window.addEventListener('resize', () => {
                clearTimeout(resizeTimeout);
                resizeTimeout = setTimeout(() => {
                    const wasMobile = this.isMobile;
                    this.isMobile = window.innerWidth <= 600;

                    if (wasMobile !== this.isMobile) {
                        this.closeSizePopup();
                    }

                    this._calculateCellDimensions();

                    this._applyMasonry();

                }, 150);
            });
        }

        saveLayout() {
            try {
                const layout = {};

                const domCards = Array.from(this.gridElement.children).filter(
                    el => el.classList && el.classList.contains('bento-card')
                );
                domCards.forEach((card, index) => {
                    const cardId = card.dataset.cardId;
                    if (!cardId) return;
                    const parsedCol = parseInt(card.dataset.col, 10);
                    layout[cardId] = {
                        size: card.dataset.size || '1x1',
                        col: (parsedCol >= 1 && parsedCol <= 3) ? parsedCol : ((index % 3) + 1),
                        order: index
                    };
                });

                localStorage.setItem('bento-layout', JSON.stringify(layout));

                GadnetLogger.log('Bento layout saved');
            } catch (e) {
                GadnetLogger.warn('Could not save bento layout:', e);
            }
        }

        loadLayout() {
            try {
                const layoutJson = localStorage.getItem('bento-layout');

                if (!layoutJson) return;

                const layout = JSON.parse(layoutJson);

                const entriesWithCol = Object.values(layout).filter(data => data && data.col);
                const hasPositions = entriesWithCol.length > 0;

                if (!hasPositions) {
                    GadnetLogger.log('Legacy layout detected, will re-initialize positions');
                    return;
                }

                const hasStalePositions = entriesWithCol.some(d => (d.col || 0) > 3);
                if (hasStalePositions) {
                    localStorage.removeItem('bento-layout');
                    GadnetLogger.log('Stale 4-column layout cleared, re-initializing');
                    return;
                }

                this.cards.forEach(card => {
                    const cardId = card.dataset.cardId;
                    const data = layout[cardId];
                    if (!data || !data.col) return;

                    let savedSize = data.size || '1x1';
                    if (cardId === 'storyline-strip' && savedSize === '2x1') {
                        savedSize = '1x1';
                    }
                    if (cardId === 'recent-activity' && savedSize === '2x1') {
                        savedSize = '1x1';
                    }
                    const legacySize = /^([1-3])x([1-9][0-9]*)$/.exec(savedSize);
                    if (legacySize && legacySize[2] !== '1') {
                        savedSize = legacySize[1] + 'x1';
                    }
                    const [width] = savedSize.split('x').map(Number);

                    card.dataset.size = savedSize;
                    card.classList.remove('bento-1x1', 'bento-2x1', 'bento-3x1', 'bento-1x2', 'bento-2x2', 'bento-3x2');
                    card.classList.add(`bento-${savedSize}`);
                    card.style.setProperty('--bento-col-span', width);
                    card.style.removeProperty('--bento-col-start');
                });

                const withIndex = this.cards.map((card, i) => {
                    const d = layout[card.dataset.cardId];
                    const ord = (d && typeof d.order === 'number') ? d.order : (1000 + i);
                    return { card, ord, i };
                });
                withIndex.sort((a, b) => (a.ord - b.ord) || (a.i - b.i));
                withIndex.forEach(({ card }) => this.gridElement.appendChild(card));
                if (this.dropZone) {
                    this.gridElement.appendChild(this.dropZone);
                }

                this._layoutLoaded = true;
                this._applyMasonry();

                GadnetLogger.log('Bento layout loaded with positions');
            } catch (e) {
                GadnetLogger.warn('Could not load bento layout:', e);
            }
        }

        resetLayout() {
            try {
                localStorage.removeItem('bento-layout');
                localStorage.removeItem('bento-order');

                window.location.reload();
            } catch (e) {
                GadnetLogger.warn('Could not reset bento layout:', e);
            }
        }
    }

    global.BentoCardManager = BentoCardManager;

    function invalidateDashboardCaches() {
        if (!global.InstantCache || !global.InstantCache.invalidate) return;
        global.InstantCache.invalidate('dashboard:aggregated');
        global.InstantCache.invalidate('dashboard:aggregated:resp');
    }

    function _pageSignal() {
        return global.__dashboardPageSignal || undefined;
    }

    class AdminDashboard {
        constructor(adminInstance) {
            this.admin = adminInstance;

            this.autoRefreshTimer = null;
            this.autoRefreshInterval = 0;

            this.commandPaletteOpen = false;
            this.selectedCommandIndex = 0;
            this.filteredCommands = [];

            if (window.MockDataService) {
                window.MockDataService.onChange(() => {
                    this.loadDashboard();
                });
            }

            this._restoreAutoRefreshSetting();

            this._initCommandPalette();

            this._installVisibilityHandler();
        }

        _installVisibilityHandler() {
            if (typeof document === 'undefined') return;
            if (this._visibilityHandler) return;
            this._visibilityHandler = () => {
                if (document.hidden) {
                    return;
                }
                if (this.autoRefreshTimer) {
                    this.loadDashboard(false);
                }
            };
            document.addEventListener('visibilitychange', this._visibilityHandler);
        }

        detachVisibilityHandler() {
            if (typeof document === 'undefined') return;
            if (this._visibilityHandler) {
                document.removeEventListener('visibilitychange', this._visibilityHandler);
                this._visibilityHandler = null;
            }
        }

        _createStatRow(label, value, options = {}) {
            const stat = document.createElement('div');
            stat.className = 'stat' + (options.marginTop ? ' mt-2' : '');

            const labelSpan = document.createElement('span');
            labelSpan.textContent = label;

            const valueSpan = document.createElement('span');
            valueSpan.className = 'stat-value' + (options.mono ? ' font-mono' : '');
            if (options.badge) {
                valueSpan.className += ` badge badge-${options.badgeColor}`;
            }
            valueSpan.textContent = String(value || 'N/A');

            stat.appendChild(labelSpan);
            stat.appendChild(valueSpan);
            return stat;
        }

        _displayDetail(fingerprint) {
            try {
                const w = (typeof screen !== 'undefined') ? screen.width : null;
                const h = (typeof screen !== 'undefined') ? screen.height : null;
                if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
                    const dpr = window.devicePixelRatio;
                    const scale = (Number.isFinite(dpr) && dpr > 0 && dpr !== 1)
                        ? ` · ${Math.round(dpr * 100) / 100}x`
                        : '';
                    return `${w}×${h}${scale}`;
                }
            } catch (_) {
            }

            const cls = fingerprint && fingerprint.display_class;
            if (!cls || cls === 'unknown') return null;

            const buckets = {
                small: this._t('dashboard.device.display.small', 'Phone (under 768px)'),
                medium: this._t('dashboard.device.display.medium', 'Tablet (768-1024px)'),
                large: this._t('dashboard.device.display.large', 'Laptop (1024-1440px)'),
                xlarge: this._t('dashboard.device.display.xlarge', 'Large display (over 1440px)'),
            };
            return buckets[cls] || null;
        }

        _initCommandPalette() {
            document.addEventListener('keydown', (e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
                    e.preventDefault();
                    this.toggleCommandPalette();
                }

                if (e.key === 'r' && !this._isInputFocused() && !this.commandPaletteOpen) {
                    e.preventDefault();
                    this.loadDashboard(false);
                    if (window.Toast) {
                        window.Toast.info(_('admin.dashboard.refreshed', 'Dashboard refreshed'));
                    }
                }
            });

            const cmdKTrigger = document.getElementById('cmd-k-trigger');
            if (cmdKTrigger) {
                cmdKTrigger.addEventListener('click', () => this.toggleCommandPalette());
            }

            const overlay = document.getElementById('command-palette-overlay');
            if (overlay) {
                overlay.addEventListener('click', (e) => {
                    if (e.target === overlay) {
                        this.closeCommandPalette();
                    }
                });
            }

            const input = document.getElementById('command-palette-input');
            if (input) {
                input.addEventListener('input', (e) => this._filterCommands(e.target.value));
                input.addEventListener('keydown', (e) => this._handleCommandPaletteKeydown(e));
            }

            this._setupCommandClickHandlers();
        }

        _isInputFocused() {
            const active = document.activeElement;
            return active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.isContentEditable);
        }

        toggleCommandPalette() {
            if (this.commandPaletteOpen) {
                this.closeCommandPalette();
            } else {
                this.openCommandPalette();
            }
        }

        openCommandPalette() {
            const overlay = document.getElementById('command-palette-overlay');
            const input = document.getElementById('command-palette-input');

            if (overlay) {
                overlay.classList.add('active');
                this.commandPaletteOpen = true;
                if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
                    try { window.perfTracer.mark('command_palette_open'); }
                    catch (_) { }
                }

                if (window.FocusTrap) {
                    this._commandPaletteFocusTrap = new FocusTrap(overlay);
                    this._commandPaletteFocusTrap.activate();
                }

                if (input) {
                    input.value = '';
                    input.focus();
                }

                this._commandIndex = null;

                this._resetCommandSelection();
                this._filterCommandsImmediate('');
            }
        }

        closeCommandPalette() {
            const overlay = document.getElementById('command-palette-overlay');

            if (overlay) {
                if (this._commandPaletteFocusTrap) {
                    this._commandPaletteFocusTrap.deactivate();
                    this._commandPaletteFocusTrap = null;
                }

                overlay.classList.remove('active');
                this.commandPaletteOpen = false;
            }
        }

        _filterCommands(query) {
            if (this._filterDebounceId) {
                clearTimeout(this._filterDebounceId);
            }
            this._filterDebounceId = setTimeout(() => {
                this._filterDebounceId = null;
                this._filterCommandsImmediate(query);
            }, 50);
        }

        _ensureCommandIndex(resultsContainer) {
            if (this._commandIndex && this._commandIndex.container === resultsContainer) {
                return this._commandIndex;
            }
            const items = Array.from(resultsContainer.querySelectorAll('.command-palette-item'));
            const groups = Array.from(resultsContainer.querySelectorAll('.command-palette-group'));
            const itemEntries = items.map(item => {
                const title = item.querySelector('.command-palette-item-title')?.textContent?.toLowerCase() || '';
                const desc = item.querySelector('.command-palette-item-desc')?.textContent?.toLowerCase() || '';
                return { item, search: `${title} ${desc}`.trim() };
            });
            this._commandIndex = { container: resultsContainer, itemEntries, groups };
            return this._commandIndex;
        }

        _filterCommandsImmediate(query) {
            const resultsContainer = document.getElementById('command-palette-results');
            if (!resultsContainer) return;
            const index = this._ensureCommandIndex(resultsContainer);
            const queryLower = query.toLowerCase().trim();

            const matchedItems = [];
            for (const entry of index.itemEntries) {
                const matches = !queryLower || entry.search.includes(queryLower);
                entry._matches = matches;
                if (matches) matchedItems.push(entry.item);
            }

            requestAnimationFrame(() => {
                for (const entry of index.itemEntries) {
                    entry.item.classList.toggle('command-palette-item--hidden', !entry._matches);
                }
                for (const group of index.groups) {
                    const anyVisible = group.querySelector('.command-palette-item:not(.command-palette-item--hidden)');
                    group.classList.toggle('command-palette-group--hidden', !anyVisible);
                }
                this.filteredCommands = matchedItems;
                this._resetCommandSelection();
            });
        }

        _resetCommandSelection() {
            this.selectedCommandIndex = 0;
            this._updateCommandSelection();
        }

        _updateCommandSelection() {
            const allItems = document.querySelectorAll('.command-palette-item');
            allItems.forEach((item, index) => {
                item.classList.remove('selected');
            });

            if (this.filteredCommands[this.selectedCommandIndex]) {
                this.filteredCommands[this.selectedCommandIndex].classList.add('selected');
                this.filteredCommands[this.selectedCommandIndex].scrollIntoView({ block: 'nearest' });
            }
        }

        _handleCommandPaletteKeydown(e) {
            switch (e.key) {
                case 'Escape':
                    e.preventDefault();
                    this.closeCommandPalette();
                    break;

                case 'ArrowDown':
                    e.preventDefault();
                    if (this.selectedCommandIndex < this.filteredCommands.length - 1) {
                        this.selectedCommandIndex++;
                        this._updateCommandSelection();
                    }
                    break;

                case 'ArrowUp':
                    e.preventDefault();
                    if (this.selectedCommandIndex > 0) {
                        this.selectedCommandIndex--;
                        this._updateCommandSelection();
                    }
                    break;

                case 'Enter':
                    e.preventDefault();
                    this._executeSelectedCommand();
                    break;
            }
        }

        _executeSelectedCommand() {
            const selectedItem = this.filteredCommands[this.selectedCommandIndex];
            if (!selectedItem) return;

            const action = selectedItem.dataset.action;
            const url = selectedItem.dataset.url;

            if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
                try { window.perfTracer.mark('command_palette_query_submit'); }
                catch (_) { }
            }

            this.closeCommandPalette();

            switch (action) {
                case 'navigate':
                    if (url) {
                        window.location.href = url;
                    }
                    break;

                case 'refresh':
                    this.loadDashboard(false);
                    if (window.Toast) {
                        window.Toast.info(_('admin.dashboard.refreshed', 'Dashboard refreshed'));
                    }
                    break;

                case 'discover':
                    const discoverBtn = document.getElementById('btn-discover-devices');
                    if (discoverBtn) {
                        discoverBtn.click();
                    }
                    break;

                default:
                    GadnetLogger.warn('Unknown command action:', action);
            }
        }

        _setupCommandClickHandlers() {
            const items = document.querySelectorAll('.command-palette-item');
            items.forEach((item, index) => {
                item.addEventListener('click', () => {
                    this.selectedCommandIndex = this.filteredCommands.indexOf(item);
                    this._executeSelectedCommand();
                });
            });
        }

        _restoreAutoRefreshSetting() {
            try {
                const savedInterval = localStorage.getItem('dashboard_auto_refresh');
                if (savedInterval) {
                    const interval = parseInt(savedInterval, 10);
                    if (!isNaN(interval) && interval >= 0) {
                        this.autoRefreshInterval = interval;
                    }
                }
            } catch (e) {
                GadnetLogger.warn('Could not restore auto-refresh setting:', e);
            }
        }

        setAutoRefresh(intervalMs) {
            this.stopAutoRefresh();
            this.autoRefreshInterval = intervalMs;

            if (intervalMs > 0) {
                const scheduleNext = () => {
                    const jitter = intervalMs * 0.1 * (Math.random() * 2 - 1);
                    this.autoRefreshTimer = setTimeout(() => {
                        if (typeof document !== 'undefined' && document.hidden) {
                            scheduleNext();
                            return;
                        }
                        GadnetLogger.log('Auto-refreshing dashboard...');
                        this.loadDashboard(false);
                        scheduleNext();
                    }, Math.max(1000, intervalMs + jitter));
                };
                scheduleNext();
            }

            try {
                localStorage.setItem('dashboard_auto_refresh', String(intervalMs));
            } catch (e) {
                GadnetLogger.warn('Could not save auto-refresh setting:', e);
            }
        }

        stopAutoRefresh() {
            if (this.autoRefreshTimer) {
                clearTimeout(this.autoRefreshTimer);
                this.autoRefreshTimer = null;
            }
        }

        paintFromCache() {
            if (this.admin.dashboardData || !window.InstantCache) { return false; }
            if (window.MockDataService && window.MockDataService.useMockData) { return false; }
            const painted = window.InstantCache.hydrateFirst(
                ['dashboard:aggregated', 'dashboard:aggregated:resp'],
                (payload, meta) => {
                    this.admin.dashboardData = this._rememberDashboard(payload, meta?.ageSeconds || 0);
                    try { this.updateDashboardDisplay(); } catch (_) { }
                    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
                }
            );
            if (painted) { this._hydratedFromCachePending = true; }
            return painted;
        }

        async loadDashboard(showOverlay = false) {
            this._dashboardLoadToken = (this._dashboardLoadToken || 0) + 1;
            const myToken = this._dashboardLoadToken;

            const coldEntry = !this._realLoadStarted;
            this._realLoadStarted = true;

            this.paintFromCache();
            const hydratedFromCache = !!this._hydratedFromCachePending;
            this._hydratedFromCachePending = false;

            if (showOverlay) {
                this.admin.showLoadingState('dashboard', 'Loading dashboard...');
            }

            const _perf = (typeof window !== 'undefined') ? window.perfTracer : null;
            if (_perf) {
                _perf.mark('dashboard_fetch_start');
            }

            const _staleCards = (!hydratedFromCache && typeof document !== 'undefined')
                ? document.querySelectorAll('.bento-card')
                : [];
            _staleCards.forEach(c => c.setAttribute('data-stale', 'true'));

            this._loadWifiStatusLazily();

            try {
                const { data, useAggregated } = await this._fetchDashboardData(coldEntry);

                if (_perf) {
                    _perf.mark('dashboard_fetch_end');
                    _perf.measure('time_to_data_ready', 'dashboard_fetch_start', 'dashboard_fetch_end');
                }

                try {
                    const entries = performance.getEntriesByName('time_to_data_ready');
                    const lastDuration = entries.length
                        ? entries[entries.length - 1].duration
                        : null;
                    if (lastDuration !== null
                        && lastDuration < 30
                        && navigator.serviceWorker
                        && navigator.serviceWorker.controller) {
                        const verdictCard = document.getElementById('overview');
                        if (verdictCard) verdictCard.setAttribute('data-stale', 'true');
                    }
                } catch (_e) { }

                if (myToken !== this._dashboardLoadToken) {
                    return;
                }

                this.admin.dashboardData = this._rememberDashboard(data);
                this._noteStartup(data);
                const _ageSec = Number(data && data._meta && data._meta.age_seconds);
                const dataTs = Date.now()
                    - (Number.isFinite(_ageSec) && _ageSec > 0 ? _ageSec * 1000 : 0);
                this.admin._lastDataTs = dataTs;
                this.updateDashboardDisplay();
                if (window.PageFreshness) window.PageFreshness.mark(undefined, dataTs);
                const _errorBox = document.getElementById('dashboard-error');
                if (_errorBox) _errorBox.classList.add('hidden');

                if (window.InstantCache) {
                    window.InstantCache.store('dashboard:aggregated', this.admin.dashboardData);
                }

                _staleCards.forEach(c => c.removeAttribute('data-stale'));

                if (_perf) {
                    _perf.mark('dashboard_dom_ready');
                    _perf.measure('time_to_interactive', 'dashboard_fetch_start', 'dashboard_dom_ready');
                }

                if (data && data._timings && typeof performance !== 'undefined') {
                    try {
                        for (const [panel, ms] of Object.entries(data._timings)) {
                            const measureName = 'panel_' + panel + '_ms';
                            if (typeof performance.measure === 'function') {
                                performance.measure(measureName, {
                                    start: performance.now() - Number(ms),
                                    duration: Number(ms),
                                });
                            }
                            if (_perf && typeof _perf.mark === 'function') {
                                _perf.mark(measureName);
                            }
                        }
                    } catch (_e) { }
                }

                if (useAggregated && data) {
                    this._renderAggregated(data);
                } else {
                    await this._renderLegacy();
                }

                this.setupQuickActions();

            } catch (error) {
                if (error && error.name === 'AbortError') {
                    return;
                }
                GadnetLogger.error('Error loading dashboard:', error);

                if (error && (error.status === 401 || error.code === 'SESSION_EXPIRED')) {
                    if (typeof window.showDashboardSessionBanner === 'function') {
                        window.showDashboardSessionBanner();
                    }
                    document.querySelectorAll('.bento-card').forEach(
                        c => c.setAttribute('data-status', 'stale'));
                    return;
                }

                if (this.admin.dashboardData && this._snapshot) {
                    this.admin.dashboardData = this._snapshot.failed(this.admin.dashboardData);
                    await this.updateDashboardDisplay();
                }

                const errorBox = document.getElementById('dashboard-error');
                const errorDetail = document.getElementById('dashboard-error-detail');
                if (errorBox) {
                    if (errorDetail) {
                        errorDetail.textContent = window.extractError(error).message
                            || _('admin.main.dashboardLoadFailed', 'Failed to load dashboard data');
                    }
                    errorBox.classList.remove('hidden');
                }

                this.admin.showStatus(_('admin.main.dashboardLoadFailed', 'Failed to load dashboard data'), 'error');
            } finally {
                if (showOverlay) {
                    this.admin.hideLoadingState('dashboard');
                }
                _staleCards.forEach(c => c.removeAttribute('data-stale'));
            }
        }

        async _fetchDashboardData(allowFloor = false) {
            let data = null;
            let useAggregated = true;

            if (window.MockDataService && window.MockDataService.useMockData) {
                try {
                    data = await window.MockDataService.fetch(
                        'dashboard-stats',
                        '/admin/api/dashboard'
                    );
                    useAggregated = false;
                } catch (mockError) {
                    GadnetLogger.error('Mock data failed:', mockError.message);
                    throw mockError;
                }
            } else {
                try {
                    const prefetch = window.__dashboardPrefetch;
                    window.__dashboardPrefetch = null;
                    let fetchedFresh = false;
                    if (prefetch && (Date.now() - prefetch.ts) < 10000) {
                        data = await prefetch.promise;
                        fetchedFresh = !!data;
                    }
                    if (!data && allowFloor && window.InstantCache) {
                        data = window.InstantCache.read(
                            'dashboard:aggregated:resp',
                            { maxAgeSeconds: window.InstantCache.swrFloorSeconds() }
                        );
                    }
                    if (!data) {
                        data = await this.admin.apiCall('/dashboard/aggregated', {
                            signal: _pageSignal(),
                        });
                        fetchedFresh = true;
                    }
                    if (fetchedFresh && data && window.InstantCache) {
                        window.InstantCache.store('dashboard:aggregated:resp', data);
                    }
                    useAggregated = true;
                } catch (aggregatedError) {
                    if (aggregatedError && aggregatedError.name === 'AbortError') {
                        throw aggregatedError;
                    }
                    GadnetLogger.warn('Aggregated endpoint failed, falling back to legacy:', aggregatedError.message);
                    try {
                        data = await this.admin.apiCall('/dashboard', {
                            signal: _pageSignal(),
                        });
                        useAggregated = false;
                    } catch (legacyError) {
                        GadnetLogger.error('Legacy dashboard API also failed:', legacyError.message);
                        throw legacyError;
                    }
                }
            }

            return { data, useAggregated };
        }

        _renderAggregated(data) {
            if (data.session_stats) {
                this.updateElement('user-session-count', this.formatStatValue(data.session_stats.active_sessions));
                this.updateElement('session-count', this.formatStatValue(data.session_stats.active_sessions));
                this.updateElement('policy-count', this.formatStatValue(data.session_stats.total_policies));
                this.updateElement('active-users-count', this.formatStatValue(data.session_stats.active_users));
            }
            if (data.blocked_today !== undefined) {
                this.updateElement('blocked-count', this.formatStatValue(data.blocked_today));
            }

            if (data.admin_device) {
                this.updateAdminDeviceDisplay(data.admin_device);
                this.setupDeviceConfirmationHandlers(data.admin_device.pending_devices || []);
            }

            this.loadRecentActivity();
            this._updateConnectionGeography();

            if (this._heavyPanelsPending(data)) {
                this._scheduleHeavyPanelRetry();
            } else {
                this._heavyRetryCount = 0;
            }
        }

        async _renderLegacy() {
            const parallelResults = await Promise.allSettled([
                this.loadUserSessionStats(),
                this.loadAdminDeviceInfo(),
                this.loadRecentActivity()
            ]);

            parallelResults.forEach((result, index) => {
                if (result.status === 'rejected') {
                    const taskNames = ['loadUserSessionStats', 'loadAdminDeviceInfo', 'loadRecentActivity'];
                    GadnetLogger.error(`Error in ${taskNames[index]}:`, result.reason);
                }
            });

            this._updateConnectionGeography();
        }

        async _loadWifiStatusLazily() {
            if (!window.GadnetLazy) {
                return;
            }
            try {
                const wifi = await window.GadnetLazy.loadAdminModule('wifi');
                if (!wifi || typeof wifi.loadWiFiStatus !== 'function') {
                    return;
                }
                await wifi.loadWiFiStatus(_pageSignal());
            } catch (e) {
                if (e && e.name === 'AbortError') return;
                GadnetLogger.error('Error loading WiFi status:', e);
            }
        }

        async loadUserSessionStats() {
            try {
                let stats;
                if (window.MockDataService && window.MockDataService.useMockData) {
                    stats = await window.MockDataService.fetch(
                        'session-policies',
                        '/admin/api/session-policies/stats'
                    );
                } else {
                    stats = await this.admin.apiCall('/session-policies/stats', {
                        signal: _pageSignal(),
                    });
                }

                if (stats) {
                    this.updateElement('user-session-count', this.formatStatValue(stats.active_sessions));
                    this.updateElement('session-count', this.formatStatValue(stats.active_sessions));
                    this.updateElement('policy-count', this.formatStatValue(stats.total_policies));
                    this.updateElement('active-users-count', this.formatStatValue(stats.active_users));
                }
            } catch (error) {
                if (error && error.name === 'AbortError') return;
                GadnetLogger.error('Error loading user session stats:', error);
            }
        }

        async loadAdminDeviceInfo() {
            try {
                let data;
                if (window.MockDataService && window.MockDataService.useMockData) {
                    data = await window.MockDataService.fetch('admin-device', '/devices/admin-device-info');
                } else {
                    data = await this.admin.apiCall('/devices/admin-device-info', {
                        signal: _pageSignal(),
                    });
                }

                this.updateAdminDeviceDisplay(data);
                this.setupDeviceConfirmationHandlers(data.pending_devices || []);

            } catch (error) {
                if (error && error.name === 'AbortError') return;
                GadnetLogger.error('Error loading admin device info:', error);
                const container = document.getElementById('admin-device-info');
                if (container) {
                    container.textContent = '';
                    const statDiv = document.createElement('div');
                    statDiv.className = 'stat';
                    const span = document.createElement('span');
                    span.textContent = this._t('dashboard.device.unavailable', 'Device info unavailable');
                    statDiv.appendChild(span);
                    container.appendChild(statDiv);
                }
            }
        }

        updateAdminDeviceDisplay(data) {
            const container = document.getElementById('admin-device-info');
            if (!container) return;

            container.textContent = '';

            const device = data.admin_device;
            if (!device) {
                const statDiv = document.createElement('div');
                statDiv.className = 'stat';
                const span = document.createElement('span');
                span.textContent = this._t('dashboard.device.none', 'No admin device registered');
                statDiv.appendChild(span);
                container.appendChild(statDiv);
                return;
            }

            const displayName = window.GadnetDeviceLabel
                ? window.GadnetDeviceLabel.label(device)
                : (device.name || device.hostname || '(unnamed)');
            container.appendChild(this._createStatRow(
                this._t('dashboard.device.label.name', 'Device Name:'), displayName));
            container.appendChild(this._createStatRow(
                this._t('dashboard.device.label.cert', 'Cert:'), device.cert_serial || 'N/A', { mono: true }));
            container.appendChild(this._createStatRow(
                this._t('dashboard.device.label.mac', 'MAC Address:'), device.mac, { mono: true }));
            container.appendChild(this._createStatRow(
                this._t('dashboard.device.label.ip', 'IP Address:'), device.ip));

            const trust = device.trust_status || 'unknown';
            const trustLabels = {
                confirmed: this._t('dashboard.device.trust.confirmed', 'confirmed'),
                webauthn: this._t('dashboard.device.trust.webauthn', 'passkey'),
                unknown: this._t('dashboard.device.trust.unknown', 'unknown'),
            };
            container.appendChild(this._createStatRow(
                this._t('dashboard.device.label.trust', 'Trust Status:'), trustLabels[trust] || trust, {
                    badge: true,
                    badgeColor: trust === 'confirmed' ? 'green' : 'yellow'
                }));

            const fingerprint = device.fingerprint;
            const browser = fingerprint && fingerprint.ua_display;
            let needsGroupGap = true;
            if (browser && browser !== 'Unknown') {
                container.appendChild(this._createStatRow(
                    this._t('dashboard.device.label.browser', 'Browser:'), browser, { marginTop: true }));
                needsGroupGap = false;
            }
            const displayDetail = this._displayDetail(fingerprint);
            if (displayDetail) {
                container.appendChild(this._createStatRow(
                    this._t('dashboard.device.label.display', 'Display:'), displayDetail,
                    { marginTop: needsGroupGap }));
            }

            const pendingAlert = document.getElementById('pending-devices-alert');
            const pendingCount = document.getElementById('pending-count');
            if (pendingAlert && data.pending_count > 0) {
                pendingAlert.classList.remove('hidden');
                if (pendingCount) pendingCount.textContent = data.pending_count;
            } else if (pendingAlert) {
                pendingAlert.classList.add('hidden');
            }

            const zoneAlert = document.getElementById('zone-migration-alert');
            const zoneText = document.getElementById('zone-migration-text');
            if (data.zone_migration_status && !data.zone_migration_status.is_in_admin_range && zoneAlert && zoneText) {
                zoneText.textContent = _('admin.dashboard.zoneMigration',
                    'Device IP ({ip}) is outside admin zone range ({range}). Device remains fully functional.',
                    { ip: data.zone_migration_status.current_ip, range: data.zone_migration_status.admin_range });
                zoneAlert.classList.remove('hidden');
            } else if (zoneAlert) {
                zoneAlert.classList.add('hidden');
            }
        }

        setupDeviceConfirmationHandlers(pendingDevices) {
            this.pendingDevices = pendingDevices;

            const modal = document.getElementById('device-confirm-modal');
            const btnReview = document.getElementById('btn-review-pending');
            const btnClose = document.getElementById('btn-close-device-modal');
            const btnConfirm = document.getElementById('btn-confirm-device');
            const btnDeny = document.getElementById('btn-deny-device');

            if (!modal) return;

            if (btnReview && !btnReview.dataset.listenerAttached) {
                btnReview.addEventListener('click', () => this.showDeviceConfirmModal());
                btnReview.dataset.listenerAttached = 'true';
            }

            if (btnClose && !btnClose.dataset.listenerAttached) {
                btnClose.addEventListener('click', () => modal.close());
                btnClose.dataset.listenerAttached = 'true';
            }

            if (btnConfirm && !btnConfirm.dataset.listenerAttached) {
                btnConfirm.addEventListener('click', () => this.confirmDevice('confirm'));
                btnConfirm.dataset.listenerAttached = 'true';
            }

            if (btnDeny && !btnDeny.dataset.listenerAttached) {
                btnDeny.addEventListener('click', () => this.confirmDevice('deny'));
                btnDeny.dataset.listenerAttached = 'true';
            }

            if (pendingDevices.length > 0) {
                this.showDeviceConfirmModal();
            }
        }

        showDeviceConfirmModal() {
            const modal = document.getElementById('device-confirm-modal');
            const detailsContainer = document.getElementById('pending-device-details');
            const deviceUuidInput = document.getElementById('pending-device-uuid');

            if (!modal || !detailsContainer || !deviceUuidInput || !this.pendingDevices || this.pendingDevices.length === 0) {
                if (window.Toast) {
                    window.Toast.info(_('admin.dashboard.noPendingDevices', 'No pending devices to review'));
                }
                return;
            }

            const device = this.pendingDevices[0];
            deviceUuidInput.value = device.device_uuid;

            detailsContainer.textContent = '';

            const deviceDetails = document.createElement('div');
            deviceDetails.className = 'device-details';

            deviceDetails.appendChild(this._createStatRow(_('admin.dashboard.pending.deviceId', 'Device ID:'), device.device_uuid, { mono: true }));
            deviceDetails.appendChild(this._createStatRow(_('dashboard.device.label.mac', 'MAC Address:'), device.mac, { mono: true }));
            deviceDetails.appendChild(this._createStatRow(_('dashboard.device.label.ip', 'IP Address:'), device.ip));
            deviceDetails.appendChild(this._createStatRow(_('admin.dashboard.pending.requestedZone', 'Requested Zone:'), device.requested_zone || 'admin'));
            deviceDetails.appendChild(this._createStatRow(_('admin.dashboard.pending.username', 'Username:'), device.username));

            let createdAtText = _('admin.dashboard.unknown', 'Unknown');
            if (device.created_at) {
                try {
                    createdAtText = new Date(device.created_at).toLocaleString();
                } catch (e) {
                    GadnetLogger.warn('Invalid date format for created_at:', device.created_at);
                }
            }
            deviceDetails.appendChild(this._createStatRow(_('admin.dashboard.pending.requested', 'Requested:'), createdAtText));

            detailsContainer.appendChild(deviceDetails);

            modal.showModal();
        }

        async confirmDevice(action) {
            const modal = document.getElementById('device-confirm-modal');
            const deviceUuidInput = document.getElementById('pending-device-uuid');
            const deviceUuid = deviceUuidInput ? deviceUuidInput.value : '';

            if (!deviceUuid) {
                if (window.Toast) {
                    window.Toast.error(_('admin.dashboard.noDeviceSelected', 'No device selected'));
                }
                return;
            }

            try {
                const response = await this.admin.apiCall('/devices/confirm-device-trust', {
                    method: 'POST',
                    body: JSON.stringify({
                        device_uuid: deviceUuid,
                        action: action
                    })
                });

                if (window.Toast) {
                    if (action === 'confirm') {
                        window.Toast.success(_('admin.dashboard.deviceApproved', 'Device approved.'));
                    } else {
                        window.Toast.warning(_('admin.dashboard.deviceDenied', 'Device authorization denied.'));
                    }
                }

                modal.close();

                invalidateDashboardCaches();

                await this.loadAdminDeviceInfo();

            } catch (error) {
                GadnetLogger.error('Error confirming device:', error);
                if (window.Toast) {
                    window.Toast.error(_('admin.dashboard.deviceActionFailed', 'Could not complete the device action. Refresh the page and try again.'));
                }
            }
        }

        _rememberDashboard(data, cachedAgeSeconds = 0) {
            if (!global.GadnetDashboardSnapshot) return data;
            this._snapshot = this._snapshot || new global.GadnetDashboardSnapshot();
            const snapshot = cachedAgeSeconds > 0 ? { ...data, _meta: { ...(data?._meta || {}), age_seconds: (Number(data?._meta?.age_seconds) || 0) + cachedAgeSeconds } } : data;
            return this._snapshot.accept(snapshot);
        }

        async updateDashboardDisplay() {
            if (!this.admin.dashboardData) {
                GadnetLogger.warn('No dashboard data available for display update');
                return;
            }

            try {
                this.admin.dashboardData = this._rememberDashboard(this.admin.dashboardData);
                this.renderVerdict();
                this.renderSystem();
                this.renderDevicePulse();
                this.renderNextAction();

                try { this.renderEnvironment(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderEnvironment', e); }
                try { this.renderSecuritySummary(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderSecuritySummary', e); }
                try { this.renderCryptoSummary(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderCryptoSummary', e); }
                try { this.renderDnsSummary(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderDnsSummary', e); }
                try { this.renderAiSummary(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderAiSummary', e); }
                try { this.renderTrafficSummary(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderTrafficSummary', e); }
                try { this.renderOverviewSummary(); } catch (e) { GadnetLogger.debug && GadnetLogger.debug('renderOverviewSummary', e); }
                try { global.GadnetHomeDashboard?.update(this.admin.dashboardData); }
                catch (e) { GadnetLogger.warn('Home dashboard render failed', e); }
                this._loadDashboardTrends();

                const stats = this.admin.dashboardData.device_stats;
                if (stats) {
                    const allByZone = stats.all_devices_by_zone;
                    const byZone = stats.devices_by_zone;
                    const nonEmptyMap = (m) => m && Object.keys(m).length > 0;
                    if (nonEmptyMap(allByZone)) {
                        this.updateZoneDisplayBento(allByZone);
                    } else if (nonEmptyMap(byZone)) {
                        this.updateZoneDisplayBento(byZone);
                    } else if (allByZone !== undefined) {
                        this.updateZoneDisplayBento({});
                    }
                } else {
                    GadnetLogger.warn('Device stats not available in dashboard data');
                }

                await this.verifyAndShowAdminFeatures();

                this.admin.updateAuthStatus();

            } catch (error) {
                GadnetLogger.error('Error updating dashboard display:', error);
                this.admin.showErrorMessage(_('admin.dashboard.displayUpdateFailed', 'Failed to update dashboard display'));
            }
        }

        _noteStartup(data) {
            const startup = data && data._meta && data._meta.startup;
            if (!startup) return;
            const remaining = Number(startup.remaining_seconds) || 0;
            clearTimeout(this._startupTimer);
            if (remaining <= 0) {
                this._startupDeadline = 0;
                return;
            }
            this._startupDeadline = Date.now() + remaining * 1000;
            this._startupGraceMs = (Number(startup.grace_seconds) || remaining) * 1000;
            this._startupTimer = setTimeout(() => {
                try { this.updateDashboardDisplay(); } catch (_) { }
            }, remaining * 1000 + 500);
        }

        _readyCheckCount(data) {
            const checks = ((data || {}).health_checks || {}).checks || {};
            return CORE_CHECKS.filter((name) => checks[name] && !isFailingCheck(checks[name])).length;
        }

        _dataSettled(data) {
            const connectivity = (data || {}).internet_connectivity || {};
            if (connectivity.status !== 'online' || connectivity.unavailable || connectivity._stale) return false;
            return this._readyCheckCount(data) === CORE_CHECKS.length;
        }

        _isWarmingUp(data) {
            return !!this._startupDeadline && Date.now() < this._startupDeadline
                && !this._dataSettled(data);
        }

        _renderWarmup(active, data) {
            const box = document.getElementById('verdict-warmup');
            if (!box) return;
            box.hidden = !active;
            if (!active) {
                box.replaceChildren();
                return;
            }
            const tr = (key, params) => (window.t ? window.t(key, params) : key);
            const grace = this._startupGraceMs || 1;
            const left = Math.max(0, this._startupDeadline - Date.now());
            const pct = Math.max(0, Math.min(100, Math.round(100 * (1 - left / grace))));
            const bar = document.createElement('div');
            bar.className = 'overview-warmup__bar';
            bar.setAttribute('role', 'progressbar');
            bar.setAttribute('aria-valuemin', '0');
            bar.setAttribute('aria-valuemax', '100');
            bar.setAttribute('aria-valuenow', String(pct));
            bar.setAttribute('aria-label', tr('verdict.warming'));
            const fill = document.createElement('div');
            fill.className = 'overview-warmup__fill';
            fill.style.width = pct + '%';
            bar.appendChild(fill);
            const note = document.createElement('div');
            note.className = 'overview-warmup__note';
            note.textContent = tr('verdict.warmingChecks', {
                ready: this._readyCheckCount(data),
                total: CORE_CHECKS.length,
            });
            box.replaceChildren(bar, note);
        }

        renderVerdict() {
            const card = document.getElementById('overview');
            if (!card) return;

            const data = this.admin.dashboardData || {};
            const stats = data.device_stats || {};
            const onlineDevices = Number(stats.online_devices || 0);
            const totalDevices = Number(stats.total_devices || 0);
            const hasData = data.device_stats !== undefined;

            const tr = (key, params) => (window.t ? window.t(key, params) : key);

            const items = hasData ? this._collectAttention(data, true) : [];
            const top = items[0] || null;

            let state = 'loading';
            let headline = tr('verdict.checking');
            let detail = '';
            if (hasData) {
                if (top && top.severity === 'critical') {
                    state = 'action';
                } else if (top && top.severity === 'warning') {
                    state = 'attention';
                } else {
                    state = 'safe';
                }
                headline = state === 'safe' ? tr('verdict.safe') : attentionTitle(top, tr);
                detail = state === 'safe' ? tr('verdict.safeDetail') : attentionSentence(top, tr);
            }
            const warming = hasData && this._isWarmingUp(data) && !(top && top.severity === 'critical');
            if (warming) {
                state = 'warming';
                headline = tr('verdict.warming');
                detail = tr('verdict.warmingDetail', {
                    minutes: Math.max(1, Math.ceil((this._startupDeadline - Date.now()) / 60000)),
                });
            }

            const retained = (data._retained_panels || []).filter(name => PROTECTION_PANELS.has(name));
            if (!warming && retained.length && (!top || top.id === 'monitoring_unverified' || top.severity === 'info')) {
                const times = retained.map(name => data._data_freshness?.[name]?.last_success_at).filter(Number.isFinite);
                const at = times.length ? Math.min(...times) : 0;
                state = 'refreshing';
                headline = snapshotCopy('Odswiezanie danych ochrony', 'Refreshing protection data');
                detail = snapshotCopy('Pokazuje ostatnie odczyty', 'Showing the last readings') + (at ? ' - ' + formatClock(at) : '') + snapshotCopy('. Biezacy wynik kontroli jeszcze nie dotarl.', '. The current check result has not arrived yet.');
            }

            this._lastVerdictState = state;
            this._lastAttention = items;

            const secondaryParts = [];
            if (hasData) {
                const urgent = items.filter((i) => i.severity !== 'info');
                if (urgent.length > 1) {
                    secondaryParts.push({
                        text: tr('verdict.moreItems', { count: urgent.length - 1 }),
                        onClick: () => {
                            const target = document.getElementById('next-action-title');
                            if (target) target.scrollIntoView({ behavior: 'smooth', block: 'center' });
                        }
                    });
                }
                const failed = Object.entries(((data.attention || {}).sources) || {})
                    .filter(([, v]) => v === 'error')
                    .map(([name]) => tr('attention.source.' + name));
                if (failed.length > 0 || (data.attention && data.attention.unavailable)) {
                    secondaryParts.push({
                        text: failed.length > 0
                            ? tr('verdict.sourcesFailed', { names: failed.join(', ') })
                            : tr('verdict.attentionUnavailable')
                    });
                }
            }

            const cta = (state !== 'refreshing' && top && top.severity !== 'info')
                ? {
                    label: attentionCtaLabel(top, tr),
                    href: top.onClick ? null : (top.href || null),
                    onClick: top.onClick || null
                }
                : null;

            const apply = () => {
                card.setAttribute('data-verdict-state', state);

                const headlineEl = document.getElementById('verdict-headline');
                if (headlineEl) headlineEl.textContent = headline;
                const detailEl = document.getElementById('verdict-detail');
                if (detailEl) {
                    detailEl.textContent = detail;
                    detailEl.hidden = !detail;
                }

                this._renderWarmup(warming, data);
                this._renderVerdictSecondary(secondaryParts);
                this._renderVerdictCta(warming ? null : cta);
                this._renderVerdictChips(stats, onlineDevices, totalDevices, hasData, data);
            };

            const previousState = card.getAttribute('data-verdict-state');
            const stateChanged = previousState !== state;
            const reducedMotion = window.matchMedia
                && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

            if (stateChanged
                && !reducedMotion
                && typeof document.startViewTransition === 'function') {
                try {
                    const vt = document.startViewTransition(apply);
                    if (vt && vt.finished && typeof vt.finished.catch === 'function') {
                        vt.finished.catch(function () {});
                    }
                } catch (_e) {
                    apply();
                }
            } else {
                apply();
            }

            if (hasData && !this._verdictPaintMarked && window.perfTracer
                && typeof window.perfTracer.mark === 'function') {
                this._verdictPaintMarked = true;
                try { window.perfTracer.mark('verdict_paint'); } catch (_) { }
            }
        }

        _collectAttention(data, includeSnoozed = false) {
            const items = [];
            const server = data.attention && Array.isArray(data.attention.items)
                ? data.attention.items : [];
            server.forEach((it) => {
                if (it && typeof it.id === 'string') {
                    items.push({
                        id: it.id,
                        severity: it.severity,
                        params: it.params || {},
                        href: it.href || null,
                    });
                }
            });
            const has = (id) => items.some((i) => i.id === id);

            const connectivity = data.internet_connectivity || {};
            const warming = this._isWarmingUp(data);
            if (warming) {
            } else if (!connectivity._stale && !connectivity.unavailable && connectivity.status === 'offline') {
                items.push({ id: 'wan_down', severity: 'critical', params: {}, href: '/admin/settings#settings-network-diagnostics' });
            } else if (!connectivity._stale && !connectivity.unavailable && connectivity.status === 'degraded') {
                items.push({ id: 'internet_degraded', severity: 'critical', params: {}, href: '/admin/settings#settings-network-diagnostics' });
            }
            const checks = (data.health_checks || {}).checks || {};
            const missingChecks = ['firewall', 'bridges', 'redis', 'security_monitor', 'unbound', 'dnsmasq'].some((name) => !checks[name]);
            const sourceError = Object.values((data.attention || {}).sources || {}).includes('error');
            const probeError = ['health_checks', 'internet_connectivity', 'crypto_summary'].some((name) =>
                ((data._panel_health || {})[name] || {}).status === 'error');
            const retainedData = (data._retained_panels || []).filter(name => PROTECTION_PANELS.has(name));
            const retainedTimes = retainedData.map(name => data._data_freshness?.[name]?.last_success_at).filter(Number.isFinite);
            const lastRead = retainedTimes.length ? Math.min(...retainedTimes) : 0;
            const panelError = ['security_summary', 'dns_summary', 'crypto_summary', 'attention'].some((name) => !data[name] || data[name].unavailable);
            if (warming) {
            } else if (sourceError || probeError || panelError || missingChecks || (data.health_checks || {})._stale || !Object.keys(checks).length
                || connectivity.unavailable || connectivity._stale || !['online', 'offline', 'degraded'].includes(connectivity.status)) {
                items.push({ id: 'monitoring_unverified', severity: lastRead && Date.now() - lastRead < 300000 ? 'info' : 'warning', params: lastRead ? { last_read: lastRead } : {}, href: '/admin/settings#settings-maintenance' });
            } else if (retainedData.length > 0) {
                items.push({ id: 'monitoring_unverified', severity: 'info', params: lastRead ? { last_read: lastRead } : {}, href: '/admin/settings#settings-maintenance' });
            }

            const adminDevice = data.admin_device || {};
            const pending = Number(adminDevice.pending_count ?? data.pending_count ?? 0);
            if (pending > 0) {
                items.push({
                    id: 'pending_devices',
                    severity: 'warning',
                    params: { count: pending },
                    href: ISOLATED_DEVICES_URL,
                    onClick: () => {
                        const btn = document.getElementById('btn-review-pending');
                        if (btn && typeof btn.click === 'function') btn.click();
                        else window.location.href = ISOLATED_DEVICES_URL;
                    },
                });
            }

            const failing = Object.entries((data.health_checks || {}).checks || {})
                .filter(checkNeedsAttention);
            if (failing.length > 0 && !warming) {
                const [firstKey, firstCheck] = failing[0];
                items.push({
                    id: 'failing_checks',
                    severity: failing.some(([name, c]) => c && (['error', 'unhealthy', 'down'].includes(c.status)
                        || (['firewall', 'security_monitor', 'unbound', 'dnsmasq'].includes(name) && c.status !== 'initializing'))) ? 'critical' : 'warning',
                    params: {
                        count: failing.length,
                        names: failing.map(([name]) => healthCheckLabel(name)).join(', '),
                        name: healthCheckLabel(firstKey),
                        reason: healthReasonText(firstCheck || {}),
                    },
                    onClick: revealSystemChecks,
                });
            }

            const zoneStatus = adminDevice.zone_migration_status;
            if (zoneStatus && zoneStatus.is_in_admin_range === false) {
                items.push({
                    id: 'zone_mismatch',
                    severity: 'warning',
                    params: { ip: zoneStatus.current_ip || '?', range: zoneStatus.admin_range || '?' },
                    onClick: () => {
                        const alert = document.getElementById('zone-migration-alert');
                        if (alert) {
                            alert.classList.remove('hidden');
                            alert.scrollIntoView({ behavior: 'smooth', block: 'center' });
                        }
                    },
                });
            }

            const isolatedTotal = Number(
                ((data.device_stats || {}).devices_by_zone || {}).isolation || 0
            );
            const dismissedIsolatedKey = 'gadnet:nextAction:isolated:dismissed';
            let dismissedIsolated = 0;
            try {
                dismissedIsolated = Number(localStorage.getItem(dismissedIsolatedKey) || 0);
                if (isolatedTotal < dismissedIsolated) {
                    localStorage.setItem(dismissedIsolatedKey, String(isolatedTotal));
                    dismissedIsolated = isolatedTotal;
                }
            } catch (_) { }
            if (isolatedTotal > dismissedIsolated && pending === 0) {
                items.push({
                    id: 'isolated_devices',
                    severity: 'info',
                    params: { count: isolatedTotal },
                    href: ISOLATED_DEVICES_URL,
                    onDismiss: () => {
                        try {
                            localStorage.setItem(dismissedIsolatedKey, String(isolatedTotal));
                        } catch (_) { }
                    },
                });
            }

            if (!has('cert_expiring')) {
                const storyline = window.gadnetStoryline;
                const watch = (storyline && typeof storyline.getCertWatchlist === 'function')
                    ? storyline.getCertWatchlist(30) : [];
                const soon = ((data.crypto_summary || {}).cert_expiry_soon) || [];
                const cert = [...watch, ...soon].sort((a, b) => (a.daysRemaining ?? a.days ?? Infinity) - (b.daysRemaining ?? b.days ?? Infinity))[0];
                const days = cert
                    ? (typeof cert.daysRemaining === 'number' ? cert.daysRemaining : cert.days)
                    : undefined;
                if (typeof days === 'number') {
                    items.push({
                        id: 'cert_expiring',
                        severity: days <= 7 ? 'critical' : 'warning',
                        params: { name: cert.name || '?', days },
                        href: '/admin/certificates',
                    });
                }
            }

            const auth = window.GadnetAuth;
            const user = (auth && auth.user) || {};
            if (user.has_credentials === true
                && user.has_passkey === false
                && user.dev_mock_enabled !== true
                && !(typeof auth.isPasskeyReminderSnoozed === 'function'
                    && auth.isPasskeyReminderSnoozed())) {
                items.push({
                    id: 'passkey_missing',
                    severity: 'info',
                    params: {},
                    href: '/admin/credentials',
                    onDismiss: () => {
                        if (typeof auth.snoozePasskeyReminder === 'function') {
                            auth.snoozePasskeyReminder();
                        }
                    },
                });
            }

            return sortAttention(items.filter((i) => (includeSnoozed || !attentionSnoozed(i)) && (includeSnoozed || i.id !== 'monitoring_unverified' || i.severity !== 'info')));
        }

        _renderVerdictSecondary(secondaryParts) {
            const secondaryEl = document.getElementById('verdict-secondary');
            if (secondaryEl) {
                secondaryEl.textContent = '';
                secondaryParts.forEach((part, idx) => {
                    if (idx > 0) {
                        secondaryEl.appendChild(document.createTextNode(' · '));
                    }
                    if (!part.href && !part.onClick) {
                        const note = document.createElement('span');
                        note.className = 'verdict-note';
                        note.textContent = part.text;
                        secondaryEl.appendChild(note);
                        return;
                    }
                    const link = document.createElement('a');
                    link.className = 'verdict-link';
                    link.textContent = part.text;
                    if (part.href) {
                        link.href = part.href;
                    } else if (part.onClick) {
                        link.href = '#';
                        link.addEventListener('click', (ev) => {
                            ev.preventDefault();
                            part.onClick();
                        });
                    }
                    secondaryEl.appendChild(link);
                });
            }
        }

        _renderVerdictCta(cta) {
            const ctaEl = document.getElementById('verdict-cta');
            if (ctaEl) {
                if (cta) {
                    ctaEl.textContent = cta.label;
                    if (cta.href) {
                        ctaEl.href = cta.href;
                        ctaEl.onclick = null;
                    } else if (cta.onClick) {
                        ctaEl.href = '#';
                        ctaEl.onclick = (ev) => {
                            ev.preventDefault();
                            cta.onClick();
                        };
                    }
                    ctaEl.classList.remove('hidden');
                    ctaEl.hidden = false;
                } else {
                    ctaEl.classList.add('hidden');
                    ctaEl.hidden = true;
                    ctaEl.onclick = null;
                    ctaEl.removeAttribute('href');
                }
            }
        }

        _renderVerdictChips(stats, onlineDevices, totalDevices, hasData, data) {
            const devicesChip = document.getElementById('verdict-chip-devices');
            if (devicesChip) {
                const isolated = (stats.devices_by_zone && stats.devices_by_zone['isolation']) || 0;
                if (totalDevices > 0) {
                    const countLabel = document.createElement('span');
                    countLabel.className = 'overview-device-count';
                    countLabel.textContent = `${Number(onlineDevices) || 0}/${Number(totalDevices) || 0}`;
                    countLabel.setAttribute('aria-label', _('verdict.devicesOnline', '{online}/{total} devices online', { online: Number(onlineDevices) || 0, total: Number(totalDevices) || 0 }));
                    if (isolated > 0) {
                        const isolatedKey = 'dashboard.verdictChip.isolatedReview';
                        const isolatedCount = Number(isolated) || 0;
                        let isolatedLabel = window.t
                            ? window.t(isolatedKey, { count: isolatedCount }) : null;
                        if (!isolatedLabel || isolatedLabel === isolatedKey) {
                            isolatedLabel = `${isolatedCount} in isolation - review`;
                        }
                        const isoNote = document.createElement('a');
                        isoNote.className = 'overview-chip-sub overview-chip-sub--warning overview-chip-link';
                        isoNote.href = ISOLATED_DEVICES_URL;
                        isoNote.textContent = _('dashboard.isolationPill', 'In isolation: {count}', { count: isolatedCount });
                        isoNote.setAttribute('aria-label', isolatedLabel);
                        isoNote.title = isolatedLabel;
                        devicesChip.replaceChildren(
                            countLabel,
                            isoNote
                        );
                    } else {
                        devicesChip.replaceChildren(countLabel);
                    }
                } else {
                    devicesChip.textContent = '--';
                }
            }

            const connChip = document.getElementById('verdict-chip-devices-conn');
            if (connChip) {
                const byConn = stats.devices_by_connection_type || {};
                const wifi = Number(byConn.wifi || 0);
                const ethernet = Number(byConn.ethernet || 0);
                const unknown = Object.entries(byConn)
                    .filter(([k]) => k !== 'wifi' && k !== 'ethernet')
                    .reduce((sum, [, v]) => sum + (Number(v) || 0), 0);
                const tr = (key, fallback) => {
                    const v = window.t ? window.t(key) : null;
                    return v && v !== key ? v : fallback;
                };
                const pills = [];
                const pill = (kind, label, count) => {
                    const el = document.createElement('span');
                    el.className = `overview-conn-pill overview-conn-pill--${kind}`;
                    const num = document.createElement('strong');
                    num.textContent = String(count);
                    el.append(`${label} `, num);
                    pills.push(el);
                };
                if (totalDevices > 0 && (wifi + ethernet + unknown) > 0) {
                    pill('wifi', tr('overview.conn.wifi', 'Wi-Fi'), wifi);
                    pill('ethernet', tr('overview.conn.ethernet', 'Ethernet'), ethernet);
                    if (unknown > 0) pill('unknown', tr('overview.conn.unknown', 'Unknown'), unknown);
                }
                connChip.replaceChildren(...pills);
            }

            const internetChip = document.getElementById('verdict-chip-internet');
            if (internetChip) {
                const measured = (data || {}).internet_connectivity || {};
                const raw = String(measured._stale ? 'unknown' : measured.status || '').toLowerCase();
                let status = ['online', 'offline', 'degraded'].includes(raw) ? raw : 'unknown';
                if (hasData && status !== 'online' && this._isWarmingUp(data)) status = 'checking';
                internetChip.textContent = hasData
                    ? (window.t ? window.t('verdict.internet.' + status) : status)
                    : '--';
                internetChip.className = 'overview-chip-value' + (!hasData ? ''
                    : status === 'online' ? ' bento-value--success'
                        : status === 'offline' ? ' bento-value--danger' : '');
            }

            const blockedChip = document.getElementById('verdict-chip-blocked');
            if (blockedChip) {
                const total = blockedTodayTotal(data);
                blockedChip.textContent = hasData && total !== null ? String(total) : '--';
            }
        }

        renderOverviewSummary() {
            const el = document.getElementById('overview-summary');
            if (!el) return;
            const tr = (key, params) => (window.t ? window.t(key, params || {}) : key);
            const pills = this._composeOverviewPills(this.admin.dashboardData || {}, tr);
            if (pills.length === 0) {
                el.textContent = tr('overview.noData');
                this._bindOverviewLegend();
                return;
            }
            const nodes = pills.map((pill) => {
                const clickable = !!(pill.href || pill.onClick);
                const node = document.createElement(clickable ? 'a' : 'span');
                node.className = 'overview-pill';
                node.setAttribute('data-tone', pill.tone);
                node.setAttribute('role', 'listitem');
                node.textContent = pill.text;
                if (pill.title) node.title = pill.title;
                if (clickable) {
                    node.href = pill.href || '#';
                    if (pill.onClick) {
                        node.addEventListener('click', (ev) => {
                            ev.preventDefault();
                            pill.onClick();
                        });
                    }
                }
                return node;
            });
            el.replaceChildren(...nodes);
            this._bindOverviewLegend();
        }

        _composeOverviewPills(data, tr) {
            if (!data || data.device_stats === undefined) return [];
            const out = [];
            const toneOf = { critical: 'bad', warning: 'warn', info: 'info' };

            const state = this._lastVerdictState || 'loading';
            const items = Array.isArray(this._lastAttention)
                ? this._lastAttention : this._collectAttention(data);
            const headlineItem = state === 'action' || state === 'attention' ? items[0] : null;
            items
                .filter((i) => i !== headlineItem && i.id !== 'isolated_devices')
                .slice(0, 3)
                .forEach((i) => out.push({
                    text: attentionTitle(i, tr),
                    title: attentionSentence(i, tr),
                    tone: toneOf[i.severity] || 'info',
                    href: i.href || null,
                    onClick: i.onClick || null,
                }));

            const sources = (data.attention || {}).sources || {};
            const ids = new Set(items.map((i) => i.id));
            const quiet = (source, prefixes) => sources[source] === 'ok'
                && ![...ids].some((id) => prefixes.some((p) => id.startsWith(p)));
            if (quiet('dns_filter', ['dns_'])) {
                out.push({ text: tr('overview.pill.filteringOn'), tone: 'ok', href: '/admin/dns-filter' });
            }
            if (quiet('backups', ['backup_', 'restore_'])) {
                out.push({ text: tr('overview.pill.backupsOk'), tone: 'ok', href: '/admin/settings#settings-maintenance' });
            }
            if (quiet('updates', ['update_', 'reboot_', 'packages_'])) {
                out.push({ text: tr('overview.pill.upToDate'), tone: 'ok', href: '/admin/settings#updates' });
            }

            const checks = Object.entries((data.health_checks || {}).checks || {});
            if (checks.length > 0) {
                const passing = checks.filter(([, c]) => !isFailingCheck(c)).length;
                const needsLook = checks.filter(checkNeedsAttention).length;
                out.push({
                    text: tr('overview.pill.checks', { passing, total: checks.length }),
                    tone: needsLook === 0 ? 'ok' : 'warn',
                    onClick: revealSystemChecks,
                });
            }

            const info = data.system_info || {};
            if (Object.keys(info).length > 0) {
                const hot = thresholdStatus('cpu_temp', Number((info.cpu_temperature || {}).celsius)) !== 'ok';
                const busy = ['cpu_percent', 'ram_percent', 'disk_percent'].some((metric, idx) => {
                    const block = [info.cpu, info.memory, info.disk][idx] || {};
                    return thresholdStatus(metric, Number(block.usage_percent)) !== 'ok';
                });
                out.push(hot
                    ? { text: tr('overview.pill.routerHot'), tone: 'warn', href: '#system-title' }
                    : busy
                        ? { text: tr('overview.pill.routerBusy'), tone: 'warn', href: '#system-title' }
                        : { text: tr('overview.pill.routerOk'), tone: 'ok', href: '#system-title' });
            }
            return out;
        }

        _bindOverviewLegend() {
            const trigger = document.getElementById('overview-legend-open');
            const dialog = document.getElementById('overview-legend-dialog');
            if (!trigger || !dialog || typeof trigger.addEventListener !== 'function'
                || typeof trigger.getAttribute !== 'function') return;
            if (trigger.getAttribute('data-bound') === '1') return;
            trigger.setAttribute('data-bound', '1');
            try { localStorage.removeItem('gadnet:overview:legendOpen'); } catch (_) { }

            let jumpTo = null;
            const close = () => {
                if (typeof dialog.close === 'function') dialog.close();
                else dialog.removeAttribute('open');
            };
            trigger.addEventListener('click', () => {
                jumpTo = null;
                if (typeof dialog.showModal === 'function') dialog.showModal();
                else dialog.setAttribute('open', '');
            });
            dialog.addEventListener('close', () => {
                const target = jumpTo && document.getElementById(jumpTo);
                jumpTo = null;
                if (!target) return;
                const reduce = typeof window.matchMedia === 'function'
                    && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
                if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
                target.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
                target.focus({ preventScroll: true });
            });
            dialog.addEventListener('click', (event) => {
                if (event.target === dialog) { close(); return; }
                const closeBtn = event.target.closest && event.target.closest('.modal-close');
                if (closeBtn) { close(); return; }
                const link = event.target.closest && event.target.closest('a.overview-legend-name');
                if (link) {
                    event.preventDefault();
                    const detailsButton = document.getElementById('dashboard-details-toggle');
                    if (detailsButton && detailsButton.getAttribute('aria-expanded') !== 'true') detailsButton.click();
                    jumpTo = (link.getAttribute('href') || '').replace(/^#/, '') || null;
                    close();
                }
            });
        }

        renderNextAction() {
            const card = document.querySelector('[data-card-id="next-action"]');
            if (!card) return;

            const emptyEl = document.getElementById('next-action-text');
            const ctaWrap = document.getElementById('next-action-cta');
            const primaryBtn = document.getElementById('btn-next-action-primary');
            const secondaryBtn = document.getElementById('btn-next-action-secondary');
            if (!emptyEl || !ctaWrap || !primaryBtn || !secondaryBtn) return;

            const tr = (key, params) => (window.t ? window.t(key, params) : key);
            const data = this.admin.dashboardData || {};
            const items = data.device_stats !== undefined ? this._collectAttention(data) : [];
            this._applyNextAction(items, tr, card, {
                emptyEl, ctaWrap, primaryBtn, secondaryBtn,
                pagerEl: document.getElementById('next-action-pager'),
                headlineEl: document.getElementById('next-action-headline'),
            });
        }

        _applyNextAction(items, tr, card, refs) {
            const { emptyEl, ctaWrap, primaryBtn, secondaryBtn, pagerEl } = refs;
            const priority = items[0] ? `${items[0].id}|${items[0].severity}` : null;
            if (items[0]?.severity === 'critical' && priority !== this._nextActionPriority) {
                this._nextActionSelectedId = items[0].id;
            }
            this._nextActionPriority = priority;
            this._nextActionItems = items;
            const selected = items.findIndex((item) => item.id === this._nextActionSelectedId);
            const index = selected >= 0 ? selected : Math.min(this._nextActionIndex || 0, Math.max(0, items.length - 1));
            this._nextActionIndex = index;
            const top = items[index] || null;
            this._nextActionSelectedId = top?.id || null;
            this._renderNextActionPager(items, index, tr, card, pagerEl);

            const replaceWithClone = (btn) => {
                const fresh = btn.cloneNode(false);
                btn.parentNode.replaceChild(fresh, btn);
                return fresh;
            };
            const markPaint = () => {
                if (!this._nextActionPaintMarked && window.perfTracer
                    && typeof window.perfTracer.mark === 'function') {
                    this._nextActionPaintMarked = true;
                    try { window.perfTracer.mark('next_action_paint'); } catch (_) { }
                }
            };

            if (!top) {
                if (refs.headlineEl) refs.headlineEl.classList.add('hidden');
                card.setAttribute('data-next-action-state', 'empty');
                emptyEl.classList.remove('hidden');
                emptyEl.textContent = tr(this._lastVerdictState === 'loading' ? 'verdict.checking'
                    : ['action', 'attention'].includes(this._lastVerdictState) ? 'nextAction.deferred' : 'nextAction.empty');
                ctaWrap.classList.add('hidden');
                markPaint();
                return;
            }

            card.setAttribute('data-next-action-state', top.severity);
            const headlineEl = refs.headlineEl;
            if (headlineEl) {
                headlineEl.textContent = attentionTitle(top, tr);
                headlineEl.classList.remove('hidden');
            }
            emptyEl.textContent = attentionSentence(top, tr);
            emptyEl.classList.remove('hidden');
            ctaWrap.classList.remove('hidden');

            const newPrimary = replaceWithClone(primaryBtn);
            newPrimary.textContent = attentionCtaLabel(top, tr);
            newPrimary.addEventListener('click', () => openAttention(top));

            const newSecondary = replaceWithClone(secondaryBtn);
            if (top.severity === 'critical') {
                newSecondary.classList.add('hidden');
            } else {
                newSecondary.classList.remove('hidden');
                newSecondary.textContent = tr('nextAction.cta.later');
                newSecondary.addEventListener('click', () => {
                    try {
                        if (typeof top.onDismiss === 'function') top.onDismiss();
                        else snoozeAttention(top);
                    } catch (_) { }
                    this.renderVerdict();
                    this.renderOverviewSummary();
                    this.renderNextAction();
                });
            }

            markPaint();
        }

        _renderNextActionPager(items, index, tr, card, pagerEl) {
            if (!pagerEl) return;
            pagerEl.classList.toggle('hidden', items.length < 2);
            const previous = document.getElementById('next-action-prev');
            const next = document.getElementById('next-action-next');
            const position = document.getElementById('next-action-position');
            if (!previous || !next || !position) return;
            previous.disabled = index === 0;
            next.disabled = index >= items.length - 1;
            previous.setAttribute('aria-label', tr('nextAction.previous'));
            next.setAttribute('aria-label', tr('nextAction.next'));
            position.textContent = tr('nextAction.position', { current: items.length ? index + 1 : 0, total: items.length });
            if (card._nextActionNavigationOwner === this) return;
            card._nextActionNavigationController?.abort();
            const controller = new AbortController();
            card._nextActionNavigationController = controller;
            card._nextActionNavigationOwner = this;
            const listenerOptions = { signal: controller.signal };
            const move = (delta) => {
                const currentItems = this._nextActionItems || [];
                const target = (this._nextActionIndex || 0) + delta;
                if (target < 0 || target >= currentItems.length) return;
                const activeId = document.activeElement?.id;
                this._nextActionSelectedId = currentItems[target].id;
                this.renderNextAction();
                if (activeId) {
                    const active = document.getElementById(activeId);
                    const focusTarget = active?.disabled
                        ? document.getElementById(delta > 0 ? 'next-action-prev' : 'next-action-next') : active;
                    focusTarget?.focus({ preventScroll: true });
                }
            };
            previous.addEventListener('click', () => move(-1), listenerOptions);
            next.addEventListener('click', () => move(1), listenerOptions);
            const body = document.getElementById('next-action-body');
            if (!body) return;
            body.addEventListener('keydown', (event) => {
                if (!['ArrowLeft', 'ArrowRight'].includes(event.key) || event.altKey || event.ctrlKey || event.metaKey) return;
                event.preventDefault();
                move(event.key === 'ArrowLeft' ? -1 : 1);
            }, listenerOptions);
            let touchStart = null;
            body.addEventListener('touchstart', (event) => {
                touchStart = event.touches.length === 1
                    ? { x: event.touches[0].clientX, y: event.touches[0].clientY } : null;
            }, { ...listenerOptions, passive: true });
            body.addEventListener('touchcancel', () => { touchStart = null; }, { ...listenerOptions, passive: true });
            body.addEventListener('touchend', (event) => {
                if (!touchStart || !event.changedTouches.length) return;
                const dx = event.changedTouches[0].clientX - touchStart.x;
                const dy = event.changedTouches[0].clientY - touchStart.y;
                touchStart = null;
                if (Math.abs(dx) >= 50 && Math.abs(dx) > Math.abs(dy) * 1.5) move(dx < 0 ? 1 : -1);
            }, { ...listenerOptions, passive: true });
        }

        _t(key, fallback) {
            try {
                const v = window.t ? window.t(key) : key;
                return (v && v !== key) ? v : fallback;
            } catch (_) {
                return fallback;
            }
        }

        renderEnvironment() {
            const env = (this.admin.dashboardData || {}).environment;
            if (!env) return;
            this.updateElement('env-model',
                env.model || env.hostname || this._t('dashboard.env.unknownHw', 'Unknown hardware'));
            this.updateElement('env-alpine', env.alpine_version || '--');
            this.updateElement('env-kernel', env.kernel_version || '--');
            this.updateElement('env-app', env.app_version || '--');
            this.updateElement('env-uptime', env.uptime_formatted || '--');
            const temp = (typeof env.cpu_temp_c === 'number')
                ? env.cpu_temp_c.toFixed(1) + '\u00B0C'
                : this._t('dashboard.env.naTemp', 'n/a');
            this.updateElement('env-temp', temp);
            if (!env.hostname && !env.model && typeof env.cpu_temp_c !== 'number') {
                this.setCardStatus('environment',
                    this._panelFailed('system_info') ? 'error' : 'pending');
            } else {
                this.setCardStatus('environment',
                    thresholdStatus('cpu_temp', Number(env.cpu_temp_c)));
            }
        }

        renderSecuritySummary() {
            const d = this.admin.dashboardData || {};
            const s = d.security_summary || {};
            const isCount = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0;
            const metricsReady = !s.unavailable && s.metrics_available !== false &&
                isCount(s.blocked_24h) && isCount(s.failed_auth_24h);
            const anomalyReady = !s.unavailable && s.anomaly_available !== false && isCount(s.anomaly_active);
            const noData = this._t('dashboard.security.noData', 'No data');
            const level = (s.threat_level || 'unknown').toLowerCase();
            const dot = document.getElementById('sec-threat-dot');
            const stateMap = { normal: 'ok', low: 'ok', medium: 'warn', high: 'danger', critical: 'danger' };
            if (dot) dot.setAttribute('data-state', stateMap[level] || 'unknown');
            this.updateElement('sec-threat-level',
                level === 'unknown' ? noData : this._t('dashboard.security.level.' + level, this._titleCase(s.threat_level || 'unknown')));
            this.updateElement('sec-blocked', metricsReady ? this.formatStatValue(s.blocked_24h) : noData);
            this.updateElement('sec-failed', metricsReady ? this.formatStatValue(s.failed_auth_24h) : noData);
            ['sec-blocked', 'sec-failed'].forEach((id) => {
                const el = document.getElementById(id);
                if (el) el.setAttribute('data-unavailable', String(!metricsReady));
            });
            this.updateElement('sec-active-total', anomalyReady
                ? this._t('dashboard.security.openAlerts', 'Open alerts: {count}').replace('{count}', this.formatStatValue(s.anomaly_active))
                : this._t('dashboard.security.openAlertsUnavailable', 'Open alerts: no data'));
            const warning = document.getElementById('sec-data-warning');
            if (warning) warning.classList.toggle('hidden', metricsReady && anomalyReady);

            const badge = document.getElementById('sec-ml-badge');
            if (badge) {
                let mlState = 'unknown';
                let mlText = this._t('dashboard.security.ml.unknown', 'ML: —');
                if (anomalyReady && s.ml_model_trained === false) {
                    mlState = 'unknown';
                    mlText = this._t('dashboard.security.ml.warmup', 'ML: warming up');
                } else if (anomalyReady && s.ml_model_stale) {
                    mlState = 'warn';
                    mlText = this._t('dashboard.security.ml.stale', 'ML: stale');
                } else if (anomalyReady && s.ml_model_trained) {
                    mlState = 'ok';
                    mlText = this._t('dashboard.security.ml.active', 'ML: active');
                }
                badge.setAttribute('data-state', mlState);
                badge.textContent = mlText;
            }

            const drift = document.getElementById('sec-drift');
            if (drift) {
                if (anomalyReady && s.ml_drift_detected) {
                    drift.classList.remove('hidden');
                    drift.textContent = this._t('dashboard.security.patternChanged', 'Traffic pattern changed');
                    drift.title = this._t('dashboard.security.patternHelp',
                        'The observed pattern differs from the learned baseline. This alone does not confirm an attack.');
                } else {
                    drift.classList.add('hidden');
                }
            }

            const ageEl = document.getElementById('sec-ml-age');
            if (ageEl) {
                if (anomalyReady && typeof s.ml_model_age_hours === 'number') {
                    const hours = Math.round(s.ml_model_age_hours);
                    ageEl.textContent = this._t('dashboard.security.modelAge', 'model age') +
                        ': ' + (hours < 1 ? '<1h' : hours + 'h');
                    ageEl.classList.remove('hidden');
                } else {
                    ageEl.classList.add('hidden');
                }
            }

            const sevWrap = document.getElementById('sec-severity');
            if (sevWrap) {
                sevWrap.textContent = '';
                const sevDist = anomalyReady ? (s.anomaly_severity || {}) : {};
                const order = ['critical', 'high', 'medium', 'low'];
                const frag = document.createDocumentFragment();
                let chipCount = 0;
                order.forEach((sev) => {
                    const n = Number(sevDist[sev]) || 0;
                    if (n === 0) return;
                    const chip = document.createElement('span');
                    chip.className = 'sec-sev-chip';
                    chip.setAttribute('data-sev', sev);
                    chip.textContent = this._t('dashboard.security.sev.' + sev, this._titleCase(sev)) + ' ' + n;
                    frag.appendChild(chip);
                    chipCount++;
                });
                sevWrap.appendChild(frag);
                sevWrap.classList.toggle('hidden', chipCount === 0);
            }

            const activeCount = Number(s.anomaly_active) || 0;
            const authStatus = metricsReady ? thresholdStatus('failed_auth_24h', s.failed_auth_24h) : 'pending';
            let status = 'ok';
            if (level === 'high' || level === 'critical') {
                status = 'error';
            } else if (!metricsReady || !anomalyReady) {
                status = 'pending';
            } else if (activeCount > 0 || s.ml_drift_detected || authStatus !== 'ok') {
                status = worstStatus(['warn', authStatus]);
            } else if (s.ml_model_trained === false) {
                status = 'pending';
            }
            this.setCardStatus('security-threats', status);
            if (this._trendSeries) this._drawTrendSparklines(this._trendSeries);
        }

        _heavyPanelsPending(data) {
            if (!data) return false;
            const cryptoPending = ((data.crypto_summary || {}).pqc_verdict || '').toUpperCase() === 'PENDING';
            const routerPending = ((data.network_status || {}).router_status || '') === 'unknown';
            const sysPending = !data.system_info || Object.keys(data.system_info).length === 0;
            const healthPending = !data.health_checks || Object.keys(data.health_checks).length === 0;
            return cryptoPending || routerPending || sysPending || healthPending;
        }

        _panelFailed(name) {
            const health = (this.admin.dashboardData || {})._panel_health || {};
            const entry = health[name];
            return !!(entry && entry.failed);
        }

        _scheduleHeavyPanelRetry() {
            this._heavyRetryCount = this._heavyRetryCount || 0;
            if (this._heavyRetryScheduled || this._heavyRetryCount >= 3) return;
            this._heavyRetryScheduled = true;
            this._heavyRetryCount++;
            setTimeout(() => {
                this._heavyRetryScheduled = false;
                try { this.loadDashboard(); } catch (_) { }
            }, 3000);
        }

        renderCryptoSummary() {
            const c = (this.admin.dashboardData || {}).crypto_summary;
            if (!c) return;
            let verdict = (c.pqc_verdict || 'UNKNOWN').toUpperCase();
            const sourceFailed = (verdict === 'PENDING' || c.unavailable) && this._panelFailed('crypto_summary');
            if (sourceFailed) { verdict = 'FAILED'; }
            const badge = document.getElementById('crypto-verdict');
            const vState = {
                ACTIVE: 'ok',
                AWAITING_CLIENTS: 'ok',
                PRISTINE: 'pending',
                DEGRADED: 'warn',
                INACTIVE: 'unknown',
                PENDING: 'pending',
                FAILED: 'danger'
            }[verdict] || 'unknown';
            if (badge) {
                badge.setAttribute('data-state', vState);
                let fallbackLabel = this._titleCase(verdict);
                if (verdict === 'PENDING') {
                    fallbackLabel = this._t('dashboard.crypto.verdict.checking', 'Checking…');
                } else if (verdict === 'FAILED') {
                    fallbackLabel = this._t('dashboard.status.failed', 'Source not responding');
                } else if (verdict === 'PRISTINE') {
                    fallbackLabel = 'Ready — no sessions yet';
                } else if (verdict === 'AWAITING_CLIENTS') {
                    fallbackLabel = 'Ready — awaiting clients';
                }
                badge.textContent = this._t('dashboard.crypto.verdict.' + verdict.toLowerCase(), fallbackLabel);
            }
            const yes = this._t('common.yes', 'Yes');
            const no = this._t('common.no', 'No');
            this.updateElement('crypto-hybrid', c.hybrid_active ? yes : no);
            this.updateElement('crypto-listener', c.pq_listener_enabled ? yes : no);

            const hs = c.handshakes_24h;
            const hsRow = document.getElementById('crypto-hs');
            if (hsRow) {
                if (hs && typeof hs.total === 'number') {
                    const ratio = (typeof hs.hybrid_pqc_ratio === 'number')
                        ? Math.round(hs.hybrid_pqc_ratio * 100)
                        : 0;
                    this.updateElement('crypto-hs-total', this.formatStatValue(hs.total));
                    this.updateElement('crypto-hs-hybrid', ratio + '%');
                    hsRow.classList.remove('hidden');
                } else if (verdict !== 'PENDING') {
                    this.updateElement('crypto-hs-total', '-');
                    this.updateElement('crypto-hs-hybrid', '-');
                }
            }

            const list = document.getElementById('crypto-cert-list');
            const okRow = document.getElementById('crypto-cert-ok');
            const certs = Array.isArray(c.cert_expiry_soon) ? c.cert_expiry_soon : [];
            if (list) {
                Array.from(list.querySelectorAll('li.crypto-cert-item')).forEach(li => li.remove());
                if (certs.length === 0) {
                    if (okRow) okRow.classList.remove('hidden');
                } else {
                    if (okRow) okRow.classList.add('hidden');
                    const frag = document.createDocumentFragment();
                    certs.slice(0, 4).forEach(cert => {
                        const li = document.createElement('li');
                        li.className = 'crypto-cert-item';
                        const days = Number(cert.days);
                        li.setAttribute('data-state', days < 0 ? 'danger' : (days <= 7 ? 'warn' : 'ok'));
                        const name = document.createElement('span');
                        name.className = 'crypto-cert-name';
                        name.textContent = String(cert.name || 'certificate');
                        const d = document.createElement('span');
                        d.className = 'crypto-cert-days';
                        d.textContent = days < 0
                            ? this._t('dashboard.crypto.expired', 'expired')
                            : (days + ' ' + this._t('dashboard.crypto.daysShort', 'd'));
                        li.appendChild(name);
                        li.appendChild(d);
                        frag.appendChild(li);
                    });
                    list.appendChild(frag);
                }
            }

            const certStatuses = certs.map((cert) => {
                const days = Number(cert.days);
                return days < 0 || days <= 7 ? 'error' : 'warn';
            });
            const verdictStatus = { ACTIVE: 'ok', DEGRADED: 'warn', FAILED: 'error', PENDING: 'pending' }[verdict] || 'ok';
            this.setCardStatus('crypto-pqc', worstStatus([verdictStatus].concat(certStatuses)));
        }

        renderDnsSummary() {
            const d = (this.admin.dashboardData || {}).dns_summary;
            if (!d) return;
            this.updateElement('dns-qps', (typeof d.qps === 'number') ? d.qps.toFixed(1) : '--');
            this.updateElement('dns-allowed', this.formatStatValue(d.allowed_24h));
            this.updateElement('dns-blocked-n', this.formatStatValue(d.blocked_24h));

            const canvas = document.getElementById('dns-donut');
            if (canvas && window.Sparkline) {
                const allowed = Number(d.allowed_24h) || 0;
                const blocked = Number(d.blocked_24h) || 0;
                const total = allowed + blocked;
                const pct = total > 0 ? Math.round((blocked / total) * 100) : 0;
                window.Sparkline.donut(canvas, [
                    { value: allowed, color: 'rgba(255,255,255,0.22)' },
                    { value: blocked, color: '#F87171' },
                ], {
                    centerText: pct + '%',
                    centerSub: this._t('dashboard.dns.blocked', 'blocked'),
                });
            }

            const list = document.getElementById('dns-top-blocked');
            if (list) {
                list.textContent = '';
                const top = Array.isArray(d.top_blocked) ? d.top_blocked : [];
                if (top.length === 0) {
                    const li = document.createElement('li');
                    li.className = 'dns-top-empty';
                    li.textContent = this._t('dashboard.dns.noBlocks', 'No blocked domains');
                    list.appendChild(li);
                } else {
                    const frag = document.createDocumentFragment();
                    top.slice(0, 5).forEach(item => {
                        const li = document.createElement('li');
                        li.className = 'dns-top-item';
                        const name = document.createElement('span');
                        name.className = 'dns-top-name';
                        name.textContent = String(item.domain || '');
                        const n = document.createElement('span');
                        n.className = 'dns-top-count';
                        n.textContent = this.formatStatValue(item.count);
                        li.appendChild(name);
                        li.appendChild(n);
                        frag.appendChild(li);
                    });
                    list.appendChild(frag);
                }
            }

            this.setCardStatus('dns-analytics', d.unavailable ? 'pending' : 'ok');
        }

        renderAiSummary() {
            const d = (this.admin.dashboardData || {}).ai_summary;
            if (!d) return;
            if (d.unavailable) {
                this.setCardStatus('ai-access', 'pending');
                return;
            }
            const body = document.getElementById('ai-body');
            const disabledEl = document.getElementById('ai-disabled');
            const isOn = !!d.enabled;
            if (body) body.classList.toggle('hidden', !isOn);
            if (disabledEl) disabledEl.classList.toggle('hidden', isOn);

            const modes = {
                block_all: this._t('dashboard.ai.mode.blockAll', 'All blocked'),
                allow_all: this._t('dashboard.ai.mode.allowAll', 'All allowed'),
                allow_selected: this._t('dashboard.ai.mode.allowSelected', 'Selected only'),
            };
            this.updateElement('ai-default-mode', modes[d.default_mode]
                || this._t('dashboard.ai.mode.unrestricted', 'Unrestricted'));
            const rules = Number(d.active_rules) || 0;
            this.updateElement('ai-rule-count', rules === 1
                ? this._t('dashboard.ai.rulesOne', '1 rule')
                : _('dashboard.ai.rulesMany', '{count} rules', { count: rules }));
            this.updateElement('ai-queries', this.formatStatValue(d.queries_today));
            this.updateElement('ai-blocked', this.formatStatValue(d.blocked_today));

            const list = document.getElementById('ai-top-services');
            if (list) {
                list.textContent = '';
                const top = Array.isArray(d.top_services) ? d.top_services : [];
                if (top.length === 0) {
                    const li = document.createElement('li');
                    li.className = 'dns-top-empty';
                    li.textContent = this._t('dashboard.ai.noUse', 'No AI service used today');
                    list.appendChild(li);
                } else {
                    const frag = document.createDocumentFragment();
                    top.slice(0, 3).forEach(item => {
                        const li = document.createElement('li');
                        li.className = 'dns-top-item';
                        const name = document.createElement('span');
                        name.className = 'dns-top-name';
                        name.textContent = String(item.name || item.id || '');
                        const n = document.createElement('span');
                        n.className = 'dns-top-count';
                        n.textContent = this.formatStatValue(item.queries);
                        li.appendChild(name);
                        li.appendChild(n);
                        frag.appendChild(li);
                    });
                    list.appendChild(frag);
                }
            }

            this.setCardStatus('ai-access', 'ok');
        }

        renderTrafficSummary() {
            const t = (this.admin.dashboardData || {}).traffic_summary;
            const card = document.querySelector('[data-card-id="traffic"]');
            if (!t || !card) return;
            const body = document.getElementById('traffic-body');
            const disabledEl = document.getElementById('traffic-disabled');
            const isOn = !!t.enabled;
            if (body) body.classList.toggle('hidden', !isOn);
            if (disabledEl) disabledEl.classList.toggle('hidden', isOn);
            if (!isOn) {
                this.setCardStatus('traffic', t.unavailable ? 'pending' : 'ok');
                return;
            }

            const envelopeView = {
                types: (Array.isArray(t.classes) && t.classes.length ? t.classes : ['internet']).join(','),
                hours: String((t.window && t.window.hours) || 24),
            };
            this._trafficDefault = envelopeView;
            this._wireTrafficView();
            const view = this._syncTrafficSelects(
                this._trafficStoredView() || envelopeView, t.window);
            if (view.types === envelopeView.types && view.hours === envelopeView.hours) {
                this._paintTraffic(t);
            } else {
                this._loadTrafficView(view, t.mode);
            }
        }

        _trafficStoredView() {
            try {
                const raw = localStorage.getItem('dashboard_traffic_view');
                const v = raw ? JSON.parse(raw) : null;
                if (v && typeof v.types === 'string' && typeof v.hours === 'string') return v;
            } catch (_) { }
            return null;
        }

        _wireTrafficView() {
            if (this._trafficWired) return;
            const typesSel = document.getElementById('traffic-view-types');
            const hoursSel = document.getElementById('traffic-view-hours');
            if (!typesSel || !hoursSel) return;
            this._trafficWired = true;
            const onChange = () => {
                const view = { types: typesSel.value, hours: hoursSel.value };
                try {
                    const def = this._trafficDefault || {};
                    if (view.types === def.types && view.hours === def.hours) {
                        localStorage.removeItem('dashboard_traffic_view');
                    } else {
                        localStorage.setItem('dashboard_traffic_view', JSON.stringify(view));
                    }
                } catch (_) { }
                const t = (this.admin.dashboardData || {}).traffic_summary || {};
                const def = this._trafficDefault || {};
                if (view.types === def.types && view.hours === def.hours && t.enabled) {
                    this._trafficSeq = (this._trafficSeq || 0) + 1;
                    this._paintTraffic(t);
                } else {
                    this._loadTrafficView(view, t.mode);
                }
            };
            typesSel.addEventListener('change', onChange);
            hoursSel.addEventListener('change', onChange);
        }

        _syncTrafficSelects(view, win) {
            const typesSel = document.getElementById('traffic-view-types');
            const hoursSel = document.getElementById('traffic-view-hours');
            const retention = Number(win && win.retention_hours) || 72;
            const shown = { types: view.types, hours: view.hours };
            if (hoursSel) {
                const options = Array.from(hoursSel.options);
                options.forEach(opt => {
                    opt.disabled = Number(opt.value) > retention;
                });
                const enabled = options.filter(o => !o.disabled);
                if (enabled.length && !enabled.some(o => o.value === view.hours)) {
                    const want = Number(view.hours) || 0;
                    const below = enabled.filter(o => Number(o.value) <= want);
                    shown.hours = (below.length ? below[below.length - 1] : enabled[0]).value;
                }
                hoursSel.value = shown.hours;
            }
            if (typesSel) {
                if (Array.from(typesSel.options).some(o => o.value === view.types)) {
                    typesSel.value = view.types;
                } else {
                    shown.types = typesSel.value;
                }
            }
            return shown;
        }

        _loadTrafficView(view, mode) {
            const seq = this._trafficSeq = (this._trafficSeq || 0) + 1;
            const scope = document.getElementById('traffic-scope');
            if (scope) scope.textContent = this._t('dashboard.traffic.loading', 'Loading…');
            const url = '/traffic-destinations?limit=5&direction=both'
                + '&hours=' + encodeURIComponent(view.hours)
                + '&types=' + encodeURIComponent(view.types);
            Promise.resolve(this.admin.apiCall(url))
                .then(data => {
                    if (seq !== this._trafficSeq || !data) return;
                    const s = data.summary || {};
                    this._paintTraffic({
                        enabled: data.enabled,
                        mode: data.mode || mode,
                        total_bytes_out: s.total_bytes_out,
                        total_bytes_in: s.total_bytes_in,
                        unique_destinations: s.unique_destinations,
                        total_connections: s.total_connections,
                        top_talker: s.top_talker,
                        top_destinations: (data.items || []).map(item => ({
                            domain: item.domain,
                            ip: item.ip,
                            country_code: item.country_code,
                            bytes_total: (Number(item.bytes_out) || 0) + (Number(item.bytes_in) || 0),
                        })),
                        classes: data.classes,
                        window: data.window,
                    });
                })
                .catch(() => {
                    if (seq !== this._trafficSeq || !scope) return;
                    scope.textContent = this._t('dashboard.traffic.viewFailed',
                        'Could not load this view.');
                });
        }

        _trafficTypesLabel(classes) {
            const names = {
                internet: this._t('dashboard.traffic.type.internet', 'Internet'),
                local: this._t('dashboard.traffic.type.local', 'Local network'),
                router: this._t('dashboard.traffic.type.router', 'To the router'),
            };
            const list = Array.isArray(classes) ? classes : [];
            if (list.length === 0 || list.length === 3) {
                return this._t('dashboard.traffic.type.all', 'All traffic');
            }
            return list.map(c => names[c] || c).join(' + ');
        }

        _trafficWhen(iso) {
            const d = new Date(iso);
            if (isNaN(d.getTime())) return String(iso || '');
            const sameDay = d.toDateString() === new Date().toDateString();
            try {
                return d.toLocaleString(undefined, sameDay
                    ? { hour: '2-digit', minute: '2-digit' }
                    : { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
            } catch (_) {
                return d.toISOString().slice(0, 16).replace('T', ' ');
            }
        }

        _trafficTalkerLabel(talker) {
            const id = String(talker.device_id || '');
            if (id === '__router__') return this._t('dashboard.traffic.thisRouter', 'This router');
            if (window.GadnetDeviceLabel && (talker.identity || talker.name)) {
                return window.GadnetDeviceLabel.label(talker);
            }
            return talker.name || (id.startsWith('ip:') ? id.slice(3) : id);
        }

        _paintTraffic(t) {
            const scope = document.getElementById('traffic-scope');
            if (scope) {
                const win = t.window || {};
                const who = t.mode === 'aggregate'
                    ? this._t('dashboard.traffic.whoNetwork', 'whole network')
                    : this._t('dashboard.traffic.whoDevices', 'household devices');
                const parts = [this._trafficTypesLabel(t.classes), who];
                if (win.since) {
                    parts.push(this._t('dashboard.traffic.since', 'since %s')
                        .replace('%s', this._trafficWhen(win.since)));
                }
                let text = parts.join(' · ');
                let partial = false;
                if (win.since && !win.history_since) {
                    partial = true;
                    text += ' · ' + this._t('dashboard.traffic.notRecorded', 'no history recorded yet');
                } else if (win.since && Date.parse(win.history_since) > Date.parse(win.since)) {
                    partial = true;
                    text += ' · ' + this._t('dashboard.traffic.recordedSince', 'recorded only since %s')
                        .replace('%s', this._trafficWhen(win.history_since));
                }
                scope.textContent = text;
                scope.classList.toggle('traffic-scope-warn', !!partial);
            }

            this.updateElement('traffic-out', this.formatBytes(t.total_bytes_out));
            this.updateElement('traffic-in', this.formatBytes(t.total_bytes_in));
            this.updateElement('traffic-dests', this.formatStatValue(t.unique_destinations));
            this.updateElement('traffic-conns', this.formatStatValue(t.total_connections));

            const talkerEl = document.getElementById('traffic-talker');
            if (talkerEl) {
                const talker = t.top_talker;
                if (talker && (talker.name || talker.device_id)) {
                    talkerEl.classList.remove('hidden');
                    const talkerLabel = this._trafficTalkerLabel(talker);
                    this.updateElement('traffic-talker-name', talkerLabel);
                    const talkerNameEl = document.getElementById('traffic-talker-name');
                    if (talkerNameEl) talkerNameEl.title = String(talkerLabel || '');
                    this.updateElement('traffic-talker-bytes', this.formatBytes(talker.total_bytes));
                } else {
                    talkerEl.classList.add('hidden');
                }
            }

            const list = document.getElementById('traffic-top-list');
            if (list) {
                list.textContent = '';
                const items = Array.isArray(t.top_destinations) ? t.top_destinations : [];
                if (items.length === 0) {
                    const li = document.createElement('li');
                    li.className = 'dns-top-empty';
                    li.textContent = this._t('dashboard.traffic.noDataPeriod',
                        'No destinations reached in this period');
                    list.appendChild(li);
                } else {
                    const frag = document.createDocumentFragment();
                    items.slice(0, 5).forEach(item => {
                        const li = document.createElement('li');
                        li.className = 'dns-top-item';
                        const dest = document.createElement('span');
                        dest.className = 'traffic-dest';
                        const name = document.createElement('span');
                        name.className = 'dns-top-name';
                        const label = String(item.domain || item.ip || '');
                        name.textContent = label;
                        name.title = label;
                        dest.appendChild(name);
                        if (item.country_code) {
                            const cc = document.createElement('span');
                            cc.className = 'traffic-cc';
                            cc.textContent = String(item.country_code);
                            dest.appendChild(cc);
                        }
                        const n = document.createElement('span');
                        n.className = 'dns-top-count';
                        n.textContent = this.formatBytes(item.bytes_total);
                        li.appendChild(dest);
                        li.appendChild(n);
                        frag.appendChild(li);
                    });
                    list.appendChild(frag);
                }
            }

            const geoEl = document.getElementById('traffic-countries');
            const chipsEl = document.getElementById('traffic-country-chips');
            if (geoEl && chipsEl) {
                const geo = (this.admin.dashboardData || {}).connection_geography || {};
                const countries = Array.isArray(geo.countries) ? geo.countries.slice(0, 3) : [];
                chipsEl.textContent = '';
                if (countries.length > 0) {
                    geoEl.classList.remove('hidden');
                    const frag = document.createDocumentFragment();
                    countries.forEach(cn => {
                        const chip = document.createElement('span');
                        chip.className = 'traffic-country-chip';
                        chip.textContent = String(cn.country_code || '?') +
                            ' ' + this.formatStatValue(cn.connection_count);
                        frag.appendChild(chip);
                    });
                    chipsEl.appendChild(frag);
                } else {
                    geoEl.classList.add('hidden');
                }
            }

            this.setCardStatus('traffic', 'ok');
        }

        _titleCase(s) {
            s = String(s || '');
            return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
        }

        async _loadDashboardTrends() {
            const now = Date.now();
            if (this._trendsLoadedAt && (now - this._trendsLoadedAt) < 8000) {
                if (this._trendSeries) this._drawTrendSparklines(this._trendSeries);
                return;
            }
            this._trendsLoadedAt = now;
            this._wireTrendWindow();
            try {
                let payload;
                const win = this._trendWindow();
                const path = '/metrics/history?series=cpu_percent,cpu_temp,ram_percent,dns_qps,dns_blocked_per_min,threats_blocked,failed_auth&window=' + win;
                if (window.MockDataService && window.MockDataService.useMockData) {
                    payload = await window.MockDataService.fetch('metrics-history', '/admin/api' + path);
                } else {
                    payload = await this.admin.apiCall(path, { signal: _pageSignal() });
                }
                const series = (payload && payload.series) || {};
                this._trendSeries = series;
                this._trendRange = this._trendRangeOf(payload, win);
                this._drawTrendSparklines(series);
            } catch (e) {
                if (e && e.name === 'AbortError') return;
                this._trendSeries = {};
                this._drawTrendSparklines({});
                GadnetLogger.debug && GadnetLogger.debug('dashboard trends load failed', e);
            }
        }

        _trendWindow() {
            const sel = document.getElementById('dash-trend-window');
            const fallback = 1800;
            if (!sel) return fallback;
            const value = Number(sel.value);
            return value > 0 ? value : fallback;
        }

        _wireTrendWindow() {
            if (this._trendWindowWired) return;
            const sel = document.getElementById('dash-trend-window');
            if (!sel) return;
            this._trendWindowWired = true;
            try {
                const stored = localStorage.getItem('dashboard_trend_window');
                if (stored && Array.from(sel.options).some(o => o.value === stored)) {
                    sel.value = stored;
                }
            } catch (_) { }
            sel.addEventListener('change', () => {
                try {
                    localStorage.setItem('dashboard_trend_window', sel.value);
                } catch (_) { }
                this._trendsLoadedAt = 0;
                this._loadDashboardTrends();
            });
        }

        _trendRangeOf(payload, requested) {
            const sel = document.getElementById('dash-trend-window');
            const max = Number(payload && payload.window_max) || 0;
            if (sel && max) {
                const options = Array.from(sel.options);
                options.forEach(o => { o.disabled = Number(o.value) > max; });
                if (Number(sel.value) > max) {
                    const fit = options.filter(o => !o.disabled);
                    if (fit.length) sel.value = fit[fit.length - 1].value;
                }
            }
            const shown = Number(payload && payload.window) || requested;
            const until = Number(payload && payload.until) || Date.now() / 1000;
            return { from: until - shown, to: until };
        }

        _drawTrendSparklines(series) {
            if (!series || !window.Sparkline) return;
            const range = this._trendRange || {};
            const draw = (canvasId, pts, color, opts) => {
                const c = document.getElementById(canvasId);
                if (c) {
                    window.Sparkline.render(c, pts || [],
                        Object.assign({ color, from: range.from, to: range.to }, opts || {}));
                }
            };
            const ZERO = { min: 0 };
            draw('sys-cpu-spark', series.cpu_percent, undefined);
            draw('sys-ram-spark', series.ram_percent, undefined);
            draw('env-temp-spark', series.cpu_temp, '#FBBF24');
            draw('dns-qps-spark', series.dns_qps, undefined, ZERO);
            draw('dns-blocked-spark', series.dns_blocked_per_min, '#F87171', ZERO);
            const security = (this.admin.dashboardData || {}).security_summary || {};
            const securityTrend = (canvasId, emptyId, pts, ready, color) => {
                const points = ready && Array.isArray(pts)
                    ? pts.filter((p) => p && typeof p.v === 'number' && Number.isFinite(p.v)) : [];
                const available = points.length >= 2;
                const empty = document.getElementById(emptyId);
                if (empty) empty.classList.toggle('hidden', available);
                const canvas = document.getElementById(canvasId);
                if (canvas) canvas.classList.toggle('hidden', !available);
                draw(canvasId, available ? points : [], color, ZERO);
            };
            securityTrend('sec-spark', 'sec-alert-history-empty', series.threats_blocked,
                !security.unavailable && security.anomaly_available !== false &&
                    typeof security.anomaly_active === 'number', '#F87171');
            securityTrend('sec-auth-spark', 'sec-auth-history-empty', series.failed_auth,
                !security.unavailable && security.metrics_available !== false &&
                    typeof security.failed_auth_24h === 'number', '#FBBF24');

            if (window.Sparkline.delta) {
                this.renderDeltaBadge('dns-blocked-delta',
                    window.Sparkline.delta(series.dns_blocked_per_min), { invert: true });
                this.renderDeltaBadge('env-temp-delta',
                    window.Sparkline.delta(series.cpu_temp), { invert: true });
                this.renderDeltaBadge('dns-qps-delta',
                    window.Sparkline.delta(series.dns_qps), {});
            }
        }

        renderDevicePulse() {
            const card = document.querySelector('[data-card-id="device-pulse"]');
            if (!card) return;

            const data = this.admin.dashboardData || {};
            const adminDevice = data.admin_device || {};

            if (adminDevice && typeof adminDevice === 'object') {
                this.updateAdminDeviceDisplay(adminDevice);
            }


            const pendingCount = Number(
                adminDevice.pending_count ?? data.pending_count ?? 0
            );
            const zoneStatus = adminDevice.zone_migration_status;
            const zoneMismatch = !!(zoneStatus && zoneStatus.is_in_admin_range === false);

            let state = 'ok';
            if (pendingCount > 0) state = 'pending';
            else if (zoneMismatch) state = 'warning';
            card.setAttribute('data-pulse-state', state);
        }

        renderSystem() {
            this.renderSystemChecksSummary();
            const data = this.admin && this.admin.dashboardData;
            if (!data) return;
            if (data.system_info && typeof this.updateSystemResourcesBento === 'function') {
                this.updateSystemResourcesBento(data.system_info);
            }
            if (data.health_checks && typeof this.updateHealthChecksDisplay === 'function') {
                this.updateHealthChecksDisplay(data.health_checks);
            }

            const info = data.system_info || {};
            if (Object.keys(info).length === 0) {
                this.setCardStatus('system',
                    (this._panelFailed('system_info') || this._panelFailed('health_checks')) ? 'error' : 'pending');
                return;
            }
            const statuses = [
                thresholdStatus('cpu_percent', Number((info.cpu || {}).usage_percent)),
                thresholdStatus('ram_percent', Number((info.memory || {}).usage_percent)),
                thresholdStatus('disk_percent', Number((info.disk || {}).usage_percent)),
                thresholdStatus('cpu_temp', Number((info.cpu_temperature || {}).celsius)),
            ];
            const checks = (data.health_checks || {}).checks || {};
            const failingChecks = Object.entries(checks).filter(checkNeedsAttention).length;
            if (failingChecks > 0) {
                statuses.push(failingChecks >= Object.keys(checks).length / 2 ? 'error' : 'warn');
            }
            this.setCardStatus('system', worstStatus(statuses));
        }

        renderSystemChecksSummary() {
            const dot = document.getElementById('system-checks-dot');
            const summary = document.getElementById('system-checks-summary');
            if (!dot || !summary) return;

            const tr = (key, params) => (window.t ? window.t(key, params) : key);

            const healthChecks = this.admin.dashboardData?.health_checks || {};
            const checks = healthChecks.checks || {};
            const total = Object.keys(checks).length;

            if (total === 0 || healthChecks._stale) {
                dot.setAttribute('data-state', 'unknown');
                summary.textContent = tr('system.checks.checking');
                return;
            }

            const failing = Object.entries(checks).filter(checkNeedsAttention).length;
            const passing = Object.values(checks).filter((c) => HEALTHY_STATUSES.has(c.status)).length;

            if (failing === 0) {
                dot.setAttribute('data-state', 'safe');
                summary.textContent = tr(passing === total ? 'system.checks.passing' : 'overview.checksOptional', { passing, total, skipped: total - passing });
            } else if (failing < total / 2) {
                dot.setAttribute('data-state', 'degraded');
                summary.textContent = tr('system.checks.partialPassing', {
                    passing,
                    total,
                    failing
                });
            } else {
                dot.setAttribute('data-state', 'critical');
                summary.textContent = tr('system.checks.failing', { failing, total });
            }
        }

        updateZoneDisplayBento(zones) {
            const container = document.getElementById('zone-stats');
            if (!container) return;

            container.innerHTML = '';
            const fragment = document.createDocumentFragment();

            const entries = Object.entries(zones);
            if (entries.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'zone-treemap-item zone-treemap-item--empty';
                const msg = document.createElement('span');
                msg.textContent = _('admin.dashboard.zones.noneYet', 'No zones yet - ');
                empty.appendChild(msg);
                const link = document.createElement('a');
                link.href = '/admin/zones';
                link.className = 'zone-treemap-cta';
                link.textContent = _('admin.dashboard.zones.createFirst', 'create your first zone');
                empty.appendChild(link);
                fragment.appendChild(empty);
            } else {
                entries.forEach(([zone, count]) => {
                    const item = document.createElement('div');
                    item.className = `zone-treemap-item zone-treemap-item--${zone}`;
                    item.dataset.zone = zone;

                    const countSpan = document.createElement('span');
                    countSpan.className = 'zone-treemap-count';
                    countSpan.textContent = count || 0;

                    const labelSpan = document.createElement('span');
                    labelSpan.className = 'zone-treemap-label';
                    const configuredZones = window.ConfigOptions && typeof window.ConfigOptions.getZonesSync === 'function'
                        ? window.ConfigOptions.getZonesSync() : [];
                    const configuredZone = configuredZones.find((entry) => entry.value === zone);
                    const zoneLabel = configuredZone && configuredZone.label
                        ? configuredZone.label : _('dashboard.zone.' + zone, zone.charAt(0).toUpperCase() + zone.slice(1));
                    labelSpan.textContent = zoneLabel;

                    item.appendChild(countSpan);
                    item.appendChild(labelSpan);

                    item.setAttribute('tabindex', '0');
                    item.setAttribute('role', 'button');
                    item.setAttribute('aria-haspopup', 'dialog');
                    item.setAttribute('aria-expanded', 'false');
                    item.setAttribute('aria-label',
                        _('dashboard.zoneDevices', '{name}: {count} devices', { name: zoneLabel, count: count || 0 }));
                    this._attachZonePopup(item, zone);

                    fragment.appendChild(item);
                });
            }

            container.appendChild(fragment);
        }

        _attachZonePopup(item, zone) {
            const cls = this.constructor;
            if (!cls._zonePopupCache) cls._zonePopupCache = new Map();
            const cache = cls._zonePopupCache;
            const CACHE_TTL = 15000;
            const tr = (key, fallback) => (window.t ? window.t(key) || fallback : fallback);

            let popup = null;
            let hideTimer = null;
            let loaded = false;
            let listenersAttached = false;

            const positionPopup = () => {
                if (!popup || popup.hidden) return;
                const gap = 4;
                const margin = 8;
                const rect = item.getBoundingClientRect();
                const pw = popup.offsetWidth;
                const ph = popup.offsetHeight;
                let left = rect.left;
                let top = rect.bottom + gap;
                if (left + pw > window.innerWidth - margin) {
                    left = Math.max(margin, rect.right - pw);
                }
                if (top + ph > window.innerHeight - margin) {
                    top = Math.max(margin, rect.top - ph - gap);
                }
                popup.style.left = `${Math.round(left)}px`;
                popup.style.top = `${Math.round(top)}px`;
            };

            const reposition = () => positionPopup();

            const attachViewportListeners = () => {
                if (listenersAttached) return;
                window.addEventListener('scroll', reposition, { passive: true, capture: true });
                window.addEventListener('resize', reposition);
                listenersAttached = true;
            };

            const detachViewportListeners = () => {
                if (!listenersAttached) return;
                window.removeEventListener('scroll', reposition, { capture: true });
                window.removeEventListener('resize', reposition);
                listenersAttached = false;
            };

            const renderDevices = (devices) => {
                this._renderZonePopupDeviceList(popup, devices, tr);
                positionPopup();
            };

            const fetchAndRender = async () => {
                const now = Date.now();
                const cached = cache.get(zone);
                if (cached && (now - cached.ts) < CACHE_TTL) {
                    renderDevices(cached.devices);
                    return;
                }
                try {
                    const res = await fetch(
                        `/admin/api/devices?zone=${encodeURIComponent(zone)}&limit=200`,
                        {
                            credentials: 'same-origin',
                            headers: { 'Accept': 'application/json' },
                            signal: _pageSignal(),
                        }
                    );
                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                    const data = await res.json();
                    const devices = Array.isArray(data.devices) ? data.devices : [];
                    cache.set(zone, { ts: Date.now(), devices });
                    renderDevices(devices);
                } catch (err) {
                    if (err && err.name === 'AbortError') return;
                    popup.textContent = '';
                    const errEl = document.createElement('div');
                    errEl.className = 'zone-popup-error';
                    errEl.textContent = tr('zones.popup.error', 'Failed to load devices');
                    popup.appendChild(errEl);
                    positionPopup();
                }
            };

            const ensurePopup = () => {
                if (popup) return;
                popup = document.createElement('div');
                popup.className = 'zone-treemap-popup';
                popup.setAttribute('role', 'dialog');
                popup.setAttribute('aria-label', _('admin.dashboard.zones.popupLabel', '{zone} devices', { zone }));
                popup.hidden = true;
                popup.addEventListener('mouseenter', () => {
                    if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
                });
                popup.addEventListener('mouseleave', scheduleHide);
                document.body.appendChild(popup);

                const loading = document.createElement('div');
                loading.className = 'zone-popup-loading';
                loading.textContent = tr('zones.popup.loading', 'Loading…');
                popup.appendChild(loading);
            };

            const show = () => {
                if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
                ensurePopup();
                popup.hidden = false;
                item.setAttribute('aria-expanded', 'true');
                positionPopup();
                attachViewportListeners();
                if (!loaded) {
                    loaded = true;
                    fetchAndRender();
                }
            };

            function scheduleHide() {
                if (hideTimer) clearTimeout(hideTimer);
                hideTimer = setTimeout(() => {
                    if (popup) {
                        popup.hidden = true;
                        item.setAttribute('aria-expanded', 'false');
                        detachViewportListeners();
                    }
                }, 180);
            }

            this._wireZonePopupEvents(item, show, scheduleHide);
        }

        _renderZonePopupDeviceList(popup, devices, tr) {
            popup.textContent = '';
            if (!devices || devices.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'zone-popup-empty';
                empty.textContent = tr('zones.popup.empty', 'No devices');
                popup.appendChild(empty);
                return;
            }
            const heading = document.createElement('div');
            heading.className = 'zone-popup-heading';
            heading.textContent = `${devices.length} ${tr('zones.popup.devices', 'devices')}`;
            popup.appendChild(heading);

            const list = document.createElement('ul');
            list.className = 'zone-popup-list';
            list.setAttribute('role', 'listbox');
            devices.forEach(dev => {
                const mac = dev.mac_address || dev.mac;
                if (!mac) return;
                const li = document.createElement('li');
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'zone-popup-device';
                btn.setAttribute('role', 'option');

                const name = document.createElement('span');
                name.className = 'zone-popup-device-name';
                name.textContent = window.GadnetDeviceLabel
                    ? window.GadnetDeviceLabel.label(dev)
                    : (dev.name || dev.hostname || mac);
                btn.appendChild(name);

                const meta = document.createElement('span');
                meta.className = 'zone-popup-device-meta';
                const parts = [];
                if (dev.device_type) parts.push(dev.device_type);
                parts.push(mac);
                meta.textContent = parts.join(' • ');
                btn.appendChild(meta);

                btn.addEventListener('click', (e) => {
                    e.stopPropagation();
                    window.location.href = `/admin/devices?mac=${encodeURIComponent(mac)}`;
                });
                li.appendChild(btn);
                list.appendChild(li);
            });
            popup.appendChild(list);
        }

        _wireZonePopupEvents(item, show, scheduleHide) {
            item.addEventListener('mouseenter', show);
            item.addEventListener('mouseleave', scheduleHide);
            item.addEventListener('focusin', show);
            item.addEventListener('focusout', (e) => {
                if (!item.contains(e.relatedTarget)) scheduleHide();
            });
            item.addEventListener('click', (e) => {
                if (e.target === item || e.target.classList.contains('zone-treemap-count')
                    || e.target.classList.contains('zone-treemap-label')) {
                    show();
                }
            });
            item.addEventListener('keydown', (e) => {
                if (e.key === 'Escape') {
                    scheduleHide();
                } else if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    show();
                }
            });
        }

        updateSystemResourcesBento(systemInfo) {
            const { cpu, memory, disk } = systemInfo;

            this._updateResourceBar('cpu', cpu?.usage_percent || 0);

            this._updateResourceBar('ram', memory?.usage_percent || 0);

            this._updateResourceBar('disk', disk?.usage_percent || 0);
        }

        _updateResourceBar(resource, percent) {
            const percentEl = document.getElementById(`${resource}-percent`);
            const barEl = document.getElementById(`${resource}-bar`);

            if (percentEl) {
                percentEl.textContent = `${percent}%`;
            }

            if (barEl) {
                barEl.style.setProperty('--resource-bar-fill', `${Math.min(100, Math.max(0, percent))}%`);

                barEl.classList.remove('resource-bar-fill--normal', 'resource-bar-fill--warning', 'resource-bar-fill--critical');
                if (percent >= 90) {
                    barEl.classList.add('resource-bar-fill--critical');
                } else if (percent >= 70) {
                    barEl.classList.add('resource-bar-fill--warning');
                } else {
                    barEl.classList.add('resource-bar-fill--normal');
                }
            }
        }

        formatStatValue(value) {
            if (value === null || value === undefined) {
                return '-';
            }
            return String(value);
        }

        formatBytes(value) {
            if (value === null || value === undefined) { return '-'; }
            let n = Number(value);
            if (Number.isNaN(n)) { return '-'; }
            const units = ['B', 'KB', 'MB', 'GB', 'TB'];
            let i = 0;
            while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
            return (i === 0 ? String(Math.round(n)) : n.toFixed(1)) + ' ' + units[i];
        }

        setCardStatus(cardId, status) {
            const card = document.querySelector('[data-card-id="' + cardId + '"]');
            if (!card) { return; }
            card.setAttribute('data-status', status || 'ok');
        }

        renderDeltaBadge(elId, delta, opts) {
            const el = document.getElementById(elId);
            if (!el) { return; }
            if (!delta) {
                el.classList.add('hidden');
                return;
            }
            el.classList.remove('hidden');
            const pct = Math.round(delta.pct);
            el.textContent = (pct > 0 ? '+' : '') + pct + '%';
            el.setAttribute('data-dir', delta.dir);
            let tone = 'neutral';
            if (delta.dir !== 'flat' && opts && opts.invert) {
                tone = delta.dir === 'up' ? 'bad' : 'good';
            }
            el.setAttribute('data-tone', tone);
            el.title = this._t('dashboard.delta.vsPrevHour', 'latest quarter of the chart vs the quarter before');
        }

        updateElement(id, value) {
            if (!id || typeof id !== 'string') {
                GadnetLogger.warn('updateElement_invalid_id: missing or non-string element id');
                return;
            }

            const element = document.getElementById(id);
            if (element) {
                element.textContent = (value === null || value === undefined)
                    ? ''
                    : String(value);
            } else {
                GadnetLogger.warn(`Element with ID '${id}' not found`);
            }
        }

        _humanizeEventType(eventType) {
            return String(eventType)
                .replace(/[_:.]+/g, ' ')
                .trim()
                .replace(/(^|\s)\p{Ll}/gu, ch => ch.toUpperCase());
        }

        _activityDotModifier(activity) {
            const severity = String(activity.severity || '').toLowerCase();
            if (severity === 'critical' || severity === 'high') return 'danger';
            if (severity === 'medium') return 'warning';

            const eventType = String(activity.event_type || '').toLowerCase();
            if (eventType.includes('error') || eventType.includes('fail') || eventType.includes('block')) {
                return 'danger';
            }
            if (eventType.includes('warn') || eventType.includes('pending')) {
                return 'warning';
            }
            if (eventType.includes('success') || eventType.includes('login') || eventType.includes('connect')) {
                return 'success';
            }
            return 'info';
        }

        async loadRecentActivity() {
            const container = document.getElementById('recent-activity');
            if (!container) return;

            const tr = (key, fallback, params) =>
                (window.t ? window.t(key, fallback, params) : fallback);

            try {
                const activities = this.admin.dashboardData?.recent_activity || [];

                container.textContent = '';

                if (activities.length === 0) {
                    const emptyMsg = document.createElement('p');
                    emptyMsg.className = 'bento-subtitle';
                    emptyMsg.textContent = tr('dashboard.activity.empty', 'No recent activity');
                    container.appendChild(emptyMsg);
                    return;
                }

                const fragment = document.createDocumentFragment();

                activities.slice(0, 8).forEach(activity => {
                    const item = document.createElement('div');
                    item.className = 'bento-activity-item';
                    if (activity.event_id) {
                        item.dataset.eventId = activity.event_id;
                    }

                    const dot = document.createElement('div');
                    dot.className = 'bento-activity-dot bento-activity-dot--'
                        + this._activityDotModifier(activity);

                    const text = document.createElement('span');
                    text.className = 'bento-activity-text';
                    const eventType = activity.event_type || '';
                    const label = eventType
                        ? tr('dashboard.activity.event.' + eventType, this._humanizeEventType(eventType))
                        : tr('dashboard.activity.unknown', 'Unknown event');
                    const userInfo = activity.username ? ` - ${activity.username}` : '';
                    text.textContent = label + userInfo;
                    text.title = text.textContent;

                    item.appendChild(dot);
                    item.appendChild(text);

                    const count = Number(activity.count) || 1;
                    if (count > 1) {
                        const badge = document.createElement('span');
                        badge.className = 'bento-activity-count';
                        badge.textContent = '\u00D7' + count;
                        badge.title = tr(
                            'dashboard.activity.repeatTitle',
                            '{count} occurrences',
                            { count }
                        );
                        item.appendChild(badge);
                    }

                    const time = document.createElement('span');
                    time.className = 'bento-activity-time';
                    if (activity.timestamp) {
                        const date = new Date(activity.timestamp);
                        time.textContent = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                    }
                    item.appendChild(time);

                    fragment.appendChild(item);
                });

                container.appendChild(fragment);
            } catch (error) {
                GadnetLogger.error('Error loading recent activity:', error);
                container.textContent = '';
                const errorMsg = document.createElement('p');
                errorMsg.className = 'bento-subtitle';
                errorMsg.style.color = 'var(--bento-danger)';
                errorMsg.textContent = tr('dashboard.activity.error', 'Failed to load activity');
                container.appendChild(errorMsg);
            }
        }

        setupQuickActions() {
            const discoverBtn = document.getElementById('btn-discover-devices');
            if (discoverBtn && !discoverBtn.dataset.listenerAttached) {
                discoverBtn.addEventListener('click', async () => {
                    try {
                        discoverBtn.disabled = true;
                        discoverBtn.textContent = _('admin.dashboard.scanning', 'Scanning...');

                        const result = await this.admin.apiCall('/discover-devices', { method: 'POST' });

                        if (result && result.devices) {
                            if (window.AdminUI && typeof window.AdminUI.showToast === 'function') {
                                window.AdminUI.showToast(_('admin.dashboard.discoveryFound', 'Found {count} device(s)', { count: result.devices.length }), 'success');
                            }
                            invalidateDashboardCaches();
                            await this.loadDashboard();
                        }
                    } catch (error) {
                        GadnetLogger.error('Device discovery failed:', error);
                        if (window.AdminUI && typeof window.AdminUI.showToast === 'function') {
                            window.AdminUI.showToast(_('admin.dashboard.discoveryFailed', 'Device discovery failed'), 'error');
                        }
                    } finally {
                        discoverBtn.disabled = false;
                        discoverBtn.textContent = '';
                        const iconSpan = document.createElement('span');
                        iconSpan.className = 'lucide-icon icon-sm';
                        iconSpan.setAttribute('aria-hidden', 'true');
                        const iconImg = document.createElement('img');
                        iconImg.src = '/static/images/icons/18/search.png';
                        iconImg.alt = '';
                        iconImg.className = 'icon-png';
                        iconSpan.appendChild(iconImg);
                        discoverBtn.appendChild(iconSpan);
                        discoverBtn.appendChild(document.createTextNode(' ' + _('admin.dashboard.discoverDevices', 'Discover Devices')));
                    }
                });
                discoverBtn.dataset.listenerAttached = 'true';
            }

            const refreshBtn = document.getElementById('btn-refresh-dashboard');
            if (refreshBtn && !refreshBtn.dataset.listenerAttached) {
                refreshBtn.addEventListener('click', async () => {
                    try {
                        refreshBtn.disabled = true;
                        if (window.Toast) {
                            window.Toast.info(_('admin.dashboard.refreshing', 'Refreshing dashboard...'));
                        }
                        await this.loadDashboard(false);
                        if (window.Toast) {
                            window.Toast.success(_('admin.dashboard.refreshed', 'Dashboard refreshed'));
                        }
                    } finally {
                        refreshBtn.disabled = false;
                    }
                });
                refreshBtn.dataset.listenerAttached = 'true';
            }

            const autoRefreshSelect = document.getElementById('auto-refresh-interval');
            if (autoRefreshSelect && this.autoRefreshInterval > 0 && !this.autoRefreshTimer) {
                this.setAutoRefresh(this.autoRefreshInterval);
            }
            if (autoRefreshSelect && !autoRefreshSelect.dataset.listenerAttached) {
                autoRefreshSelect.value = String(this.autoRefreshInterval);

                autoRefreshSelect.addEventListener('change', (e) => {
                    const interval = parseInt(e.target.value, 10);
                    const current = (window.GadnetAdmin && window.GadnetAdmin.dashboardModule) || this;
                    current.setAutoRefresh(interval);

                    if (window.AdminUI && typeof window.AdminUI.showToast === 'function') {
                        if (interval > 0) {
                            const seconds = interval / 1000;
                            const label = seconds >= 60 ? `${seconds / 60}min` : `${seconds}s`;
                            window.AdminUI.showToast(_('admin.dashboard.autoRefreshEvery', 'Auto-refresh: every {interval}', { interval: label }), 'info');
                        } else {
                            window.AdminUI.showToast(_('admin.dashboard.autoRefreshOff', 'Auto-refresh disabled'), 'info');
                        }
                    }
                });
                autoRefreshSelect.dataset.listenerAttached = 'true';
            }
        }

        verifyAndShowAdminFeatures() {
            try {
                const user = (window.GadnetAuth && window.GadnetAuth.user) || null;
                const isAdmin = !!(user && (user.is_admin === true
                    || (Array.isArray(user.roles) && user.roles.includes('admin'))));
                if (isAdmin) {
                    this.showAdminFeatures();
                    GadnetLogger.log('Admin features enabled (role from server-verified auth probe)');
                } else {
                    GadnetLogger.warn('Admin role absent from auth payload - hiding admin features');
                    this.hideAdminFeatures();
                }
            } catch (error) {
                GadnetLogger.error('Failed to reflect admin access:', error);
                this.hideAdminFeatures();
            }
        }

        showAdminFeatures() {
            GadnetLogger.log('Admin features available in Settings modal');
        }

        hideAdminFeatures() {
            GadnetLogger.log('Admin features check completed');
        }

        updateHealthChecksDisplay(healthChecks) {
            const container = document.getElementById('health-checks');
            if (!container) return;

            container.textContent = '';

            const warming = this._isWarmingUp(this.admin.dashboardData || {});
            if (!healthChecks || !healthChecks.checks || (warming && !Object.keys(healthChecks.checks).length)) {
                const msg = document.createElement('p');
                msg.className = 'bento-subtitle';
                msg.textContent = warming
                    ? tHealth('health.collecting', 'Collecting data after restart...')
                    : tHealth('health.unavailable', 'Health checks unavailable');
                container.appendChild(msg);
                return;
            }

            const { overall_status, checks } = healthChecks;
            const overall = warming && overall_status !== 'healthy'
                ? 'initializing' : (overall_status || 'unknown');

            const overallDiv = document.createElement('div');
            overallDiv.className = 'health-overall';

            const statusBadge = document.createElement('span');
            statusBadge.className = `health-badge health-${overall}`;
            statusBadge.textContent = tHealth(
                'health.status.' + overall,
                overall.charAt(0).toUpperCase() + overall.slice(1)
            );
            overallDiv.appendChild(statusBadge);
            container.appendChild(overallDiv);

            const list = document.createElement('div');
            list.className = 'health-check-list';

            const fragment = document.createDocumentFragment();

            HEALTH_CHECK_ORDER.forEach((key) => {
                const check = checks[key];
                if (!check) return;
                fragment.appendChild(this._buildHealthCheckRow(key, check));
            });

            list.appendChild(fragment);
            container.appendChild(list);
        }

        _buildHealthCheckRow(key, check) {
            const statusClass = this._getHealthStatusClass(check.status);
            const item = document.createElement('div');
            item.className = 'health-check-item';
            item.dataset.check = key;
            item.dataset.status = check.status || 'unknown';

            const iconSpan = document.createElement('span');
            iconSpan.className = `health-check-icon ${statusClass}`;
            iconSpan.setAttribute('aria-hidden', 'true');
            iconSpan.textContent = this._getHealthStatusIcon(check.status);
            item.appendChild(iconSpan);

            const labelSpan = document.createElement('span');
            labelSpan.className = 'health-check-label';
            labelSpan.textContent = healthCheckLabel(key);
            item.appendChild(labelSpan);

            const statusSpan = document.createElement('span');
            statusSpan.className = `health-check-status ${statusClass}`;
            statusSpan.textContent = this._getHealthStatusShort(check.status);
            item.appendChild(statusSpan);

            const needsDetail = isFailingCheck(check) || check.status === 'initializing';
            if (!needsDetail) return item;

            const reason = healthReasonText(check);
            const fix = healthFixText(check);
            if (!reason && !fix) return item;

            const detail = document.createElement('div');
            detail.className = 'health-check-detail';
            if (reason) {
                const reasonEl = document.createElement('div');
                reasonEl.className = 'health-check-reason';
                reasonEl.textContent = reason;
                detail.appendChild(reasonEl);
            }
            if (fix) {
                const fixEl = document.createElement('div');
                fixEl.className = 'health-check-fix';
                const fixLabel = document.createElement('span');
                fixLabel.className = 'health-check-fix-label';
                fixLabel.textContent = tHealth('health.fixLabel', 'Fix:');
                fixEl.appendChild(fixLabel);
                fixEl.appendChild(document.createTextNode(' ' + fix));
                detail.appendChild(fixEl);
            }
            item.appendChild(detail);
            return item;
        }

        _getHealthStatusShort(status) {
            const fallbacks = {
                healthy: 'OK', degraded: 'WARN', warning: 'WARN', error: 'ERR',
                unhealthy: 'ERR', down: 'DOWN', initializing: 'INIT',
                not_available: 'N/A', disabled: 'OFF', unknown: '?',
            };
            const fallback = fallbacks[status] || (status ? status.substring(0, 4).toUpperCase() : '?');
            return tHealth('health.status.short.' + (status || 'unknown'), fallback);
        }

        _getHealthStatusIcon(status) {
            switch (status) {
                case 'healthy': return '\u2713';
                case 'degraded':
                case 'warning': return '\u26A0';
                case 'error':
                case 'unhealthy':
                case 'down': return '✗';
                case 'not_available':
                case 'disabled': return '\u2014';
                case 'initializing': return '…';
                default: return '\u003F';
            }
        }

        _getHealthStatusClass(status) {
            switch (status) {
                case 'healthy': return 'status-healthy';
                case 'degraded':
                case 'warning': return 'status-warning';
                case 'error':
                case 'unhealthy':
                case 'down': return 'status-error';
                case 'disabled':
                case 'not_available': return 'status-disabled';
                case 'initializing': return 'status-initializing';
                default: return 'status-unknown';
            }
        }

        _buildCountryIndicator(code) {
            const icons = window.GadnetIcons;
            if (code === 'XX') {
                if (icons && icons.buildPngIcon) {
                    return icons.buildPngIcon('globe', '');
                }
                const fallback = document.createElement('span');
                fallback.textContent = '??';
                return fallback;
            }
            if (icons && icons.buildCountryChip) {
                return icons.buildCountryChip(code);
            }
            const span = document.createElement('span');
            span.textContent = (code && code.length === 2) ? code.toUpperCase() : '';
            return span;
        }

        _updateConnectionGeography() {
            const container = document.getElementById('connection-geography');
            if (!container) return;

            const geo = this.admin.dashboardData?.connection_geography;
            if (!geo) return;

            container.textContent = '';

            if (!geo.geoip_available && geo.countries.length === 0) {
                const msg = document.createElement('p');
                msg.className = 'geo-not-configured';
                msg.textContent = _('admin.dashboard.geo.notConfigured', 'GeoIP not configured');
                container.appendChild(msg);
                const hint = document.createElement('p');
                hint.className = 'geo-not-configured text-muted text-sm';
                hint.textContent = _('admin.dashboard.geo.configureInSettings', 'Configure in Settings');
                container.appendChild(hint);
                return;
            }

            if (geo.countries.length === 0) {
                const msg = document.createElement('p');
                msg.className = 'geo-not-configured';
                msg.textContent = _('admin.dashboard.geo.noConnections', 'No connections observed yet');
                container.appendChild(msg);
                return;
            }

            const fragment = document.createDocumentFragment();

            const header = document.createElement('div');
            header.className = 'geo-connections-header';
            ['', _('admin.dashboard.geo.country', 'Country'), _('admin.dashboard.geo.topIp', 'Top IP'), _('admin.dashboard.geo.conns', 'Conns')]
                .forEach((text) => {
                    const cell = document.createElement('span');
                    cell.textContent = text;
                    header.appendChild(cell);
                });
            fragment.appendChild(header);

            geo.countries.slice(0, 10).forEach(country => {
                const row = document.createElement('div');
                row.className = 'geo-connections-row';

                const flag = document.createElement('span');
                flag.className = 'geo-flag';
                flag.appendChild(this._buildCountryIndicator(country.country_code));

                const info = document.createElement('div');
                info.className = 'geo-country-info';
                const name = document.createElement('div');
                name.className = 'geo-country-name';
                name.textContent = country.country_name;
                info.appendChild(name);

                if (country.top_domains && country.top_domains.length > 0) {
                    const domain = document.createElement('div');
                    domain.className = 'geo-top-domain';
                    domain.textContent = country.top_domains[0];
                    info.appendChild(domain);
                }

                const ip = document.createElement('span');
                ip.className = 'geo-top-ip';
                ip.textContent = country.top_ips && country.top_ips.length > 0
                    ? String(country.top_ips[0])
                    : '';

                const count = document.createElement('span');
                count.className = 'geo-count';
                count.textContent = country.connection_count.toLocaleString();

                row.appendChild(flag);
                row.appendChild(info);
                row.appendChild(ip);
                row.appendChild(count);
                fragment.appendChild(row);
            });

            container.appendChild(fragment);
        }
    }

    global.AdminDashboard = AdminDashboard;
})(typeof window !== 'undefined' ? window : this);
