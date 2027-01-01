'use strict';

(() => {
    const byId = id => document.getElementById(id);
    const template = byId('local-dashboard-layout');
    const dashboard = byId('dashboard');
    const home = window.GadnetHomeDashboard;
    if (!template || !dashboard || !home) return;

    const copy = JSON.parse(byId('local-dashboard-copy').textContent);
    const priority = byId('gn-attention-slot');
    const system = byId('gn-panel-system');
    const systemOpen = byId('gn-system-open');
    const overview = byId('overview');
    const homeSection = byId('gadnet-home');
    const layout = template.content.cloneNode(true);
    dashboard.prepend(layout);
    dashboard.classList.add('local-layout');

    dashboard.querySelector('.local-header-tools').append(systemOpen, byId('gnVoiceBar'));
    dashboard.append(byId('voiceCaptureDialog'));
    const staleNote = byId('gn-data-state');
    dashboard.querySelector('.local-header').after(staleNote);
    dashboard.querySelector('.local-priority').append(priority);
    byId('gn-devices-title').closest('header').after(byId('gn-inventory-state'));

    const telemetry = document.createElement('div');
    telemetry.className = 'gn-home local-telemetry';
    telemetry.append(byId('page-last-updated'), byId('gn-telemetry-bar'), overview.querySelector('.overview-header-actions'));
    system.prepend(telemetry);
    const news = byId('gn-security-news');
    news.classList.add('gn-card', 'local-news');
    homeSection.after(news);
    overview.hidden = true;
    dashboard.querySelector('.gn-topbar').hidden = true;

    for (const button of dashboard.querySelectorAll('.local-shortcuts [data-jump-to]')) {
        const target = byId(button.dataset.jumpTo);
        target.tabIndex = -1;
        button.addEventListener('click', () => {
            target.focus({ preventScroll: true });
            target.scrollIntoView({ block: 'start', behavior: 'instant' });
        });
    }
    const wifi = byId('local-wifi');
    const wifiOpen = byId('local-wifi-open');
    wifiOpen.addEventListener('click', () => wifi.showModal());
    wifi.addEventListener('close', () => wifiOpen.focus());

    const zoneRules = byId('gn-zone-rules');
    const accessRules = zoneRules.closest('section');
    accessRules.classList.add('local-access-rules');
    zoneRules.before(byId('gn-rule-links'));

    function ruleField(node, labelTag, valueTag) {
        const separator = node.textContent.indexOf(': ');
        if (separator === -1) return null;
        const label = document.createElement(labelTag);
        const value = document.createElement(valueTag);
        label.textContent = node.textContent.slice(0, separator);
        value.textContent = node.textContent.slice(separator + 2);
        return [label, value];
    }

    function formatZoneRule(row) {
        const body = row.querySelector('.gn-rule-body');
        if (!body || row.classList.contains('local-zone-rule')) return;
        const heading = document.createElement('div');
        heading.className = 'local-zone-heading';
        heading.append(row.querySelector(':scope > img'), body.querySelector(':scope > strong'));
        body.prepend(heading);

        const [status, peers] = body.querySelectorAll(':scope > small');
        const statusField = ruleField(status, 'span', 'strong');
        if (statusField) {
            status.classList.add('local-zone-status');
            status.dataset.tone = copy.internetTones[statusField[1].textContent] || 'neutral';
            status.replaceChildren(...statusField);
        }
        const stats = body.querySelector('.gn-zone-stats');
        const metrics = document.createElement('dl');
        metrics.className = 'local-zone-metrics';
        for (const stat of stats.children) {
            const field = ruleField(stat, 'dt', 'dd');
            if (!field) continue;
            const item = document.createElement('div');
            item.append(...field);
            metrics.append(item);
        }
        if (metrics.children.length === stats.children.length) stats.replaceWith(metrics);
        const peerField = peers && ruleField(peers, 'span', 'strong');
        if (peerField) {
            peers.classList.add('local-zone-peers');
            peers.replaceChildren(...peerField);
        }
        row.classList.add('local-zone-rule');
    }

    new MutationObserver(() => {
        for (const row of zoneRules.children) formatZoneRule(row);
    }).observe(zoneRules, { childList: true });

    const protectionCards = byId('gn-protection');
    const protectionInfo = byId('local-protection-info');
    const infoControl = byId('local-protection-info-control');
    let infoSource = null;

    function focusInfoControl(source) {
        const card = protectionCards.querySelector(`[data-source="${CSS.escape(source)}"]`);
        card?.querySelector('.local-protection-info-open')?.focus({ preventScroll: true });
    }

    function addProtectionInfo(aiDisabled) {
        const descriptionCounts = { dnsTitle: 2, detectionTitle: 1, aiTitle: aiDisabled ? 2 : 1 };
        for (const card of protectionCards.children) {
            const count = descriptionCounts[card.dataset.source];
            if (!count || card.querySelector('.local-protection-actions')) continue;
            const badge = card.querySelector(':scope > .gn-status-badge');
            const descriptions = [...card.querySelectorAll(':scope > p:not([class])')].slice(-count);
            if (!badge || !descriptions.length) continue;

            const actions = infoControl.content.firstElementChild.cloneNode(true);
            const button = actions.querySelector('button');
            const title = card.querySelector('h3').textContent;
            button.setAttribute('aria-label', `${button.title} – ${title}`);
            badge.replaceWith(actions);
            actions.prepend(badge);
            descriptions.forEach(note => note.remove());
            button.addEventListener('click', () => {
                infoSource = card.dataset.source;
                byId('local-protection-info-title').textContent = title;
                byId('local-protection-info-body').replaceChildren(...descriptions);
                protectionInfo.showModal();
            });
        }
    }

    protectionInfo.addEventListener('close', () => {
        if (infoSource) focusInfoControl(infoSource);
        infoSource = null;
    });

    const tone = { online: 'ok', degraded: 'warning', offline: 'critical', healthy: 'ok', attention: 'warning' };
    const healthy = ['healthy', 'ok', 'pass'];
    const impaired = ['warning', 'degraded', 'error', 'unhealthy', 'down', 'disabled', 'not_available'];
    const checks = ['firewall', 'security_monitor', 'unbound', 'dnsmasq'];

    function freshPanel(data, name) {
        const panel = data[name];
        if (panel && !panel.unavailable && !panel._stale && !data._retained_panels?.includes(name)) return panel;
        return null;
    }

    function paint(id, state) {
        const card = byId(id);
        const label = card.querySelector('p');
        const message = copy[state] || copy.unknown;
        card.dataset.tone = tone[state] || 'neutral';
        if (label.textContent !== message) label.textContent = message;
    }

    const updateHome = home.update.bind(home);
    home.update = (data = {}) => {
        const focusedInfo = document.activeElement?.closest('.local-protection-info-open');
        updateHome(data);
        addProtectionInfo(data.ai_summary?.enabled === false);
        if (focusedInfo && !focusedInfo.isConnected) {
            focusInfoControl(focusedInfo.closest('.gn-protection-card').dataset.source);
        }
        const internet = freshPanel(data, 'internet_connectivity');
        const protection = freshPanel(data, 'health_checks');
        const states = checks.map(key => protection?.checks?.[key]?.status);
        const protectionState = states.some(state => impaired.includes(state))
            ? 'attention'
            : states.every(state => healthy.includes(state)) ? 'healthy' : 'unknown';
        paint('local-internet', internet?.status);
        paint('local-protection', protectionState);
    };

    const isProtectionAction = () => byId('next-action-headline')?.textContent === copy.checkTitle;
    new MutationObserver(() => {
        const headline = byId('next-action-headline');
        if (headline?.textContent !== window.t('attention.title.failing_checks')) return;
        headline.textContent = copy.checkTitle;
        byId('next-action-text').textContent = copy.checkDetail;
        byId('btn-next-action-primary').textContent = copy.checkAction;
    }).observe(priority, { childList: true, subtree: true });

    const drawer = byId('gn-system-drawer');
    let actionOpener = null;
    priority.addEventListener('click', event => {
        const action = event.target.closest('#btn-next-action-primary');
        if (!action || !isProtectionAction()) return;
        event.stopPropagation();
        actionOpener = action;
        systemOpen.click();
        byId('gn-tab-system').click();
        const heading = system.querySelector('.gn-check-row')?.closest('section')?.querySelector('h3');
        if (heading) {
            heading.tabIndex = -1;
            heading.focus({ preventScroll: true });
            heading.scrollIntoView({ block: 'center' });
        }
    }, true);
    drawer.addEventListener('close', () => {
        if (!actionOpener) return;
        const opener = actionOpener;
        actionOpener = null;
        queueMicrotask(() => {
            const current = opener.isConnected ? opener : byId('btn-next-action-primary');
            if (current?.getClientRects().length) current.focus();
        });
    });
})();
