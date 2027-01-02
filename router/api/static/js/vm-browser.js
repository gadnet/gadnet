'use strict';

class VMBrowser {
    static _(key, fallback, params) {
        let s = typeof window.t === 'function'
            ? window.t(key, fallback, params)
            : String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
        if (params && s.includes(', plural,') && typeof window.formatMessage === 'function') {
            s = window.formatMessage(s, params);
        }
        return s;
    }

    constructor(device) {
        this.device = device;
        this.vmId = `vm-browser-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        this.element = null;
        this.urlInput = null;
        this.leftPanel = null;
        this.logList = null;
        this.iframeEl = null;
        this.urlLog = [];

        this._isDragging = false;
        this._dragOffset = { x: 0, y: 0 };
        this._boundDrag = this._handleDrag.bind(this);
        this._boundStopDrag = this._handleStopDrag.bind(this);
    }

    _useMockData() {
        return window.MockDataService?.useMockData ?? false;
    }

    async open() {
        await VMConfig.loadFromApi();
        this._createWindow();
        document.body.appendChild(this.element);

        window.VMWindowManager.register(this.vmId, {
            type: 'browser',
            element: this.element,
            device: this.device
        });

        document.addEventListener('mousemove', this._boundDrag);
        document.addEventListener('mouseup', this._boundStopDrag);

        setTimeout(() => this.urlInput?.focus(), 100);
    }

    close() {
        document.removeEventListener('mousemove', this._boundDrag);
        document.removeEventListener('mouseup', this._boundStopDrag);
        window.VMWindowManager.unregister(this.vmId);

        if (this.iframeEl) {
            this.iframeEl.src = 'about:blank';
            this.iframeEl = null;
        }

        if (this.element?.parentNode) {
            this.element.remove();
        }
        this.element = null;
    }

    _createWindow() {
        const win = document.createElement('div');
        win.className = 'vm-window vm-browser-window';
        win.id = this.vmId;
        win.setAttribute('role', 'dialog');
        win.setAttribute('aria-label', VMBrowser._('vm.browser.windowAria', 'VM Browser: {name}', { name: this.device.name || VMBrowser._('vm.device', 'Device') }));

        const offset = window.VMWindowManager.count * 30;
        win.style.left = `${150 + offset}px`;
        win.style.top = `${100 + offset}px`;

        win.addEventListener('mousedown', () => {
            window.VMWindowManager.bringToFront(this.vmId);
        });

        win.appendChild(this._createHeader());

        win.appendChild(this._createSimulationBanner());

        win.appendChild(this._createUrlBar());

        win.appendChild(this._createBody());

        this.element = win;
    }

    _createHeader() {
        const header = document.createElement('div');
        header.className = 'vm-window-header vm-browser-header';

        const titleArea = document.createElement('div');
        titleArea.className = 'vm-window-title-area';

        const icon = document.createElement('span');
        icon.className = 'vm-window-icon';
        if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
            icon.appendChild(window.GadnetIcons.buildPngIcon('globe', ''));
        }
        icon.setAttribute('aria-hidden', 'true');

        const title = document.createElement('span');
        title.className = 'vm-window-title';
        title.textContent = VMBrowser._('vm.browser.title', 'Browser: {name}', { name: this.device.name || VMBrowser._('vm.device', 'Device') });

        const zoneBadge = document.createElement('span');
        zoneBadge.className = `vm-zone-badge zone-${VMConfig.matrixKey(this.device.zone)}`;
        zoneBadge.textContent = VMConfig.zoneLabel(this.device.zone);

        titleArea.appendChild(icon);
        titleArea.appendChild(title);
        titleArea.appendChild(zoneBadge);

        const controls = document.createElement('div');
        controls.className = 'vm-window-controls';

        const closeBtn = document.createElement('button');
        closeBtn.className = 'vm-window-btn vm-window-close';
        closeBtn.type = 'button';
        closeBtn.setAttribute('aria-label', VMBrowser._('vm.browser.close', 'Close browser'));
        closeBtn.textContent = '\u00D7';
        closeBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this.close();
        });

        controls.appendChild(closeBtn);
        header.appendChild(titleArea);
        header.appendChild(controls);

        header.style.cursor = 'move';
        header.style.userSelect = 'none';
        header.addEventListener('mousedown', (e) => {
            if (e.target.closest('.vm-window-btn')) return;
            this._isDragging = true;
            const rect = this.element.getBoundingClientRect();
            this._dragOffset = {
                x: e.clientX - rect.left,
                y: e.clientY - rect.top
            };
            e.preventDefault();
        });

        return header;
    }

    _createSimulationBanner() {
        const banner = document.createElement('div');
        banner.className = 'vm-simulation-banner';

        const icon = document.createElement('span');
        icon.className = 'vm-simulation-icon';
        icon.textContent = '\u26A0';
        icon.setAttribute('aria-hidden', 'true');

        const text = document.createElement('span');
        text.textContent = VMBrowser._('vm.browser.simulationBanner', 'SIMULATION MODE \u2014 Test data verifying DNS filter & zone policy configuration. Not real browsing.');

        banner.appendChild(icon);
        banner.appendChild(text);
        return banner;
    }

    _createUrlBar() {
        const bar = document.createElement('div');
        bar.className = 'vm-browser-url-bar';

        const input = document.createElement('input');
        input.type = 'text';
        input.className = 'vm-browser-url-input';
        input.placeholder = VMBrowser._('vm.browser.urlPlaceholder', 'Enter URL (e.g. https://example.com)');
        input.autocomplete = 'off';
        input.setAttribute('aria-label', VMBrowser._('vm.browser.urlAria', 'URL input'));

        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                this._navigate(input.value.trim());
            }
        });

        const goBtn = document.createElement('button');
        goBtn.type = 'button';
        goBtn.className = 'vm-browser-go-btn';
        goBtn.textContent = VMBrowser._('vm.browser.go', 'Go');
        goBtn.addEventListener('click', () => {
            this._navigate(input.value.trim());
        });

        this.urlInput = input;
        bar.appendChild(input);
        bar.appendChild(goBtn);
        return bar;
    }

    _createBody() {
        const body = document.createElement('div');
        body.className = 'vm-browser-body';

        const left = document.createElement('div');
        left.className = 'vm-browser-left-panel';

        const placeholder = document.createElement('div');
        placeholder.className = 'vm-browser-placeholder';
        placeholder.textContent = VMBrowser._('vm.browser.placeholder', 'Enter a URL above to check accessibility from this device.');
        left.appendChild(placeholder);

        this.leftPanel = left;

        const divider = document.createElement('div');
        divider.className = 'vm-browser-panel-divider';

        const right = document.createElement('div');
        right.className = 'vm-browser-right-panel';

        const logHeader = document.createElement('div');
        logHeader.className = 'vm-browser-log-header';
        logHeader.textContent = VMBrowser._('vm.browser.requestLog', 'Request Log');

        const logList = document.createElement('div');
        logList.className = 'vm-browser-log-list';

        const emptyMsg = document.createElement('div');
        emptyMsg.className = 'vm-browser-log-empty';
        emptyMsg.textContent = VMBrowser._('vm.browser.noRequests', 'No requests yet');
        logList.appendChild(emptyMsg);

        this.logList = logList;

        right.appendChild(logHeader);
        right.appendChild(logList);

        body.appendChild(left);
        body.appendChild(divider);
        body.appendChild(right);

        return body;
    }

    async _navigate(url) {
        if (!url) return;

        this._clearElement(this.leftPanel);
        this.iframeEl = null;
        this.leftPanel.appendChild(this._createLoadingSpinner());

        let result;
        if (this._useMockData()) {
            result = this._navigateMock(url);
        } else {
            result = await this._navigateApi(url);
        }

        const entry = {
            url: result.url || url,
            domain: result.domain || url,
            accessible: result.accessible,
            blocked_by: result.blocked_by,
            reason: result.reason,
            timestamp: Date.now()
        };
        this.urlLog.push(entry);
        this._renderLogEntry(entry);

        this._clearElement(this.leftPanel);

        if (result.accessible) {
            this._renderIframe(result.url || url);
            this._checkPageResources(result.url || url);
        } else {
            this._renderBlockedPage(result);
        }
    }

    async _navigateApi(url) {
        try {
            return await window.APIClient.post('/vm/browser/check', {
                device_mac: this.device.mac_address,
                url
            }, { silentError: true });
        } catch (error) {
            return {
                url,
                domain: url,
                accessible: false,
                blocked_by: 'error',
                reason: error.status
                    ? VMBrowser._('vm.browser.httpError', 'HTTP error: {status}', { status: error.status })
                    : VMBrowser._('vm.browser.connectionError', 'Connection error: {message}', { message: window.extractError(error).message })
            };
        }
    }

    async _checkPageResources(url) {
        try {
            const data = await window.APIClient.post('/vm/browser/check-resources', {
                device_mac: this.device.mac_address,
                url
            }, { silentError: true });

            if (!data || !data.resources || data.resources.length === 0) {
                console.warn('[vm-browser] No sub-resources returned:',
                    data ? { url: data.url, total: data.total, status: data.status } : 'no data');
                return;
            }

            this._renderSubResourceSummary(data.total, data.blocked);

            const mainEntry = this.logList.firstElementChild;
            let insertAfter = mainEntry?.nextElementSibling || mainEntry;

            for (const resource of data.resources) {
                const item = this._createSubResourceEntry(resource);
                if (insertAfter && insertAfter.nextSibling) {
                    this.logList.insertBefore(item, insertAfter.nextSibling);
                } else {
                    this.logList.appendChild(item);
                }
                insertAfter = item;
            }
        } catch (err) {
            console.warn('[vm-browser] Sub-resource scan failed:', err);
        }
    }

    _renderSubResourceSummary(total, blocked) {
        const item = document.createElement('div');
        item.className = 'vm-browser-log-item vm-browser-log-subresource-summary';

        const info = document.createElement('div');
        info.className = 'vm-browser-log-info';

        const text = document.createElement('div');
        text.className = 'vm-browser-log-domain';
        text.textContent = '\u21B3 ' + VMBrowser._('vm.browser.subResources', '{total, plural, one {# sub-resource domain} other {# sub-resource domains}}', { total });
        if (blocked > 0) {
            text.textContent += ' ' + VMBrowser._('vm.browser.subResourcesBlocked', '({blocked} blocked)', { blocked });
        }

        info.appendChild(text);
        item.appendChild(info);

        const mainEntry = this.logList.firstElementChild;
        if (mainEntry && mainEntry.nextSibling) {
            this.logList.insertBefore(item, mainEntry.nextSibling);
        } else {
            this.logList.appendChild(item);
        }
    }

    _createSubResourceEntry(resource) {
        const item = document.createElement('div');
        item.className = 'vm-browser-log-item vm-browser-log-subresource';
        item.title = resource.domain;

        const dot = document.createElement('div');
        dot.className = `vm-browser-log-dot ${resource.accessible ? 'vm-browser-log-dot-green' : 'vm-browser-log-dot-red'}`;

        const info = document.createElement('div');
        info.className = 'vm-browser-log-info';

        const domainRow = document.createElement('div');
        domainRow.className = 'vm-browser-log-domain';

        const typeTag = document.createElement('span');
        typeTag.className = 'vm-browser-log-type-tag';
        typeTag.textContent = resource.resource_type;

        domainRow.appendChild(typeTag);
        domainRow.appendChild(document.createTextNode(' ' + resource.domain));

        const detail = document.createElement('div');
        detail.className = `vm-browser-log-detail ${resource.accessible ? 'vm-browser-log-detail-green' : 'vm-browser-log-detail-red'}`;
        detail.textContent = resource.accessible
            ? VMBrowser._('vm.browser.accessible', 'Accessible')
            : VMBrowser._('vm.browser.blockedBy', 'Blocked: {source}', { source: resource.blocked_by || 'dns_filter' });

        info.appendChild(domainRow);
        info.appendChild(detail);

        item.appendChild(dot);
        item.appendChild(info);

        return item;
    }

    _navigateMock(url) {
        let domain;
        try {
            const withProto = url.includes('://') ? url : `https://${url}`;
            domain = new URL(withProto).hostname;
        } catch {
            return {
                url,
                domain: url,
                accessible: false,
                blocked_by: 'invalid_url',
                reason: VMBrowser._('vm.browser.reason.invalidUrl', 'Invalid URL format'),
                device_mac: this.device.mac_address,
                device_zone: VMConfig.canonicalZone(this.device.zone)
            };
        }

        const zone = VMConfig.matrixKey(this.device.zone);

        if (!VMConfig.hasInternetAccess(zone)) {
            return {
                url,
                domain,
                accessible: false,
                blocked_by: 'zone_policy',
                reason: VMBrowser._('vm.browser.reason.zoneNoInternet', "Zone '{zone}' has no internet access", { zone }),
                device_mac: this.device.mac_address,
                device_zone: zone
            };
        }

        const whiteList = VMConfig.getDomainWhitelisted(zone);
        if (whiteList.includes(domain)) {
            return {
                url,
                domain,
                accessible: true,
                blocked_by: null,
                reason: VMBrowser._('vm.browser.reason.whitelisted', 'Whitelisted by DNS filter'),
                device_mac: this.device.mac_address,
                device_zone: zone
            };
        }

        const blockedList = VMConfig.getDomainBlocked(zone);
        if (blockedList.includes('*') || blockedList.includes(domain)) {
            const source = blockedList.includes('*')
                ? VMBrowser._('vm.browser.reason.sourceZonePolicy', 'zone policy - no internet access')
                : VMBrowser._('vm.browser.reason.sourceBlacklist', 'DNS blacklist');
            return {
                url,
                domain,
                accessible: false,
                blocked_by: 'dns_filter',
                reason: VMBrowser._('vm.browser.reason.blockedBy', 'Blocked by: {source}', { source }),
                device_mac: this.device.mac_address,
                device_zone: zone
            };
        }

        return {
            url,
            domain,
            accessible: true,
            blocked_by: null,
            reason: VMBrowser._('vm.browser.reason.allowed', 'Site accessible - DNS and zone policy allow access'),
            device_mac: this.device.mac_address,
            device_zone: zone
        };
    }

    _createLoadingSpinner() {
        const wrap = document.createElement('div');
        wrap.className = 'vm-browser-spinner-wrap';

        const spinner = document.createElement('div');
        spinner.className = 'vm-browser-spinner';

        const text = document.createElement('div');
        text.className = 'vm-browser-spinner-text';
        text.textContent = VMBrowser._('vm.browser.checking', 'Checking accessibility...');

        wrap.appendChild(spinner);
        wrap.appendChild(text);
        return wrap;
    }

    static _toHttpUrl(url) {
        try {
            const parsed = new URL(url.includes('://') ? url : `https://${url}`);
            return ['http:', 'https:'].includes(parsed.protocol) ? parsed.href : null;
        } catch {
            return null;
        }
    }

    _renderIframe(url) {
        const fullUrl = VMBrowser._toHttpUrl(url);
        if (!fullUrl) {
            this._renderBlockedPage({
                domain: url,
                reason: VMBrowser._('vm.browser.reason.invalidUrl', 'Invalid URL format')
            });
            return;
        }

        const wrapper = document.createElement('div');
        wrapper.className = 'vm-browser-iframe-wrapper';

        const iframe = document.createElement('iframe');
        iframe.className = 'vm-browser-iframe';
        iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
        iframe.setAttribute('referrerpolicy', 'no-referrer');
        iframe.setAttribute('loading', 'lazy');
        iframe.src = fullUrl;

        this.iframeEl = iframe;

        const fallbackTimer = setTimeout(() => {
            if (!wrapper.parentNode) return;
            const fallback = document.createElement('div');
            fallback.className = 'vm-browser-iframe-fallback';

            const fbIcon = document.createElement('div');
            fbIcon.className = 'vm-browser-iframe-fallback-icon';
            fbIcon.textContent = '\u2705';
            fbIcon.setAttribute('aria-hidden', 'true');

            const fbTitle = document.createElement('div');
            fbTitle.className = 'vm-browser-iframe-fallback-title';
            fbTitle.textContent = VMBrowser._('vm.browser.siteAccessible', 'Site is accessible');

            const fbText = document.createElement('div');
            fbText.className = 'vm-browser-iframe-fallback-text';
            fbText.textContent = VMBrowser._('vm.browser.iframeBlocked', 'This site blocks iframe embedding (X-Frame-Options). The domain passed DNS filter and zone policy checks.');

            const fbOpen = document.createElement('button');
            fbOpen.className = 'vm-browser-iframe-fallback-open';
            fbOpen.textContent = VMBrowser._('vm.browser.openNewWindow', 'Open in new window');
            fbOpen.addEventListener('click', () => {
                window.open(fullUrl, '_blank', 'popup,width=1024,height=768');
            });

            const fbDismiss = document.createElement('button');
            fbDismiss.className = 'vm-browser-iframe-fallback-dismiss';
            fbDismiss.textContent = VMBrowser._('vm.browser.dismiss', 'Dismiss');
            fbDismiss.addEventListener('click', () => fallback.remove());

            fallback.appendChild(fbIcon);
            fallback.appendChild(fbTitle);
            fallback.appendChild(fbText);
            fallback.appendChild(fbOpen);
            fallback.appendChild(fbDismiss);
            wrapper.appendChild(fallback);
        }, 5000);

        iframe.addEventListener('load', () => {
            try {
                if (iframe.contentDocument) {
                    clearTimeout(fallbackTimer);
                }
            } catch {
            }
        });

        wrapper.appendChild(iframe);
        this.leftPanel.appendChild(wrapper);
    }

    _renderBlockedPage(result) {
        const page = document.createElement('div');
        page.className = 'vm-browser-blocked-page';

        const icon = document.createElement('div');
        icon.className = 'vm-browser-blocked-icon';
        if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
            icon.appendChild(window.GadnetIcons.buildPngIcon('shield-off', ''));
        }
        icon.setAttribute('aria-hidden', 'true');

        const title = document.createElement('div');
        title.className = 'vm-browser-blocked-title';
        title.textContent = VMBrowser._('vm.browser.accessBlocked', 'Access Blocked');

        const domain = document.createElement('div');
        domain.className = 'vm-browser-blocked-domain';
        domain.textContent = result.domain || VMBrowser._('vm.unknown', 'unknown');

        page.appendChild(icon);
        page.appendChild(title);
        page.appendChild(domain);

        if (result.reason) {
            const reason = document.createElement('div');
            reason.className = 'vm-browser-blocked-reason';
            reason.textContent = result.reason;
            page.appendChild(reason);
        }

        if (result.blocked_by && result.blocked_by !== 'error') {
            const source = document.createElement('div');
            source.className = 'vm-browser-blocked-source';
            source.textContent = VMBrowser._('vm.browser.source', 'Source: {source}', { source: result.blocked_by });
            page.appendChild(source);
        }

        this.leftPanel.appendChild(page);
    }

    _renderLogEntry(entry) {
        const empty = this.logList.querySelector('.vm-browser-log-empty');
        if (empty) empty.remove();

        const item = document.createElement('div');
        item.className = 'vm-browser-log-item';
        item.title = entry.url;
        item.setAttribute('role', 'button');
        item.setAttribute('tabindex', '0');

        const dot = document.createElement('div');
        dot.className = `vm-browser-log-dot ${entry.accessible ? 'vm-browser-log-dot-green' : 'vm-browser-log-dot-red'}`;

        const info = document.createElement('div');
        info.className = 'vm-browser-log-info';

        const domainText = document.createElement('div');
        domainText.className = 'vm-browser-log-domain';
        domainText.textContent = entry.domain;

        const detail = document.createElement('div');
        detail.className = `vm-browser-log-detail ${entry.accessible ? 'vm-browser-log-detail-green' : 'vm-browser-log-detail-red'}`;
        detail.textContent = entry.accessible
            ? VMBrowser._('vm.browser.accessible', 'Accessible')
            : VMBrowser._('vm.browser.blockedBy', 'Blocked: {source}', { source: entry.blocked_by || 'unknown' });

        info.appendChild(domainText);
        info.appendChild(detail);

        item.appendChild(dot);
        item.appendChild(info);

        const navigateHandler = () => {
            if (this.urlInput) this.urlInput.value = entry.url;
            this._navigate(entry.url);
        };
        item.addEventListener('click', navigateHandler);
        item.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                navigateHandler();
            }
        });

        this.logList.prepend(item);
    }

    _clearElement(el) {
        while (el.firstChild) {
            el.removeChild(el.firstChild);
        }
    }

    _handleDrag(e) {
        if (!this._isDragging || !this.element) return;

        if (this.iframeEl) {
            this.iframeEl.style.pointerEvents = 'none';
        }

        const vw = window.innerWidth;
        const vh = window.innerHeight;
        const rect = this.element.getBoundingClientRect();

        let x = e.clientX - this._dragOffset.x;
        let y = e.clientY - this._dragOffset.y;

        x = Math.max(0, Math.min(x, vw - rect.width));
        y = Math.max(0, Math.min(y, vh - 50));

        this.element.style.left = `${x}px`;
        this.element.style.top = `${y}px`;
    }

    _handleStopDrag() {
        this._isDragging = false;

        if (this.iframeEl) {
            this.iframeEl.style.pointerEvents = '';
        }
    }
}

window.VMBrowser = VMBrowser;
