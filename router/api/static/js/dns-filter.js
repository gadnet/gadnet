'use strict';

const DNS_FILTER_CACHE_KEY_SOURCES = 'dnsfilter:rules';
const DNS_FILTER_CACHE_KEY_SOURCES_RESP = 'dnsfilter:rules:resp';
const DNS_FILTER_APPLY_TIMEOUT_MS = 180000;

class DNSFilterManager {
    constructor() {
        this.API_BASE = '/admin/api/dns-filter';
        this.sources = [];
        this.domains = [];
        this.pendingDomain = null;
        this.zones = [];
        this.overrides = [];
        this.policies = [];
        this.categories = [];
        this.namedLists = [];
        this.listAssignments = [];
        this.conditionalRules = [];
        this.conditionalActivations = [];
        this.conditionalPresets = [];
        this.conditionalLog = [];
        this.safeSearchZones = [];
        this.safeSearchDeviceUuids = [];
        this.safeSearchUsernames = [];
        this._conditionalCountdownInterval = null;
        this.activeTab = null;
        this._queryStatsInterval = null;
        this.activeSubTab = 'domains';
        this._tabLoaded = {};
        this.editingSourceId = null;
        this.editingPolicyId = null;
        this.editingListId = null;
        this.editingConditionalRuleId = null;
        this.deleteCallback = null;

        this._eventListeners = [];
        this._searchDebounceTimeouts = {};
        this._abortController = null;

        this.elements = {
            statSources: document.getElementById('stat-sources'),
            statBlocked: document.getElementById('stat-blocked'),
            statAllowed: document.getElementById('stat-allowed'),
            statCustom: document.getElementById('stat-custom'),
            sourcesTbody: document.getElementById('sources-tbody'),
            domainsTbody: document.getElementById('domains-tbody'),
            overridesTbody: document.getElementById('overrides-tbody'),
            policiesTbody: document.getElementById('policies-tbody'),
            listsTbody: document.getElementById('lists-tbody'),
            assignmentsTbody: document.getElementById('assignments-tbody'),
            sourcesEmpty: document.getElementById('sources-empty'),
            domainsEmpty: document.getElementById('domains-empty'),
            zonesEmpty: document.getElementById('zones-empty'),
            overridesEmpty: document.getElementById('overrides-empty'),
            policiesEmpty: document.getElementById('policies-empty'),
            listsEmpty: document.getElementById('lists-empty'),
            assignmentsEmpty: document.getElementById('assignments-empty'),
            zonesGrid: document.getElementById('zones-grid'),
            safeSearchZonesList: document.getElementById('safesearch-zones-list'),
            safeSearchDevices: document.getElementById('safesearch-devices'),
            safeSearchUsers: document.getElementById('safesearch-users'),
            safeSearchRoles: document.getElementById('safesearch-roles'),
            safeSearchRouterWide: document.getElementById('safesearch-router-wide'),
            safeSearchScopes: document.getElementById('safesearch-scopes'),
            safeSearchYoutubeMode: document.getElementById('safesearch-youtube-mode'),
            safeSearchStatus: document.getElementById('safesearch-status'),
            btnSaveSafeSearch: document.getElementById('btn-save-safesearch'),
            categoriesGrid: document.getElementById('categories-grid'),
            sourceModal: document.getElementById('source-modal'),
            domainModal: document.getElementById('domain-modal'),
            bulkModal: document.getElementById('bulk-modal'),
            overrideModal: document.getElementById('override-modal'),
            policyModal: document.getElementById('policy-modal'),
            policyAssignmentModal: document.getElementById('policy-assignment-modal'),
            policyAssignmentsModal: document.getElementById('policy-assignments-modal'),
            listModal: document.getElementById('list-modal'),
            listAssignmentModal: document.getElementById('assignment-modal'),
            deleteModal: document.getElementById('delete-modal'),
            sourceForm: document.getElementById('source-form'),
            domainForm: document.getElementById('domain-form'),
            bulkForm: document.getElementById('bulk-form'),
            overrideForm: document.getElementById('override-form'),
            policyForm: document.getElementById('policy-form'),
            policyAssignmentForm: document.getElementById('policy-assignment-form'),
            listAssignmentForm: document.getElementById('assignment-form'),
            listForm: document.getElementById('list-form'),
        };

        this._init();
    }

    _t(key, fallback, params = undefined) {
        if (typeof window.t !== 'function') {
            return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
        }
        const v = window.t(key, fallback, params || {});
        return (v && v !== key) ? v : fallback;
    }

    async _init() {
        try {
            this._bindEvents();
            if (this.elements.statSources?.isConnected) {
                await this._openTabFromUrl();
                if (this.elements.domainForm?.isConnected && this.activeTab === 'custom'
                    && new URLSearchParams(window.location.search).get('action') === 'add-domain') {
                    this._openDomainModal();
                }
            }
            this._startQueryStatsRefresh();
            if (this.elements.statSources?.isConnected) this._loadListCounts();
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Initialization error:', error);
            if (window.Toast) window.Toast.error(this._t('dnsFilter.toast.initFailed', 'Failed to initialize DNS Filter page'));
        }
    }

    _bindEvents() {
        if (this._eventsBound) return;
        this._eventsBound = true;

        this._bindNavAndToolbarEvents();
        this._bindLookupEvents();
        this._bindModalFormEvents();
        this._bindSearchEvents();
        this._bindConditionalEvents();
        this._bindSafeSearchEvents();
        this._bindContentBlockingEvents();
        this._bindGlobalEvents();
    }

    _bindLookupEvents() {
        const form = document.getElementById('dns-lookup-form');
        if (!form) return;
        form.addEventListener('submit', (e) => {
            e.preventDefault();
            this._lookupDomain();
        });
    }

    _populateLookupZones() {
        const select = document.getElementById('dns-lookup-zone');
        if (!select || !Array.isArray(this.zones)) return;
        while (select.options.length > 1) select.remove(1);
        this.zones.forEach((zone) => {
            const id = zone && (zone.zone_id || zone.id);
            if (!id) return;
            const option = document.createElement('option');
            option.value = id;
            option.textContent = (zone && (zone.name || zone.label)) || id;
            select.appendChild(option);
        });
    }

    async _lookupDomain() {
        const input = document.getElementById('dns-lookup-domain');
        const zoneSelect = document.getElementById('dns-lookup-zone');
        const button = document.getElementById('dns-lookup-btn');
        const box = document.getElementById('dns-lookup-result');
        if (!input || !box) return;

        const domain = input.value.trim();
        if (!domain) return;

        const params = new URLSearchParams({ domain: domain });
        if (zoneSelect && zoneSelect.value) params.append('zone_id', zoneSelect.value);

        if (button) button.disabled = true;
        try {
            const response = await this._apiCall(`${this.API_BASE}/lookup?${params.toString()}`);
            if (response.status === 429) {
                const wait = parseInt(response.headers.get('Retry-After') || '6', 10);
                this._renderLookupResult(null, this._t(
                    'dnsFilter.lookup.rateLimited',
                    'One lookup every {n} s - try again shortly.'
                ).replace('{n}', String(wait)));
                this._disableLookupFor(wait);
                return;
            }
            if (!response.ok) {
                const error = await response.json().catch(() => ({}));
                throw new Error(window.extractError(error).message || this._t('dnsFilter.lookup.failed', 'Lookup failed'));
            }
            const payload = await response.json();
            this._renderLookupResult((payload && payload.result) || null, null);
            this._disableLookupFor(6);
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Lookup failed:', error);
            this._renderLookupResult(null, window.extractError(error).message);
            if (button) button.disabled = false;
        }
    }

    _disableLookupFor(seconds) {
        const button = document.getElementById('dns-lookup-btn');
        if (!button) return;
        button.disabled = true;
        setTimeout(() => { button.disabled = false; }, Math.max(1, seconds) * 1000);
    }

    _renderLookupResult(result, errorMessage) {
        const box = document.getElementById('dns-lookup-result');
        if (!box) return;
        box.replaceChildren();
        box.hidden = false;

        if (errorMessage) {
            box.className = 'dns-lookup__result dns-lookup__result--error';
            box.textContent = errorMessage;
            return;
        }
        if (!result) {
            box.hidden = true;
            return;
        }

        const blocked = !!result.blocked;
        const whitelisted = !!result.whitelisted;
        box.className = 'dns-lookup__result ' + (blocked
            ? 'dns-lookup__result--blocked'
            : 'dns-lookup__result--allowed');

        const verdict = document.createElement('strong');
        verdict.textContent = blocked
            ? this._t('dnsFilter.lookup.blocked', 'Blocked')
            : whitelisted
                ? this._t('dnsFilter.lookup.whitelisted', 'Allowed (whitelisted)')
                : this._t('dnsFilter.lookup.allowed', 'Not blocked');
        box.appendChild(verdict);

        const detail = document.createElement('span');
        const parts = [result.domain];
        if (result.source) {
            parts.push(this._t('dnsFilter.lookup.bySource', 'by {source}')
                .replace('{source}', result.source));
        }
        if (result.device_override) {
            parts.push(this._t('dnsFilter.lookup.deviceOverride', 'device override'));
        }
        if (result.matched_entry && result.matched_entry !== result.domain) {
            parts.push(this._t('dnsFilter.lookup.viaParent', 'matched entry {entry}')
                .replace('{entry}', result.matched_entry));
        }
        if (result.zone_id) {
            parts.push(this._t('dnsFilter.lookup.inZone', 'zone {zone}')
                .replace('{zone}', result.zone_id));
        }
        detail.textContent = ' — ' + parts.join(' · ');
        box.appendChild(detail);

        const perZone = Array.isArray(result.per_zone) ? result.per_zone : [];
        if (perZone.length > 1) {
            const list = document.createElement('ul');
            list.className = 'dns-lookup__zones';
            perZone.forEach((z) => {
                const item = document.createElement('li');
                const state = z.blocked
                    ? this._t('dnsFilter.lookup.blocked', 'Blocked')
                    : z.whitelisted
                        ? this._t('dnsFilter.lookup.whitelisted', 'Allowed (whitelisted)')
                        : this._t('dnsFilter.lookup.allowed', 'Not blocked');
                item.textContent = `${z.zone_id}: ${state}${z.source ? ' (' + z.source + ')' : ''}`;
                list.appendChild(item);
            });
            box.appendChild(list);
        }
        if (result.note) {
            const note = document.createElement('small');
            note.className = 'dns-lookup__note';
            note.textContent = box.dataset.labelScope;
            box.appendChild(note);
        }
    }

    _bindNavAndToolbarEvents() {
        document.querySelectorAll('#dns-filter-tabs > .tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => this._switchTab(e.currentTarget.dataset.tab));
        });

        document.querySelectorAll('[data-dns-tab-link]').forEach(link => {
            link.addEventListener('click', (event) => {
                if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                const tabName = link.dataset.dnsTabLink;
                const button = document.getElementById(`tab-btn-${tabName}`);
                if (!button) return;
                event.preventDefault();
                link.closest('dialog')?.close();
                this._switchTab(tabName);
                button.focus();
            });
        });

        const onPopState = () => this._openTabFromUrl();
        window.addEventListener('popstate', onPopState);
        this._eventListeners.push({ element: window, event: 'popstate', handler: onPopState });

        for (const id of ['dns-custom-sub-nav', 'tls-fp-sub-nav', 'conditional-sub-nav']) {
            document.getElementById(id)?.addEventListener('click', event => {
                const button = event.target.closest('.sub-tab-btn[aria-controls]');
                const linked = this._linkedSubTab();
                if (button && linked && linked !== button) {
                    this._updateTabUrl(this.activeTab, button.getAttribute('aria-controls'));
                }
            });
        }

        for (const id of ['dns-filter-tabs', 'dns-custom-sub-nav', 'tls-fp-sub-nav', 'conditional-sub-nav']) {
            const nav = document.getElementById(id);
            if (!nav) continue;
            const buttons = Array.from(nav.querySelectorAll('[role="tab"]'));
            buttons.forEach((button, index) => {
                button.tabIndex = button.getAttribute('aria-selected') === 'true' ? 0 : -1;
                button.addEventListener('keydown', (event) => {
                    if (event.altKey || event.ctrlKey || event.metaKey) return;
                    let target;
                    if (event.key === 'ArrowRight') target = buttons[(index + 1) % buttons.length];
                    else if (event.key === 'ArrowLeft') target = buttons[(index + buttons.length - 1) % buttons.length];
                    else if (event.key === 'Home') target = buttons[0];
                    else if (event.key === 'End') target = buttons[buttons.length - 1];
                    if (!target) return;
                    event.preventDefault();
                    target.click();
                    target.focus();
                });
            });
        }

        document.getElementById('btn-add-source')?.addEventListener('click', () => this._openSourceModal());
        document.getElementById('btn-add-source-empty')?.addEventListener('click', () => this._openSourceModal());

        document.getElementById('btn-apply-all')?.addEventListener('click', () => this._applyAllZones());
        document.getElementById('btn-dns-filter-help')?.addEventListener('click', () => {
            this._openModal(document.getElementById('dns-filter-help'));
        });

        document.getElementById('btn-refresh-qstats')?.addEventListener('click', () => this._loadQueryStats());
        document.getElementById('btn-refresh-sources')?.addEventListener('click', async () => {
            this._tabLoaded['sources'] = false;
            try { await this._loadSources(true); } finally { this._tabLoaded['sources'] = true; }
        });
        document.getElementById('btn-refresh-zones')?.addEventListener('click', async () => {
            this._tabLoaded['zones'] = false;
            try { await this._loadZoneConfigs(); } finally { this._tabLoaded['zones'] = true; }
        });
        document.getElementById('btn-refresh-categories')?.addEventListener('click', async () => {
            this._tabLoaded['categories'] = false;
            try { await this._invokeCategories('_loadCategories', true); } finally { this._tabLoaded['categories'] = true; }
        });

        document.getElementById('btn-add-domain')?.addEventListener('click', () => this._openDomainModal());
        document.getElementById('btn-add-domain-empty')?.addEventListener('click', () => this._openDomainModal());

        document.getElementById('btn-bulk-import')?.addEventListener('click', () => this._openBulkModal());

        document.querySelectorAll('#dns-custom-sub-nav > .sub-tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => this._switchSubTab(e.currentTarget.dataset.subtab));
        });

        document.getElementById('btn-add-list')?.addEventListener('click', () => this._invokeCustom('_openListModal'));
        document.getElementById('btn-add-list-empty')?.addEventListener('click', () => this._invokeCustom('_openListModal'));

        document.getElementById('btn-add-assignment')?.addEventListener('click', () => this._invokeCustom('_openListAssignmentModal'));
        document.getElementById('btn-add-assignment-empty')?.addEventListener('click', () => this._invokeCustom('_openListAssignmentModal'));

        this.elements.listForm?.addEventListener('submit', (e) => this._invokeCustom('_handleListSubmit', e));

        document.getElementById('assignment-form')?.addEventListener('submit', (e) => this._invokeCustom('_handleListAssignmentSubmit', e));

        document.getElementById('btn-list-cancel')?.addEventListener('click', () => this._closeModal(this.elements.listModal));
        document.getElementById('btn-assignment-cancel')?.addEventListener('click', () => this._closeModal(this.elements.listAssignmentModal));

        document.getElementById('assignment-scope')?.addEventListener('change', (e) => this._invokeCustom('_handleAssignmentScopeChange', e.target.value));

        document.getElementById('list-search')?.addEventListener('input', () => {
            clearTimeout(this._searchDebounceTimeouts.list);
            this._searchDebounceTimeouts.list = setTimeout(() => this._invokeCustom('_filterNamedLists'), 300);
        });

        document.getElementById('list-type-filter')?.addEventListener('change', () => this._invokeCustom('_filterNamedLists'));
        document.getElementById('assignment-scope-filter')?.addEventListener('change', () => this._invokeCustom('_filterAssignments'));

        document.getElementById('btn-add-override')?.addEventListener('click', () => this._openOverrideModal());
        document.getElementById('btn-add-override-empty')?.addEventListener('click', () => this._openOverrideModal());
    }

    _bindModalFormEvents() {
        document.getElementById('btn-add-policy')?.addEventListener('click', () => this._invokeCategories('_openPolicyModal'));
        document.getElementById('btn-add-policy-empty')?.addEventListener('click', () => this._invokeCategories('_openPolicyModal'));

        document.querySelectorAll('[data-action="use-template"]').forEach(btn => {
            btn.addEventListener('click', (e) => this._invokeCategories('_useTemplate', e.currentTarget.dataset.template));
        });

        this.elements.sourceForm?.addEventListener('submit', (e) => this._handleSourceSubmit(e));
        this.elements.domainForm?.addEventListener('submit', (e) => this._handleDomainSubmit(e));
        this.elements.bulkForm?.addEventListener('submit', (e) => this._handleBulkSubmit(e));
        this.elements.overrideForm?.addEventListener('submit', (e) => this._handleOverrideSubmit(e));
        this.elements.policyForm?.addEventListener('submit', (e) => this._invokeCategories('_handlePolicySubmit', e));
        this.elements.policyAssignmentForm?.addEventListener('submit', (e) => this._invokeCategories('_handlePolicyAssignmentSubmit', e));

        document.getElementById('btn-source-cancel')?.addEventListener('click', () => this._closeModal(this.elements.sourceModal));
        document.getElementById('btn-domain-cancel')?.addEventListener('click', () => this._closeModal(this.elements.domainModal));
        document.getElementById('btn-bulk-cancel')?.addEventListener('click', () => this._closeModal(this.elements.bulkModal));
        document.getElementById('btn-override-cancel')?.addEventListener('click', () => this._closeModal(this.elements.overrideModal));
        document.getElementById('btn-policy-cancel')?.addEventListener('click', () => this._closeModal(this.elements.policyModal));
        document.getElementById('btn-policy-assignment-cancel')?.addEventListener('click', () => this._closeModal(this.elements.policyAssignmentModal));
        document.getElementById('btn-policy-assignments-close')?.addEventListener('click', () => this._closeModal(this.elements.policyAssignmentsModal));
        document.getElementById('btn-delete-cancel')?.addEventListener('click', () => this._closeModal(this.elements.deleteModal));

        document.getElementById('btn-delete-confirm')?.addEventListener('click', () => this._confirmDelete());

        document.getElementById('policy-assignment-scope')?.addEventListener('change', (e) => this._invokeCategories('_updatePolicyAssignmentScope', e.target.value));
        for (const field of ['zone', 'device', 'user', 'role']) {
            document.getElementById(`policy-assignment-${field}`)?.addEventListener('change', () => {
                this._invokeCategories('_updatePolicyAssignmentTarget');
            });
        }

        document.querySelectorAll('.modal-close').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const modal = e.target.closest('.modal');
                if (modal) this._closeModal(modal);
            });
        });

        document.querySelectorAll('.modal').forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) this._closeModal(modal);
            });
        });
    }

    _bindSearchEvents() {
        document.getElementById('source-search')?.addEventListener('input', () => {
            clearTimeout(this._searchDebounceTimeouts.source);
            this._searchDebounceTimeouts.source = setTimeout(() => this._filterSources(), 300);
        });

        document.getElementById('domain-search')?.addEventListener('input', () => {
            clearTimeout(this._searchDebounceTimeouts.domain);
            this._searchDebounceTimeouts.domain = setTimeout(() => this._filterDomains(), 300);
        });

        document.getElementById('domain-type-filter')?.addEventListener('change', () => this._filterDomains());

        document.getElementById('device-search')?.addEventListener('input', () => {
            clearTimeout(this._searchDebounceTimeouts.device);
            this._searchDebounceTimeouts.device = setTimeout(() => this._filterOverrides(), 300);
        });
    }

    _bindConditionalEvents() {
        const conditionalAddRuleHandler = (ev) => {
            const addBtn = ev.target.closest && ev.target.closest('#btn-add-conditional-rule, #btn-add-conditional-rule-empty');
            if (addBtn) {
                ev.preventDefault();
                this._invokeConditional('_openConditionalModal');
            }
        };
        document.addEventListener('click', conditionalAddRuleHandler);
        this._eventListeners.push({ element: document, event: 'click', handler: conditionalAddRuleHandler });

        const btnCondSave = document.getElementById('btn-conditional-save');
        if (btnCondSave) {
            const saveHandler = () => this._invokeConditional('_handleConditionalSubmit');
            btnCondSave.addEventListener('click', saveHandler);
            this._eventListeners.push({ element: btnCondSave, event: 'click', handler: saveHandler });
        }

        const btnCondCancel = document.getElementById('btn-conditional-cancel');
        if (btnCondCancel) {
            const cancelHandler = () => {
                const modal = document.getElementById('conditional-rule-modal');
                if (modal) this._closeModal(modal);
            };
            btnCondCancel.addEventListener('click', cancelHandler);
            this._eventListeners.push({ element: btnCondCancel, event: 'click', handler: cancelHandler });
        }

        const condRuleMode = document.getElementById('conditional-rule-mode');
        if (condRuleMode) {
            const modeHandler = () => this._invokeConditional('_updateConditionalModeUI');
            condRuleMode.addEventListener('change', modeHandler);
            this._eventListeners.push({ element: condRuleMode, event: 'change', handler: modeHandler });
        }

        document.querySelectorAll('#conditional-sub-nav .sub-tab-btn').forEach(btn => {
            const tabHandler = (e) => {
                const subtab = e.currentTarget.dataset.subtab;
                document.querySelectorAll('#conditional-sub-nav .sub-tab-btn').forEach(b => {
                    const isActive = b === e.currentTarget;
                    b.classList.toggle('active', isActive);
                    b.setAttribute('aria-selected', isActive);
                    b.tabIndex = isActive ? 0 : -1;
                });
                document.querySelectorAll('#tab-conditional .sub-tab-content').forEach(c => {
                    const isActive = c.id === subtab;
                    c.classList.toggle('active', isActive);
                    c.hidden = !isActive;
                });
                if (subtab === 'conditional-rules') this._invokeConditional('_loadConditionalRules');
                if (subtab === 'conditional-active') this._invokeConditional('_loadConditionalActivations');
                if (subtab === 'conditional-presets') this._invokeConditional('_loadConditionalPresets');
                if (subtab === 'conditional-log') this._invokeConditional('_loadConditionalLog');
            };
            btn.addEventListener('click', tabHandler);
            this._eventListeners.push({ element: btn, event: 'click', handler: tabHandler });
        });

        const condRuleSearch = document.getElementById('conditional-rule-search');
        if (condRuleSearch) {
            const searchHandler = () => {
                clearTimeout(this._searchDebounceTimeouts.conditional);
                this._searchDebounceTimeouts.conditional = setTimeout(() => this._invokeConditional('_filterConditionalRules'), 300);
            };
            condRuleSearch.addEventListener('input', searchHandler);
            this._eventListeners.push({ element: condRuleSearch, event: 'input', handler: searchHandler });
        }

        const tabConditional = document.getElementById('tab-conditional');
        if (tabConditional) {
            const actionHandler = (e) => {
                const btn = e.target.closest('[data-action]');
                if (!btn) return;
                const action = btn.dataset.action;
                if (action === 'conditional-activate') this._invokeConditional('_manualActivate', btn.dataset.ruleId);
                else if (action === 'conditional-edit') this._invokeConditional('_editConditionalRule', btn.dataset.ruleId);
                else if (action === 'conditional-delete') this._invokeConditional('_deleteConditionalRule', btn.dataset.ruleId);
                else if (action === 'conditional-deactivate') this._invokeConditional('_manualDeactivate', btn.dataset.activationId);
                else if (action === 'conditional-use-preset') this._invokeConditional('_usePreset', btn.dataset.presetId);
            };
            tabConditional.addEventListener('click', actionHandler);
            this._eventListeners.push({ element: tabConditional, event: 'click', handler: actionHandler });
        }
    }

    _bindGlobalEvents() {
        const escapeHandler = (e) => {
            if (e.key === 'Escape') {
                document.querySelectorAll('.modal[open]').forEach(modal => {
                    this._closeModal(modal);
                });
            }
        };
        document.addEventListener('keydown', escapeHandler);
        this._eventListeners.push({ element: document, event: 'keydown', handler: escapeHandler });

        const unloadHandler = () => this.destroy();
        window.addEventListener('beforeunload', unloadHandler);
        this._eventListeners.push({ element: window, event: 'beforeunload', handler: unloadHandler });
    }

    _linkedSubTab() {
        const fragment = window.location.hash.slice(1);
        const panel = document.getElementById(fragment)?.closest('.sub-tab-content');
        const parent = panel?.closest('#tab-custom, #tab-tls-fp, #tab-conditional');
        return Array.from(parent?.querySelectorAll('.sub-tab-btn[role="tab"]') || [])
            .find(button => button.getAttribute('aria-controls') === panel.id);
    }

    async _openTabFromUrl() {
        const subTab = this._linkedSubTab();
        const parent = subTab?.closest('.tab-content') ||
            document.getElementById(window.location.hash.slice(1))?.closest('#dns-filter-tabs ~ .tab-content');
        const tab = parent ? parent.id.slice(4) :
            new URLSearchParams(window.location.search).get('tab') || window.location.hash.slice(1);
        if (!document.getElementById(`tab-btn-${tab}`)?.matches('#dns-filter-tabs > .tab-btn')) {
            await this._switchTab('statistics');
            return;
        }
        const activation = this._switchTab(tab, false, subTab);
        subTab?.click();
        await activation;
    }

    _updateTabUrl(tabName, subTab = '') {
        try {
            const url = new URL(window.location.href);
            url.searchParams.set('tab', tabName);
            if (this._linkedSubTab()) url.hash = subTab;
            window.history.replaceState({ ...window.history.state, url: url.href, tab: tabName }, '', url.href);
        } catch (_) { }
    }

    async _switchTab(tabName, updateUrl = true, linkedSubTab = null) {
        if (tabName === 'categories' && this._tabLoaded.categories) this._refreshUserPolicyPreview();
        if (this.activeTab === tabName) {
            if (updateUrl) this._updateTabUrl(tabName);
            return;
        }

        if (this._abortController) {
            this._abortController.abort();
        }
        this._abortController = new AbortController();
        if (this.activeTab === 'tls-fp') window.tlsFingerprintManager?.deactivate();

        document.querySelectorAll('#dns-filter-tabs > .tab-btn').forEach(btn => {
            const isActive = btn.dataset.tab === tabName;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-selected', isActive);
            btn.tabIndex = isActive ? 0 : -1;
        });

        document.querySelectorAll('#dns-filter-tabs ~ .tab-content').forEach(content => {
            const isActive = content.id === `tab-${tabName}`;
            content.classList.toggle('active', isActive);
            content.hidden = !isActive;
        });

        this.activeTab = tabName;
        document.getElementById(`tab-${tabName}`)?.dispatchEvent(new Event('dns:tab-open'));

        if (updateUrl) {
            this._updateTabUrl(tabName);
        }

        if (tabName === 'conditional') {
            this._loadZones();
            const ctrl = await this._ensureConditionalController();
            if (ctrl && this.activeTab === tabName) {
                ctrl._loadConditionalHealth();
                if (!linkedSubTab) document.querySelector('#conditional-sub-nav [aria-selected="true"]')?.click();
            }
        }

        if (tabName === 'statistics') {
            this._loadQueryStats();
        }
        if (tabName === 'tls-fp' && !linkedSubTab) window.tlsFingerprintManager?.activate();

        if (!this._tabLoaded[tabName]) {
            this._tabLoaded[tabName] = true;
            switch (tabName) {
                case 'sources':
                    this._tabLoaded.sources = false;
                    const signal = this._abortController.signal;
                    this._loadSources().then(() => {
                        if (!signal.aborted) this._tabLoaded.sources = true;
                    });
                    break;
                case 'custom':
                    if (!linkedSubTab) {
                        this._loadZones();
                        this._loadDomains();
                        this._tabLoaded.domains = true;
                    }
                    break;
                case 'zones':
                    this._loadZoneConfigs();
                    break;
                case 'devices':
                    this._loadOverrides();
                    break;
                case 'categories':
                    this._loadZones();
                    this._invokeCategories('_loadCategories');
                    this._invokeCategories('_loadPolicies');
                    break;
            }
        }
    }

    _refreshUserPolicyPreview() {
        const preview = document.getElementById('dns-user-policy');
        if (!preview || !window.PolicySummary) return;

        const username = new URLSearchParams(window.location.search).get('username');
        const name = document.getElementById('dns-user-policy-name');
        const summary = document.getElementById('dns-user-policy-summary');
        preview.hidden = !username;
        name.textContent = username || '';
        summary.replaceChildren();
        if (username) window.PolicySummary.mount(summary, { username });
    }

    async _loadListCounts() {
        try {
            const response = await this._apiCall(`${this.API_BASE}/statistics`);
            if (!response.ok) throw new Error('Failed to load statistics');
            const data = await response.json();
            const stats = data.statistics || {};

            this.elements.statSources.textContent = stats.total_sources || 0;
            this.elements.statBlocked.textContent = this._formatNumber(stats.total_blocked_domains || 0);
            this.elements.statAllowed.textContent = this._formatNumber(stats.total_allowed_domains || 0);
            this.elements.statCustom.textContent = stats.custom_rules || 0;
            if (window.PageFreshness) window.PageFreshness.mark();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading list counts:', error);
        }
    }

    _startQueryStatsRefresh() {
        if (this._queryStatsInterval) return;
        this._queryStatsInterval = setInterval(() => {
            if (this.activeTab === 'statistics' && !document.hidden) {
                this._loadQueryStats();
            }
        }, 60000);
    }

    _queryStatsHours() {
        const sel = document.getElementById('qstats-hours');
        if (sel && !this._queryStatsHoursWired) {
            this._queryStatsHoursWired = true;
            try {
                const stored = localStorage.getItem('dns_qstats_hours');
                if (stored && Array.from(sel.options).some(o => o.value === stored)) {
                    sel.value = stored;
                }
            } catch (_) { }
            sel.addEventListener('change', () => {
                try {
                    localStorage.setItem('dns_qstats_hours', sel.value);
                } catch (_) { }
                this._loadQueryStats();
            });
        }
        const hours = sel ? Number(sel.value) : 24;
        return hours > 0 ? hours : 24;
    }

    async _loadQueryStats() {
        const body = document.getElementById('qstats-body');
        const unavailable = document.getElementById('qstats-unavailable');
        if (!body) return;
        const hours = this._queryStatsHours();
        const seq = this._queryStatsSeq = (this._queryStatsSeq || 0) + 1;
        try {
            const response = await this._apiCall(`/admin/api/dns/stats?top_n=20&hours=${hours}`);
            if (!response.ok) throw new Error('Failed to load query statistics');
            const stats = await response.json();
            if (seq !== this._queryStatsSeq) return;
            if (!stats || stats.unavailable) throw new Error('Query statistics unavailable');
            body.classList.remove('hidden');
            if (unavailable) unavailable.classList.add('hidden');
            this._renderQueryStats(stats);
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.error('[DNSFilter] Error loading query statistics:', error);
            body.classList.add('hidden');
            if (unavailable) unavailable.classList.remove('hidden');
        }
    }

    _renderQueryStats(stats) {
        const panel = document.getElementById('tab-statistics');
        const setText = (id, text) => {
            const el = document.getElementById(id);
            if (el) el.textContent = text;
        };
        const queries = Number(stats.queries ?? stats.queries_24h) || 0;
        const blocked = Number(stats.blocked ?? stats.blocked_24h) || 0;
        const allowed = Number(stats.allowed ?? stats.allowed_24h) || 0;
        const rate = stats.block_rate !== undefined
            ? Number(stats.block_rate) || 0
            : (queries ? Math.min(100, (100 * blocked) / queries) : 0);
        const num = (n, digits) => this._formatCount(n, digits);
        setText('qstats-queries', num(queries));
        setText('qstats-blocked', num(blocked));
        setText('qstats-allowed', num(allowed));
        setText('qstats-rate', `${num(rate, 1)}%`);
        setText('qstats-qps', num(Number(stats.qps) || 0, 2));

        const from = Number(stats.coverage_start || stats.window_start || stats.since);
        const partial = Number(stats.coverage_start) > Number(stats.window_start);
        const template = partial ? panel.dataset.labelPartial : panel.dataset.labelSince;
        setText('qstats-since', from
            ? (template || '').replace('{time}', this._formatWhen(from * 1000, true))
            : '');

        this._renderQueryTimeline(panel, Array.isArray(stats.timeline) ? stats.timeline : []);
        this._renderQueryList('qstats-top-blocked', stats.top_blocked, 'domain', true);
        this._renderQueryList('qstats-top-queried', stats.top_queried, 'domain', false);
        const listName = tag => {
            const id = String(tag || '').replace(/^gadnet-src-/, '').replace(/(-as)?-(allow|block)$/, '');
            return this.sources.find(s => s.source_id === id)?.name || tag;
        };
        this._renderQueryList('qstats-by-list',
            (stats.blocked_by_list || []).map(row => ({ ...row, list: listName(row.list) })), 'list', true);
        this._renderQueryList('qstats-types', stats.query_types, 'type', false);
    }

    _renderQueryTimeline(panel, timeline) {
        const chart = document.getElementById('qstats-timeline');
        const empty = document.getElementById('qstats-timeline-empty');
        if (!chart) return;
        const max = timeline.reduce((m, p) => Math.max(m, Number(p.queries) || 0, Number(p.blocked) || 0), 0);
        const hasGap = timeline.some(p => p.gap);
        const legendGap = document.getElementById('qstats-legend-gap');
        if (legendGap) legendGap.classList.toggle('hidden', !hasGap);
        const nothing = max === 0 && !hasGap;
        chart.replaceChildren();
        chart.classList.toggle('hidden', nothing);
        if (empty) empty.classList.toggle('hidden', !nothing);
        if (nothing) return;

        const template = panel.dataset.labelBar || '';
        const gapTemplate = panel.dataset.labelGap || template;
        timeline.forEach((point, index) => {
            const q = Number(point.queries) || 0;
            const b = Number(point.blocked) || 0;
            const gap = !!point.gap;
            const total = Math.max(q, b);
            const hour = this._formatWhen(Number(point.t) * 1000, false);
            const label = (gap ? gapTemplate : template)
                .replace('{time}', hour)
                .replace('{queries}', this._formatCount(q))
                .replace('{blocked}', this._formatCount(b));

            const col = document.createElement('div');
            col.className = gap ? 'qstats-col qstats-col-gap' : 'qstats-col';
            col.setAttribute('role', 'listitem');
            col.setAttribute('aria-label', label);
            col.title = label;

            const stack = document.createElement('div');
            stack.className = 'qstats-stack';
            stack.style.height = gap ? '100%' : `${total ? Math.max(2, (100 * total) / max) : 0}%`;
            const blockedBar = document.createElement('div');
            blockedBar.className = 'qstats-bar-blocked';
            blockedBar.style.height = `${total ? (100 * b) / total : 0}%`;
            stack.appendChild(blockedBar);
            col.appendChild(stack);

            const tick = document.createElement('span');
            tick.className = 'qstats-tick';
            const every = Math.max(1, Math.round(timeline.length / 4));
            tick.textContent = (index % every === 0 || index === timeline.length - 1) ? hour : '';
            col.appendChild(tick);
            chart.appendChild(col);
        });
    }

    _renderQueryList(listId, entries, nameKey, isBlocked) {
        const list = document.getElementById(listId);
        const empty = document.getElementById(`${listId}-empty`);
        if (!list) return;
        const rows = Array.isArray(entries) ? entries : [];
        list.replaceChildren();
        list.classList.toggle('hidden', rows.length === 0);
        if (empty) empty.classList.toggle('hidden', rows.length !== 0);
        const max = rows.reduce((m, r) => Math.max(m, Number(r.count) || 0), 0) || 1;
        rows.forEach(row => {
            const count = Number(row.count) || 0;
            const li = document.createElement('li');
            li.className = 'qstats-row';
            const name = document.createElement('span');
            name.className = 'qstats-row-name';
            name.textContent = String(row[nameKey] ?? '').replace(/^gadnet-/, '');
            name.title = name.textContent;
            const value = document.createElement('span');
            value.className = 'qstats-row-count';
            value.textContent = this._formatCount(count);
            const meter = document.createElement('span');
            meter.className = `qstats-row-meter${isBlocked ? ' qstats-row-meter-blocked' : ''}`;
            meter.style.width = `${(100 * count) / max}%`;
            li.append(name, value, meter);
            list.appendChild(li);
        });
    }

    _mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    _invalidateSourcesCache() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(DNS_FILTER_CACHE_KEY_SOURCES);
        window.InstantCache.invalidate(DNS_FILTER_CACHE_KEY_SOURCES_RESP);
    }

    async _loadSources(force = false) {
        let painted = false;
        if (!this._mockOn() && window.InstantCache) {
            painted = window.InstantCache.hydrate(
                DNS_FILTER_CACHE_KEY_SOURCES,
                (cached, meta) => {
                    this.sources = cached || [];
                    this._renderSources();
                    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
                },
            );
        }
        if (!painted) this._showTableLoading(this.elements.sourcesTbody);
        try {
            let data;
            if (this._mockOn()) {
                const response = await this._apiCall(`${this.API_BASE}/sources`);
                if (!response.ok) throw new Error('Failed to load sources');
                data = await response.json();
            } else {
                data = await window.APIClient.get('/dns-filter/sources', {
                    silentError: true,
                    signal: this._abortController?.signal,
                    swrKey: DNS_FILTER_CACHE_KEY_SOURCES_RESP,
                    swrForce: force,
                });
            }
            this.sources = data.sources || [];

            this._renderSources();
            if (!this._mockOn() && window.InstantCache) {
                window.InstantCache.store(DNS_FILTER_CACHE_KEY_SOURCES, this.sources);
            }

        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.error('[DNSFilter] Error loading sources:', error);
            if (window.Toast) window.Toast.error(this._t('dnsFilter.toast.loadSourcesFailed', 'Failed to load sources'));
        }
    }

    _renderSources() {
        const searchTerm = document.getElementById('source-search')?.value.toLowerCase() || '';
        const filtered = this.sources.filter(s =>
            s.name.toLowerCase().includes(searchTerm) ||
            s.url.toLowerCase().includes(searchTerm)
        );

        if (filtered.length === 0) {
            this._clearTable(this.elements.sourcesTbody);
            this.elements.sourcesEmpty.classList.remove('hidden');
            return;
        }

        this.elements.sourcesEmpty.classList.add('hidden');
        const fragment = document.createDocumentFragment();

        filtered.forEach(source => {
            const row = this._createSourceRow(source);
            fragment.appendChild(row);
        });

        this.elements.sourcesTbody.replaceChildren(fragment);
    }

    _createSourceRow(source) {
        const row = document.createElement('tr');
        row.dataset.sourceId = source.source_id;

        const nameCell = document.createElement('td');
        nameCell.textContent = source.name + ' ';
        const originBadge = document.createElement('span');
        const signed = source.origin === 'gadnet';
        originBadge.className = `badge badge-${signed ? 'info' : 'secondary'}`;
        originBadge.textContent = signed
            ? this._t('dnsFilter.catalog.signedBadge', 'Signed by GADNET')
            : this._t('dnsFilter.catalog.externalBadge', 'External');
        nameCell.appendChild(originBadge);
        row.appendChild(nameCell);

        const urlCell = document.createElement('td');
        urlCell.className = 'url-cell';
        urlCell.title = signed
            ? `${this._t('dnsFilter.sources.upstream', 'upstream')}: ${source.url}`
            : source.url;
        urlCell.textContent = this._truncateUrl(source.url);
        row.appendChild(urlCell);

        const typeCell = document.createElement('td');
        const typeBadge = document.createElement('span');
        typeBadge.className = `badge badge-${source.list_type === 'blacklist' ? 'danger' : 'success'}`;
        typeBadge.textContent = source.list_type === 'whitelist'
            ? this._t('dnsFilter.listType.allow', 'Allow list')
            : this._t('dnsFilter.listType.block', 'Block list');
        typeCell.appendChild(typeBadge);
        row.appendChild(typeCell);

        const formatCell = document.createElement('td');
        formatCell.textContent = source.format || '-';
        row.appendChild(formatCell);

        const countCell = document.createElement('td');
        countCell.textContent = this._formatNumber(source.domain_count || 0);
        if (source.allow_count) {
            const allowed = document.createElement('small');
            allowed.className = 'source-meta';
            allowed.textContent = ' ' + this._t('dnsFilter.sources.allowedCount', '+{n} allowed')
                .replace('{n}', this._formatNumber(source.allow_count));
            countCell.appendChild(allowed);
        }
        row.appendChild(countCell);

        const refreshCell = document.createElement('td');
        refreshCell.textContent = this._formatInterval(source.refresh_interval_minutes);
        row.appendChild(refreshCell);

        const statusCell = document.createElement('td');
        const statusBadge = document.createElement('span');
        const status = !source.enabled
            ? 'disabled'
            : source.status === 'refreshing'
                ? 'refreshing'
                : source.last_error ? 'error' : 'active';
        const badgeClass = { active: 'success', error: 'danger', refreshing: 'info' }[status] || 'secondary';
        statusBadge.className = `badge badge-${badgeClass}`;
        statusBadge.textContent = this._t(`dnsFilter.sources.status.${status}`, status);
        statusCell.appendChild(statusBadge);

        const meta = [];
        if (source.last_refresh) {
            meta.push(this._t('dnsFilter.sources.updatedAt', 'updated {time}')
                .replace('{time}', this._formatDate(source.last_refresh)));
        } else if (source.enabled) {
            meta.push(this._t('dnsFilter.sources.neverFetched', 'not fetched yet'));
        }
        if (source.rejected_lines) {
            meta.push(this._t('dnsFilter.sources.rejectedLines', '{n} of {m} lines not usable')
                .replace('{n}', this._formatNumber(source.rejected_lines))
                .replace('{m}', this._formatNumber(source.parsed_lines || 0)));
        }
        if (source.truncated) {
            meta.push(this._t('dnsFilter.sources.truncated', 'cut at the size limit'));
        }
        if (meta.length) {
            const metaEl = document.createElement('small');
            metaEl.className = 'source-meta';
            metaEl.textContent = meta.join(' · ');
            statusCell.appendChild(metaEl);
        }
        if (source.last_error) {
            const errEl = document.createElement('small');
            errEl.className = 'source-error text-danger';
            errEl.textContent = source.last_error;
            statusCell.appendChild(errEl);
        }
        row.appendChild(statusCell);

        const actionsCell = document.createElement('td');
        actionsCell.className = 'actions-cell';

        const iconButton = (icon, label, extraClass = '') => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = `btn btn-icon btn-sm ${extraClass}`.trim();
            btn.title = label;
            btn.setAttribute('aria-label', label);
            this._setIconImg(btn, icon, label);
            return btn;
        };

        const refreshBtn = iconButton('refresh', this._t('dnsFilter.sources.downloadNow', 'Download now'));
        refreshBtn.addEventListener('click', () => this._refreshSource(source.source_id));
        actionsCell.appendChild(refreshBtn);

        const assignBtn = iconButton('link', this._t('dnsFilter.sources.assign', 'Assign to a zone, device or user'));
        assignBtn.addEventListener('click', () => this._invokeCustom('_openListAssignmentModal', { sourceId: source.source_id }));
        actionsCell.appendChild(assignBtn);

        if (source.last_error_code === 'shrink') {
            const acceptBtn = document.createElement('button');
            acceptBtn.type = 'button';
            acceptBtn.className = 'btn btn-sm btn-warning';
            acceptBtn.textContent = this._t('dnsFilter.sources.acceptNewSize', 'Accept new size');
            acceptBtn.addEventListener('click', () => this._refreshSource(source.source_id, true));
            actionsCell.appendChild(acceptBtn);
        }

        const editBtn = iconButton('edit', this._t('dnsFilter.sources.edit', 'Edit source'));
        editBtn.addEventListener('click', () => this._openSourceModal(source.source_id));
        actionsCell.appendChild(editBtn);

        const deleteBtn = iconButton('trash', this._t('dnsFilter.sources.delete', 'Delete source'), 'btn-danger');
        deleteBtn.addEventListener('click', () => this._confirmDeleteSource(source));
        actionsCell.appendChild(deleteBtn);

        row.appendChild(actionsCell);

        return row;
    }

    _openSourceModal(sourceId = null) {
        this.editingSourceId = sourceId;
        const form = this.elements.sourceForm;
        form.reset();

        if (sourceId) {
            const source = this.sources.find(s => s.source_id === sourceId);
            if (!source) return;

            document.getElementById('source-modal-title').textContent = this._t('dnsFilter.sources.modalEdit', 'Edit Source');
            document.getElementById('btn-source-submit').textContent = this._t('dnsFilter.modal.saveChanges', 'Save Changes');
            document.getElementById('source-id').value = sourceId;
            document.getElementById('source-name').value = source.name || '';
            document.getElementById('source-url').value = source.url || '';
            document.getElementById('source-list-type').value = source.list_type || 'blacklist';
            document.getElementById('source-format').value = source.format || 'hosts';
            document.getElementById('source-category').value = source.category || 'other';
            document.getElementById('source-refresh').value = source.refresh_interval_minutes || 1440;
            document.getElementById('source-enabled').checked = source.enabled !== false;
            document.getElementById('source-description').value = source.description || '';
        } else {
            document.getElementById('source-modal-title').textContent = this._t('dnsFilter.sources.modalAdd', 'Add Source');
            document.getElementById('btn-source-submit').textContent = this._t('dnsFilter.sources.modalAdd', 'Add Source');
            document.getElementById('source-id').value = '';
        }

        this._openModal(this.elements.sourceModal);
    }

    async _handleSourceSubmit(e) {
        e.preventDefault();

        const form = e.target;
        if (!form.checkValidity()) {
            form.reportValidity();
            return;
        }

        this._setSubmitting(form, true);

        const data = {
            name: document.getElementById('source-name').value,
            url: document.getElementById('source-url').value,
            list_type: document.getElementById('source-list-type').value,
            format: document.getElementById('source-format').value,
            category: document.getElementById('source-category').value,
            refresh_interval_minutes: parseInt(document.getElementById('source-refresh').value, 10),
            enabled: document.getElementById('source-enabled').checked,
            description: document.getElementById('source-description').value || null,
        };

        try {
            let response;
            if (this.editingSourceId) {
                response = await this._apiCall(`${this.API_BASE}/sources/${this.editingSourceId}`, {
                    method: 'PUT',
                    body: JSON.stringify(data)
                });
            } else {
                response = await this._apiCall(`${this.API_BASE}/sources`, {
                    method: 'POST',
                    body: JSON.stringify(data)
                });
            }

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.saveSourceFailed', 'Failed to save source'));
            }

            if (window.Toast) {
                window.Toast.success(this._t(
                    this.editingSourceId ? 'dnsFilter.toast.sourceUpdated' : 'dnsFilter.toast.sourceAdded',
                    this.editingSourceId ? 'Source updated' : 'Source added'
                ));
            }

            this._closeModal(this.elements.sourceModal);
            this._invalidateSourcesCache();
            await this._loadSources(true);
            await this._loadListCounts();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error saving source:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this._setSubmitting(form, false);
        }
    }

    async _refreshSource(sourceId, force = false) {
        try {
            const query = force ? '?force=true' : '';
            const response = await this._apiCall(`${this.API_BASE}/sources/${sourceId}/refresh${query}`, {
                method: 'POST'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.refreshSourceFailed', 'Failed to refresh source'));
            }

            const result = await response.json().catch(() => ({}));
            if (window.Toast) {
                if (result.success === false) {
                    const prefix = this._t('dnsFilter.toast.sourceRefreshRefused', 'Refresh refused, previous list kept');
                    window.Toast.warning(`${prefix}: ${result.message || ''}`);
                } else {
                    window.Toast.success(result.message
                        || this._t('dnsFilter.toast.sourceRefreshed', 'Source refreshed'));
                }
            }

            this._invalidateSourcesCache();
            await this._loadSources(true);
            await this._loadListCounts();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error refreshing source:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    _confirmDeleteSource(source) {
        document.getElementById('delete-item-type').value = 'source';
        document.getElementById('delete-item-id').value = source.source_id;
        document.getElementById('delete-message').textContent = this._t('dnsFilter.sources.confirmDelete', `Are you sure you want to delete source "${source.name}"?`, { name: source.name });
        this.deleteCallback = () => this._deleteSource(source.source_id);
        this._openModal(this.elements.deleteModal);
    }

    async _deleteSource(sourceId) {
        try {
            const response = await this._apiCall(`${this.API_BASE}/sources/${sourceId}`, {
                method: 'DELETE'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.deleteSourceFailed', 'Failed to delete source'));
            }

            if (window.Toast) window.Toast.success(this._t('dnsFilter.toast.sourceDeleted', 'Source deleted'));
            this._invalidateSourcesCache();
            await this._loadSources(true);
            await this._loadListCounts();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error deleting source:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    _filterSources() {
        this._renderSources();
    }

    async _loadDomains() {
        if (!this.pendingDomain) this._showTableLoading(this.elements.domainsTbody, 6);
        try {
            const listType = document.getElementById('domain-type-filter')?.value || '';
            let url = `${this.API_BASE}/domains`;
            if (listType) url += `?list_type=${listType}`;
            const response = await this._apiCall(url);
            if (!response.ok) throw new Error('Failed to load domains');
            const data = await response.json();
            this.domains = data.domains || [];

            this._renderDomains();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading domains:', error);
            if (window.Toast) window.Toast.error(this._t('dnsFilter.toast.loadDomainsFailed', 'Failed to load domains'));
        }
    }

    _renderDomains() {
        for (const id of ['btn-add-domain', 'btn-add-domain-empty']) {
            const button = document.getElementById(id);
            if (button) button.disabled = Boolean(this.pendingDomain);
        }
        const searchTerm = document.getElementById('domain-search')?.value.toLowerCase() || '';
        const listType = document.getElementById('domain-type-filter')?.value || '';
        const filtered = this.domains.filter(d =>
            (!listType || d.list_type === listType) &&
            (d.domain.toLowerCase().includes(searchTerm) ||
                (d.comment && d.comment.toLowerCase().includes(searchTerm)))
        );

        if (!this.pendingDomain && filtered.length === 0) {
            this._clearTable(this.elements.domainsTbody);
            this.elements.domainsEmpty.classList.remove('hidden');
            return;
        }

        this.elements.domainsEmpty.classList.add('hidden');
        const fragment = document.createDocumentFragment();
        if (this.pendingDomain) fragment.appendChild(this._createDomainRow(this.pendingDomain, true));

        filtered.forEach(domain => {
            const row = this._createDomainRow(domain);
            fragment.appendChild(row);
        });

        this.elements.domainsTbody.replaceChildren(fragment);
    }

    _createDomainRow(domain, pending = false) {
        const row = document.createElement('tr');
        if (!pending) row.dataset.domainId = domain.domain_id;

        const domainCell = document.createElement('td');
        domainCell.className = 'domain-cell';
        domainCell.textContent = domain.domain;
        row.appendChild(domainCell);

        const typeCell = document.createElement('td');
        const typeBadge = document.createElement('span');
        typeBadge.className = `badge badge-${domain.list_type === 'blacklist' ? 'danger' : 'success'}`;
        typeBadge.textContent = domain.list_type;
        typeCell.appendChild(typeBadge);
        row.appendChild(typeCell);

        const zoneCell = document.createElement('td');
        zoneCell.textContent = domain.zone_id || this._t('dnsFilter.domains.global', 'Global');
        row.appendChild(zoneCell);

        const commentCell = document.createElement('td');
        commentCell.textContent = domain.comment || '-';
        row.appendChild(commentCell);

        const createdCell = document.createElement('td');
        createdCell.textContent = domain.created_at ? this._formatDate(domain.created_at) : '-';
        row.appendChild(createdCell);

        const actionsCell = document.createElement('td');
        actionsCell.className = 'actions-cell';
        row.appendChild(actionsCell);

        if (pending) {
            const status = document.createElement('span');
            status.className = 'badge badge-warning';
            status.setAttribute('role', 'status');
            status.textContent = this._t('common.saving', 'Saving…');
            actionsCell.appendChild(status);
            return row;
        }

        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-icon btn-sm btn-danger';
        deleteBtn.title = this._t('common.delete', 'Delete');
        this._setIconImg(deleteBtn, 'trash', this._t('common.delete', 'Delete'));
        deleteBtn.addEventListener('click', () => this._confirmDeleteDomain(domain));
        actionsCell.appendChild(deleteBtn);

        return row;
    }

    _openDomainModal() {
        if (this.pendingDomain) return;
        this.elements.domainForm.reset();
        this._populateZoneSelect('domain-zone');
        this._openModal(this.elements.domainModal);
    }

    _isValidDomain(domain) {
        if (!domain) return false;
        const cleaned = domain.trim().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
        if (!cleaned || cleaned.length > 253) return false;
        if (/\s|\/|:|@/.test(cleaned)) return false;
        return cleaned.includes('.');
    }

    _toastRejected(rejected) {
        if (!window.Toast || !Array.isArray(rejected) || rejected.length === 0) return;
        const shown = rejected.slice(0, 5).join(', ');
        const more = rejected.length > 5 ? ` (+${rejected.length - 5})` : '';
        window.Toast.warning(this._t('dnsFilter.toast.entriesRefused', 'Not a domain, skipped: {list}')
            .replace('{list}', shown + more));
    }

    async _handleDomainSubmit(e) {
        e.preventDefault();
        if (this.pendingDomain) return;

        const form = e.target;
        const domainValue = document.getElementById('domain-name').value;

        if (!this._isValidDomain(domainValue)) {
            if (window.Toast) window.Toast.error(this._t('dnsFilter.toast.invalidDomainFormat', 'Invalid domain format. Use a fully qualified domain (e.g., example.com).'));
            return;
        }

        this._setSubmitting(form, true);

        const data = {
            domain: domainValue,
            list_type: document.getElementById('domain-list-type').value,
            zone_id: document.getElementById('domain-zone').value || null,
            comment: document.getElementById('domain-comment').value || null,
        };

        this.pendingDomain = data;
        this._closeModal(this.elements.domainModal);
        this._renderDomains();

        try {
            const response = await this._apiCall(`${this.API_BASE}/domains`, {
                method: 'POST',
                body: JSON.stringify(data),
                timeout: DNS_FILTER_APPLY_TIMEOUT_MS,
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.addDomainFailed', 'Failed to add domain'));
            }

            const { domain } = await response.json();
            this.domains = [domain, ...this.domains.filter(item => item.domain_id !== domain.domain_id)];
            if (window.Toast) window.Toast.success(this._t('dnsFilter.toast.domainAdded', 'Domain added. DNS filter will update automatically.'));

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error adding domain:', error);
            if (error.name === 'AbortError') return;
            if (window.Toast) window.Toast.error(window.extractError(error).message);
            await this._loadDomains();
        } finally {
            this.pendingDomain = null;
            if (!this._abortController?.signal.aborted) this._renderDomains();
            this._setSubmitting(form, false);
        }
        await this._loadListCounts();
    }

    _openBulkModal() {
        this.elements.bulkForm.reset();
        this._populateZoneSelect('bulk-zone');
        this._openModal(this.elements.bulkModal);
    }

    async _handleBulkSubmit(e) {
        e.preventDefault();

        const form = e.target;
        const domainsText = document.getElementById('bulk-domains').value;
        const domains = domainsText.split('\n')
            .map(d => d.trim())
            .filter(d => d && !d.startsWith('#'));

        if (domains.length === 0) {
            if (window.Toast) window.Toast.warning(this._t('dnsFilter.toast.noValidDomains', 'No valid domains entered'));
            return;
        }

        if (domains.length > 1000) {
            if (window.Toast) window.Toast.warning(this._t('dnsFilter.toast.maxDomainsImport', 'Maximum 1,000 domains per import - use a named list for more'));
            return;
        }

        this._setSubmitting(form, true);

        const data = {
            domains: domains,
            list_type: document.getElementById('bulk-list-type').value,
            zone_id: document.getElementById('bulk-zone').value || null,
            comment: document.getElementById('bulk-comment').value || null,
        };

        try {
            const response = await this._apiCall(`${this.API_BASE}/domains/bulk`, {
                method: 'POST',
                body: JSON.stringify(data)
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.importDomainsFailed', 'Failed to import domains'));
            }

            const result = await response.json();
            if (window.Toast) {
                window.Toast.success(this._t(
                    'dnsFilter.toast.bulkImported',
                    `Imported ${result.added} domains (${result.errors} errors)`,
                    { added: result.added, errors: result.errors }
                ));
                this._toastRejected(result.rejected);
            }

            this._closeModal(this.elements.bulkModal);
            await this._loadDomains();
            await this._loadListCounts();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error importing domains:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this._setSubmitting(form, false);
        }
    }

    _confirmDeleteDomain(domain) {
        document.getElementById('delete-item-type').value = 'domain';
        document.getElementById('delete-item-id').value = domain.domain_id;
        document.getElementById('delete-message').textContent = this._t('dnsFilter.domains.confirmDelete', `Are you sure you want to delete domain "${domain.domain}"?`, { domain: domain.domain });
        this.deleteCallback = () => this._deleteDomain(domain.domain_id);
        this._openModal(this.elements.deleteModal);
    }

    async _deleteDomain(domainId) {
        try {
            const response = await this._apiCall(`${this.API_BASE}/domains/${domainId}`, {
                method: 'DELETE'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.deleteDomainFailed', 'Failed to delete domain'));
            }

            if (window.Toast) window.Toast.success(this._t('dnsFilter.toast.domainDeleted', 'Domain deleted. DNS filter will update automatically.'));
            await this._loadDomains();
            await this._loadListCounts();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error deleting domain:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    _filterDomains() {
        this._renderDomains();
    }

    async _loadZones() {
        try {
            const response = await this._apiCall('/admin/api/zones');
            if (!response.ok) throw new Error('Failed to load zones');
            const data = await response.json();

            this.zones = Array.isArray(data?.zones) ? data.zones :
                         Array.isArray(data) ? data : [];
            this._populateLookupZones();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading zones:', error);
        }
    }

    async _loadZoneConfigs() {
        const loadingDiv = document.createElement('div');
        loadingDiv.className = 'loading-state';
        const skeletonCard = document.createElement('div');
        skeletonCard.className = 'skeleton skeleton-card';
        loadingDiv.appendChild(skeletonCard);
        this.elements.zonesGrid.replaceChildren(loadingDiv);

        try {
            await Promise.all([this._loadZones(), this._loadSources()]);
            await this._loadSafeSearchSettings();
            await this._loadContentBlocking();

            if (this.zones.length === 0) {
                this.elements.zonesGrid.replaceChildren();
                this.elements.zonesEmpty.classList.remove('hidden');
                return;
            }

            this.elements.zonesEmpty.classList.add('hidden');
            const fragment = document.createDocumentFragment();

            const cards = await Promise.all(
                this.zones.map(zone => this._createZoneConfigCard(zone))
            );
            cards.forEach(card => fragment.appendChild(card));

            this.elements.zonesGrid.replaceChildren(fragment);

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading zone configs:', error);
            if (window.Toast) window.Toast.error(this._t('dnsFilter.toast.loadZonesFailed', 'Failed to load zone configurations'));
        }
    }

    _bindContentBlockingEvents() {
        const btn = document.getElementById('btn-save-content-blocking');
        if (!btn) return;
        const handler = () => this._saveContentBlocking();
        btn.addEventListener('click', handler);
        this._eventListeners.push({ element: btn, event: 'click', handler });
    }

    async _loadContentBlocking() {
        const panel = document.getElementById('content-blocking-panel');
        if (!panel) return;
        try {
            const [settingsRes, catalogRes] = await Promise.all([
                this._apiCall(`${this.API_BASE}/settings`),
                this._apiCall(`${this.API_BASE}/content-blocking/catalog`),
            ]);
            if (!settingsRes.ok || !catalogRes.ok) throw new Error('load failed');
            const cb = (await settingsRes.json()).settings.content_blocking || {};
            const catalog = (await catalogRes.json()).lists || [];
            document.getElementById('cb-default-enabled').checked = !!cb.enabled;
            document.getElementById('cb-default-banners').value = cb.cookie_banners || 'reject';
            document.getElementById('cb-default-3pc').value = cb.third_party_cookies || 'block';
            document.getElementById('cb-default-stealth').value = cb.stealth || 'generic';
            document.getElementById('cb-default-pause').checked = cb.allow_site_pause !== false;
            document.getElementById('cb-default-exempt').value = (cb.exempt_sites || []).join('\n');
            document.getElementById('cb-default-3pc-sites').value = (cb.third_party_cookie_sites || []).join('\n');
            const chosen = new Set(cb.lists || []);
            const grid = document.getElementById('cb-default-lists');
            grid.replaceChildren();
            for (const entry of catalog) {
                const label = document.createElement('label');
                label.className = 'checkbox-label';
                const box = document.createElement('input');
                box.type = 'checkbox';
                box.value = entry.id;
                box.checked = chosen.has(entry.id);
                const state = entry.downloaded
                    ? this._t('dnsFilter.contentBlocking.downloaded', 'downloaded')
                    : this._t('dnsFilter.contentBlocking.notYet', 'not downloaded yet');
                label.append(box, document.createTextNode(` ${entry.id} (${state})`));
                label.title = `${entry.license} - ${entry.url}`;
                grid.append(label);
            }
            this._setContentBlockingStatus('');
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading content blocking:', error);
            this._setContentBlockingStatus(this._t('dnsFilter.contentBlocking.loadFailed', 'Could not load the ad and cookie settings'));
        }
    }

    async _saveContentBlocking() {
        const btn = document.getElementById('btn-save-content-blocking');
        const lines = (id) => document.getElementById(id).value.split('\n').map(d => d.trim()).filter(d => d);
        const lists = Array.from(document.querySelectorAll('#cb-default-lists input[type="checkbox"]'))
            .filter(b => b.checked).map(b => b.value);
        const body = {
            content_blocking: {
                enabled: document.getElementById('cb-default-enabled').checked,
                lists,
                cookie_banners: document.getElementById('cb-default-banners').value,
                third_party_cookies: document.getElementById('cb-default-3pc').value,
                stealth: document.getElementById('cb-default-stealth').value,
                allow_site_pause: document.getElementById('cb-default-pause').checked,
                exempt_sites: lines('cb-default-exempt'),
                third_party_cookie_sites: lines('cb-default-3pc-sites'),
            },
        };
        try {
            if (btn) btn.disabled = true;
            this._setContentBlockingStatus(this._t('dnsFilter.safeSearch.saving', 'Saving...'));
            const response = await this._apiCall(`${this.API_BASE}/settings`, { method: 'PUT', body: JSON.stringify(body) });
            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.saveSettingsFailed', 'Failed to save settings'));
            }
            await this._loadContentBlocking();
            if (window.Toast) window.Toast.success(this._t('dnsFilter.contentBlocking.saved', 'Ad and cookie settings saved; browsers pick them up within a minute'));
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error saving content blocking:', error);
            this._setContentBlockingStatus(error.message);
            if (window.Toast) window.Toast.error(error.message);
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    _setContentBlockingStatus(text) {
        const el = document.getElementById('cb-default-status');
        if (el) el.textContent = text;
    }

    _bindSafeSearchEvents() {
        const btn = this.elements.btnSaveSafeSearch;
        if (btn) {
            const saveHandler = () => this._saveSafeSearchSettings();
            btn.addEventListener('click', saveHandler);
            this._eventListeners.push({ element: btn, event: 'click', handler: saveHandler });
        }

        const routerWide = this.elements.safeSearchRouterWide;
        if (routerWide) {
            const toggleHandler = () => this._applySafeSearchRouterWideState();
            routerWide.addEventListener('change', toggleHandler);
            this._eventListeners.push({ element: routerWide, event: 'change', handler: toggleHandler });
        }
    }

    _applySafeSearchRouterWideState() {
        const on = !!this.elements.safeSearchRouterWide?.checked;
        const scopes = this.elements.safeSearchScopes;
        if (!scopes) return;
        scopes.setAttribute('aria-disabled', on ? 'true' : 'false');
        scopes.querySelectorAll('input, select').forEach(el => { el.disabled = on; });
    }

    async _loadSafeSearchSettings() {
        try {
            const [settingsResponse, devicesResponse, usersResponse, rolesResponse] = await Promise.all([
                this._apiCall(`${this.API_BASE}/settings`),
                this._apiCall('/admin/api/devices?limit=1000'),
                this._apiCall('/admin/api/users'),
                this._apiCall('/admin/api/roles'),
            ]);

            if (!settingsResponse.ok) throw new Error('Failed to load settings');
            const data = await settingsResponse.json();
            const settings = data?.settings || {};

            this.safeSearchZones = Array.isArray(settings.safe_search_zones)
                ? settings.safe_search_zones : [];
            this.safeSearchDeviceUuids = Array.isArray(settings.safe_search_device_uuids)
                ? settings.safe_search_device_uuids : [];
            this.safeSearchUsernames = Array.isArray(settings.safe_search_usernames)
                ? settings.safe_search_usernames : [];
            this.safeSearchRoles = Array.isArray(settings.safe_search_roles)
                ? settings.safe_search_roles : [];

            if (this.elements.safeSearchYoutubeMode) {
                this.elements.safeSearchYoutubeMode.value =
                    settings.safe_search_youtube_strict ? 'strict' : 'moderate';
            }
            if (this.elements.safeSearchRouterWide) {
                this.elements.safeSearchRouterWide.checked =
                    !!settings.safe_search_router_wide;
            }

            this._renderSafeSearchZones();
            await this._renderSafeSearchDevices(devicesResponse);
            await this._renderSafeSearchUsers(usersResponse);
            await this._renderSafeSearchRoles(rolesResponse);
            this._applySafeSearchRouterWideState();
            this._setSafeSearchStatus('');
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading SafeSearch settings:', error);
            this._setSafeSearchStatus(
                this._t('dnsFilter.safeSearch.loadFailed', 'Could not load SafeSearch settings')
            );
        }
    }

    _renderSafeSearchZones() {
        const container = this.elements.safeSearchZonesList;
        if (!container) return;

        if (this.zones.length === 0) {
            const empty = document.createElement('span');
            empty.className = 'text-muted';
            empty.textContent = this._t('dnsFilter.safeSearch.noZones', 'No zones available');
            container.replaceChildren(empty);
            return;
        }

        const fragment = document.createDocumentFragment();
        this.zones.forEach(zone => {
            const label = document.createElement('label');
            label.className = 'checkbox-label';

            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.value = zone.zone_id;
            checkbox.checked = (this.safeSearchZones || []).includes(zone.zone_id);
            label.appendChild(checkbox);
            label.appendChild(document.createTextNode(zone.zone_name || zone.zone_id));

            fragment.appendChild(label);
        });
        container.replaceChildren(fragment);
    }

    _fillSafeSearchSelect(select, rows, selected) {
        if (!select) return;
        const chosen = new Set(selected || []);
        const fragment = document.createDocumentFragment();
        if (rows.length === 0) {
            const empty = document.createElement('option');
            empty.value = '';
            empty.disabled = true;
            empty.textContent = this._t('configOptions.none', 'No options available');
            fragment.appendChild(empty);
        }
        rows.forEach(({ value, text }) => {
            const option = document.createElement('option');
            option.value = value;
            option.textContent = text;
            option.selected = chosen.has(value);
            fragment.appendChild(option);
        });
        select.replaceChildren(fragment);
    }

    async _renderSafeSearchDevices(response) {
        let devices = [];
        try {
            if (response?.ok) {
                const data = await response.json();
                devices = Array.isArray(data?.devices) ? data.devices : [];
            }
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Could not read devices for SafeSearch');
        }

        const rows = [];
        devices.forEach(d => {
            const key = this._deviceFilterKey(d);
            if (!key) return;
            rows.push({
                value: key,
                text: window.GadnetDeviceLabel
                    ? window.GadnetDeviceLabel.label(d)
                    : (d.name || d.hostname || key),
            });
        });
        this._fillSafeSearchSelect(
            this.elements.safeSearchDevices, rows, this.safeSearchDeviceUuids
        );
    }

    async _renderSafeSearchUsers(response) {
        let users = [];
        try {
            if (response?.ok) {
                const data = await response.json();
                users = Array.isArray(data?.users) ? data.users : [];
            }
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Could not read users for SafeSearch');
        }

        const rows = users
            .filter(u => u.username)
            .map(u => ({ value: u.username, text: u.display_name || u.username }));
        this._fillSafeSearchSelect(
            this.elements.safeSearchUsers, rows, this.safeSearchUsernames
        );
    }

    async _renderSafeSearchRoles(response) {
        let roles = [];
        try {
            if (response?.ok) {
                const data = await response.json();
                roles = Array.isArray(data?.roles) ? data.roles : [];
            }
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Could not read roles for SafeSearch');
        }

        const rows = roles
            .filter(r => r.slug)
            .map(r => ({ value: r.slug, text: r.name || r.slug }));
        this._fillSafeSearchSelect(
            this.elements.safeSearchRoles, rows, this.safeSearchRoles
        );
    }

    _setSafeSearchStatus(text) {
        if (this.elements.safeSearchStatus) {
            this.elements.safeSearchStatus.textContent = text || '';
        }
    }

    _collectSafeSearchTargets(values, rendered, stored) {
        const onScreen = new Set(rendered);
        const orphaned = (stored || []).filter(id => !onScreen.has(id));
        return values.concat(orphaned);
    }

    async _saveSafeSearchSettings() {
        const btn = this.elements.btnSaveSafeSearch;

        const zoneBoxes = Array.from(
            this.elements.safeSearchZonesList?.querySelectorAll('input[type="checkbox"]') || []
        );
        const zones = this._collectSafeSearchTargets(
            zoneBoxes.filter(cb => cb.checked).map(cb => cb.value),
            zoneBoxes.map(cb => cb.value),
            this.safeSearchZones
        );

        const deviceOptions = Array.from(this.elements.safeSearchDevices?.options || []);
        const devices = this._collectSafeSearchTargets(
            deviceOptions.filter(o => o.selected).map(o => o.value),
            deviceOptions.map(o => o.value),
            this.safeSearchDeviceUuids
        );

        const userOptions = Array.from(this.elements.safeSearchUsers?.options || []);
        const users = this._collectSafeSearchTargets(
            userOptions.filter(o => o.selected).map(o => o.value),
            userOptions.map(o => o.value),
            this.safeSearchUsernames
        );

        const roleOptions = Array.from(this.elements.safeSearchRoles?.options || []);
        const roles = this._collectSafeSearchTargets(
            roleOptions.filter(o => o.selected).map(o => o.value),
            roleOptions.map(o => o.value),
            this.safeSearchRoles
        );

        const strict = this.elements.safeSearchYoutubeMode?.value === 'strict';
        const routerWide = !!this.elements.safeSearchRouterWide?.checked;

        try {
            if (btn) btn.disabled = true;
            this._setSafeSearchStatus(this._t('dnsFilter.safeSearch.saving', 'Saving...'));

            const response = await this._apiCall(`${this.API_BASE}/settings`, {
                method: 'PUT',
                body: JSON.stringify({
                    safe_search_zones: zones,
                    safe_search_device_uuids: devices,
                    safe_search_usernames: users,
                    safe_search_roles: roles,
                    safe_search_router_wide: routerWide,
                    safe_search_youtube_strict: strict,
                }),
            });
            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.saveSettingsFailed', 'Failed to save settings'));
            }

            this._setSafeSearchStatus(this._t('dnsFilter.safeSearch.applying', 'Applying to resolver...'));
            const applyResponse = await this._apiCall(`${this.API_BASE}/apply-all`, {
                method: 'POST',
                timeout: DNS_FILTER_APPLY_TIMEOUT_MS,
            });
            if (!applyResponse.ok) {
                const error = await applyResponse.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.applyConfigFailed', 'Failed to apply configuration'));
            }

            await this._loadSafeSearchSettings();
            if (window.Toast) {
                window.Toast.success(
                    this._t('dnsFilter.safeSearch.saved', 'SafeSearch settings applied')
                );
            }
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error saving SafeSearch settings:', error);
            this._setSafeSearchStatus('');
            this._toastApplyError(error);
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async _createZoneConfigCard(zone) {
        const card = document.createElement('div');
        card.className = 'zone-config-card card-glass';
        card.dataset.zoneId = zone.zone_id;

        const header = document.createElement('div');
        header.className = 'zone-config-header';

        const title = document.createElement('h4');
        title.textContent = zone.zone_name || zone.zone_id;
        header.appendChild(title);

        const typeBadge = document.createElement('span');
        typeBadge.className = `badge badge-${zone.zone_type}`;
        typeBadge.textContent = zone.zone_type;
        header.appendChild(typeBadge);

        card.appendChild(header);

        let config = { enabled_sources: [], enabled: true };
        try {
            const response = await this._apiCall(`${this.API_BASE}/zones/${zone.zone_id}`);
            if (response.ok) {
                const data = await response.json();
                config = data.config || config;
            }
        } catch (error) {
            GadnetLogger.warn(`[DNSFilter] Could not load config for zone ${zone.zone_id}`);
        }

        const sourcesSection = document.createElement('div');
        sourcesSection.className = 'zone-sources-section';

        const sourcesLabel = document.createElement('label');
        sourcesLabel.textContent = this._t('dnsFilter.zones.enabledSources', 'Enabled Sources:');
        sourcesSection.appendChild(sourcesLabel);

        const checkboxGrid = document.createElement('div');
        checkboxGrid.className = 'source-checkbox-grid';

        if (this.sources.length === 0) {
            const emptyMsg = document.createElement('span');
            emptyMsg.className = 'text-muted';
            emptyMsg.textContent = this._t('dnsFilter.sources.noneAvailable', 'No sources available');
            checkboxGrid.appendChild(emptyMsg);
        } else {
            this.sources.forEach(source => {
                const label = document.createElement('label');
                label.className = 'checkbox-label';

                const checkbox = document.createElement('input');
                checkbox.type = 'checkbox';
                checkbox.value = source.source_id;
                checkbox.checked = (config.enabled_sources || []).includes(source.source_id);
                checkbox.dataset.zoneId = zone.zone_id;
                label.appendChild(checkbox);

                const text = document.createTextNode(source.name);
                label.appendChild(text);

                checkboxGrid.appendChild(label);
            });
        }

        sourcesSection.appendChild(checkboxGrid);
        card.appendChild(sourcesSection);

        const actions = document.createElement('div');
        actions.className = 'zone-config-actions';

        const applyBtn = document.createElement('button');
        applyBtn.type = 'button';
        applyBtn.className = 'btn btn-primary btn-sm';
        applyBtn.textContent = this._t('common.apply', 'Apply');
        applyBtn.addEventListener('click', () => this._applyZoneConfig(zone.zone_id));
        actions.appendChild(applyBtn);

        card.appendChild(actions);

        return card;
    }

    async _applyZoneConfig(zoneId) {
        const card = document.querySelector(`.zone-config-card[data-zone-id="${CSS.escape(zoneId)}"]`);
        if (!card) return;

        const applyBtn = card.querySelector('.btn-primary');

        const enabledSources = [];
        card.querySelectorAll('input[type="checkbox"]:checked').forEach(cb => {
            enabledSources.push(cb.value);
        });

        try {
            if (applyBtn) { applyBtn.disabled = true; applyBtn.textContent = this._t('dns.protocol.applying', 'Applying...'); }

            const updateResponse = await this._apiCall(`${this.API_BASE}/zones/${zoneId}`, {
                method: 'PUT',
                body: JSON.stringify({ enabled_sources: enabledSources })
            });

            if (!updateResponse.ok) {
                const error = await updateResponse.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.updateZoneConfigFailed', 'Failed to update zone config'));
            }

            const applyResponse = await this._apiCall(`${this.API_BASE}/zones/${zoneId}/apply`, {
                method: 'POST',
                timeout: DNS_FILTER_APPLY_TIMEOUT_MS,
            });

            if (!applyResponse.ok) {
                const error = await applyResponse.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.applyZoneConfigFailed', 'Failed to apply zone config'));
            }

            if (window.Toast) window.Toast.success(this._t(
                'dnsFilter.toast.zoneApplied',
                `Configuration applied for zone "${zoneId}"`,
                { zoneId }
            ));
            this._invalidateSourcesCache();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error applying zone config:', error);
            this._toastApplyError(error);
        } finally {
            if (applyBtn) { applyBtn.disabled = false; applyBtn.textContent = this._t('common.apply', 'Apply'); }
        }
    }

    async _applyAllZones() {
        const btn = document.getElementById('btn-apply-all');
        if (!btn || btn.disabled) return;
        const btnText = btn.querySelector('.btn-text');
        const btnSpinner = btn.querySelector('.btn-spinner');
        const label = btnText.textContent;
        const confirmed = await DOMBuilder.confirm(
            label,
            btn.dataset.confirmBody,
            {
                confirmText: label,
                cancelText: this._t('dnsFilter.confirm.cancel', 'Cancel'),
                type: 'warning',
            }
        );
        if (!confirmed) return;

        try {
            btn.disabled = true;
            btnText.textContent = this._t('dns.protocol.applying', 'Applying...');
            btnSpinner.classList.remove('hidden');

            const response = await this._apiCall(`${this.API_BASE}/apply-all`, {
                method: 'POST',
                timeout: DNS_FILTER_APPLY_TIMEOUT_MS,
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.applyAllFailed', 'Failed to apply configurations'));
            }

            if (window.Toast) window.Toast.success(this._t('dnsFilter.toast.allZonesApplied', 'Configuration applied to all zones'));
            this._invalidateSourcesCache();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error applying all configs:', error);
            this._toastApplyError(error);
        } finally {
            btn.disabled = false;
            btnText.textContent = label;
            btnSpinner.classList.add('hidden');
        }
    }

    _toastApplyError(error) {
        if (!window.Toast) return;
        const message = window.extractError(error).message;
        if (message === 'Request timeout') {
            this._invalidateSourcesCache();
            window.Toast.warning(this._t(
                'dnsFilter.toast.applyStillRunning',
                'The router is still applying the change. Refresh the page in a minute to see the result.'
            ));
            return;
        }
        window.Toast.error(message);
    }

    async _loadOverrides() {
        this._showTableLoading(this.elements.overridesTbody, 7);

        try {
            const [devicesResponse, overridesResponse] = await Promise.all([
                this._apiCall('/admin/api/devices?limit=1000'),
                this._apiCall(`${this.API_BASE}/devices/overrides`),
            ]);

            if (!devicesResponse.ok) throw new Error('Failed to load devices');

            const devicesData = await devicesResponse.json();
            const devices = devicesData.devices || [];
            this.overrideDevices = devices;

            if (devices.length === 0) {
                this._clearTable(this.elements.overridesTbody);
                this.elements.overridesEmpty.classList.remove('hidden');
                return;
            }

            const deviceNames = {};
            devices.forEach(d => {
                const key = this._deviceFilterKey(d);
                if (key) {
                    deviceNames[key] = window.GadnetDeviceLabel
                        ? window.GadnetDeviceLabel.label(d)
                        : (d.name || d.hostname || key);
                }
            });

            this.overrides = [];
            if (overridesResponse.ok) {
                const overridesData = await overridesResponse.json();
                (overridesData.overrides || []).forEach(override => {
                    const uuid = override.device_uuid;
                    this.overrides.push({
                        ...override,
                        device_name: deviceNames[uuid] || uuid || '',
                    });
                });
            }

            this._renderOverrides();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading overrides:', error);
            this._clearTable(this.elements.overridesTbody);
            this.elements.overridesEmpty.classList.remove('hidden');
        }
    }

    _renderOverrides() {
        const searchTerm = document.getElementById('device-search')?.value.toLowerCase() || '';
        const filtered = this.overrides.filter(o =>
            o.device_name.toLowerCase().includes(searchTerm) ||
            o.device_uuid.toLowerCase().includes(searchTerm)
        );

        if (filtered.length === 0) {
            this._clearTable(this.elements.overridesTbody);
            this.elements.overridesEmpty.classList.remove('hidden');
            return;
        }

        this.elements.overridesEmpty.classList.add('hidden');
        const fragment = document.createDocumentFragment();

        filtered.forEach(override => {
            const row = this._createOverrideRow(override);
            fragment.appendChild(row);
        });

        this.elements.overridesTbody.replaceChildren(fragment);
    }

    _createOverrideRow(override) {
        const row = document.createElement('tr');

        const deviceCell = document.createElement('td');
        deviceCell.textContent = override.device_name;
        row.appendChild(deviceCell);

        const certCell = document.createElement('td');
        certCell.textContent = override.certificate_id ? this._t('common.yes', 'Yes') : '-';
        row.appendChild(certCell);

        const customCell = document.createElement('td');
        customCell.textContent = (override.custom_sources || []).length;
        row.appendChild(customCell);

        const blockedCell = document.createElement('td');
        blockedCell.textContent = (override.blocked_sources || []).length;
        row.appendChild(blockedCell);

        const whiteCell = document.createElement('td');
        whiteCell.textContent = (override.custom_whitelist || []).length;
        row.appendChild(whiteCell);

        const blackCell = document.createElement('td');
        blackCell.textContent = (override.custom_blacklist || []).length;
        row.appendChild(blackCell);

        const actionsCell = document.createElement('td');
        actionsCell.className = 'actions-cell';

        const blockNowBtn = document.createElement('button');
        blockNowBtn.className = 'btn btn-sm btn-warning';
        blockNowBtn.title = this._t('dnsFilter.button.blockNowTitle', 'Block a domain for this device');
        blockNowBtn.textContent = this._t('dnsFilter.button.blockNow', 'Block Now');
        blockNowBtn.addEventListener('click', () => this._promptBlockDomain(override));
        actionsCell.appendChild(blockNowBtn);

        const editBtn = document.createElement('button');
        editBtn.className = 'btn btn-sm btn-secondary';
        editBtn.title = this._t('dnsFilter.overrides.edit', 'Edit override');
        editBtn.textContent = this._t('common.edit', 'Edit');
        editBtn.addEventListener('click', () => this._editOverride(override));
        actionsCell.appendChild(editBtn);

        const deleteBtn = document.createElement('button');
        deleteBtn.className = 'btn btn-sm btn-danger';
        deleteBtn.title = this._t('dnsFilter.overrides.delete', 'Delete override');
        deleteBtn.textContent = this._t('common.delete', 'Delete');
        deleteBtn.addEventListener('click', () => this._confirmDeleteOverride(override));
        actionsCell.appendChild(deleteBtn);

        row.appendChild(actionsCell);
        return row;
    }

    async _promptBlockDomain(override) {
        const deviceLabel = override?.device_name || override?.device_uuid?.slice(0, 16) || '';
        const domain = await DOMBuilder.prompt(
            this._t('dnsFilter.modal.blockNow.title', 'Block domain for device'),
            this._t(
                'dnsFilter.modal.blockNow.label',
                'Domain to block on {device}',
                { device: deviceLabel }
            ),
            {
                type: 'text',
                placeholder: this._t('dnsFilter.modal.blockNow.placeholder', 'example.com'),
                confirmText: this._t('dnsFilter.modal.blockNow.confirm', 'Block Now'),
                cancelText: this._t('dnsFilter.confirm.cancel', 'Cancel'),
            }
        );
        if (!domain) return;

        const trimmed = String(domain).trim();
        if (!trimmed || trimmed.length > 253) {
            window.Toast.error(this._t(
                'dnsFilter.toast.blockNowInvalid',
                'Invalid domain (must be 2-253 characters)'
            ));
            return;
        }

        try {
            const response = await this._apiCall(
                `${this.API_BASE}/devices/${encodeURIComponent(override.device_uuid)}/blacklist`,
                {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ domain: trimmed }),
                }
            );

            if (!response.ok) {
                const error = await response.json();
                window.Toast.error(this._t(
                    'dnsFilter.toast.blockNowFailed',
                    'Failed to block domain: {error}',
                    { error: error?.detail || error?.message || 'Unknown error' }
                ));
                return;
            }

            const data = await response.json();
            if (data?.already_blocked) {
                window.Toast.info(this._t(
                    'dnsFilter.toast.blockNowAlready',
                    'Domain {domain} was already blocked for this device',
                    { domain: trimmed }
                ));
            } else {
                window.Toast.success(this._t(
                    'dnsFilter.toast.blockNowSuccess',
                    'Domain {domain} blocked for device',
                    { domain: trimmed }
                ));
            }
            await this._loadOverrides();
        } catch (e) {
            GadnetLogger.error('[DNSFilter] Block Now failed:', e);
            window.Toast.error(this._t(
                'dnsFilter.toast.blockNowFailed',
                'Failed to block domain: {error}',
                { error: e?.message || 'Unknown error' }
            ));
        }
    }

    _editOverride(override) {
        this.elements.overrideForm.reset();
        document.getElementById('override-device-uuid').value = override.device_uuid;
        this._setOverridePickerVisible(false);
        document.getElementById('override-modal-title').textContent = this._t('dnsFilter.overrides.modalTitle', `Override: ${override.device_name}`, { device: override.device_name });

        this._populateSourceCheckboxes('override-custom-sources');
        this._populateSourceCheckboxes('override-blocked-sources');

        (override.custom_sources || []).forEach(sourceId => {
            const cb = document.querySelector(`#override-custom-sources input[value="${CSS.escape(sourceId)}"]`);
            if (cb) cb.checked = true;
        });
        (override.blocked_sources || []).forEach(sourceId => {
            const cb = document.querySelector(`#override-blocked-sources input[value="${CSS.escape(sourceId)}"]`);
            if (cb) cb.checked = true;
        });

        document.getElementById('override-whitelist').value = (override.custom_whitelist || []).join('\n');
        document.getElementById('override-blacklist').value = (override.custom_blacklist || []).join('\n');

        this._openModal(this.elements.overrideModal);
    }

    _confirmDeleteOverride(override) {
        document.getElementById('delete-message').textContent =
            this._t('dnsFilter.overrides.confirmDelete', `Are you sure you want to remove the DNS override for "${override.device_name}"?`, { device: override.device_name });
        this.deleteCallback = async () => {
            try {
                const response = await this._apiCall(`${this.API_BASE}/devices/${encodeURIComponent(override.device_uuid)}`, {
                    method: 'DELETE'
                });
                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.deleteOverrideFailed', 'Failed to delete override'));
                }
                if (window.Toast) window.Toast.success(this._t('dnsFilter.toast.overrideRemoved', 'Override removed'));
                await this._loadOverrides();
            } catch (error) {
                GadnetLogger.error('[DNSFilter] Error deleting override:', error);
                if (window.Toast) window.Toast.error(window.extractError(error).message);
            }
        };
        this._openModal(this.elements.deleteModal);
    }

    _openOverrideModal() {
        this.elements.overrideForm.reset();
        document.getElementById('override-device-uuid').value = '';
        document.getElementById('override-modal-title').textContent =
            this._t('dnsFilter.overrides.addTitle', 'Device Override');
        this._setOverridePickerVisible(true);
        this._renderOverrideDevicePicker();
        this._populateSourceCheckboxes('override-custom-sources');
        this._populateSourceCheckboxes('override-blocked-sources');
        this._openModal(this.elements.overrideModal);
    }

    _deviceFilterKey(device) {
        if (window.GadnetDeviceLabel?.filterKey) return window.GadnetDeviceLabel.filterKey(device);
        if (!device) return '';
        if (device.device_uuid) return String(device.device_uuid).toLowerCase();
        return String(device.mac_address || '').toLowerCase().replace(/-/g, ':');
    }

    _setOverridePickerVisible(visible) {
        const group = document.getElementById('override-device-picker')?.closest('.form-group');
        if (group) group.hidden = !visible;
    }

    _renderOverrideDevicePicker() {
        const list = document.getElementById('override-device-list');
        const search = document.getElementById('override-device-search');
        if (!list) return;
        if (search && !search.dataset.bound) {
            search.dataset.bound = '1';
            search.addEventListener('input', () => this._renderOverrideDevicePicker());
        }
        const term = (search?.value || '').trim().toLowerCase();
        const selected = document.getElementById('override-device-uuid').value;
        const taken = new Set((this.overrides || []).map(o => o.device_uuid));
        const label = d => (window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.label(d)
            : (d.name || d.hostname || this._deviceFilterKey(d)));

        const rows = (this.overrideDevices || [])
            .map(d => ({ device: d, key: this._deviceFilterKey(d) }))
            .filter(r => r.key && !taken.has(r.key))
            .filter(r => !term
                || label(r.device).toLowerCase().includes(term)
                || String(r.device.mac_address || '').toLowerCase().includes(term)
                || String(r.device.ip_address || '').includes(term));

        list.replaceChildren();
        list.setAttribute('role', 'listbox');
        list.setAttribute('aria-label', this._t('dnsFilter.overrides.pickDevice', 'Devices'));
        if (!rows.length) {
            const empty = document.createElement('div');
            empty.className = 'device-picker-empty';
            empty.textContent = this._t('dnsFilter.overrides.noDevices', 'No matching devices');
            list.appendChild(empty);
            return;
        }
        rows.forEach(({ device, key }) => {
            const item = document.createElement('button');
            item.type = 'button';
            item.className = 'device-picker-item' + (key === selected ? ' selected' : '');
            item.setAttribute('role', 'option');
            item.setAttribute('aria-selected', key === selected ? 'true' : 'false');
            const main = document.createElement('span');
            main.className = 'device-picker-name';
            main.textContent = label(device);
            const details = document.createElement('span');
            details.className = 'device-picker-mac';
            details.textContent = [device.mac_address, device.ip_address].filter(Boolean).join(' - ');
            item.append(main, details);
            item.addEventListener('click', () => {
                document.getElementById('override-device-uuid').value = key;
                this._renderOverrideDevicePicker();
            });
            list.appendChild(item);
        });
    }

    async _handleOverrideSubmit(e) {
        e.preventDefault();

        const form = e.target;
        const deviceUuid = document.getElementById('override-device-uuid').value;
        if (!deviceUuid) {
            if (window.Toast) window.Toast.warning(this._t('dnsFilter.toast.selectDevice', 'Please select a device'));
            return;
        }

        this._setSubmitting(form, true);

        const customSources = [];
        document.querySelectorAll('#override-custom-sources input:checked').forEach(cb => {
            customSources.push(cb.value);
        });

        const blockedSources = [];
        document.querySelectorAll('#override-blocked-sources input:checked').forEach(cb => {
            blockedSources.push(cb.value);
        });

        const whitelist = document.getElementById('override-whitelist').value
            .split('\n').map(d => d.trim()).filter(d => d);
        const blacklist = document.getElementById('override-blacklist').value
            .split('\n').map(d => d.trim()).filter(d => d);

        const data = {
            custom_sources: customSources,
            blocked_sources: blockedSources,
            custom_whitelist: whitelist,
            custom_blacklist: blacklist,
        };

        try {
            const response = await this._apiCall(`${this.API_BASE}/devices/${encodeURIComponent(deviceUuid)}`, {
                method: 'PUT',
                body: JSON.stringify(data)
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this._t('dnsFilter.toast.saveOverrideFailed', 'Failed to save override'));
            }

            if (window.Toast) window.Toast.success(this._t('dnsFilter.toast.deviceOverrideSaved', 'Device override saved'));
            this._closeModal(this.elements.overrideModal);
            await this._loadOverrides();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error saving override:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this._setSubmitting(form, false);
        }
    }

    _filterOverrides() {
        this._renderOverrides();
    }

    _switchSubTab(subtabName) {
        if (this.activeSubTab === subtabName) return;

        document.querySelectorAll('#dns-custom-sub-nav > .sub-tab-btn').forEach(btn => {
            const isActive = btn.dataset.subtab === subtabName;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-selected', isActive);
            btn.tabIndex = isActive ? 0 : -1;
        });

        document.querySelectorAll('#tab-custom .sub-tab-content').forEach(content => {
            const isActive = content.dataset.subtab === subtabName;
            content.classList.toggle('active', isActive);
            content.hidden = !isActive;
        });

        this.activeSubTab = subtabName;

        if (subtabName === 'domains') {
            this._loadZones();
            if (!this._tabLoaded.domains) {
                this._tabLoaded.domains = true;
                this._loadDomains();
            }
        } else if (subtabName === 'named-lists') {
            this._invokeCustom('_loadNamedLists');
        } else if (subtabName === 'assignments') {
            Promise.all([this._loadZones(), this._loadSources()]).then(() => {
                if (this.activeTab === 'custom' && this.activeSubTab === 'assignments') {
                    this._invokeCustom('_loadListAssignments');
                }
            });
        }
    }

    _escapeHtml(text) {
        return HTMLSecurity.escapeHtml(text);
    }

    _setIconImg(element, iconName, altText) {
        const img = document.createElement('img');
        img.src = `/static/images/icons/18/${iconName}.png`;
        img.alt = altText;
        img.className = 'icon-png icon-sm';
        element.appendChild(img);
    }

    _setSubmitting(form, submitting) {
        const submitBtn = form?.querySelector('button[type="submit"], .btn-primary');
        if (submitBtn) {
            if (window.GadnetUI && window.GadnetUI.setBusy) {
                window.GadnetUI.setBusy(submitBtn, submitting, this._t('dnsFilter.safeSearch.saving', 'Saving...'));
            } else {
                submitBtn.disabled = submitting;
                if (submitting) {
                    submitBtn._originalText = submitBtn.textContent;
                    submitBtn.textContent = this._t('dnsFilter.safeSearch.saving', 'Saving...');
                } else if (submitBtn._originalText) {
                    submitBtn.textContent = submitBtn._originalText;
                    delete submitBtn._originalText;
                }
            }
        }
    }

    _confirmDelete() {
        if (this.deleteCallback) {
            this.deleteCallback();
        }
        this._closeModal(this.elements.deleteModal);
        this.deleteCallback = null;
    }

    _populateZoneSelect(selectId) {
        const select = document.getElementById(selectId);
        if (!select) return;

        while (select.options.length > 1) {
            select.remove(1);
        }

        this.zones.forEach(zone => {
            const option = document.createElement('option');
            option.value = zone.zone_id;
            option.textContent = zone.zone_name || zone.zone_id;
            select.appendChild(option);
        });
    }

    _populateSourceCheckboxes(containerId) {
        const container = document.getElementById(containerId);
        if (!container) return;

        container.replaceChildren();

        if (this.sources.length === 0) {
            const msg = document.createElement('span');
            msg.className = 'text-muted';
            msg.textContent = this._t('dnsFilter.sources.noneAvailable', 'No sources available');
            container.appendChild(msg);
            return;
        }

        this.sources.forEach(source => {
            const label = document.createElement('label');
            label.className = 'checkbox-label';

            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.value = source.source_id;
            label.appendChild(checkbox);

            const text = document.createTextNode(source.name);
            label.appendChild(text);

            container.appendChild(label);
        });
    }

    _openModal(modal) {
        if (modal) {
            modal.showModal();
            const firstInput = modal.querySelector('input:not([type="hidden"]):not(:disabled), select:not(:disabled)');
            if (firstInput) {
                setTimeout(() => firstInput.focus(), 100);
            }
        }
    }

    _closeModal(modal) {
        if (modal) {
            modal.close();
        }
    }

    _showTableLoading(tbody, colSpan = 8) {
        if (!tbody) return;
        tbody.replaceChildren();
        const row = document.createElement('tr');
        row.className = 'loading-row';
        const cell = document.createElement('td');
        cell.colSpan = colSpan;
        cell.className = 'text-center';
        const skeleton = document.createElement('div');
        skeleton.className = 'skeleton skeleton-text';
        cell.appendChild(skeleton);
        row.appendChild(cell);
        tbody.appendChild(row);
    }

    _clearTable(tbody) {
        if (tbody) {
            tbody.replaceChildren();
        }
    }

    async _ensureConditionalController() {
        if (this.conditionalController) return this.conditionalController;
        if (!window.GadnetLazy || typeof window.GadnetLazy.loadModule !== 'function') {
            GadnetLogger.error('[DNSFilter] GadnetLazy unavailable; cannot load dns-filter-conditional');
            return null;
        }
        try {
            return await window.GadnetLazy.loadModule('dns-filter-conditional', this);
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to load conditional module:', error);
            if (window.Toast) {
                window.Toast.error(this._t(
                    'dnsFilter.toast.conditionalLoadFailed',
                    'Failed to load conditional blocking module'
                ));
            }
            return null;
        }
    }

    async _invokeConditional(method, ...args) {
        const ctrl = await this._ensureConditionalController();
        if (ctrl && typeof ctrl[method] === 'function') {
            return ctrl[method](...args);
        }
    }

    async _ensureCustomController() {
        if (this.customController) return this.customController;
        if (!window.GadnetLazy || typeof window.GadnetLazy.loadModule !== 'function') {
            GadnetLogger.error('[DNSFilter] GadnetLazy unavailable; cannot load dns-filter-custom');
            return null;
        }
        try {
            return await window.GadnetLazy.loadModule('dns-filter-custom', this);
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to load custom module:', error);
            if (window.Toast) {
                window.Toast.error(this._t(
                    'dnsFilter.toast.customLoadFailed',
                    'Failed to load custom-lists module'
                ));
            }
            return null;
        }
    }

    async _invokeCustom(method, ...args) {
        const ctrl = await this._ensureCustomController();
        if (ctrl && typeof ctrl[method] === 'function') {
            return ctrl[method](...args);
        }
    }

    async _ensureCategoriesController() {
        if (this.categoriesController) return this.categoriesController;
        if (typeof window.DNSFilterCategories !== 'undefined') {
            this.categoriesController = new window.DNSFilterCategories(this);
            return this.categoriesController;
        }
        if (!window.GadnetLazy || typeof window.GadnetLazy.loadModule !== 'function') {
            GadnetLogger.error('[DNSFilter] GadnetLazy unavailable; cannot load dns-filter-categories');
            return null;
        }
        try {
            return await window.GadnetLazy.loadModule('dns-filter-categories', this);
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to load categories module:', error);
            if (window.Toast) {
                window.Toast.error(this._t(
                    'dnsFilter.toast.categoriesLoadFailed',
                    'Failed to load categories module'
                ));
            }
            return null;
        }
    }

    async _invokeCategories(method, ...args) {
        const ctrl = await this._ensureCategoriesController();
        if (ctrl && typeof ctrl[method] === 'function') {
            return ctrl[method](...args);
        }
    }

    async _apiCall(url, options = {}) {
        const signal = options.signal || this._abortController?.signal;

        if (window.MockDataService && window.MockDataService.useMockData) {
            try {
                const method = (options.method || 'GET').toUpperCase();
                if (method === 'GET') {
                    const mockKey = this._getMockKey(url);
                    const data = await window.MockDataService.fetch(mockKey, url);
                    return {
                        ok: true, status: 200,
                        json: async () => data,
                        text: async () => JSON.stringify(data),
                        headers: new Headers({ 'content-type': 'application/json' }),
                    };
                }
                GadnetLogger.info(`[DNSFilter] Mock: ${method} ${url}`);
                return {
                    ok: true, status: 200,
                    json: async () => ({ success: true }),
                    text: async () => '{"success":true}',
                    headers: new Headers({ 'content-type': 'application/json' }),
                };
            } catch (error) {
                return {
                    ok: false, status: 500,
                    json: async () => ({ detail: error.message }),
                    text: async () => JSON.stringify({ detail: error.message }),
                    headers: new Headers({ 'content-type': 'application/json' }),
                };
            }
        }

        const method = (options.method || 'GET').toUpperCase();
        const endpoint = url.replace(/^\/admin\/api/, '');
        const apiOptions = {
            silentError: true,
            signal,
            headers: options.headers,
        };
        if (options.timeout !== undefined) apiOptions.timeout = options.timeout;
        if (options.body !== undefined) {
            try {
                apiOptions.body = typeof options.body === 'string'
                    ? JSON.parse(options.body)
                    : options.body;
            } catch (_parseErr) {
                apiOptions.body = options.body;
            }
        }
        try {
            const data = await window.APIClient.request(method, endpoint, apiOptions);
            return {
                ok: true,
                status: 200,
                json: async () => data,
                text: async () => JSON.stringify(data),
                headers: new Headers({ 'content-type': 'application/json' }),
            };
        } catch (error) {
            if (error.name === 'AbortError') throw error;
            GadnetLogger.error('[DNSFilter] API call failed:', error);
            return {
                ok: false,
                status: typeof error.status === 'number' ? error.status : 500,
                json: async () => (error.body || { detail: error.message || this._t('dnsFilter.error.requestFailed', 'Request failed') }),
                text: async () => JSON.stringify(error.body || { detail: error.message || this._t('dnsFilter.error.requestFailed', 'Request failed') }),
                headers: new Headers({ 'content-type': 'application/json' }),
            };
        }
    }

    _getMockKey(url) {
        if (url.includes('/conditional/rules')) return 'dns-filter-conditional-rules';
        if (url.includes('/conditional/activations')) return 'dns-filter-conditional-activations';
        if (url.includes('/conditional/presets')) return 'dns-filter-conditional-presets';
        if (url.includes('/conditional/log')) return 'dns-filter-conditional-log';
        if (url.includes('/dns/stats')) return 'dns-stats';
        if (url.includes('/statistics')) return 'dns-filter-statistics';
        if (url.includes('/dns-filter/settings')) return 'dns-filter-settings';
        if (url.includes('/dns-filter/sources')) return 'dns-filter-sources';
        if (url.includes('/dns-filter/domains')) return 'dns-filter-domains';
        if (url.includes('/dns-filter/lists')) return 'dns-filter-lists';
        if (url.includes('/dns-filter/list-assignments')) return 'dns-filter-assignments';
        if (url.includes('/dns-filter/categories')) return 'dns-filter-categories';
        if (url.includes('/dns-filter/policies')) return 'dns-filter-policies';
        if (url.includes('/dns-filter/devices')) return 'dns-filter';
        if (url.includes('/devices')) return 'devices';
        if (url.includes('/zones')) return 'zones';
        if (url.includes('/users')) return 'users';
        return url;
    }

    _formatCount(value, digits = 0) {
        const n = Number(value) || 0;
        const opts = { minimumFractionDigits: digits, maximumFractionDigits: digits };
        if (window.GadnetFormat) return window.GadnetFormat.number(n, opts);
        return n.toLocaleString(document.documentElement.lang || undefined, opts);
    }

    _formatWhen(ms, withDate) {
        if (window.GadnetFormat) {
            return withDate
                ? window.GadnetFormat.dateTime(ms)
                : window.GadnetFormat.time(ms, { hour: '2-digit', minute: '2-digit' });
        }
        const lang = document.documentElement.lang || undefined;
        return withDate
            ? new Date(ms).toLocaleString(lang)
            : new Date(ms).toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit' });
    }

    _formatNumber(num) {
        if (num >= 1000000) {
            return (num / 1000000).toFixed(1) + 'M';
        }
        if (num >= 1000) {
            return (num / 1000).toFixed(1) + 'K';
        }
        return num.toString();
    }

    _formatInterval(minutes) {
        if (minutes < 60) return `${minutes}m`;
        if (minutes < 1440) return `${Math.round(minutes / 60)}h`;
        return `${Math.round(minutes / 1440)}d`;
    }

    _formatDate(isoString) {
        try {
            return new Date(isoString).toLocaleDateString();
        } catch {
            return '-';
        }
    }

    _truncateUrl(url, maxLength = 40) {
        if (url.length <= maxLength) return url;
        return url.substring(0, maxLength - 3) + '...';
    }

    destroy() {
        if (this._abortController) {
            this._abortController.abort();
            this._abortController = null;
        }

        if (this._conditionalCountdownInterval) {
            clearInterval(this._conditionalCountdownInterval);
            this._conditionalCountdownInterval = null;
        }

        if (this._queryStatsInterval) {
            clearInterval(this._queryStatsInterval);
            this._queryStatsInterval = null;
        }

        Object.values(this._searchDebounceTimeouts).forEach(t => clearTimeout(t));
        this._searchDebounceTimeouts = {};

        this._eventListeners.forEach(({ element, event, handler }) => {
            element.removeEventListener(event, handler);
        });
        this._eventListeners = [];

        GadnetLogger.log('[DNSFilter] Destroyed and cleaned up');
    }

    _buildSchedulePicker(container, initialSchedule = null) {
        if (!container) return;
        container.replaceChildren();

        const days = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];
        const browserTz = (() => {
            try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'Europe/Warsaw'; }
            catch (_e) { return 'Europe/Warsaw'; }
        })();
        const initial = initialSchedule || {};
        const initialTz = initial.timezone || browserTz;

        const tzGroup = document.createElement('div');
        tzGroup.className = 'form-group';
        const tzLabel = document.createElement('label');
        tzLabel.textContent = (window.t ? window.t('dnsFilter.schedule.timezoneLabel') : null) || 'Timezone';
        const tzInput = document.createElement('input');
        tzInput.type = 'text';
        tzInput.className = 'schedule-timezone';
        tzInput.value = initialTz;
        tzInput.placeholder = 'Europe/Warsaw';
        tzGroup.appendChild(tzLabel);
        tzGroup.appendChild(tzInput);
        container.appendChild(tzGroup);

        const grid = document.createElement('div');
        grid.className = 'schedule-grid';

        days.forEach(day => {
            const row = document.createElement('div');
            row.className = 'schedule-day-row';
            row.dataset.day = day;

            const head = document.createElement('div');
            head.className = 'schedule-day-head';
            head.textContent = (window.t ? window.t(`dnsFilter.schedule.day.${day}`) : null) || day;
            row.appendChild(head);

            const ranges = document.createElement('div');
            ranges.className = 'schedule-day-ranges';
            row.appendChild(ranges);

            const addBtn = document.createElement('button');
            addBtn.type = 'button';
            addBtn.className = 'btn btn-secondary btn-sm';
            addBtn.textContent = (window.t ? window.t('dnsFilter.schedule.addRange') : null) || '+ Add range';
            addBtn.addEventListener('click', () => {
                ranges.appendChild(this._scheduleRangeRow());
            });
            row.appendChild(addBtn);

            const seedRanges = (initial[day] || []);
            if (seedRanges.length === 0) {
            } else {
                seedRanges.forEach(r => {
                    const rr = (typeof r === 'string')
                        ? this._parseLegacyRangeString(r)
                        : { start: r.start, end: r.end };
                    if (rr) ranges.appendChild(this._scheduleRangeRow(rr.start, rr.end));
                });
            }

            grid.appendChild(row);
        });

        container.appendChild(grid);
    }

    _parseLegacyRangeString(s) {
        const m = String(s).match(/^(\d{2}:\d{2})\s*-\s*(\d{2}:\d{2})$/);
        if (!m) return null;
        return { start: m[1], end: m[2] };
    }

    _scheduleRangeRow(start = '09:00', end = '17:00') {
        const row = document.createElement('div');
        row.className = 'schedule-range-row';

        const startInput = document.createElement('input');
        startInput.type = 'time';
        startInput.className = 'schedule-range-start';
        startInput.value = start;

        const sep = document.createElement('span');
        sep.className = 'schedule-range-sep';
        sep.textContent = '–';

        const endInput = document.createElement('input');
        endInput.type = 'time';
        endInput.className = 'schedule-range-end';
        endInput.value = end;

        const removeBtn = document.createElement('button');
        removeBtn.type = 'button';
        removeBtn.className = 'btn btn-secondary btn-sm schedule-range-remove';
        removeBtn.textContent = '×';
        removeBtn.setAttribute('aria-label',
            (window.t ? window.t('dnsFilter.schedule.removeRange') : null) || 'Remove range');
        removeBtn.addEventListener('click', () => row.remove());

        row.appendChild(startInput);
        row.appendChild(sep);
        row.appendChild(endInput);
        row.appendChild(removeBtn);
        return row;
    }

    _readSchedulePicker(container) {
        if (!container) return null;
        const tzInput = container.querySelector('.schedule-timezone');
        const timezone = tzInput?.value?.trim() || 'Europe/Warsaw';

        const result = { timezone };
        let totalRanges = 0;
        container.querySelectorAll('.schedule-day-row').forEach(row => {
            const day = row.dataset.day;
            const ranges = [];
            row.querySelectorAll('.schedule-range-row').forEach(r => {
                const start = r.querySelector('.schedule-range-start')?.value;
                const end = r.querySelector('.schedule-range-end')?.value;
                if (start && end) {
                    ranges.push({ start, end });
                    totalRanges++;
                }
            });
            result[day] = ranges;
        });

        if (totalRanges === 0) return null;
        return result;
    }
}

function _bootstrapDnsFilter() {
    window.dnsFilterManager = new DNSFilterManager();
}
function _teardownDnsFilter() {
    if (window.dnsFilterManager) {
        window.dnsFilterManager.destroy();
        window.dnsFilterManager = null;
    }
}
if (window.registerPageBootstrap) {
    window.registerPageBootstrap('dns-filter', _bootstrapDnsFilter, _teardownDnsFilter);
} else if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', _bootstrapDnsFilter);
} else {
    _bootstrapDnsFilter();
}
