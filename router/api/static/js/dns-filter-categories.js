'use strict';

const DNS_FILTER_CATEGORIES_CACHE_KEY = 'dnsfilter:categories';
const DNS_FILTER_CATEGORIES_CACHE_KEY_RESP = 'dnsfilter:categories:resp';

class DNSFilterCategories {
    constructor(manager) {
        this.manager = manager;
    }

    async _loadCategories(force = false) {
        if (!this.manager._mockOn() && window.InstantCache) {
            window.InstantCache.hydrate(
                DNS_FILTER_CATEGORIES_CACHE_KEY,
                (cached) => this._applyCategories(cached),
            );
        }
        try {
            let data;
            if (this.manager._mockOn()) {
                const response = await this.manager._apiCall(`${this.manager.API_BASE}/categories`);
                if (!response.ok) {
                    this._applyCategories([]);
                    return;
                }
                data = await response.json();
            } else {
                data = await window.APIClient.get('/dns-filter/categories', {
                    silentError: true,
                    signal: this.manager._abortController?.signal,
                    swrKey: DNS_FILTER_CATEGORIES_CACHE_KEY_RESP,
                    swrForce: force,
                });
            }
            this._applyCategories(data.categories || []);
            if (!this.manager._mockOn() && window.InstantCache) {
                window.InstantCache.store(DNS_FILTER_CATEGORIES_CACHE_KEY, this.manager.categories);
            }
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.warn('[DNSFilter] Categories endpoint not available:', error);
            this._applyCategories([]);
        }
    }

    static get DEFAULT_CATEGORY_IDS() {
        return [
            'adult', 'mixed_adult', 'malware', 'phishing', 'ransomware',
            'cryptojacking', 'gambling', 'drugs', 'violence', 'weapons',
            'dating', 'social_networks', 'streaming', 'games', 'shopping',
            'news', 'advertising', 'tracker', 'audio_video', 'forums',
            'webmail', 'chat', 'vpn', 'warez', 'p2p', 'hacking', 'redirect'
        ];
    }

    _formatCategoryName(id) {
        if (!id) return '';
        const names = {
            malware: 'Malware',
            phishing: 'Phishing',
            ransomware: 'Ransomware',
            cryptojacking: 'Cryptojacking',
            adult: 'Adult Content',
            mixed_adult: 'Mixed Adult',
            gambling: 'Gambling',
            drugs: 'Drugs & Substances',
            violence: 'Violence',
            weapons: 'Weapons',
            dating: 'Dating',
            social_networks: 'Social Networks',
            streaming: 'Streaming Media',
            games: 'Gaming',
            shopping: 'Shopping',
            news: 'News & Media',
            advertising: 'Advertising',
            tracker: 'Trackers & Analytics',
            audio_video: 'Audio / Video',
            forums: 'Forums & Communities',
            webmail: 'Webmail',
            chat: 'Chat & Messaging',
            vpn: 'VPN & Anonymizers',
            warez: 'Warez & Piracy',
            p2p: 'P2P / Torrents',
            hacking: 'Hacking & Exploits',
            redirect: 'Redirects & Shorteners',
        };
        if (names[id]) return names[id];
        return String(id).replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
    }

    _getCategoryDescription(id, count) {
        const descriptions = {
            malware: 'Malicious domains hosting trojans, viruses, and malware distribution sites',
            phishing: 'Fraudulent websites attempting to steal credentials and financial data',
            ransomware: 'Domains linked to ransomware delivery and command-and-control servers',
            cryptojacking: 'Websites running unauthorized in-browser cryptocurrency miners',
            adult: 'Pornography, sexually explicit media, and adult entertainment websites',
            mixed_adult: 'Provocative, mature, or mixed-audience content not strictly hardcore porn',
            gambling: 'Online casinos, sports betting, lotteries, and unregulated gambling portals',
            drugs: 'Websites promoting, selling, or discussing illicit drugs and narcotics',
            violence: 'Graphic violence, gore, hate groups, and extremist material',
            weapons: 'Firearms, ammunition, explosives, and illegal weapon trading',
            dating: 'Online dating sites, dating apps, and matchmaking platforms',
            social_networks: 'Social media platforms, microblogging, and photo/video sharing services',
            streaming: 'Video streaming services, internet TV, and commercial video platforms',
            games: 'Online games, gaming stores, multiplayer platforms, and game servers',
            shopping: 'E-commerce stores, marketplaces, auction portals, and classifieds',
            news: 'News agencies, newspapers, editorial journals, and current events',
            advertising: 'Ad distribution servers, advertising banners, and promotional trackers',
            tracker: 'Telemetry, behavioral analytics, fingerprinting, and user tracking scripts',
            audio_video: 'Music streaming, podcasts, radio stations, and user audio clips',
            forums: 'Public forums and discussion boards',
            webmail: 'Web-based email providers and mail client interfaces',
            chat: 'Chat and instant messaging',
            vpn: 'VPNs, proxies, anonymizers',
            warez: 'Pirated software, illegal downloads',
            p2p: 'Peer-to-peer file sharing and torrents',
            hacking: 'Exploits, vulnerabilities, attack tools',
            redirect: 'Dynamic redirectors and URL shorteners',
        };
        const countText = (count !== undefined && count !== null) ? ` (${Number(count).toLocaleString()} domains)` : '';
        const base = descriptions[id] || `${this._formatCategoryName(id)} domains`;
        return `${base}${countText}`;
    }

    _applyCategories(categories) {
        this.manager.categories = (categories || []).map(cat => {
            const id = cat.id || (typeof cat.category === 'string' ? cat.category : (cat.category && cat.category.value)) || cat.name || '';
            const name = cat.name || this._formatCategoryName(id);
            const description = cat.description || this._getCategoryDescription(id, cat.domain_count);
            return {
                ...cat,
                id,
                category: id,
                name,
                description,
            };
        });
        this._renderCategories();
    }

    _renderCategories() {
        const grid = this.manager.elements.categoriesGrid;
        grid.replaceChildren();

        const fragment = document.createDocumentFragment();
        let missingDomains = false;

        this.manager.categories.forEach(cat => {
            const catId = cat.id || cat.category || cat.name;
            const catName = cat.name || this._formatCategoryName(catId);
            const catDesc = cat.description || this._getCategoryDescription(catId, cat.domain_count);

            const card = document.createElement('div');
            card.className = 'category-card';

            const name = document.createElement('strong');
            name.textContent = catName;
            card.appendChild(name);

            const desc = document.createElement('small');
            desc.textContent = catDesc;
            card.appendChild(desc);

            if (cat.domain_count === 0) {
                missingDomains = true;
                const status = document.createElement('span');
                status.className = 'category-source-status';
                if (cat.source_count === 0) {
                    status.textContent = this.manager._t('dnsFilter.categories.noSource', 'No list installed');
                } else if (cat.enabled_sources === 0) {
                    status.textContent = this.manager._t('dnsFilter.categories.disabledSources', 'All lists disabled');
                } else {
                    status.textContent = this.manager._t('dnsFilter.categories.noDownloadedDomains', 'No domains downloaded');
                }
                card.appendChild(status);
            }
            fragment.appendChild(card);
        });

        grid.appendChild(fragment);
        const notice = document.getElementById('category-source-notice');
        if (notice) {
            document.getElementById('category-source-notice-text').textContent = this.manager._t(
                'dnsFilter.categories.sourceNotice',
                'Categories without downloaded domains cannot block sites. Install a preset with lists from the catalogue.'
            );
            notice.hidden = !missingDomains;
        }
    }

    async _loadPolicies() {
        this.manager._refreshUserPolicyPreview();
        this.manager._showTableLoading(this.manager.elements.policiesTbody, 4);

        try {
            const [policiesRes, assignmentsRes] = await Promise.all([
                this.manager._apiCall(`${this.manager.API_BASE}/policies`),
                this.manager._apiCall(`${this.manager.API_BASE}/policy-assignments`)
            ]);

            if (!policiesRes.ok) {
                this.manager._clearTable(this.manager.elements.policiesTbody);
                this.manager.elements.policiesEmpty.classList.remove('hidden');
                return;
            }
            const data = await policiesRes.json();
            this.manager.policies = data.policies || [];

            if (assignmentsRes && assignmentsRes.ok) {
                const assignData = await assignmentsRes.json();
                this.manager.policyAssignments = assignData.assignments || [];
            } else {
                this.manager.policyAssignments = [];
            }

            this._renderPolicies();

        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Policies endpoint not available:', error);
            this.manager._clearTable(this.manager.elements.policiesTbody);
            this.manager.elements.policiesEmpty.classList.remove('hidden');
        }
    }

    _renderPolicies() {
        if (this.manager.policies.length === 0) {
            this.manager._clearTable(this.manager.elements.policiesTbody);
            this.manager.elements.policiesEmpty.classList.remove('hidden');
            return;
        }

        this.manager.elements.policiesEmpty.classList.add('hidden');
        const fragment = document.createDocumentFragment();

        this.manager.policies.forEach(policy => {
            const row = this._createPolicyRow(policy);
            fragment.appendChild(row);
        });

        this.manager.elements.policiesTbody.replaceChildren(fragment);
    }

    _createPolicyRow(policy) {
        const row = document.createElement('tr');
        row.dataset.policyId = policy.policy_id;
        row.setAttribute('role', 'row');
        const labels = this.manager.elements.policiesTbody.dataset;

        const nameCell = document.createElement('th');
        nameCell.scope = 'row';
        nameCell.setAttribute('role', 'rowheader');
        nameCell.className = 'policy-row-name';
        const name = document.createElement('span');
        name.textContent = policy.name;
        nameCell.appendChild(name);
        if (policy.description) {
            const description = document.createElement('p');
            description.className = 'policy-row-description';
            description.textContent = policy.description;
            nameCell.appendChild(description);
        }

        const rulesCell = document.createElement('td');
        rulesCell.setAttribute('role', 'cell');
        rulesCell.dataset.label = labels.labelRules;
        const assignCell = document.createElement('td');
        assignCell.setAttribute('role', 'cell');
        assignCell.dataset.label = labels.labelAssignments;
        const actionsCell = document.createElement('td');
        actionsCell.setAttribute('role', 'cell');
        actionsCell.className = 'policy-actions-cell';
        const actions = document.createElement('div');
        actions.className = 'policy-row-actions';
        actionsCell.appendChild(actions);
        row.append(nameCell, rulesCell, assignCell, actionsCell);

        const rules = policy.category_rules || [];
        const blockedCount = rules.filter(r => r.action === 'block').length;

        const rulesWrap = document.createElement('div');
        rulesWrap.className = 'policy-rules-summary';

        if (blockedCount > 0) {
            const blockedBadge = document.createElement('span');
            blockedBadge.className = 'badge badge-red';
            blockedBadge.textContent = `${blockedCount} ${this.manager._t('dnsFilter.status.blocked', 'blocked')}`;
            rulesWrap.appendChild(blockedBadge);
        }
        if (policy.safe_search) {
            const safeBadge = document.createElement('span');
            safeBadge.className = 'badge badge-teal';
            safeBadge.textContent = 'SafeSearch';
            rulesWrap.appendChild(safeBadge);
        }
        if (blockedCount === 0 && !policy.safe_search) {
            const allowBadge = document.createElement('span');
            allowBadge.className = 'badge';
            allowBadge.textContent = labels.labelNoCategoryBlocks;
            rulesWrap.appendChild(allowBadge);
        }
        rulesCell.appendChild(rulesWrap);

        if (policy.is_template) {
            row.classList.add('policy-template-row');
            const createButton = document.createElement('button');
            createButton.type = 'button';
            createButton.className = 'btn btn-secondary policy-create-button';
            createButton.textContent = labels.labelCreatePolicy;
            createButton.addEventListener('click', async () => {
                createButton.disabled = true;
                try {
                    const created = await this._createPolicyFromTemplate(policy.policy_id);
                    if (created) await this._openPolicyAssignmentModal(created.policy_id);
                } finally {
                    createButton.disabled = false;
                }
            });
            actions.appendChild(createButton);
            return row;
        }

        const assignments = (this.manager.policyAssignments || []).filter(a => a.policy_id === policy.policy_id);
        const assignWrap = document.createElement('div');
        assignWrap.className = 'policy-assignments-summary';

        const shortKey = k => (k && k.includes(':') ? k : (k ? k.substring(0, 12) : ''));

        if (assignments.length === 0) {
            const unassignedBadge = document.createElement('button');
            unassignedBadge.type = 'button';
            unassignedBadge.className = 'badge badge-unassigned policy-assign-link';
            unassignedBadge.title = this.manager._t('dnsFilter.policies.clickToAssign', 'Policy is not assigned to any client (inactive). Click to assign.');
            unassignedBadge.textContent = `! ${this.manager._t('dnsFilter.policies.unassigned', 'Not assigned (Inactive)')}`;
            unassignedBadge.addEventListener('click', () => this._openPolicyAssignmentModal(policy.policy_id));
            assignWrap.appendChild(unassignedBadge);
        } else {
            assignments.forEach(a => {
                const badge = document.createElement('button');
                badge.type = 'button';
                badge.className = 'badge policy-assign-link';
                badge.addEventListener('click', () => this._openPolicyAssignmentsList(policy));

                let targetText = '';
                if (a.scope === 'all') {
                    badge.classList.add('badge-primary');
                    targetText = this.manager._t('dnsFilter.assignments.everyone', 'Every client');
                } else if (a.scope === 'zone') {
                    badge.classList.add('badge-blue');
                    targetText = `Zone: ${a.zone_id}`;
                } else if (a.scope === 'device') {
                    badge.classList.add('badge-teal');
                    targetText = `Device: ${shortKey(a.device_uuid)}`;
                } else if (a.scope === 'user') {
                    badge.classList.add('badge-purple');
                    targetText = `User: ${a.username}`;
                } else if (a.scope === 'role') {
                    badge.classList.add('badge-gray');
                    targetText = `Role: ${a.role}`;
                } else {
                    badge.classList.add('badge-gray');
                    targetText = a.scope;
                }

                const totalExcl = (a.excluded_device_uuids || []).length + (a.excluded_usernames || []).length;
                if (totalExcl > 0) {
                    targetText += ` (-${totalExcl})`;
                }

                badge.textContent = targetText;
                badge.title = `${this.manager._t('dnsFilter.policies.clickToManageAssignments', 'Click to manage assignments for')} ${policy.name}`;
                assignWrap.appendChild(badge);
            });

            const addAssignChip = document.createElement('button');
            addAssignChip.type = 'button';
            addAssignChip.className = 'policy-assign-chip';
            addAssignChip.title = this.manager._t('dnsFilter.policies.assign', 'Assign to another zone, device or user');
            addAssignChip.textContent = `+ ${this.manager._t('dnsFilter.policies.assign', 'Assign')}`;
            addAssignChip.addEventListener('click', () => this._openPolicyAssignmentModal(policy.policy_id));
            assignWrap.appendChild(addAssignChip);
        }

        assignCell.appendChild(assignWrap);

        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn btn-icon btn-sm';
        editBtn.title = this.manager._t('common.edit', 'Edit');
        this.manager._setIconImg(editBtn, 'edit', this.manager._t('common.edit', 'Edit'));
        editBtn.addEventListener('click', () => this._openPolicyModal(policy.policy_id));
        actions.appendChild(editBtn);

        const assignmentsBtn = document.createElement('button');
        assignmentsBtn.type = 'button';
        assignmentsBtn.className = 'btn btn-icon btn-sm';
        assignmentsBtn.title = this.manager._t('dnsFilter.policies.assignments', 'Assignments');
        this.manager._setIconImg(assignmentsBtn, 'link', this.manager._t('dnsFilter.policies.assignments', 'Assignments'));
        assignmentsBtn.addEventListener('click', () => this._openPolicyAssignmentsList(policy));
        actions.appendChild(assignmentsBtn);

        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-icon btn-sm btn-danger';
        deleteBtn.title = this.manager._t('common.delete', 'Delete');
        this.manager._setIconImg(deleteBtn, 'trash', this.manager._t('common.delete', 'Delete'));
        deleteBtn.addEventListener('click', () => this._confirmDeletePolicy(policy));
        actions.appendChild(deleteBtn);

        return row;
    }

    _openPolicyModal(policyId = null) {
        this.manager.editingPolicyId = policyId;
        this.manager.elements.policyForm.reset();

        this._renderCategoryRulesForm();
        this._setupCategoryModalToolbar();

        const searchInput = document.getElementById('cat-rules-search');
        if (searchInput) searchInput.value = '';
        const allPill = document.querySelector('.cat-filter-pill[data-filter="all"]');
        if (allPill) {
            document.querySelectorAll('.cat-filter-pill').forEach(p => p.classList.remove('is-active'));
            allPill.classList.add('is-active');
        }

        let seedSchedule = null;
        if (policyId) {
            const policy = this.manager.policies.find(p => p.policy_id === policyId);
            if (!policy) return;

            document.getElementById('policy-modal-title').textContent = this.manager._t('dnsFilter.policies.modalEdit', 'Edit Policy');
            document.getElementById('btn-policy-submit').textContent = this.manager._t('dnsFilter.modal.saveChanges', 'Save Changes');
            document.getElementById('policy-id').value = policyId;
            document.getElementById('policy-name').value = policy.name || '';
            document.getElementById('policy-description').value = policy.description || '';
            document.getElementById('policy-safe-search').checked = !!policy.safe_search;

            const blockRules = (policy.category_rules || []).filter(rule => rule.action === 'block');
            blockRules.forEach(rule => this._setCategoryRuleAction(rule.category, 'block'));
            const firstSchedule = blockRules[0]?.schedule ?? null;
            if (blockRules.every(rule => JSON.stringify(rule.schedule ?? null) === JSON.stringify(firstSchedule))) {
                seedSchedule = firstSchedule;
            }

            document.getElementById('policy-whitelist').value = (policy.custom_whitelist || []).join('\n');
            document.getElementById('policy-blacklist').value = (policy.custom_blacklist || []).join('\n');
            this._fillContentBlocking(policy.content_blocking);
        } else {
            document.getElementById('policy-modal-title').textContent = this.manager._t('dnsFilter.policies.modalCreate', 'Create Policy');
            document.getElementById('btn-policy-submit').textContent = this.manager._t('dnsFilter.policies.modalCreate', 'Create Policy');
            document.getElementById('policy-id').value = '';
            document.getElementById('policy-safe-search').checked = false;
            this._fillContentBlocking(null);
        }

        this._updateCategoryFilterCounts();
        this._applyCategoryRulesFilter();

        document.getElementById('policy-replace-schedules-option').hidden = !policyId;
        document.getElementById('policy-replace-schedules').checked = false;
        this.manager._buildSchedulePicker(
            document.getElementById('policy-schedule-picker'),
            seedSchedule
        );
        this._updatePolicyScheduleVisibility();

        this.manager._openModal(this.manager.elements.policyModal);
    }

    _fillContentBlocking(cb) {
        const c = cb || {};
        const val = (v) => (v === null || v === undefined ? '' : String(v));
        document.getElementById('policy-cb-enabled').value = val(c.enabled);
        document.getElementById('policy-cb-banners').value = val(c.cookie_banners);
        document.getElementById('policy-cb-3pc').value = val(c.third_party_cookies);
        document.getElementById('policy-cb-stealth').value = val(c.stealth);
        document.getElementById('policy-cb-pause').value = val(c.allow_site_pause);
        document.getElementById('policy-cb-exempt').value = (c.exempt_sites || []).join('\n');
        document.getElementById('policy-cb-3pc-sites').value = (c.third_party_cookie_sites || []).join('\n');
    }

    _readContentBlocking() {
        const pick = (id) => document.getElementById(id).value || null;
        const bool = (id) => {
            const v = document.getElementById(id).value;
            return v === '' ? null : v === 'true';
        };
        const lines = (id) => document.getElementById(id).value.split('\n').map(d => d.trim()).filter(d => d);
        const cb = {
            enabled: bool('policy-cb-enabled'),
            cookie_banners: pick('policy-cb-banners'),
            third_party_cookies: pick('policy-cb-3pc'),
            stealth: pick('policy-cb-stealth'),
            allow_site_pause: bool('policy-cb-pause'),
            exempt_sites: lines('policy-cb-exempt'),
            third_party_cookie_sites: lines('policy-cb-3pc-sites'),
        };
        const set = Object.values(cb).some(v => (Array.isArray(v) ? v.length > 0 : v !== null));
        return set ? cb : null;
    }

    _renderCategoryRulesForm() {
        const container = document.getElementById('policy-category-rules');
        container.replaceChildren();

        const fragment = document.createDocumentFragment();
        const categories = (this.manager.categories && this.manager.categories.length > 0)
            ? this.manager.categories
            : DNSFilterCategories.DEFAULT_CATEGORY_IDS.map(id => ({
                id,
                category: id,
                name: this._formatCategoryName(id),
                description: this._getCategoryDescription(id),
            }));

        categories.forEach(cat => {
            const catId = cat.id || (typeof cat.category === 'string' ? cat.category : (cat.category && cat.category.value)) || cat.name || '';
            const catName = cat.name || this._formatCategoryName(catId);
            const catDesc = cat.description || this._getCategoryDescription(catId, cat.domain_count);

            const card = document.createElement('div');
            card.className = 'cat-rule-card';
            card.id = `cat-card-${catId}`;
            card.dataset.category = catId;
            card.dataset.action = 'allow';
            card.dataset.searchText = `${catName} ${catId} ${catDesc}`.toLowerCase();

            const header = document.createElement('div');
            header.className = 'cat-card-header';

            const titleGroup = document.createElement('div');
            titleGroup.className = 'cat-card-title-group';

            const nameEl = document.createElement('span');
            nameEl.className = 'cat-card-name';
            nameEl.textContent = catName;
            titleGroup.appendChild(nameEl);
            header.appendChild(titleGroup);

            if (cat.domain_count) {
                const countEl = document.createElement('span');
                countEl.className = 'cat-card-count';
                countEl.textContent = `${Number(cat.domain_count).toLocaleString()} domains`;
                header.appendChild(countEl);
            }
            card.appendChild(header);

            const descEl = document.createElement('div');
            descEl.className = 'cat-card-desc';
            descEl.textContent = catDesc;
            card.appendChild(descEl);

            const actionGroup = document.createElement('div');
            actionGroup.className = 'cat-action-group';
            actionGroup.setAttribute('role', 'group');
            actionGroup.setAttribute('aria-label', catName);

            const actionDefs = [
                {
                    id: 'allow',
                    label: container.dataset.labelNoBlock,
                    svg: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>'
                },
                {
                    id: 'block',
                    label: this.manager._t('dnsFilter.action.block', 'Block'),
                    svg: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>'
                },
            ];

            actionDefs.forEach(act => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = `cat-action-btn ${act.id === 'allow' ? 'is-active' : ''}`;
                btn.dataset.action = act.id;
                btn.setAttribute('aria-pressed', String(act.id === 'allow'));
                btn.innerHTML = `${act.svg}<span>${this.manager._escapeHtml(act.label)}</span>`;
                btn.addEventListener('click', () => {
                    this._setCategoryRuleAction(catId, act.id);
                });
                actionGroup.appendChild(btn);
            });
            card.appendChild(actionGroup);

            fragment.appendChild(card);
        });

        container.appendChild(fragment);
        this._updateCategoryFilterCounts();
    }

    _setCategoryRuleAction(catId, action) {
        const card = document.getElementById(`cat-card-${catId}`);
        if (!card) return;

        card.dataset.action = action;

        card.querySelectorAll('.cat-action-btn').forEach(btn => {
            const selected = btn.dataset.action === action;
            btn.classList.toggle('is-active', selected);
            btn.setAttribute('aria-pressed', String(selected));
        });

        this._updateCategoryFilterCounts();
    }

    _updateCategoryFilterCounts() {
        const cards = document.querySelectorAll('#policy-category-rules .cat-rule-card');
        let total = 0;
        let blocked = 0;
        let allowed = 0;
        cards.forEach(card => {
            total++;
            const act = card.dataset.action || 'allow';
            if (act === 'block') blocked++;
            else allowed++;
        });

        const setVal = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = String(val);
        };
        setVal('cat-count-all', total);
        setVal('cat-count-block', blocked);
        setVal('cat-count-allow', allowed);
    }

    _applyCategoryRulesFilter() {
        const searchInput = document.getElementById('cat-rules-search');
        const query = (searchInput?.value || '').trim().toLowerCase();
        const activePill = document.querySelector('.cat-filter-pill.is-active');
        const filter = activePill ? (activePill.dataset.filter || 'all') : 'all';

        const cards = document.querySelectorAll('#policy-category-rules .cat-rule-card');
        cards.forEach(card => {
            const act = card.dataset.action || 'allow';
            const matchesAction = (filter === 'all' || act === filter);
            const matchesSearch = (!query || (card.dataset.searchText || '').includes(query));
            card.style.display = (matchesAction && matchesSearch) ? '' : 'none';
        });
    }

    _setupCategoryModalToolbar() {
        if (this._toolbarInitialized) return;
        this._toolbarInitialized = true;

        document.getElementById('policy-replace-schedules').addEventListener('change', () => {
            this._updatePolicyScheduleVisibility();
        });

        const searchInput = document.getElementById('cat-rules-search');
        if (searchInput) {
            searchInput.addEventListener('input', () => this._applyCategoryRulesFilter());
        }

        const pills = document.querySelectorAll('.cat-filter-pill');
        pills.forEach(pill => {
            pill.addEventListener('click', () => {
                pills.forEach(p => p.classList.remove('is-active'));
                pill.classList.add('is-active');
                this._applyCategoryRulesFilter();
            });
        });

        const btnSafety = document.getElementById('btn-quick-block-safety');
        if (btnSafety) {
            btnSafety.addEventListener('click', () => {
                const safetyCategories = [
                    'adult', 'mixed_adult', 'malware', 'phishing',
                    'ransomware', 'cryptojacking', 'hacking'
                ];
                safetyCategories.forEach(catId => {
                    this._setCategoryRuleAction(catId, 'block');
                });
                this._applyCategoryRulesFilter();
                if (window.Toast) {
                    window.Toast.info(this.manager._t('dnsFilter.toast.safetyBlocked', 'Blocked adult content and security threat categories'));
                }
            });
        }

        const btnAllowAll = document.getElementById('btn-quick-allow-all');
        if (btnAllowAll) {
            btnAllowAll.addEventListener('click', () => {
                const cards = document.querySelectorAll('#policy-category-rules .cat-rule-card');
                cards.forEach(card => {
                    this._setCategoryRuleAction(card.dataset.category, 'allow');
                });
                this._applyCategoryRulesFilter();
            });
        }
    }

    _updatePolicyScheduleVisibility() {
        const useSchedule = !this.manager.editingPolicyId || document.getElementById('policy-replace-schedules').checked;
        document.getElementById('policy-schedule-picker').hidden = !useSchedule;
        document.getElementById('policy-use-schedule-hint').hidden = !useSchedule;
        document.getElementById('policy-keep-schedules-hint').hidden = useSchedule;
    }

    _readCategoryRules() {
        const selected = new Map(Array.from(
            document.querySelectorAll('#policy-category-rules .cat-rule-card'),
            card => [card.dataset.category, card.dataset.action === 'block']
        ));
        const policy = this.manager.policies.find(p => p.policy_id === this.manager.editingPolicyId);
        const existing = policy?.category_rules || [];
        const existingBlocks = new Set(existing.filter(rule => rule.action === 'block').map(rule => rule.category));
        const useSchedule = !policy || document.getElementById('policy-replace-schedules').checked;
        const schedule = useSchedule
            ? this.manager._readSchedulePicker(document.getElementById('policy-schedule-picker'))
            : null;
        const rules = existing.filter(rule => !selected.has(rule.category)
            || selected.get(rule.category) === existingBlocks.has(rule.category));
        for (const [category, blocked] of selected) {
            if (blocked && !existingBlocks.has(category)) {
                rules.push({ category, action: 'block', schedule });
            }
        }
        return useSchedule ? rules.map(rule => rule.action === 'block' ? { ...rule, schedule } : rule) : rules;
    }

    async _handlePolicySubmit(e) {
        e.preventDefault();

        const form = e.target;
        this.manager._setSubmitting(form, true);

        const whitelist = document.getElementById('policy-whitelist').value
            .split('\n').map(d => d.trim()).filter(d => d);
        const blacklist = document.getElementById('policy-blacklist').value
            .split('\n').map(d => d.trim()).filter(d => d);

        const data = {
            name: document.getElementById('policy-name').value,
            description: document.getElementById('policy-description').value || null,
            category_rules: this._readCategoryRules(),
            safe_search: document.getElementById('policy-safe-search').checked,
            content_blocking: this._readContentBlocking(),
            custom_whitelist: whitelist,
            custom_blacklist: blacklist,
        };

        try {
            let response;
            if (this.manager.editingPolicyId) {
                response = await this.manager._apiCall(`${this.manager.API_BASE}/policies/${this.manager.editingPolicyId}`, {
                    method: 'PUT',
                    body: JSON.stringify(data)
                });
            } else {
                response = await this.manager._apiCall(`${this.manager.API_BASE}/policies`, {
                    method: 'POST',
                    body: JSON.stringify(data)
                });
            }

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.savePolicyFailed', 'Failed to save policy'));
            }

            if (window.Toast) {
                window.Toast.success(this.manager._t(
                    this.manager.editingPolicyId ? 'dnsFilter.toast.policyUpdated' : 'dnsFilter.toast.policyCreated',
                    this.manager.editingPolicyId ? 'Policy updated' : 'Policy created'
                ));
            }

            this.manager._closeModal(this.manager.elements.policyModal);
            await this._loadPolicies();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error saving policy:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this.manager._setSubmitting(form, false);
        }
    }

    async _useKidsPreset() {
        try {
            const response = await this.manager._apiCall(
                `${this.manager.API_BASE}/policies/from-kids-preset`,
                { method: 'POST', body: JSON.stringify({}) }
            );
            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message
                    || this.manager._t('dnsFilter.toast.kidsPresetFailed', 'Failed to create the Family-Safe policy'));
            }
            const payload = await response.json();

            if (window.Toast) {
                window.Toast.success(this.manager._t(
                    'dnsFilter.toast.kidsPresetCreated',
                    'Family-Safe policy created'
                ));
            }

            const missing = (payload && payload.missing_recommendations) || [];
            if (missing.length && window.Toast) {
                window.Toast.warning(
                    this.manager._t(
                        'dnsFilter.toast.kidsPresetRecommendations',
                        'Still to enable: {items}'
                    ).replace('{items}', missing.join(', '))
                );
            }

            await this._loadPolicies();
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Kids preset failed:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    static get TEMPLATE_IDS() {
        return {
            'security': 'template_security_only',
            'productivity': 'template_productivity',
            'guest': 'template_guest'
        };
    }

    async _useTemplate(templateName) {
        if (templateName === 'child-safe') {
            await this._useKidsPreset();
            return;
        }
        const templateId = DNSFilterCategories.TEMPLATE_IDS[templateName];
        if (!templateId) return;
        await this._createPolicyFromTemplate(templateId);
    }

    async _createPolicyFromTemplate(templateId) {
        try {
            const response = await this.manager._apiCall(
                `${this.manager.API_BASE}/policies/from-template`,
                { method: 'POST', body: JSON.stringify({ template_id: templateId }) }
            );
            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message
                    || this.manager._t('dnsFilter.toast.templatePolicyFailed', 'Failed to create policy from template'));
            }
            const { policy } = await response.json();
            if (window.Toast) {
                window.Toast.success(this.manager._t(
                    'dnsFilter.toast.policyCreatedFromTemplate',
                    'Policy created from template'
                ));
            }
            await this._loadPolicies();
            return policy;
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Template policy failed:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
            return null;
        }
    }

    async _openPolicyAssignmentModal(policyId) {
        this.manager.elements.policyAssignmentForm.reset();
        document.getElementById('policy-assignment-policy-id').value = policyId;
        this.manager._populateZoneSelect('policy-assignment-zone');
        try {
            const [response] = await Promise.all([
                this.manager._mockOn() ? null : this.manager._apiCall(`${this.manager.API_BASE}/policy-assignments`),
                this._populateDirectorySelects(),
            ]);
            if (response && !response.ok) throw await response.json();
            this.assignmentTargets = response ? (await response.json()).assignments : [];
            this._updatePolicyAssignmentScope(document.getElementById('policy-assignment-scope').value);
            this.manager._openModal(this.manager.elements.policyAssignmentModal);
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Could not load current policy assignments:', error);
            window.Toast?.error(window.extractError(error).message);
        }
    }

    async _populateDirectorySelects() {
        const [devices, users, roles] = await Promise.all([
            this._loadDevices(), this._loadUsers(), this._loadRoles()
        ]);

        const fill = (id, items, keep, valueOf, labelOf) => {
            const select = document.getElementById(id);
            if (!select) return;
            while (select.options.length > keep) select.remove(keep);
            items.forEach(item => {
                const option = document.createElement('option');
                option.value = valueOf(item);
                option.textContent = labelOf(item);
                select.appendChild(option);
            });
        };
        const labels = window.GadnetDeviceLabel;
        const deviceKey = d => (labels?.filterKey
            ? labels.filterKey(d)
            : (d.device_uuid || String(d.mac_address || '').toLowerCase()));
        const withKey = devices.filter(d => deviceKey(d));
        const deviceLabel = d => (labels ? labels.label(d) : (d.device_name || d.hostname || deviceKey(d)));
        const userLabel = u => u.display_name || u.full_name || u.username;
        const roleLabel = r => (r.name && r.name !== r.slug ? `${r.name} (${r.slug})` : r.slug);

        fill('policy-assignment-device', withKey, 1, deviceKey, deviceLabel);
        fill('policy-assignment-except-devices', withKey, 0, deviceKey, deviceLabel);
        fill('policy-assignment-user', users, 1, u => u.username, userLabel);
        fill('policy-assignment-except-users', users, 0, u => u.username, userLabel);
        fill('policy-assignment-role', roles, 1, r => r.slug, roleLabel);
    }

    async _loadRoles() {
        try {
            const response = await this.manager._apiCall('/admin/api/roles');
            if (!response.ok) return [];
            const data = await response.json();
            return data.roles || [];
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Error loading roles:', error);
            return [];
        }
    }

    async _loadDevices() {
        try {
            const response = await this.manager._apiCall('/admin/api/devices?limit=1000');
            if (!response.ok) return [];
            const data = await response.json();
            return data.devices || [];
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Error loading devices:', error);
            return [];
        }
    }

    async _loadUsers() {
        try {
            const response = await this.manager._apiCall('/admin/api/users');
            if (!response.ok) return [];
            const data = await response.json();
            return data.users || [];
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Error loading users:', error);
            return [];
        }
    }

    _updatePolicyAssignmentScope(scope) {
        document.getElementById('policy-assignment-zone-group').hidden = scope !== 'zone';
        document.getElementById('policy-assignment-device-group').hidden = scope !== 'device';
        document.getElementById('policy-assignment-user-group').hidden = scope !== 'user';
        document.getElementById('policy-assignment-role-group').hidden = scope !== 'role';
        document.getElementById('policy-assignment-role').required = scope === 'role';
        document.getElementById('policy-assignment-except-devices-group').hidden =
            !(scope === 'all' || scope === 'zone' || scope === 'user' || scope === 'role');
        document.getElementById('policy-assignment-except-users-group').hidden =
            !(scope === 'all' || scope === 'zone' || scope === 'role');
        this._updatePolicyAssignmentTarget();
    }

    _currentPolicyAssignment(scope, target) {
        const keys = { zone: 'zone_id', device: 'device_uuid', user: 'username', role: 'role' };
        return this.assignmentTargets.find(assignment =>
            assignment.scope === scope && (scope === 'all' || assignment[keys[scope]] === target)
        );
    }

    _updatePolicyAssignmentTarget() {
        const scope = document.getElementById('policy-assignment-scope').value;
        const target = document.getElementById(`policy-assignment-${scope}`)?.value;
        const assignment = this._currentPolicyAssignment(scope, target);
        const policyId = document.getElementById('policy-assignment-policy-id').value;
        const replacing = Boolean(assignment && assignment.policy_id !== policyId);
        const current = document.getElementById('policy-assignment-current');

        document.getElementById('policy-assignment-existing').hidden = !assignment;
        document.getElementById('policy-assignment-replace-option').hidden = !replacing;
        const confirm = document.getElementById('policy-assignment-replace');
        confirm.checked = false;
        confirm.required = replacing;
        if (assignment) {
            const name = this.manager.policies.find(p => p.policy_id === assignment.policy_id)?.name;
            current.textContent = current.dataset.labelCurrent.replace('{policy}', () => name || assignment.policy_id);
        }

        for (const [kind, values] of [
            ['devices', assignment?.excluded_device_uuids ?? []],
            ['users', assignment?.excluded_usernames ?? []],
        ]) {
            const select = document.getElementById(`policy-assignment-except-${kind}`);
            select.querySelectorAll('option[data-saved-exception]').forEach(option => option.remove());
            const known = new Set(Array.from(select.options, option => option.value));
            for (const value of values) {
                if (known.has(value)) continue;
                const option = new Option(value, value);
                option.dataset.savedException = '';
                select.add(option);
            }
            for (const option of select.options) option.selected = values.includes(option.value);
        }
    }

    _selectedValues(id) {
        const select = document.getElementById(id);
        if (!select) return [];
        return Array.from(select.selectedOptions).map(o => o.value).filter(Boolean);
    }

    async _handlePolicyAssignmentSubmit(e) {
        e.preventDefault();

        const form = e.target;
        const policyId = document.getElementById('policy-assignment-policy-id').value;
        const scope = document.getElementById('policy-assignment-scope').value;

        if (!scope) {
            if (window.Toast) window.Toast.warning(this.manager._t('dnsFilter.toast.selectScope', 'Please select a scope'));
            return;
        }

        const data = { policy_id: policyId, scope };
        if (scope === 'all') {
            data.excluded_device_uuids = this._selectedValues('policy-assignment-except-devices');
            data.excluded_usernames = this._selectedValues('policy-assignment-except-users');
        } else if (scope === 'zone') {
            data.zone_id = document.getElementById('policy-assignment-zone').value;
            data.excluded_device_uuids = this._selectedValues('policy-assignment-except-devices');
            data.excluded_usernames = this._selectedValues('policy-assignment-except-users');
        } else if (scope === 'device') {
            data.device_uuid = document.getElementById('policy-assignment-device').value;
        } else if (scope === 'user') {
            data.username = document.getElementById('policy-assignment-user').value;
            data.excluded_device_uuids = this._selectedValues('policy-assignment-except-devices');
        } else if (scope === 'role') {
            data.role = document.getElementById('policy-assignment-role').value;
            data.excluded_device_uuids = this._selectedValues('policy-assignment-except-devices');
            data.excluded_usernames = this._selectedValues('policy-assignment-except-users');
        }
        const target = data.zone_id || data.device_uuid || data.username || data.role;
        if (!target && scope !== 'all') {
            if (window.Toast) window.Toast.warning(this.manager._t('dnsFilter.toast.selectTarget', 'Please select a target'));
            return;
        }
        const existing = this._currentPolicyAssignment(scope, target);
        const confirm = document.getElementById('policy-assignment-replace');
        if (existing && existing.policy_id !== policyId && !confirm.checked) {
            confirm.reportValidity();
            return;
        }

        this.manager._setSubmitting(form, true);

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/policy-assignments`, {
                method: 'POST',
                body: JSON.stringify(data)
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.assignPolicyFailed', 'Failed to assign policy'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.policyAssigned', 'Policy assigned'));
            this.manager._closeModal(this.manager.elements.policyAssignmentModal);
            await this._loadPolicies();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error assigning policy:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this.manager._setSubmitting(form, false);
        }
    }

    async _openPolicyAssignmentsList(policy) {
        const title = document.getElementById('policy-assignments-modal-title');
        if (title) {
            title.textContent = `${this.manager._t('dnsFilter.policies.assignmentsFor', 'Assignments for')} ${policy.name}`;
        }
        await this._renderPolicyAssignments(policy.policy_id);
        this.manager._openModal(this.manager.elements.policyAssignmentsModal);
    }

    async _renderPolicyAssignments(policyId) {
        const tbody = document.getElementById('policy-assignments-tbody');
        const empty = document.getElementById('policy-assignments-empty');
        if (!tbody) return;
        tbody.replaceChildren();

        let assignments = [];
        try {
            const response = await this.manager._apiCall(
                `${this.manager.API_BASE}/policy-assignments?policy_id=${encodeURIComponent(policyId)}`
            );
            if (response.ok) {
                const data = await response.json();
                assignments = data.assignments || [];
            }
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error loading assignments:', error);
        }

        if (empty) empty.hidden = assignments.length > 0;

        const shortKey = k => (k.includes(':') ? k : k.substring(0, 12));
        const fragment = document.createDocumentFragment();
        assignments.forEach(a => {
            const row = document.createElement('tr');

            const scopeCell = document.createElement('td');
            scopeCell.textContent = a.scope;
            row.appendChild(scopeCell);

            const targetCell = document.createElement('td');
            targetCell.textContent = a.scope === 'all'
                ? this.manager._t('dnsFilter.assignments.everyone', 'Every client')
                : a.zone_id || a.username || a.role
                    || shortKey(a.device_uuid || '');
            row.appendChild(targetCell);

            const exceptCell = document.createElement('td');
            const devs = (a.excluded_device_uuids || []).map(shortKey);
            const users = a.excluded_usernames || [];
            exceptCell.textContent = [...devs, ...users].join(', ') || '-';
            row.appendChild(exceptCell);

            const actionsCell = document.createElement('td');
            actionsCell.className = 'actions-cell';
            const removeBtn = document.createElement('button');
            removeBtn.type = 'button';
            removeBtn.className = 'btn btn-icon btn-sm btn-danger';
            removeBtn.title = this.manager._t('dnsFilter.policies.removeAssignment', 'Remove assignment');
            this.manager._setIconImg(removeBtn, 'trash', this.manager._t('action.remove', 'Remove'));
            removeBtn.addEventListener('click', () => this._removePolicyAssignment(a.assignment_id, policyId));
            actionsCell.appendChild(removeBtn);
            row.appendChild(actionsCell);

            fragment.appendChild(row);
        });
        tbody.appendChild(fragment);
    }

    async _removePolicyAssignment(assignmentId, policyId) {
        try {
            const response = await this.manager._apiCall(
                `${this.manager.API_BASE}/policy-assignments/${encodeURIComponent(assignmentId)}`,
                { method: 'DELETE' }
            );
            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.removeAssignmentFailed', 'Failed to remove assignment'));
            }
            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.assignmentRemoved', 'Assignment removed'));
            await this._renderPolicyAssignments(policyId);
            await this._loadPolicies();
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error removing assignment:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    _confirmDeletePolicy(policy) {
        document.getElementById('delete-item-type').value = 'policy';
        document.getElementById('delete-item-id').value = policy.policy_id;
        document.getElementById('delete-message').textContent = this.manager._t('dnsFilter.policies.confirmDelete', `Are you sure you want to delete policy "${policy.name}"?`, { name: policy.name });
        this.manager.deleteCallback = () => this._deletePolicy(policy.policy_id);
        this.manager._openModal(this.manager.elements.deleteModal);
    }

    async _deletePolicy(policyId) {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/policies/${policyId}`, {
                method: 'DELETE'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.deletePolicyFailed', 'Failed to delete policy'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.policyDeleted', 'Policy deleted'));
            await this._loadPolicies();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error deleting policy:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }
}

window.DNSFilterCategories = DNSFilterCategories;

document.addEventListener('mousedown', function(e) {
    const opt = e.target;
    if (opt && opt.tagName === 'OPTION' && opt.parentElement && opt.parentElement.multiple) {
        if (!e.ctrlKey && !e.shiftKey && !e.metaKey) {
            e.preventDefault();
            const sel = opt.parentElement;
            opt.selected = !opt.selected;
            sel.focus();
            sel.dispatchEvent(new Event('change', { bubbles: true }));
        }
    }
});
