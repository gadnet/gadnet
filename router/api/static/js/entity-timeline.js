'use strict';

(function (global) {
    function _(key, fallback, params) {
        if (typeof global.t === 'function') return global.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    const PAGE_SIZE = 30;
    const ICON_BASE = '/static/images/icons/18/';

    const CATEGORY_ICONS = {
        sign_in: 'key',
        zone: 'network',
        address: 'globe',
        security: 'shield',
        change: 'edit'
    };

    function categoryLabels() {
        return {
            '': _('timeline.filter.all', 'All'),
            sign_in: _('timeline.filter.signIn', 'Sign-ins'),
            zone: _('timeline.filter.zone', 'Zones'),
            address: _('timeline.filter.address', 'IP addresses'),
            security: _('timeline.filter.security', 'Security'),
            change: _('timeline.filter.change', 'Changes')
        };
    }

    function eventTitle(type, entry) {
        const titles = {
            auth_success: _('timeline.event.signIn', 'Signed in'),
            auth_failure: _('timeline.event.signInFailed', 'Sign-in failed'),
            session_created: _('timeline.event.sessionStarted', 'Session started'),
            session_terminated: _('timeline.event.sessionEnded', 'Session ended by an administrator'),
            member_session_ended: _('timeline.event.networkSessionEnded', 'Network sign-in ended'),
            user_logout_initiated: _('timeline.event.signedOut', 'Signed out'),
            user_force_logout: _('timeline.event.forceLogout', 'Signed out on all devices'),
            webauthn_authentication_success: _('timeline.event.passkeySignIn', 'Signed in with a passkey'),
            certificate_pin_success: _('timeline.event.certPin', 'Signed in with certificate and PIN'),
            certificate_pin_failed: _('timeline.event.certPinFailed', 'Certificate PIN rejected'),
            certificate_authentication_failed: _('timeline.event.certRejected', 'Certificate rejected'),
            passkey_registered: _('timeline.event.passkeyAdded', 'Passkey added'),
            passkey_revoked: _('timeline.event.passkeyRemoved', 'Passkey removed'),
            user_passkey_reset: _('timeline.event.passkeyReset', 'Passkeys reset'),
            credential_added: _('timeline.event.passkeyAdded', 'Passkey added'),
            credential_removed: _('timeline.event.passkeyRemoved', 'Passkey removed'),
            member_passkey_enrolled: _('timeline.event.passkeyEnrolled', 'Passkey set up from the setup link'),
            admin_passkey_added_on_device: _('timeline.event.passkeyOnDevice', 'Passkey added on another device'),
            member_enrol_link_issued: _('timeline.event.enrolLinkIssued', 'Passkey setup link issued'),
            member_certificate_issued: _('timeline.event.memberCertIssued', 'Sign-in certificate issued'),
            session_idle_timeout: _('timeline.event.sessionIdle', 'Signed out after inactivity'),
            session_absolute_timeout: _('timeline.event.sessionExpired', 'Session reached its time limit'),
            password_changed: _('timeline.event.passwordChanged', 'Password changed'),
            password_change_failed: _('timeline.event.passwordChangeFailed', 'Password change failed'),
            browser_paired: _('timeline.event.browserPaired', 'GADNET Browser paired'),
            browser_pair_approved: _('timeline.event.browserPairApproved', 'GADNET Browser sign-in approved'),
            browser_unpaired: _('timeline.event.browserUnpaired', 'GADNET Browser unpaired'),
            browser_pairing_code_issued: _('timeline.event.browserCodeIssued', 'GADNET Browser code issued'),
            'browser_only:device_flag_changed': _('timeline.event.browserOnlyChanged', '"GADNET Browser only" changed'),
            ip_spoof: _('timeline.event.ipSpoof', 'Self-assigned address blocked'),
            user_created: _('timeline.event.userCreated', 'Account created'),
            admin_user_created: _('timeline.event.adminCreated', 'Administrator account created'),
            user_updated: _('timeline.event.userUpdated', 'Account updated'),
            user_update: _('timeline.event.userUpdated', 'Account updated'),
            user_role_changed: _('timeline.event.rolesChanged', 'Access roles changed'),
            user_policy_roles_changed: _('timeline.event.policyRolesChanged', 'Household roles changed'),
            user_disabled: _('timeline.event.userDisabled', 'Account disabled'),
            user_enabled: _('timeline.event.userEnabled', 'Account enabled'),
            user_deleted: _('timeline.event.userDeleted', 'Account deleted'),
            user_credentials_wiped: _('timeline.event.credentialsWiped', 'Sign-in credentials wiped'),
            device_authorized: _('timeline.event.deviceAuthorized', 'Device approved'),
            device_zone_assigned: _('timeline.event.zoneChanged', 'Zone changed'),
            admin_device_zone_assigned: _('timeline.event.zoneChanged', 'Zone changed'),
            admin_device_zone_assigned_manual: _('timeline.event.zoneChanged', 'Zone changed'),
            admin_device_zone_assigned_manual_denied: _('timeline.event.zoneChangeRefused', 'Zone change refused'),
            device_zone_assign: _('timeline.event.zoneChanged', 'Zone changed'),
            device_move: _('timeline.event.deviceMoved', 'Device moved between zones'),
            device_isolated: _('timeline.event.deviceIsolated', 'Device isolated'),
            device_auto_isolated: _('timeline.event.deviceAutoIsolated', 'Device isolated automatically'),
            ips_device_released: _('timeline.event.deviceReleased', 'Released from isolation'),
            device_revoked: _('timeline.event.deviceRevoked', 'Device access revoked'),
            device_blocked: _('timeline.event.deviceBlocked', 'Device blocked'),
            device_block_failed: _('timeline.event.deviceBlockFailed', 'Blocking the device failed'),
            device_rename: _('timeline.event.deviceRenamed', 'Device renamed'),
            device_assign_owner: _('timeline.event.ownerChanged', 'Owner changed'),
            device_ownership_transferred: _('timeline.event.ownerChanged', 'Owner changed'),
            device_ownership_removed: _('timeline.event.ownerRemoved', 'Owner removed'),
            device_tag_added: _('timeline.event.tagAdded', 'Tag added'),
            device_tag_removed: _('timeline.event.tagRemoved', 'Tag removed'),
            device_merge_accepted: _('timeline.event.merged', 'Merged with another device record'),
            dhcp_lease_issued: _('timeline.event.leaseIssued', 'IP address assigned'),
            dhcp_lease_renewed: _('timeline.event.leaseRenewed', 'IP address renewed'),
            dhcp_lease_expired: _('timeline.event.leaseExpired', 'IP address lease expired'),
            dhcp_lease_released: _('timeline.event.leaseReleased', 'IP address released'),
            dhcp_lease_removed: _('timeline.event.leaseRemoved', 'IP address lease removed'),
            dhcp_lease_declined: _('timeline.event.leaseDeclined', 'IP address declined by the device'),
            device_ip_changed: _('timeline.event.ipChanged', 'IP address changed'),
            device_static_ip_set: _('timeline.event.staticIpSet', 'Fixed IP address set'),
            device_static_ip_cleared: _('timeline.event.staticIpCleared', 'Fixed IP address removed'),
            device_identity_transition: _('timeline.event.identityTransition', 'Address moved to a new identity'),
            zone_created: _('timeline.event.zoneCreated', 'Zone created'),
            zone_create: _('timeline.event.zoneCreated', 'Zone created'),
            zone_updated: _('timeline.event.zoneUpdated', 'Zone settings changed'),
            zone_update: _('timeline.event.zoneUpdated', 'Zone settings changed'),
            zone_deleted: _('timeline.event.zoneDeleted', 'Zone deleted'),
            zone_delete: _('timeline.event.zoneDeleted', 'Zone deleted'),
            zone_creation_failed: _('timeline.event.zoneCreateFailed', 'Zone creation failed'),
            zone_deletion_failed: _('timeline.event.zoneDeleteFailed', 'Zone deletion failed')
        };
        if (titles[type]) return titles[type];
        if (entry && entry.outcome === 'failure') return _('timeline.event.failed', 'Failed: {event}', { event: humanize(type) });
        return humanize(type);
    }

    function humanize(type) {
        const text = String(type || '').replace(/[_:]+/g, ' ').trim();
        return text ? text.charAt(0).toUpperCase() + text.slice(1) : _('timeline.event.unknown', 'Event');
    }

    function methodLabel(method) {
        const labels = {
            webauthn: _('timeline.method.passkey', 'passkey'),
            passkey: _('timeline.method.passkey', 'passkey'),
            webauthn_member_login: _('timeline.method.memberPasskey', 'passkey, household page'),
            webauthn_user_context: _('timeline.method.networkPasskey', 'passkey, network sign-in'),
            webauthn_browser_pair: _('timeline.method.browserPasskey', 'passkey, GADNET Browser pairing'),
            certificate: _('timeline.method.certificate', 'certificate'),
            certificate_pin: _('timeline.method.certificatePin', 'certificate and PIN'),
            cert_pin: _('timeline.method.certificatePin', 'certificate and PIN'),
            cert_pin_browser_pair: _('timeline.method.browserCertificatePin', 'certificate and PIN, GADNET Browser pairing'),
            password: _('timeline.method.password', 'password'),
            password_change: _('timeline.method.passwordChange', 'password change')
        };
        return labels[method] || String(method).replace(/_/g, ' ');
    }

    function spoofLabel(kind) {
        const labels = {
            unleased: _('timeline.spoof.unleased', 'address the router did not lease'),
            mac_mismatch: _('timeline.spoof.macMismatch', 'address leased to another device'),
            ipv6_foreign_prefix: _('timeline.spoof.ipv6', 'IPv6 address from another zone')
        };
        return labels[kind] || words(kind);
    }

    function words(value) {
        return String(value).replace(/_/g, ' ');
    }

    function zoneLabel(id, names) {
        return (names && names[id]) || id;
    }

    function deviceLabel(mac, names) {
        return (names && names[mac]) || mac;
    }

    function describe(entry, ctx) {
        const f = entry.facts || {};
        const parts = [];
        const zoneNames = ctx.zoneNames;
        if (ctx.kind !== 'device' && f.device_mac) {
            parts.push(f.device_name || deviceLabel(f.device_mac, ctx.deviceNames));
        }
        if (f.new_name) parts.push(_('timeline.fact.newName', 'new name: {name}', { name: f.new_name }));
        if (f.device_label) parts.push(f.device_label);
        if (f.spoof_kind) parts.push(spoofLabel(f.spoof_kind));
        if (f.browser_only === 'True' || f.browser_only === 'False') {
            parts.push(f.browser_only === 'True'
                ? _('timeline.fact.browserOnlyOn', 'only the GADNET Browser')
                : _('timeline.fact.browserOnlyOff', 'any browser'));
        }
        if (f.zone_id || f.zone_name) {
            const to = f.zone_name || zoneLabel(f.zone_id, zoneNames);
            const from = (f.previous_zone_ids || []).map((z) => zoneLabel(z, zoneNames));
            parts.push(from.length
                ? _('timeline.fact.zoneFromTo', '{from} → {to}', { from: from.join(', '), to })
                : _('timeline.fact.zone', 'zone {zone}', { zone: to }));
        }
        if (f.previous_ip && (f.ip || f.static_ip)) {
            parts.push(_('timeline.fact.ipFromTo', '{from} → {to}', { from: f.previous_ip, to: f.static_ip || f.ip }));
        } else if (f.static_ip || f.ip) {
            parts.push(f.static_ip || f.ip);
        } else if (f.previous_ip) {
            parts.push(_('timeline.fact.was', 'was {value}', { value: f.previous_ip }));
        }
        if (f.new_roles) {
            parts.push(_('timeline.fact.roles', 'roles: {roles}', { roles: f.new_roles.join(', ') || '-' }));
        }
        if (f.new_policy_roles) {
            parts.push(_('timeline.fact.policyRoles', 'household roles: {roles}', { roles: f.new_policy_roles.join(', ') || '-' }));
        }
        if (ctx.kind !== 'user' && f.target_username) {
            parts.push(_('timeline.fact.person', 'person {name}', { name: f.target_username }));
        }
        if (f.new_owner || f.owner) {
            parts.push(_('timeline.fact.owner', 'owner {name}', { name: f.new_owner || f.owner }));
        } else if (f.previous_owner) {
            parts.push(_('timeline.fact.previousOwner', 'previous owner {name}', { name: f.previous_owner }));
        }
        if (f.changed_fields && f.changed_fields.length) {
            parts.push(_('timeline.fact.changed', 'changed: {fields}', { fields: f.changed_fields.map(words).join(', ') }));
        }
        if (f.method) parts.push(methodLabel(f.method));
        if (f.reason) parts.push(words(f.reason));
        return parts.join(' · ');
    }

    function tone(entry) {
        if (entry.outcome === 'failure') return 'danger';
        if (entry.severity === 'critical' || entry.severity === 'high') return 'danger';
        if (entry.category === 'security') return 'warning';
        return entry.category;
    }

    function entryDate(entry) {
        const ms = entry.ts_ns ? Math.floor(entry.ts_ns / 1e6) : Date.parse(entry.timestamp);
        return new Date(Number.isFinite(ms) ? ms : Date.now());
    }

    function dayKey(date) {
        return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
    }

    function dayLabel(date) {
        const today = new Date();
        const yesterday = new Date();
        yesterday.setDate(today.getDate() - 1);
        if (dayKey(date) === dayKey(today)) return _('timeline.today', 'Today');
        if (dayKey(date) === dayKey(yesterday)) return _('timeline.yesterday', 'Yesterday');
        if (global.GadnetFormat && global.GadnetFormat.date) return global.GadnetFormat.date(date);
        return date.toLocaleDateString();
    }

    function timeLabel(date) {
        if (global.GadnetFormat && global.GadnetFormat.time) return global.GadnetFormat.time(date);
        return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    class EntityTimeline {
        constructor(container, options) {
            this.container = container;
            this.kind = options.kind;
            this.id = options.id;
            this.category = '';
            this.entries = [];
            this.nextBefore = null;
            this.hasMore = false;
            this.scanLimited = false;
            this.loading = false;
            this.zoneNames = {};
            this.deviceNames = {};
            this.requestSeq = 0;
            this._build();
            this.reload();
        }

        _build() {
            this.root = el('section', 'entity-timeline');
            this.root.setAttribute('aria-label', _('timeline.title', 'History'));

            const filters = el('div', 'entity-timeline__filters');
            filters.setAttribute('role', 'group');
            filters.setAttribute('aria-label', _('timeline.filterLabel', 'Show'));
            this.filterButtons = [];
            Object.entries(categoryLabels()).forEach(([value, label]) => {
                const btn = el('button', 'entity-timeline__chip', label);
                btn.type = 'button';
                btn.dataset.category = value;
                btn.setAttribute('aria-pressed', value === this.category ? 'true' : 'false');
                btn.addEventListener('click', () => {
                    if (this.category === value) return;
                    this.category = value;
                    this.filterButtons.forEach((b) => b.setAttribute('aria-pressed', b.dataset.category === value ? 'true' : 'false'));
                    this.reload();
                });
                this.filterButtons.push(btn);
                filters.appendChild(btn);
            });

            this.list = el('ol', 'entity-timeline__list');
            this.status = el('p', 'entity-timeline__status');
            this.status.setAttribute('role', 'status');
            this.moreBtn = el('button', 'btn btn-secondary btn-sm entity-timeline__more', _('timeline.loadOlder', 'Load older'));
            this.moreBtn.type = 'button';
            this.moreBtn.hidden = true;
            this.moreBtn.addEventListener('click', () => this.load());

            this.root.append(filters, this.list, this.status, this.moreBtn);
            this.container.replaceChildren(this.root);
        }

        reload() {
            this.entries = [];
            this.nextBefore = null;
            this.hasMore = false;
            this.list.replaceChildren();
            this.load();
        }

        async load() {
            if (this.loading) return;
            this.loading = true;
            const seq = ++this.requestSeq;
            this.moreBtn.hidden = true;
            this.status.textContent = _('timeline.loading', 'Loading history...');
            const params = new URLSearchParams({ limit: String(PAGE_SIZE) });
            if (this.nextBefore) params.set('before', String(this.nextBefore));
            if (this.category) params.set('category', this.category);
            const path = `/timeline/${encodeURIComponent(this.kind)}/${encodeURIComponent(this.id)}?${params}`;
            try {
                const data = await global.APIClient.request('GET', path, { silentError: true });
                if (seq !== this.requestSeq) return;
                Object.assign(this.zoneNames, data.zone_names || {});
                Object.assign(this.deviceNames, data.device_names || {});
                const fresh = Array.isArray(data.entries) ? data.entries : [];
                this.entries = this.entries.concat(fresh);
                this.nextBefore = data.next_before || null;
                this.hasMore = Boolean(data.has_more && this.nextBefore);
                this.scanLimited = Boolean(data.scan_limited);
                this._append(fresh);
                this._renderStatus();
            } catch (err) {
                if (seq !== this.requestSeq) return;
                this.status.textContent = _('timeline.loadFailed', 'Could not load the history.');
                this.moreBtn.textContent = _('timeline.retry', 'Try again');
                this.moreBtn.hidden = false;
                if (global.DebugLogger) global.DebugLogger.error('[Timeline] load failed', err);
            } finally {
                if (seq === this.requestSeq) this.loading = false;
            }
        }

        _renderStatus() {
            this.moreBtn.textContent = _('timeline.loadOlder', 'Load older');
            this.moreBtn.hidden = !this.hasMore;
            if (!this.entries.length && !this.hasMore) {
                this.status.textContent = this.category
                    ? _('timeline.emptyFiltered', 'No events of this kind yet.')
                    : _('timeline.empty', 'No history recorded yet.');
            } else if (!this.entries.length && this.scanLimited) {
                this.status.textContent = _('timeline.searching', 'Nothing in the most recent records - load older to search further back.');
            } else if (!this.hasMore) {
                this.status.textContent = _('timeline.end', 'Beginning of the recorded history.');
            } else {
                this.status.textContent = '';
            }
        }

        _append(entries) {
            const ctx = {
                kind: this.kind,
                zoneNames: this.zoneNames,
                deviceNames: this.deviceNames
            };
            let lastDay = this.list.lastElementChild ? this.list.lastElementChild.dataset.day : null;
            entries.forEach((entry) => {
                const date = entryDate(entry);
                const key = dayKey(date);
                if (key !== lastDay) {
                    const head = el('li', 'entity-timeline__day', dayLabel(date));
                    head.dataset.day = key;
                    this.list.appendChild(head);
                    lastDay = key;
                }
                this.list.appendChild(this._item(entry, date, ctx, key));
            });
        }

        _item(entry, date, ctx, key) {
            const item = el('li', `entity-timeline__item entity-timeline__item--${tone(entry)}`);
            item.dataset.day = key;

            const marker = el('span', 'entity-timeline__marker');
            marker.setAttribute('aria-hidden', 'true');
            const icon = document.createElement('img');
            const iconName = entry.event_type === 'user_logout_initiated' ? 'log-out' : (CATEGORY_ICONS[entry.category] || 'activity');
            icon.src = `${ICON_BASE}${iconName}-light.png`;
            icon.alt = '';
            icon.width = 14;
            icon.height = 14;
            marker.appendChild(icon);

            const card = el('div', 'entity-timeline__card');
            const head = el('div', 'entity-timeline__head');
            head.appendChild(el('span', 'entity-timeline__title', eventTitle(entry.event_type, entry)));
            const time = el('time', 'entity-timeline__time', timeLabel(date));
            time.dateTime = date.toISOString();
            time.title = global.GadnetFormat && global.GadnetFormat.dateTime
                ? global.GadnetFormat.dateTime(date)
                : date.toLocaleString();
            head.appendChild(time);
            card.appendChild(head);

            const text = describe(entry, ctx);
            if (text) card.appendChild(el('div', 'entity-timeline__text', text));

            const meta = el('div', 'entity-timeline__meta');
            if (entry.outcome === 'failure') {
                meta.appendChild(el('span', 'badge badge-sm badge-red', _('timeline.failed', 'Failed')));
            }
            if (entry.actor && !(ctx.kind === 'user' && entry.actor === this.id)) {
                meta.appendChild(el('span', 'entity-timeline__actor', _('timeline.by', 'by {name}', { name: entry.actor })));
            }
            if (entry.ip_address && entry.ip_address !== '127.0.0.1') {
                meta.appendChild(el('span', 'entity-timeline__ip', _('timeline.from', 'from {ip}', { ip: entry.ip_address })));
            }
            if (meta.childNodes.length) card.appendChild(meta);

            item.append(marker, card);
            return item;
        }
    }

    function mount(container, options) {
        if (!container || !options || !options.kind || !options.id) return null;
        return new EntityTimeline(container, options);
    }

    function openModal(options) {
        const modal = el('dialog', 'entity-timeline-modal');
        modal.setAttribute('aria-labelledby', 'entity-timeline-title');

        const header = el('div', 'modal-header');
        const titleWrap = el('div', 'entity-timeline-modal__heading');
        titleWrap.appendChild(el('h2', 'modal-title', _('timeline.title', 'History')));
        titleWrap.lastChild.id = 'entity-timeline-title';
        if (options.title) titleWrap.appendChild(el('p', 'entity-timeline-modal__subject', options.title));
        header.appendChild(titleWrap);
        const closeBtn = el('button', 'modal-close', '×');
        closeBtn.type = 'button';
        closeBtn.setAttribute('aria-label', _('timeline.close', 'Close'));
        closeBtn.autofocus = true;
        closeBtn.addEventListener('click', () => modal.close());
        header.appendChild(closeBtn);

        const body = el('div', 'modal-body');
        const footer = el('div', 'modal-footer');
        const closeButton = el('button', 'btn btn-secondary', _('timeline.close', 'Close'));
        closeButton.type = 'button';
        closeButton.addEventListener('click', () => modal.close());
        footer.appendChild(closeButton);

        modal.append(header, body, footer);
        modal.addEventListener('click', (event) => { if (event.target === modal) modal.close(); });
        modal.addEventListener('close', () => modal.remove(), {once: true});
        document.body.appendChild(modal);
        modal.showModal();
        return mount(body, options);
    }

    global.GadnetTimeline = { mount, openModal };
})(window);
