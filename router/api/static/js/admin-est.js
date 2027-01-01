(function (global) {
    'use strict';

    const REFRESH_MS = 30_000;
    let _refreshTimer = null;
    let _i18n = {};
    let _pendingRevokeSerial = null;
    let _devicesLoaded = false;

    function _loadI18n() {
        const el = document.getElementById('est-i18n');
        if (!el) return {};
        try {
            return JSON.parse(el.textContent || '{}');
        } catch (_) {
            return {};
        }
    }

    function _tr(key, fallback) {
        return (_i18n && _i18n[key]) || fallback;
    }

    function _setText(id, text) {
        const el = document.getElementById(id);
        if (el) el.textContent = text;
    }

    function _formatDate(value) {
        if (!value) return '-';
        if (global.GadnetFormat && typeof global.GadnetFormat.dateTime === 'function') {
            return global.GadnetFormat.dateTime(value);
        }
        try {
            return new Date(value).toLocaleString();
        } catch (_) {
            return String(value);
        }
    }

    function _toastSuccess(msg) {
        if (global.Toast && typeof global.Toast.success === 'function') {
            global.Toast.success(msg);
        }
    }

    function _toastError(msg) {
        if (global.Toast && typeof global.Toast.error === 'function') {
            global.Toast.error(msg);
        }
    }

    async function _api(path, options) {
        const opts = options || {};
        const method = String(opts.method || 'GET').toUpperCase();
        if (global.APIClient && typeof global.APIClient.request === 'function') {
            return global.APIClient.request(method, path, opts);
        }
        const auth = global.GadnetAuth || (global.SharedAuthService && global.SharedAuthService.getInstance());
        if (auth && typeof auth.apiCall === 'function') {
            return auth.apiCall(path, opts);
        }
        throw new Error('API client unavailable');
    }

    function _clearElement(el) {
        while (el.firstChild) {
            el.removeChild(el.firstChild);
        }
    }

    function _makeBadge(text, variant) {
        const span = document.createElement('span');
        span.className = 'badge badge-' + (variant || 'neutral');
        span.textContent = text;
        return span;
    }

    function _makeCell(childOrText) {
        const td = document.createElement('td');
        if (typeof childOrText === 'string') {
            td.textContent = childOrText;
        } else if (childOrText) {
            td.appendChild(childOrText);
        }
        return td;
    }

    function _renderStatus(data) {
        const runtime = data.runtime || {};
        const cfg = data.config || {};
        const pqc = data.pqc || {};

        const dot = document.getElementById('est-runtime-dot');
        const badge = document.getElementById('est-runtime-badge');
        if (dot) {
            dot.className = 'verdict-dot';
            if (runtime.running) {
                dot.classList.add('verdict-dot--success');
            } else if (cfg.enabled) {
                dot.classList.add('verdict-dot--warning');
            } else {
                dot.classList.add('verdict-dot--neutral');
            }
        }
        if (badge) {
            if (runtime.running) {
                badge.className = 'badge badge-green';
                badge.textContent = _tr('running', 'Running');
            } else if (cfg.enabled) {
                badge.className = 'badge badge-yellow';
                badge.textContent = _tr('stopped', 'Stopped');
            } else {
                badge.className = 'badge badge-gray';
                badge.textContent = _tr('disabled', 'Disabled');
            }
        }

        _setText('est-base-url', data.est_base_url || '-');
        const baseUrl = data.est_base_url || 'https://pki.gadnet.lan:8447/.well-known/est';
        _setText(
            'est-guide-cacerts-cmd',
            `curl --insecure -sS '${baseUrl}/cacerts' | base64 -d | openssl pkcs7 -inform DER -print_certs -out gadnet-ca-chain.pem`
        );
        _setText(
            'est-guide-reenroll-cmd',
            `openssl req -new -sha256 -key est.key -subj '/CN=device.gadnet.lan' -outform DER | base64 > renew.csr.b64 && curl --fail-with-body --cacert gadnet-root-ca.pem --tlsv1.3 --curves X25519MLKEM768 --cert est-cert.pem --key est.key -H 'Content-Type: application/pkcs10' --data-binary @renew.csr.b64 '${baseUrl}/simplereenroll' -o est-cert-new.p7b`
        );
        _setText(
            'est-runtime-note',
            runtime.last_error
                ? runtime.last_error
                : `${_tr('port_label', 'Port')} ${runtime.port || cfg.port || 8447} • CERT_OPTIONAL`
        );

        const pqcBadge = document.getElementById('est-pqc-mode-badge');
        if (pqcBadge) {
            const isStrict = cfg.pqc_transport_mode === 'strict';
            pqcBadge.className = isStrict ? 'badge badge-purple' : 'badge badge-teal';
            pqcBadge.textContent = isStrict
                ? _tr('strict', 'Strict PQC Only')
                : _tr('hybrid', 'Hybrid ML-KEM');
        }
        const kemBadge = document.getElementById('est-kem-avail-badge');
        if (kemBadge) {
            kemBadge.className = pqc.kem_available ? 'badge badge-green' : 'badge badge-red';
            kemBadge.textContent = pqc.kem_available
                ? _tr('available', 'Available')
                : _tr('unavailable', 'Unavailable');
        }

        const groupsBox = document.getElementById('est-advertised-groups');
        if (groupsBox) {
            _clearElement(groupsBox);
            const advertised = Array.isArray(runtime.advertised_groups) ? runtime.advertised_groups : [];
            advertised.slice(0, 4).forEach((grp) => {
                const isPq = grp.indexOf('MLKEM') !== -1;
                groupsBox.appendChild(_makeBadge(grp, isPq ? 'purple' : 'gray'));
            });
        }
        _setText(
            'est-pqc-ratio-note',
            _tr('pqc_ratio_fmt', '{pq}/{total} enrollments over hybrid ML-KEM')
                .replace('{pq}', String(pqc.est_enrollments_hybrid_pqc || 0))
                .replace('{total}', String(pqc.est_enrollments_total || 0))
        );

        const pqCaBadge = document.getElementById('est-pq-ca-badge');
        if (pqCaBadge) {
            pqCaBadge.className = pqc.pq_ca_available ? 'badge badge-green' : 'badge badge-gray';
            pqCaBadge.textContent = pqc.pq_ca_available
                ? _tr('pq_ca_ready', 'ML-DSA-65 Intermediate ready')
                : _tr('pq_ca_missing', 'ML-DSA-65 chain unavailable');
        }
        const pqIssBadge = document.getElementById('est-pq-issuance-badge');
        if (pqIssBadge) {
            pqIssBadge.className = cfg.pq_issuance_enabled ? 'badge badge-purple' : 'badge badge-gray';
            pqIssBadge.textContent = cfg.pq_issuance_enabled
                ? _tr('enabled', 'Enabled')
                : _tr('disabled', 'Disabled');
        }
        _setText('est-pq-base-url', data.est_pq_base_url || '-');
        _setText(
            'est-pq-ca-note',
            cfg.pq_issuance_enabled
                ? _tr('pq_endpoint_on', 'Active at /.well-known/est/pq/')
                : _tr('pq_endpoint_off', 'PQ issuance disabled')
        );

        _setText('est-active-tokens-count', String(data.active_token_count ?? 0));
        _setText('est-certs-count', String(data.certificate_count ?? 0));

        const srcBadge = document.getElementById('est-config-source-badge');
        if (srcBadge) {
            srcBadge.className = 'badge badge-blue';
            const srcKey = cfg.source === 'override'
                ? 'source_override'
                : (cfg.source === 'system.conf' ? 'source_system' : 'source_default');
            srcBadge.textContent = _tr(srcKey, cfg.source || 'default');
        }

        _populateConfigForm(cfg, data.available_zones || [], pqc);
    }

    function _populateConfigForm(cfg, zones, pqc) {
        const enabledEl = document.getElementById('est-cfg-enabled');
        const pqIssEl = document.getElementById('est-cfg-pq-issuance');
        const reenrollEl = document.getElementById('est-cfg-reenroll');
        const bindMacEl = document.getElementById('est-cfg-bind-mac');
        const modeEl = document.getElementById('est-cfg-pqc-mode');
        const valEl = document.getElementById('est-cfg-validity');
        const ttlEl = document.getElementById('est-cfg-token-ttl');

        if (enabledEl) enabledEl.checked = !!cfg.enabled;
        if (pqIssEl) {
            pqIssEl.checked = !!cfg.pq_issuance_enabled;
            pqIssEl.disabled = !pqc.pq_ca_available;
        }
        if (reenrollEl) reenrollEl.checked = !!cfg.reenroll_enabled;
        if (bindMacEl) bindMacEl.checked = !!cfg.bind_source_mac;
        if (modeEl) modeEl.value = cfg.pqc_transport_mode || 'hybrid';
        if (valEl) valEl.value = String(cfg.cert_validity_days || 47);
        if (ttlEl) ttlEl.value = String(cfg.token_ttl_seconds || 900);

        const tokSigPq = document.getElementById('est-tok-sig-pq');
        if (tokSigPq) {
            tokSigPq.disabled = !(pqc.pq_ca_available && cfg.pq_issuance_enabled);
        }

        const zonesBox = document.getElementById('est-cfg-zones');
        if (zonesBox) {
            _clearElement(zonesBox);
            const selected = new Set(Array.isArray(cfg.allowed_zones) ? cfg.allowed_zones : []);
            zones.forEach((z) => {
                const label = document.createElement('label');
                label.className = 'est-zone-chip';
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.name = 'est-zone';
                cb.value = z.zone_id;
                cb.checked = selected.has(z.zone_id);
                const txt = document.createElement('span');
                txt.textContent = z.zone_name || z.zone_id;
                label.appendChild(cb);
                label.appendChild(txt);
                zonesBox.appendChild(label);
            });
        }
    }

    function _renderTokens(tokens) {
        const empty = document.getElementById('est-tokens-empty');
        const table = document.getElementById('est-tokens-table');
        const tbody = document.getElementById('est-tokens-tbody');
        if (!tbody || !table || !empty) return;

        _clearElement(tbody);
        if (!tokens.length) {
            empty.classList.remove('hidden');
            table.classList.add('hidden');
            return;
        }
        empty.classList.add('hidden');
        table.classList.remove('hidden');

        tokens.forEach((tok) => {
            const tr = document.createElement('tr');

            const idCode = document.createElement('code');
            idCode.className = 'est-mono';
            idCode.textContent = tok.token_id;
            tr.appendChild(_makeCell(idCode));

            const cnWrap = document.createElement('div');
            const cnMain = document.createElement('div');
            cnMain.className = 'est-cell-primary';
            cnMain.textContent = tok.common_name;
            cnWrap.appendChild(cnMain);
            const sans = [].concat(tok.san_domains || [], tok.san_ips || []);
            if (sans.length) {
                const sanSub = document.createElement('div');
                sanSub.className = 'est-cell-sub est-mono';
                sanSub.textContent = sans.join(', ');
                cnWrap.appendChild(sanSub);
            }
            tr.appendChild(_makeCell(cnWrap));

            const devWrap = document.createElement('div');
            if (tok.device_mac) {
                if (tok.device_name) {
                    const dn = document.createElement('div');
                    dn.className = 'est-cell-primary';
                    dn.textContent = tok.device_name;
                    devWrap.appendChild(dn);
                }
                const dm = document.createElement('code');
                dm.className = 'est-mono';
                dm.textContent = tok.device_mac;
                devWrap.appendChild(dm);
            } else {
                devWrap.textContent = _tr('unbound', 'Unbound');
            }
            tr.appendChild(_makeCell(devWrap));

            const badgeWrap = document.createElement('div');
            badgeWrap.className = 'est-cell-badges';
            badgeWrap.appendChild(_makeBadge(tok.profile, 'blue'));
            badgeWrap.appendChild(
                _makeBadge(
                    tok.signature_algorithm === 'pq' ? 'ML-DSA-65' : 'ECDSA',
                    tok.signature_algorithm === 'pq' ? 'purple' : 'gray'
                )
            );
            tr.appendChild(_makeCell(badgeWrap));

            tr.appendChild(_makeCell(_formatDate(tok.expires_at)));

            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'btn btn-danger btn-sm';
            btn.textContent = _tr('revoke', 'Revoke');
            btn.setAttribute('data-revoke-token', tok.token_id);
            tr.appendChild(_makeCell(btn));

            tbody.appendChild(tr);
        });
    }

    function _renderCerts(certs) {
        const empty = document.getElementById('est-certs-empty');
        const table = document.getElementById('est-certs-table');
        const tbody = document.getElementById('est-certs-tbody');
        if (!tbody || !table || !empty) return;

        _clearElement(tbody);
        if (!certs.length) {
            empty.classList.remove('hidden');
            table.classList.add('hidden');
            return;
        }
        empty.classList.add('hidden');
        table.classList.remove('hidden');

        certs.forEach((cert) => {
            const tr = document.createElement('tr');

            const cnWrap = document.createElement('div');
            const cnMain = document.createElement('div');
            cnMain.className = 'est-cell-primary';
            cnMain.textContent = cert.common_name;
            cnWrap.appendChild(cnMain);
            const sans = [].concat(cert.san_domains || [], cert.san_ips || []);
            if (sans.length) {
                const sanSub = document.createElement('div');
                sanSub.className = 'est-cell-sub est-mono';
                sanSub.textContent = sans.join(', ');
                cnWrap.appendChild(sanSub);
            }
            if (cert.renewed_from) {
                const ren = document.createElement('div');
                ren.className = 'est-cell-sub';
                ren.textContent = `${_tr('renewed_from', 'Renewed from')} #${cert.renewed_from.slice(0, 12)}…`;
                cnWrap.appendChild(ren);
            }
            tr.appendChild(_makeCell(cnWrap));

            const devWrap = document.createElement('div');
            if (cert.device_mac) {
                if (cert.device_name) {
                    const dn = document.createElement('div');
                    dn.className = 'est-cell-primary';
                    dn.textContent = cert.device_name;
                    devWrap.appendChild(dn);
                }
                const dm = document.createElement('code');
                dm.className = 'est-mono';
                dm.textContent = cert.device_mac;
                devWrap.appendChild(dm);
            } else {
                devWrap.textContent = _tr('unbound', 'Unbound');
            }
            tr.appendChild(_makeCell(devWrap));

            const serCode = document.createElement('code');
            serCode.className = 'est-mono';
            serCode.title = cert.serial_number;
            serCode.textContent = cert.serial_number.length > 16
                ? cert.serial_number.slice(0, 14) + '…'
                : cert.serial_number;
            tr.appendChild(_makeCell(serCode));

            const cryptoWrap = document.createElement('div');
            cryptoWrap.className = 'est-cell-badges';
            cryptoWrap.appendChild(_makeBadge(cert.profile, 'blue'));
            cryptoWrap.appendChild(
                _makeBadge(
                    cert.signature_algorithm === 'pq' ? 'ML-DSA-65' : 'ECDSA',
                    cert.signature_algorithm === 'pq' ? 'purple' : 'gray'
                )
            );
            if (cert.negotiated_tls_group) {
                cryptoWrap.appendChild(
                    _makeBadge(cert.negotiated_tls_group, cert.hybrid_pqc ? 'teal' : 'gray')
                );
            }
            tr.appendChild(_makeCell(cryptoWrap));

            const stVariant = cert.status === 'active'
                ? 'green'
                : (cert.status === 'revoked' ? 'red' : 'yellow');
            tr.appendChild(_makeCell(_makeBadge(_tr(cert.status, cert.status), stVariant)));

            tr.appendChild(_makeCell(_formatDate(cert.expires_at)));

            const actWrap = document.createElement('div');
            if (cert.status === 'active') {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'btn btn-danger btn-sm';
                btn.textContent = _tr('revoke', 'Revoke');
                btn.setAttribute('data-revoke-cert', cert.serial_number);
                actWrap.appendChild(btn);
            } else {
                actWrap.textContent = '-';
            }
            tr.appendChild(_makeCell(actWrap));

            tbody.appendChild(tr);
        });
    }

    async function _loadDevices() {
        if (_devicesLoaded) return;
        const select = document.getElementById('est-tok-device');
        if (!select) return;
        try {
            const resp = await _api('/devices?limit=500', { method: 'GET' });
            const list = (resp && (resp.devices || resp.data)) || [];
            list.forEach((d) => {
                const mac = String(d.mac_address || d.mac || '').toLowerCase();
                if (!mac) return;
                const name = String(d.name || d.hostname || '').trim();
                const zone = String(d.zone || '').trim();
                const ip = String(d.ip_address || d.ip || '').trim();
                const opt = document.createElement('option');
                opt.value = mac;
                opt.dataset.name = name;
                opt.dataset.ip = ip;
                opt.textContent = [name || mac, mac, zone].filter(Boolean).join(' • ');
                select.appendChild(opt);
            });
            _devicesLoaded = true;
        } catch (_) {
        }
    }

    async function refresh() {
        const errBox = document.getElementById('est-error');
        const errDetail = document.getElementById('est-error-detail');
        try {
            const [statusData, tokensData, certsData] = await Promise.all([
                _api('/est/status', { method: 'GET' }),
                _api('/est/tokens', { method: 'GET' }),
                _api('/est/certificates', { method: 'GET' }),
            ]);
            if (errBox) errBox.classList.add('hidden');
            _renderStatus(statusData || {});
            _renderTokens((tokensData && tokensData.tokens) || []);
            _renderCerts((certsData && certsData.certificates) || []);
            if (global.PageFreshness && typeof global.PageFreshness.mark === 'function') {
                global.PageFreshness.mark('page-last-updated');
            }
        } catch (err) {
            if (errBox) errBox.classList.remove('hidden');
            if (errDetail) errDetail.textContent = (err && err.message) || 'Request failed';
        }
    }

    function _dismissSecret() {
        ['est-secret-username', 'est-secret-password', 'est-secret-enroll-url', 'est-secret-csr-cmd', 'est-secret-curl-cmd'].forEach(
            (id) => _setText(id, '')
        );
        const panel = document.getElementById('est-secret-panel');
        if (panel) panel.classList.add('hidden');
    }

    function _showSecret(res) {
        _setText('est-secret-username', res.username || '');
        _setText('est-secret-password', res.secret || '');
        _setText('est-secret-enroll-url', res.enroll_url || '');
        _setText('est-secret-csr-cmd', res.openssl_csr_cmd || '');
        _setText('est-secret-curl-cmd', res.curl_enroll_cmd || '');
        const panel = document.getElementById('est-secret-panel');
        if (panel) panel.classList.remove('hidden');
    }

    async function _copyText(text) {
        try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(text);
                _toastSuccess(_tr('copied', 'Copied to clipboard'));
                return;
            }
        } catch (_) {}
        _toastError(_tr('copy_failed', 'Could not copy to clipboard'));
    }

    function _wireEvents() {
        const refreshBtn = document.getElementById('est-refresh-btn');
        if (refreshBtn && refreshBtn.dataset.wired !== '1') {
            refreshBtn.dataset.wired = '1';
            refreshBtn.addEventListener('click', refresh);
        }

        const copyUrlBtn = document.getElementById('est-copy-url-btn');
        if (copyUrlBtn && copyUrlBtn.dataset.wired !== '1') {
            copyUrlBtn.dataset.wired = '1';
            copyUrlBtn.addEventListener('click', () => {
                const el = document.getElementById('est-base-url');
                if (el && el.textContent && el.textContent !== '-') {
                    _copyText(el.textContent);
                }
            });
        }

        const cfgForm = document.getElementById('est-config-form');
        if (cfgForm && cfgForm.dataset.wired !== '1') {
            cfgForm.dataset.wired = '1';
            cfgForm.addEventListener('submit', async (ev) => {
                ev.preventDefault();
                const zones = Array.from(document.querySelectorAll('#est-cfg-zones input[name="est-zone"]:checked')).map(
                    (el) => el.value
                );
                const payload = {
                    enabled: !!document.getElementById('est-cfg-enabled')?.checked,
                    pqc_transport_mode: document.getElementById('est-cfg-pqc-mode')?.value || 'hybrid',
                    pq_issuance_enabled: !!document.getElementById('est-cfg-pq-issuance')?.checked,
                    allowed_zones: zones,
                    reenroll_enabled: !!document.getElementById('est-cfg-reenroll')?.checked,
                    cert_validity_days: Number(document.getElementById('est-cfg-validity')?.value || 47),
                    token_ttl_seconds: Number(document.getElementById('est-cfg-token-ttl')?.value || 900),
                    bind_source_mac: !!document.getElementById('est-cfg-bind-mac')?.checked,
                };
                try {
                    await (
                        global.GadnetStepUp
                            ? global.GadnetStepUp.send('PUT', '/admin/api/est/config', payload)
                            : _api('/est/config', {
                                method: 'PUT',
                                body: JSON.stringify(payload),
                            })
                    );
                    _setText('est-cfg-status', _tr('saved', 'EST settings saved and applied'));
                    _toastSuccess(_tr('saved', 'EST settings saved and applied'));
                    await refresh();
                } catch (err) {
                    const msg = (err && err.message) || 'Failed to save EST settings';
                    _setText('est-cfg-status', msg);
                    _toastError(msg);
                }
            });
        }

        const devSelect = document.getElementById('est-tok-device');
        if (devSelect && devSelect.dataset.wired !== '1') {
            devSelect.dataset.wired = '1';
            devSelect.addEventListener('change', () => {
                const opt = devSelect.options[devSelect.selectedIndex];
                const macInput = document.getElementById('est-tok-mac');
                const cnInput = document.getElementById('est-tok-cn');
                const ipInput = document.getElementById('est-tok-san-ip');
                if (macInput) macInput.value = devSelect.value || '';
                if (opt && opt.dataset.name && cnInput && !cnInput.value) {
                    const host = (global.GADNET_HOSTNAME || 'gadnet.lan').replace(/^\.+|\.+$/g, '');
                    const label = opt.dataset.name.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
                    if (label) cnInput.value = `${label}.${host}`;
                }
                if (opt && opt.dataset.ip && ipInput && !ipInput.value) {
                    ipInput.value = opt.dataset.ip;
                }
            });
        }

        const tokForm = document.getElementById('est-token-form');
        if (tokForm && tokForm.dataset.wired !== '1') {
            tokForm.dataset.wired = '1';
            tokForm.addEventListener('submit', async (ev) => {
                ev.preventDefault();
                const splitCsv = (val) => String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
                const devSelectEl = document.getElementById('est-tok-device');
                const selectedOpt = devSelectEl ? devSelectEl.options[devSelectEl.selectedIndex] : null;
                const ttlRaw = document.getElementById('est-tok-ttl')?.value;
                const valRaw = document.getElementById('est-tok-validity')?.value;
                const payload = {
                    common_name: (document.getElementById('est-tok-cn')?.value || '').trim(),
                    device_mac: (document.getElementById('est-tok-mac')?.value || '').trim() || null,
                    device_name: (selectedOpt && selectedOpt.dataset.name) || '',
                    profile: document.getElementById('est-tok-profile')?.value || 'client',
                    signature_algorithm: document.getElementById('est-tok-sig')?.value || 'classical',
                    san_domains: splitCsv(document.getElementById('est-tok-san-dns')?.value),
                    san_ips: splitCsv(document.getElementById('est-tok-san-ip')?.value),
                    bind_source_mac: !!document.getElementById('est-tok-bind-mac')?.checked,
                };
                if (ttlRaw) payload.ttl_seconds = Number(ttlRaw);
                if (valRaw) payload.validity_days = Number(valRaw);

                try {
                    const res = await (
                        global.GadnetStepUp
                            ? global.GadnetStepUp.send('POST', '/admin/api/est/tokens', payload)
                            : _api('/est/tokens', {
                                method: 'POST',
                                body: JSON.stringify(payload),
                            })
                    );
                    _showSecret(res);
                    _setText('est-tok-form-status', _tr('token_created', 'One-time EST token generated'));
                    _toastSuccess(_tr('token_created', 'One-time EST token generated'));
                    await refresh();
                } catch (err) {
                    const msg = (err && err.message) || 'Failed to generate EST token';
                    _setText('est-tok-form-status', msg);
                    _toastError(msg);
                }
            });
        }

        const pageRoot = document.querySelector('.est-server-page');
        if (pageRoot && pageRoot.dataset.copyWired !== '1') {
            pageRoot.dataset.copyWired = '1';
            pageRoot.addEventListener('click', (ev) => {
                const btn = ev.target.closest('[data-copy-target]');
                if (!btn) return;
                const target = document.getElementById(btn.getAttribute('data-copy-target'));
                if (target && target.textContent) {
                    _copyText(target.textContent);
                }
            });
        }

        const dismissBtn = document.getElementById('est-secret-dismiss-btn');
        if (dismissBtn && dismissBtn.dataset.wired !== '1') {
            dismissBtn.dataset.wired = '1';
            dismissBtn.addEventListener('click', _dismissSecret);
        }

        const tokensTable = document.getElementById('est-tokens-table');
        if (tokensTable && tokensTable.dataset.wired !== '1') {
            tokensTable.dataset.wired = '1';
            tokensTable.addEventListener('click', async (ev) => {
                const btn = ev.target.closest('[data-revoke-token]');
                if (!btn) return;
                const tokenId = btn.getAttribute('data-revoke-token');
                try {
                    await (
                        global.GadnetStepUp
                            ? global.GadnetStepUp.send('DELETE', `/admin/api/est/tokens/${encodeURIComponent(tokenId)}`)
                            : _api(`/est/tokens/${encodeURIComponent(tokenId)}`, { method: 'DELETE' })
                    );
                    _toastSuccess(_tr('token_revoked', 'EST token revoked'));
                    await refresh();
                } catch (err) {
                    _toastError((err && err.message) || 'Revocation failed');
                }
            });
        }

        const certsTable = document.getElementById('est-certs-table');
        const dialog = document.getElementById('est-revoke-dialog');
        if (certsTable && certsTable.dataset.wired !== '1') {
            certsTable.dataset.wired = '1';
            certsTable.addEventListener('click', (ev) => {
                const btn = ev.target.closest('[data-revoke-cert]');
                if (!btn) return;
                _pendingRevokeSerial = btn.getAttribute('data-revoke-cert');
                _setText(
                    'est-revoke-dialog-text',
                    `${_tr('revoke_confirm_prefix', 'Revoking serial')} ${_pendingRevokeSerial} ${_tr('revoke_confirm_suffix', 'adds it to the CRL and blocks mTLS re-enrollment.')}`
                );
                if (dialog && typeof dialog.showModal === 'function') {
                    dialog.showModal();
                }
            });
        }

        const revCancel = document.getElementById('est-revoke-cancel');
        if (revCancel && revCancel.dataset.wired !== '1') {
            revCancel.dataset.wired = '1';
            revCancel.addEventListener('click', () => {
                _pendingRevokeSerial = null;
                if (dialog && dialog.open) dialog.close();
            });
        }

        const revConfirm = document.getElementById('est-revoke-confirm');
        if (revConfirm && revConfirm.dataset.wired !== '1') {
            revConfirm.dataset.wired = '1';
            revConfirm.addEventListener('click', async () => {
                if (!_pendingRevokeSerial) return;
                const serial = _pendingRevokeSerial;
                _pendingRevokeSerial = null;
                if (dialog && dialog.open) dialog.close();
                try {
                    await _api(`/est/certificates/${encodeURIComponent(serial)}`, { method: 'DELETE' });
                    _toastSuccess(_tr('cert_revoked', 'EST certificate revoked'));
                    await refresh();
                } catch (err) {
                    _toastError((err && err.message) || 'Revocation failed');
                }
            });
        }
    }

    function start() {
        stop();
        _i18n = _loadI18n();
        _devicesLoaded = false;
        _dismissSecret();
        _wireEvents();
        _loadDevices();
        refresh();
        _refreshTimer = global.setInterval(refresh, REFRESH_MS);
    }

    function stop() {
        if (_refreshTimer !== null) {
            global.clearInterval(_refreshTimer);
            _refreshTimer = null;
        }
        _dismissSecret();
    }

    if (global.registerPageBootstrap) {
        global.registerPageBootstrap('est', start, stop);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }

    global.ESTAdmin = { refresh, start, stop };
})(window);
