(function () {
    'use strict';

    const CACHE_KEY_OVERVIEW = 'anomaly:overview';
    const CACHE_OPTS = {};

    const SWR_KEY_STATS = 'anomaly:stats:resp';
    const SWR_KEY_ALERTS = 'anomaly:alerts:resp';
    const SWR_KEY_IPS_CONFIG = 'anomaly:ips:config:resp';
    const SWR_KEY_IPS_BLOCKED = 'anomaly:ips:blocked:resp';

    function invalidateOverviewCaches() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(CACHE_KEY_OVERVIEW);
        window.InstantCache.invalidate(SWR_KEY_STATS);
        window.InstantCache.invalidate(SWR_KEY_ALERTS);
    }

    function invalidateIpsCaches() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(SWR_KEY_IPS_CONFIG);
        window.InstantCache.invalidate(SWR_KEY_IPS_BLOCKED);
    }

    function el(id) { return document.getElementById(id); }
    function setText(node, text) { if (node) node.textContent = text == null ? '' : String(text); }
    function show(node) { if (node) node.hidden = false; }
    function hide(node) { if (node) node.hidden = true; }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function fmtDateTime(ts) {
        if (!ts) return '';
        const fmt = window.GadnetFormat;
        if (fmt && typeof fmt.dateTime === 'function') {
            return fmt.dateTime(ts, { dateStyle: 'medium', timeStyle: 'medium' });
        }
        try { return new Date(ts).toLocaleString(); } catch (_e) { return String(ts); }
    }

    function fmtRelativeTime(ts) {
        if (!ts) return '';
        const date = new Date(ts);
        if (isNaN(date.getTime())) return '';
        
        const now = new Date();
        const diffSec = Math.floor((now.getTime() - date.getTime()) / 1000);
        
        if (diffSec >= 0 && diffSec < 86400) {
            if (diffSec < 60) return _('admin.anomaly.justNow', 'just now');
            const diffMin = Math.floor(diffSec / 60);
            if (diffMin < 60) return diffMin + ' ' + _('admin.anomaly.minutesAgo', 'min ago');
            const diffHours = Math.floor(diffMin / 60);
            return diffHours + ' ' + _('admin.anomaly.hoursAgo', 'h ago');
        }
        
        return fmtDateTime(ts);
    }

    function fmtHours(h) {
        if (h == null || isNaN(h)) return '-';
        if (h < 1) return (h * 60).toFixed(0) + ' min';
        return h.toFixed(1) + ' h';
    }

    function fmtScore(s) {
        if (s == null || isNaN(s)) return '-';
        return s.toFixed(3);
    }

    function fmtPct(x) {
        if (x == null || isNaN(x)) return '-';
        return (x * 100).toFixed(1) + ' %';
    }

    function fmtPsi(x) {
        if (x == null || isNaN(x)) return '-';
        return x.toFixed(3);
    }

    function fmtConfidence(x) {
        if (x == null || isNaN(x)) return '-';
        return (x * 100).toFixed(0) + ' %';
    }

    function fmtInt(x) {
        if (x == null || isNaN(x)) return '-';
        return String(x | 0);
    }

    let pageSignal = undefined;

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    async function getJSON(path, swrOpts) {
        if (mockOn()) {
            const m = window.MockDataService;
            if (path.indexOf('/anomaly/ips/config') !== -1) return m.fetch('anomaly-ips-config', path);
            if (path.indexOf('/anomaly/ips/blocked') !== -1) return m.fetch('anomaly-ips-blocked', path);
            if (path.indexOf('/anomaly/stats') !== -1) return m.fetch('anomaly-stats', path);
            if (path.indexOf('/anomaly/alerts') !== -1) return m.fetch('anomaly-alerts', path);
        }
        if (window.APIClient && typeof window.APIClient.get === 'function') {
            return await window.APIClient.get(
                path,
                Object.assign(
                    { absolute: true, silentError: true, signal: pageSignal },
                    swrOpts || {}
                )
            );
        }
        const headers = { 'Accept': 'application/json' };
        const resp = await fetch(path,
            { headers: headers, credentials: 'same-origin', signal: pageSignal });
        if (!resp.ok) {
            let text = '';
            try { text = await resp.text(); } catch (_e) { }
            throw new Error('HTTP ' + resp.status + (text ? ': ' + text.slice(0, 160) : ''));
        }
        return resp.json();
    }

    async function postJSON(path, body) {
        if (mockOn()) {
            const m = window.MockDataService;
            const fb = path.match(/\/anomaly\/alerts\/(.+)\/feedback$/);
            if (fb) return m.submitAlertFeedback(decodeURIComponent(fb[1]), (body || {}).classification);
            const rs = path.match(/\/anomaly\/alerts\/(.+)\/resolve$/);
            if (rs) return m.resolveAlert(decodeURIComponent(rs[1]));
            if (path.indexOf('/anomaly/training/baseline') !== -1) return { success: true };
            const rel = path.match(/\/anomaly\/ips\/blocked\/(.+)\/release$/);
            if (rel) return m.releaseBlockedDevice(decodeURIComponent(rel[1]));
        }
        return await window.APIClient.post(path, body || {},
            { absolute: true, silentError: true });
    }

    async function putJSON(path, body) {
        if (mockOn() && path.indexOf('/anomaly/ips/config') !== -1) {
            return window.MockDataService.updateIpsConfig(body || {});
        }
        return await window.APIClient.put(path, body || {},
            { absolute: true, silentError: true });
    }

    function toast(kind, msg) {
        if (window.Toast && typeof window.Toast[kind] === 'function') {
            window.Toast[kind](msg);
            return;
        }
        try { console.info('[anomaly] ' + kind + ': ' + msg); } catch (_e) { }
    }

    function severityBadgeClass(severity) {
        switch (String(severity || '').toLowerCase()) {
            case 'critical': return 'badge badge-red';
            case 'high': return 'badge badge-red';
            case 'medium': return 'badge badge-yellow';
            case 'low': return 'badge badge-green';
            default: return 'badge badge-neutral';
        }
    }

    function distributionChips(target, distribution, label) {
        if (!target) return;
        target.replaceChildren();
        const keys = distribution ? Object.keys(distribution) : [];
        if (keys.length === 0) {
            target.textContent = '-';
            return;
        }
        keys.sort();
        keys.forEach(function (k) {
            const chip = document.createElement('span');
            chip.className = 'badge badge-neutral';
            chip.textContent = (label ? label(k) : k) + ': ' + (distribution[k] | 0);
            chip.title = k;
            target.appendChild(chip);
            target.appendChild(document.createTextNode(' '));
        });
    }

    function renderStats(s) {
        if (!s) return;

        const mlBadge = el('anomaly-ml-enabled-badge');
        if (mlBadge) {
            mlBadge.textContent = s.ml_enabled ? _('admin.anomaly.mlEnabled', 'Enabled') : _('admin.anomaly.mlDisabled', 'Disabled');
            mlBadge.className = 'badge ' + (s.ml_enabled ? 'badge-green' : 'badge-neutral');
        }
        const trainedBadge = el('anomaly-model-trained-badge');
        const partial = (s.model_cohorts_warming || 0) > 0;
        const cohortCount = s.model_cohorts_total
            ? ' (' + s.model_cohorts_trained + '/' + s.model_cohorts_total + ')' : '';
        if (trainedBadge) {
            trainedBadge.textContent = !s.ml_enabled ? _('admin.anomaly.mlDisabled', 'Disabled') : s.model_trained
                ? _('admin.anomaly.trained', 'Trained') + cohortCount
                : _('admin.anomaly.warming', 'Warming up');
            trainedBadge.className = 'badge ' + (!s.ml_enabled ? 'badge-neutral' : s.model_trained && !partial ? 'badge-green' : 'badge-yellow');
        }
        setText(el('anomaly-system-status'), s.system_status || '-');
        const gaps = el('anomaly-assessment-gaps');
        if (gaps) {
            const evictions = s.model_cohort_evictions || 0;
            const parts = [];
            if (s.tier2_unassessed) {
                parts.push(_('admin.anomaly.unassessed', 'Events without ML assessment (learning, errors or unsupported data):')
                    + ' ' + fmtInt(s.tier2_unassessed || 0));
            }
            if (evictions > 0) {
                parts.push(_('admin.anomaly.cohortEvictions', 'Device baselines evicted (raise ML_ANOMALY_MAX_COHORTS):')
                    + ' ' + fmtInt(evictions));
            }
            gaps.hidden = parts.length === 0;
            gaps.textContent = parts.join(' | ');
        }
        if (s.model_cohorts_total) {
            setText(el('anomaly-score-description'), _('admin.anomaly.separateScores', 'Scores are tracked separately for each baseline.'));
        }
        setText(el('monitoring-model-status'), !s.ml_enabled
            ? _('admin.anomaly.mlDisabled', 'Disabled')
            : s.model_trained ? _('admin.anomaly.trained', 'Trained') + cohortCount : _('admin.anomaly.warming', 'Warming up'));
        setText(el('monitoring-active-alerts'), fmtInt(s.active_alerts));

        setText(el('anomaly-samples-seen'), fmtInt(s.model_samples_seen));

        setText(el('anomaly-model-age'), fmtHours(s.model_age_hours));
        const staleBadge = el('anomaly-stale-badge');
        if (staleBadge) {
            if (s.model_stale) show(staleBadge);
            else hide(staleBadge);
        }
        setText(
            el('anomaly-last-update-text'),
            s.model_last_update
                ? _('admin.anomaly.lastUpdate', 'Last update: ') + fmtDateTime(s.model_last_update)
                : _('admin.anomaly.neverTrained', 'Never trained')
        );

        setText(el('anomaly-drift-psi'), fmtPsi(s.model_drift_psi));
        const driftBadge = el('anomaly-drift-badge');
        if (driftBadge) {
            if (s.model_drift_detected) {
                driftBadge.textContent = _('admin.anomaly.driftDetected', 'Drift detected');
                driftBadge.className = 'badge badge-yellow';
            } else if (s.model_drift_psi == null) {
                driftBadge.textContent = _('admin.anomaly.driftNa', 'No baseline yet');
                driftBadge.className = 'badge badge-neutral';
            } else {
                driftBadge.textContent = _('admin.anomaly.driftStable', 'Stable');
                driftBadge.className = 'badge badge-green';
            }
        }
        setText(
            el('anomaly-drift-alerts-text'),
            _('admin.anomaly.driftAlerts', 'Drift alerts: ') + fmtInt(s.model_drift_alerts || 0)
        );

        setText(el('anomaly-score-p50'), fmtScore(s.model_score_p50));
        setText(el('anomaly-score-p95'), fmtScore(s.model_score_p95));

        setText(el('anomaly-feedback-rate'), fmtPct(s.feedback_rate));
        const fpCount = s.feedback_false_positives || 0;
        setText(
            el('anomaly-feedback-fp-count'),
            _('admin.anomaly.feedbackFp', 'False positives recorded: ') + fmtInt(fpCount)
        );

        setText(el('anomaly-total-alerts'), fmtInt(s.total_alerts));
        setText(el('anomaly-active-alerts'), fmtInt(s.active_alerts));
        setText(el('anomaly-resolved-alerts'), fmtInt(s.resolved_alerts));
        setText(el('anomaly-tier2-anomalies'), fmtInt(s.tier2_anomalies));
        setText(el('anomaly-tier2-normal'), fmtInt(s.tier2_normal));

        distributionChips(el('anomaly-severity-distribution'), s.severity_distribution, severityLabel);
        distributionChips(el('anomaly-type-distribution'), s.type_distribution, typeLabel);
    }

    function buildActionsCell(alert) {
        const td = document.createElement('td');
        td.className = 'anomaly-actions';

        function makeBtn(label, action, variant) {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'btn btn-sm anomaly-action';
            if (variant) b.classList.add(variant);
            b.textContent = label;
            b.setAttribute('data-alert-id', alert.id);
            b.setAttribute('data-action', action);
            if (alert.resolved) b.disabled = true;
            return b;
        }

        td.appendChild(makeBtn(window.GadnetAnomalyWorkspace.copy('Expected activity', 'To zwykła aktywność'), 'feedback-fp'));
        td.appendChild(document.createTextNode(' '));
        td.appendChild(makeBtn(window.GadnetAnomalyWorkspace.copy('Looks suspicious', 'To wygląda podejrzanie'), 'feedback-tp'));
        td.appendChild(document.createTextNode(' '));
        td.appendChild(makeBtn(window.GadnetAnomalyWorkspace.copy('Close event', 'Zamknij zdarzenie'), 'resolve'));

        return td;
    }

    function featureLabels(keys) {
        const map = {
            hour: _('admin.anomaly.feat.hour', 'Time of day'),
            day_of_week: _('admin.anomaly.feat.dayOfWeek', 'Day of week'),
            is_weekend: _('admin.anomaly.feat.isWeekend', 'Weekend'),
            is_night: _('admin.anomaly.feat.isNight', 'Night-time'),
            is_business_hours: _('admin.anomaly.feat.isBusinessHours', 'Business hours'),
            source_ip_hash: _('admin.anomaly.feat.sourceIp', 'Source address'),
            dest_ip_hash: _('admin.anomaly.feat.destIp', 'Destination address'),
            bandwidth: _('admin.anomaly.feat.bandwidth', 'Bandwidth'),
            connections: _('admin.anomaly.feat.connections', 'Connection count'),
            packet_loss: _('admin.anomaly.feat.packetLoss', 'Packet loss'),
            latency: _('admin.anomaly.feat.latency', 'Latency'),
            event_type: _('admin.anomaly.feat.eventType', 'Event type'),
            severity: _('admin.anomaly.feat.severity', 'Severity'),
            zone: _('admin.anomaly.feat.zone', 'Zone'),
            value: _('admin.anomaly.feat.value', 'Metric value'),
            duration: _('admin.anomaly.feat.duration', 'Duration'),
            connections_per_second: _('admin.anomaly.feat.connectionRate', 'New connections/s'),
            download_rate_mibps: _('admin.anomaly.feat.downloadRate', 'Download (MiB/s)').replace(' (MiB/s)', ''),
            upload_rate_mibps: _('admin.anomaly.feat.uploadRate', 'Upload (MiB/s)').replace(' (MiB/s)', ''),
            router_rx_mibps: _('admin.anomaly.feat.downloadRate', 'Download (MiB/s)').replace(' (MiB/s)', ''),
            destinations: _('Destinations', 'Destinations')
        };
        return (keys || []).map(function (key) {
            const scoped = /^(local|internet)_(.+)$/.exec(key);
            if (scoped && map[scoped[2]]) {
                const scope = scoped[1] === 'local'
                    ? _('Local network', 'Local network')
                    : _('Internet', 'Internet');
                return scope + ' · ' + map[scoped[2]];
            }
            return map[key] || key;
        });
    }

    function observedVsBaseline(label, metric, observed, baseline) {
        const format = window.GadnetAnomalyWorkspace.formatMeasurement;
        return label + ' · ' + format(metric, observed)
            + ' ' + _('admin.anomaly.evidenceVsBaseline', 'vs baseline')
            + ' ' + format(metric, baseline);
    }

    function typeLabel(value) {
        const map = {
            traffic_spike: _('admin.anomaly.type.trafficSpike', 'Traffic spike'),
            unusual_pattern: _('admin.anomaly.type.unusualPattern', 'Unusual pattern'),
            behavioral_change: _('admin.anomaly.type.behavioralChange', 'Behavioural change'),
            device_anomaly: _('admin.anomaly.type.deviceAnomaly', 'Device anomaly'),
            network_anomaly: _('admin.anomaly.type.networkAnomaly', 'Network anomaly'),
            security_threat: _('admin.anomaly.type.securityThreat', 'Security threat'),
            performance_degradation: _('admin.anomaly.type.performance', 'Performance degradation'),
            tls_fingerprint_blocked: _('admin.anomaly.type.tlsFingerprint', 'TLS fingerprint blocked')
        };
        return map[value] || value || '-';
    }

    function severityLabel(value) {
        const map = {
            low: _('admin.anomaly.sev.low', 'Low'),
            medium: _('admin.anomaly.sev.medium', 'Medium'),
            high: _('admin.anomaly.sev.high', 'High'),
            critical: _('admin.anomaly.sev.critical', 'Critical')
        };
        return map[value] || value || '-';
    }

    function ruleLabel(value) {
        const map = {
            threshold_breach: _('admin.anomaly.rule.thresholdBreach', 'Critical threshold breach'),
            brute_force: _('admin.anomaly.rule.bruteForce', 'Brute force'),
            port_scan: _('admin.anomaly.rule.portScan', 'Port scan'),
            volumetric_flood: _('admin.anomaly.rule.volumetricFlood', 'Volumetric flood'),
            exfiltration_shape: _('admin.anomaly.rule.exfiltrationShape', 'Exfiltration shape'),
            zscore_outlier: _('admin.anomaly.rule.zscoreOutlier', 'Statistical outlier'),
            admin_access_dropped: _('Repeated connections blocked at the admin listener', 'Repeated connections blocked at the admin listener')
        };
        return map[value] || value || '-';
    }

    function subjectCellText(subject) {
        if (!subject) return '-';
        if (subject.kind === 'router') return _('admin.anomaly.subjectRouter', 'Router');
        return subject.label || subject.hostname || subject.mac || subject.ip || '-';
    }

    function subjectTitle(subject) {
        if (!subject || subject.kind === 'router') return '';
        const bits = [];
        if (subject.ip) bits.push('IP: ' + subject.ip);
        if (subject.mac) bits.push('MAC: ' + subject.mac);
        if (subject.zone) bits.push(_('admin.anomaly.subjectZone', 'Zone:') + ' ' + subject.zone);
        if (subject.device_type) bits.push(_('admin.anomaly.subjectDeviceType', 'Type:') + ' ' + subject.device_type);
        return bits.join(' | ');
    }

    function buildDetailRow(alert, detailRowId) {
        const meta = alert.metadata || {};
        const tr = document.createElement('tr');
        tr.id = detailRowId;
        tr.className = 'anomaly-detail-row';
        tr.hidden = true;

        const cell = document.createElement('td');
        cell.setAttribute('colspan', '5');

        function line(label, value) {
            if (value == null || value === '' || value === '-') return;
            const p = document.createElement('div');
            p.className = 'anomaly-detail-line';
            const strong = document.createElement('strong');
            strong.textContent = label.replace(/:\s*$/, '') + ':';
            p.appendChild(strong);
            const content = document.createElement('span');
            content.className = 'anomaly-detail-value';
            content.textContent = String(value);
            p.appendChild(content);
            cell.appendChild(p);
        }

        const workspace = window.GadnetAnomalyWorkspace;
        const event = meta.event || {};
        const tier1 = meta.tier1;
        const stat = tier1?.rule === 'zscore_outlier' && tier1.detail;
        line(_('admin.anomaly.detailDescription', 'What was detected:'), stat
            ? observedVsBaseline(featureLabels([tier1.metric])[0], tier1.metric, tier1.observed, stat.baseline_mean)
            : workspace.describe(alert).summary);
        const geo = meta.destination_country || event;
        const country = workspace.destinationCountry(geo);
        line(workspace.copy('Destination country', 'Kraj docelowy'), country);
        if (country && typeof geo.upload_share === 'number') {
            line(workspace.copy('Share of internet upload', 'Udział wysyłki do internetu'),
                workspace.formatMeasurement('bandwidth_utilization', geo.upload_share));
        }
        line(_('audit.source', 'Source'), alert.source);
        line('Status', alert.resolved
            ? _('admin.anomaly.statusResolved', 'Resolved')
            : _('admin.anomaly.statusActive', 'Active'));

        const subject = meta.subject;
        if (subject) {
            line(_('admin.anomaly.detailSubject', 'Concerns:'), subjectCellText(subject));
            const pivots = subjectTitle(subject);
            if (pivots) line(_('admin.anomaly.detailSubjectDetail', 'Device:'), pivots);
        }

        if (tier1 && tier1.rule) {
            line(_('admin.anomaly.detailRule', 'Rule that fired:'), ruleLabel(tier1.rule));
            if (tier1.observed != null && tier1.threshold != null) {
                line(
                    _('admin.anomaly.detailObserved', 'Observed vs threshold:'),
                    (stat ? workspace.formatMeasurement('', stat.z_score) : workspace.formatMeasurement(tier1.metric || '', tier1.observed))
                        + ' ' + (tier1.comparison || '>=')
                        + ' ' + workspace.formatMeasurement(stat ? '' : tier1.metric || '', tier1.threshold)
                );
            }
            if (tier1.window_seconds != null) {
                line(_('admin.anomaly.detailWindow', 'Window:'), tier1.window_seconds + ' s');
            }
        }

        line(_('admin.anomaly.detailScore', 'Anomaly score:'), fmtScore(meta.anomaly_score));
        if (meta.score_threshold != null) {
            line(_('admin.anomaly.detailScoreCut', 'Alerts below:'), fmtScore(meta.score_threshold));
        }

        if (Array.isArray(meta.feature_evidence) && meta.feature_evidence.length > 0) {
            const evLabel = document.createElement('strong');
            evLabel.textContent = _('admin.anomaly.baselineDeviations', 'Largest deviations from baseline:');
            cell.appendChild(evLabel);
            const ul = document.createElement('ul');
            ul.className = 'anomaly-detail-evidence';
            meta.feature_evidence.forEach(function (entry) {
                const li = document.createElement('li');
                const metric = entry.feature === 'value' ? event.metric_name || 'value' : entry.feature;
                li.textContent = observedVsBaseline(featureLabels([metric])[0], metric, entry.observed, entry.baseline_mean)
                    + (typeof entry.sigma === 'number'
                        ? ' (' + entry.sigma + ' ' + _('admin.anomaly.evidenceSigma', 'sigma') + ')'
                        : ' (' + _('admin.anomaly.constantBaseline', 'constant baseline') + ')');
                ul.appendChild(li);
            });
            cell.appendChild(ul);
        } else if (Array.isArray(meta.feature_drivers) && meta.feature_drivers.length > 0) {
            line(_('admin.anomaly.detailDrivers', 'Top drivers:'), featureLabels(meta.feature_drivers).join(', '));
        }
        line(_('admin.anomaly.detailModel', 'Model version:'), meta.model_version);
        line(_('admin.anomaly.detailBaseline', 'Comparison baseline:'), meta.cohort);
        line(_('admin.anomaly.detailFeatures', 'Features used:'), meta.features_used);
        line(_('admin.anomaly.detailTechnique', 'MITRE technique:'), meta.technique_id);
        line(_('admin.anomaly.detailTactic', 'MITRE tactic:'), meta.tactic);
        if (typeof meta.tier1_confirmation === 'boolean') {
            line(
                _('admin.anomaly.detailTier1', 'Tier-1 corroboration:'),
                meta.tier1_confirmation
                    ? _('admin.anomaly.yes', 'Yes')
                    : _('admin.anomaly.no', 'No')
            );
        }

        if (meta.event && Object.keys(meta.event).length > 0) {
            const evLabel = document.createElement('strong');
            evLabel.textContent = _('admin.anomaly.detailEvent', 'Raw event:');
            cell.appendChild(evLabel);
            const pre = document.createElement('pre');
            pre.className = 'anomaly-detail-event';
            try { pre.textContent = JSON.stringify(meta.event, null, 2); }
            catch (_e) { pre.textContent = String(meta.event); }
            cell.appendChild(pre);
        }

        tr.appendChild(cell);
        return tr;
    }

    function buildAlertRow(alert) {
        const tr = document.createElement('tr');
        tr.setAttribute('data-alert-id', alert.id);

        function td(text, opts) {
            const cell = document.createElement('td');
            if (opts && opts.html) {
                cell.appendChild(text);
            } else {
                cell.textContent = text == null ? '' : String(text);
            }
            if (opts && opts.className) cell.className = opts.className;
            if (opts && opts.title) cell.title = opts.title;
            return cell;
        }

        tr.appendChild(td(fmtRelativeTime(alert.detected_at), { title: fmtDateTime(alert.detected_at) }));

        const subject = (alert.metadata && alert.metadata.subject) || null;
        tr.appendChild(td(subjectCellText(subject), { title: subjectTitle(subject) }));

        const sevSpan = document.createElement('span');
        sevSpan.className = severityBadgeClass(alert.severity);
        sevSpan.textContent = severityLabel(alert.severity);
        const severityCell = td(sevSpan, { html: true });
        const count = Number((alert.metadata || {}).occurrences || 1);
        if (count > 1) {
            const repeat = document.createElement('small');
            repeat.className = 'anomaly-repeat';
            repeat.textContent = count + ' ×';
            severityCell.appendChild(repeat);
        }
        if (alert.metadata && alert.metadata.level === 'info') {
            const quiet = document.createElement('small');
            quiet.className = 'anomaly-repeat';
            quiet.textContent = window.GadnetAnomalyWorkspace.copy('for information', 'do informacji');
            severityCell.appendChild(quiet);
        }
        tr.appendChild(severityCell);

        let detailsText = '-';
        const drivers = alert.metadata && alert.metadata.feature_drivers;
        const tier1Evidence = alert.metadata && alert.metadata.tier1;
        if (tier1Evidence?.rule === 'zscore_outlier' && tier1Evidence.detail) {
            const metric = tier1Evidence.metric;
            detailsText = observedVsBaseline(featureLabels([metric])[0], metric,
                tier1Evidence.observed, tier1Evidence.detail.baseline_mean);
            const country = window.GadnetAnomalyWorkspace.destinationCountry(alert.metadata.destination_country || {});
            if (country) detailsText += ' · ' + country;
        } else if (tier1Evidence?.rule === 'new_destination_long_session' || tier1Evidence?.rule === 'exfiltration_shape') {
            detailsText = window.GadnetAnomalyWorkspace.describe(alert).summary;
        } else if (tier1Evidence && tier1Evidence.summary) {
            detailsText = ruleLabel(tier1Evidence.rule) + ': ' + tier1Evidence.summary;
        } else if (alert.metadata) {
            const event = alert.metadata.event || {};
            const srcIp = event.source_ip || alert.metadata.source_ip;
            const targetIp = event.target_ip || event.destination_ip || alert.metadata.target_ip || alert.metadata.destination_ip;
            const port = event.target_port || event.destination_port || event.port || alert.metadata.target_port || alert.metadata.destination_port || alert.metadata.port;
            const bytes = event.bytes_transferred || event.bytes || alert.metadata.bytes_transferred || alert.metadata.bytes;

            const details = [];
            if (srcIp && targetIp) {
                details.push(srcIp + ' ➔ ' + targetIp + (port ? ':' + port : ''));
            } else if (targetIp) {
                details.push('➔ ' + targetIp + (port ? ':' + port : ''));
            } else if (srcIp) {
                details.push(srcIp + (port ? ' ➔ :' + port : ''));
            } else if (port) {
                details.push('Port: ' + port);
            }

            if (bytes) {
                details.push(bytes + ' bytes');
            } else if (event.bandwidth_utilization != null) {
                details.push(event.bandwidth_utilization.toFixed(2) + ' MB/s');
            } else if (event.connection_count != null) {
                details.push(event.connection_count + ' conn');
            }

            if (details.length > 0) {
                detailsText = details.join(', ');
            } else if (Array.isArray(drivers) && drivers.length > 0) {
                detailsText = _('admin.anomaly.unusual', 'Unusual:') + ' ' + featureLabels(drivers).join(', ');
            } else if (event.event_type) {
                detailsText = event.event_type;
            } else if (event.metric_name) {
                detailsText = event.metric_name + (event.value != null ? ': ' + event.value : '');
            } else {
                const str = JSON.stringify(event) || '';
                detailsText = str.length > 50 ? str.substring(0, 50) + '...' : str;
                if (detailsText === '{}') detailsText = '-';
            }
        }

        const presentation = window.GadnetAnomalyWorkspace ? window.GadnetAnomalyWorkspace.describe(alert) : null;
        if (presentation) detailsText = presentation.summary;
        const detailRowId = 'anomaly-detail-' + alert.id;
        const detailsCell = td('', { className: 'anomaly-summary-cell' });
        const alertType = document.createElement('strong');
        alertType.className = 'anomaly-summary-type';
        alertType.textContent = presentation && presentation.title ? presentation.title : typeLabel(alert.type);
        alertType.title = alert.type || '';
        detailsCell.appendChild(alertType);
        const summaryText = document.createElement('div');
        summaryText.className = 'anomaly-summary-text';
        summaryText.textContent = detailsText;
        detailsCell.appendChild(summaryText);
        if (presentation && presentation.action) {
            const guidance = document.createElement('p');
            guidance.className = 'anomaly-summary-action';
            guidance.textContent = presentation.action;
            detailsCell.appendChild(guidance);
        }
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'anomaly-detail-toggle';
        toggle.textContent = window.GadnetAnomalyWorkspace ? window.GadnetAnomalyWorkspace.copy('Technical details ▸', 'Szczegóły techniczne ▸') : _('admin.anomaly.detailsToggle', 'Details ▸');
        toggle.setAttribute('aria-expanded', 'false');
        toggle.setAttribute('aria-controls', detailRowId);
        toggle.addEventListener('click', function () {
            const detailRow = el(detailRowId);
            if (!detailRow) return;
            const open = detailRow.hidden;
            detailRow.hidden = !open;
            tr.classList.toggle('anomaly-row-expanded', open);
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            toggle.textContent = open
                ? _('admin.anomaly.detailsToggleOpen', 'Details ▾')
                : _('admin.anomaly.detailsToggle', 'Details ▸');
        });
        detailsCell.appendChild(toggle);
        tr.appendChild(detailsCell);

        tr.appendChild(buildActionsCell(alert));

        const detailRow = buildDetailRow(alert, detailRowId);
        return [tr, detailRow];
    }

    function renderAlerts(alerts) {
        const loading = el('anomaly-alerts-loading');
        const empty = el('anomaly-alerts-empty');
        const errorBox = el('anomaly-alerts-error');
        const table = el('anomaly-alerts-table');
        const tbody = el('anomaly-alerts-tbody');
        const summary = el('anomaly-alerts-summary');

        hide(loading); hide(errorBox);

        if (!Array.isArray(alerts) || alerts.length === 0) {
            hide(table);
            show(empty);
            setText(summary, _('admin.anomaly.alertsNone', 'No active alerts.'));
            if (tbody) tbody.replaceChildren();
            return;
        }

        hide(empty);
        if (tbody) {
            tbody.replaceChildren();
            alerts.forEach(function (a) {
                buildAlertRow(a).forEach(function (row) { tbody.appendChild(row); });
            });
        }
        show(table);
        setText(
            summary,
            _('admin.anomaly.alertsCount', 'Active alerts: ')
                + alerts.filter(function (a) { return !(a.metadata && a.metadata.level === 'info'); }).length
        );
    }

    async function handleAction(action, alertId) {
        if (!alertId) return;
        try {
            if (action === 'feedback-fp') {
                await postJSON(
                    '/admin/api/anomaly/alerts/' + encodeURIComponent(alertId) + '/feedback',
                    { classification: 'false_positive' }
                );
                toast('success', _('admin.anomaly.toastFp', 'Marked as false positive.'));
            } else if (action === 'feedback-tp') {
                await postJSON(
                    '/admin/api/anomaly/alerts/' + encodeURIComponent(alertId) + '/feedback',
                    { classification: 'true_positive' }
                );
                toast('success', _('admin.anomaly.toastTp', 'Marked as true positive.'));
            } else if (action === 'resolve') {
                await postJSON(
                    '/admin/api/anomaly/alerts/' + encodeURIComponent(alertId) + '/resolve',
                    {}
                );
                toast('success', _('admin.anomaly.toastResolved', 'Alert resolved.'));
            } else {
                return;
            }
            invalidateOverviewCaches();
            await load(true);
        } catch (err) {
            toast('error', (err && err.message) ? err.message : String(err));
        }
    }

    function ipsModeBadge(mode) {
        const m = String(mode || '').toLowerCase();
        if (m === 'auto') return { cls: 'badge badge-green', label: _('admin.anomaly.ipsModeAuto', 'Auto') };
        if (m === 'off') return { cls: 'badge badge-red', label: _('admin.anomaly.ipsModeOff', 'Off') };
        return { cls: 'badge badge-yellow', label: _('admin.anomaly.ipsModeDryRun', 'Dry-run') };
    }

    function boolBadge(node, val) {
        if (!node) return;
        node.textContent = val ? _('admin.anomaly.yes', 'Yes') : _('admin.anomaly.no', 'No');
        node.className = 'badge ' + (val ? 'badge-green' : 'badge-neutral');
    }

    function updateIpsAutoWarning() {
        const sel = el('ips-mode-select');
        const warn = el('ips-auto-warning');
        if (!warn) return;
        const types = el('ips-auto-types-input');
        const critical = el('ips-auto-critical-toggle');
        const canBlock = sel && sel.value !== 'off' &&
            (sel.value === 'auto' || (critical && critical.checked) || (types && types.value.trim()));
        if (canBlock) show(warn); else hide(warn);
    }

    function renderIpsZones(cfg) {
        const host = el('ips-zone-options');
        if (!host) return;
        const selected = Array.isArray(cfg.enforcement_zones) ? cfg.enforcement_zones : ['*'];
        const options = Array.isArray(cfg.zone_options) ? cfg.zone_options : [];
        const copy = window.GadnetAnomalyWorkspace.copy;
        host.replaceChildren();
        function checkbox(id, name, checked) {
            const label = document.createElement('label');
            label.className = 'anomaly-zone-option';
            const input = document.createElement('input');
            input.type = 'checkbox'; input.value = id; input.name = 'ips-zone'; input.checked = checked;
            const text = document.createElement('span'); text.textContent = name;
            label.append(input, text); host.appendChild(label);
            return input;
        }
        const all = checkbox('*', copy('All zones, including future zones', 'Wszystkie strefy, również dodane w przyszłości'), selected.includes('*'));
        all.id = 'ips-zones-all';
        const inputs = options.map(z => checkbox(z.id, z.name || z.id, all.checked || selected.includes(z.id)));
        selected.filter(id => id !== '*' && !options.some(z => z.id === id)).forEach(id => {
            inputs.push(checkbox(id, id + copy(' — unavailable zone', ' — niedostępna strefa'), true));
        });
        function summary() {
            const count = inputs.filter(n => n.checked).length;
            setText(el('ips-zone-summary'), all.checked
                ? copy('Scope: all zones. Admin devices remain protected.', 'Zakres: wszystkie strefy. Ochrona urządzeń administratora nadal działa.')
                : count ? copy('Selected zones: ', 'Wybrane strefy: ') + inputs.filter(n => n.checked).map(n => n.nextElementSibling.textContent).join(', ')
                : copy('No zones selected: automatic blocking will apply to no devices.', 'Nie wybrano stref: automatyczne blokowanie nie obejmie żadnego urządzenia.'));
        }
        all.addEventListener('change', () => { inputs.forEach(n => { n.checked = all.checked; }); summary(); });
        inputs.forEach(n => n.addEventListener('change', () => { all.checked = false; summary(); }));
        summary();
    }

    function renderIpsConfig(cfg) {
        if (!cfg) return;

        const modeBadge = el('ips-mode-badge');
        if (modeBadge) {
            const b = ipsModeBadge(cfg.enforcement_mode);
            modeBadge.textContent = b.label;
            modeBadge.className = b.cls;
            const exceptions = cfg.enforcement_mode === 'dry_run' && (cfg.auto_critical || (cfg.auto_types || []).length);
            setText(el('monitoring-ips-mode'), window.GadnetAnomalyWorkspace ? window.GadnetAnomalyWorkspace.copy(
                exceptions ? 'Observe with exceptions' : cfg.enforcement_mode === 'dry_run' ? 'Observe' : b.label,
                exceptions ? 'Obserwacja z wyjątkami' : cfg.enforcement_mode === 'dry_run' ? 'Obserwacja' : b.label) : b.label);
            setText(el('monitoring-ips-note'), window.GadnetAnomalyWorkspace ? window.GadnetAnomalyWorkspace.copy(
                exceptions ? 'Some configured signals can still block devices.' : 'Review the blocking policy in settings.',
                exceptions ? 'Wybrane sygnały nadal mogą blokować urządzenia.' : 'Zasady blokowania sprawdzisz w ustawieniach.') : '');
        }
        const typesNode = el('ips-auto-types');
        if (typesNode) {
            const types = Array.isArray(cfg.auto_types) ? cfg.auto_types : [];
            if (types.length === 0) {
                typesNode.textContent = _('admin.anomaly.ipsNoTypes', 'None');
            } else {
                typesNode.replaceChildren();
                types.forEach(function (t) {
                    const chip = document.createElement('span');
                    chip.className = 'badge badge-neutral';
                    chip.textContent = t;
                    typesNode.appendChild(chip);
                    typesNode.appendChild(document.createTextNode(' '));
                });
            }
        }
        boolBadge(el('ips-auto-critical-badge'), cfg.auto_critical);
        setText(el('ips-expire-hours'), fmtInt(cfg.auto_expire_hours));
        boolBadge(el('ips-corroboration-badge'), cfg.require_tier_agreement);

        const sel = el('ips-mode-select');
        if (sel) sel.value = String(cfg.enforcement_mode || 'dry_run');
        const typesInput = el('ips-auto-types-input');
        if (typesInput) typesInput.value = (cfg.auto_types || []).join(',');
        const expireInput = el('ips-expire-hours-input');
        if (expireInput) expireInput.value = cfg.auto_expire_hours != null ? cfg.auto_expire_hours : '';
        const criticalToggle = el('ips-auto-critical-toggle');
        if (criticalToggle) criticalToggle.checked = !!cfg.auto_critical;
        const corroborationToggle = el('ips-corroboration-toggle');
        if (corroborationToggle) corroborationToggle.checked = !!cfg.require_tier_agreement;
        const scanToggle = el('ips-portscan-toggle');
        if (scanToggle) scanToggle.checked = cfg.portscan_detection_enabled !== false;
        const scanAllow = el('ips-portscan-allow-input');
        if (scanAllow) scanAllow.value = (cfg.portscan_allow_sources || []).join(', ');
        const bfToggle = el('ips-bruteforce-toggle');
        if (bfToggle) bfToggle.checked = cfg.bruteforce_detection_enabled !== false;
        renderIpsZones(cfg);
        updateIpsAutoWarning();
        if (el('ips-settings-save')) el('ips-settings-save').disabled = false;
    }

    function buildBlockedRow(d) {
        const tr = document.createElement('tr');
        function cell(text) {
            const c = document.createElement('td');
            c.textContent = text == null ? '' : String(text);
            return c;
        }
        tr.appendChild(cell(
            (window.GadnetDeviceLabel && (d.identity || d.device_name)) ? window.GadnetDeviceLabel.label(d)
                : (d.device_name || _('admin.anomaly.unknownDevice', 'Unknown'))
        ));
        tr.appendChild(cell(d.mac || '-'));
        tr.appendChild(cell(d.created_at ? fmtDateTime(d.created_at) : '-'));
        tr.appendChild(cell(d.expires_at ? fmtDateTime(d.expires_at) : _('admin.anomaly.noExpiry', 'No expiry')));

        const actionTd = document.createElement('td');
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-secondary ips-release-btn';
        btn.textContent = _('admin.anomaly.release', 'Release');
        btn.setAttribute('data-mac', d.mac || '');
        if (!d.mac) btn.disabled = true;
        actionTd.appendChild(btn);
        tr.appendChild(actionTd);
        return tr;
    }

    function renderIpsBlocked(data) {
        const loading = el('ips-blocked-loading');
        const empty = el('ips-blocked-empty');
        const errorBox = el('ips-blocked-error');
        const table = el('ips-blocked-table');
        const tbody = el('ips-blocked-tbody');

        hide(loading); hide(errorBox);
        const list = (data && Array.isArray(data.blocked)) ? data.blocked : [];
        if (list.length === 0) {
            hide(table);
            show(empty);
            if (tbody) tbody.replaceChildren();
            return;
        }
        hide(empty);
        if (tbody) {
            tbody.replaceChildren();
            list.forEach(function (d) { tbody.appendChild(buildBlockedRow(d)); });
        }
        show(table);
    }

    async function loadIpsConfig(force = false) {
        const signal = pageSignal;
        if (!mockOn()) window.InstantCache?.hydrate(SWR_KEY_IPS_CONFIG, renderIpsConfig, CACHE_OPTS);
        try {
            const config = await getJSON('/admin/api/anomaly/ips/config', {
                swrKey: SWR_KEY_IPS_CONFIG, swrForce: force
            });
            if (!signal?.aborted) renderIpsConfig(config);
        } catch (err) {
            if (signal?.aborted || err?.name === 'AbortError') return;
            if (el('ips-settings-save')) el('ips-settings-save').disabled = true;
            setText(el('ips-settings-status'), _('admin.anomaly.configUnavailable', 'IPS settings could not be loaded. Refresh before saving.'));
            toast('error', (err && err.message) ? err.message : String(err));
        }
    }

    async function loadIps(force = false) {
        const signal = pageSignal;
        const loading = el('ips-blocked-loading');
        const errorBox = el('ips-blocked-error');
        const errorDetail = el('ips-blocked-error-detail');
        show(loading); hide(errorBox);
        if (!mockOn()) window.InstantCache?.hydrate(SWR_KEY_IPS_BLOCKED, renderIpsBlocked, CACHE_OPTS);
        try {
            const blocked = await getJSON('/admin/api/anomaly/ips/blocked', {
                swrKey: SWR_KEY_IPS_BLOCKED, swrForce: force
            });
            if (!signal?.aborted) renderIpsBlocked(blocked);
        } catch (err) {
            if (signal?.aborted || err?.name === 'AbortError') return;
            hide(loading);
            if (window.PageFreshness) window.PageFreshness.markFailed();
            setText(errorDetail, (err && err.message) ? err.message : String(err));
            show(errorBox);
            hide(el('ips-blocked-table'));
        }
    }

    async function loadTraining(force) {
        const signal = pageSignal;
        if (!mockOn()) window.InstantCache?.hydrate(SWR_KEY_STATS, renderStats, CACHE_OPTS);
        try {
            const stats = await getJSON('/admin/api/anomaly/stats', {
                swrKey: SWR_KEY_STATS, swrForce: force
            });
            if (!signal?.aborted) renderStats(stats);
        } catch (err) {
            if (!signal?.aborted && err?.name !== 'AbortError') toast('error', err.message || String(err));
        }
    }

    function loadTab(name, force = false) {
        if (name === 'settings') return loadIpsConfig(force);
        if (name === 'training') return loadTraining(force);
        return Promise.allSettled([load(force), loadIps(force)]);
    }

    async function saveIpsSettings() {
        const status = el('ips-settings-status');
        const saveBtn = el('ips-settings-save');
        const sel = el('ips-mode-select');
        const typesInput = el('ips-auto-types-input');
        const expireInput = el('ips-expire-hours-input');
        const criticalToggle = el('ips-auto-critical-toggle');
        const corroborationToggle = el('ips-corroboration-toggle');
        const scanToggle = el('ips-portscan-toggle');
        const scanAllow = el('ips-portscan-allow-input');
        const bfToggle = el('ips-bruteforce-toggle');

        const body = {
            enforcement_zones: el('ips-zones-all') && el('ips-zones-all').checked ? ['*']
                : Array.from(document.querySelectorAll('#ips-zone-options input[name="ips-zone"]:checked')).map(n => n.value),
            enforcement_mode: sel ? sel.value : undefined,
            auto_types: typesInput ? typesInput.value.trim() : undefined,
            auto_critical: criticalToggle ? !!criticalToggle.checked : undefined,
            auto_expire_hours: (expireInput && expireInput.value !== '')
                ? parseInt(expireInput.value, 10) : undefined,
            require_tier_agreement: corroborationToggle ? !!corroborationToggle.checked : undefined,
            portscan_detection_enabled: scanToggle ? !!scanToggle.checked : undefined,
            portscan_allow_sources: scanAllow ? scanAllow.value.trim() : undefined,
            bruteforce_detection_enabled: bfToggle ? !!bfToggle.checked : undefined,
        };

        if (saveBtn) saveBtn.disabled = true;
        setText(status, _('admin.anomaly.saving', 'Saving…'));
        try {
            const res = await putJSON('/admin/api/anomaly/ips/config', body);
            invalidateIpsCaches();
            renderIpsConfig(res && res.config ? res.config : null);
            setText(status, '');
            toast('success', _('admin.anomaly.ipsSaved', 'IPS settings saved.'));
        } catch (err) {
            setText(status, (err && err.message) ? err.message : String(err));
            toast('error', (err && err.message) ? err.message : String(err));
        } finally {
            if (saveBtn) saveBtn.disabled = false;
        }
    }

    async function retrainBaseline() {
        const btn = el('ips-retrain-btn');
        const status = el('anomaly-settings-status') || el('ips-settings-status');
        if (btn) btn.disabled = true;
        setText(status, _('admin.anomaly.retraining', 'Retraining…'));
        try {
            const res = await postJSON('/admin/api/anomaly/training/baseline', {});
            setText(status, '');
            if (res && res.dispatched_to_worker) {
                toast('info', _('admin.anomaly.retrainDispatched', 'Retrain sent to the detection worker. Refresh in a minute to see the new baseline.'));
            } else if (res && res.retrained === true) {
                toast('success', _('admin.anomaly.retrained', 'Baseline retrained.'));
            } else {
                const message = (res && res.message) || _('admin.anomaly.retrainSkipped', 'Retrain did not run (insufficient samples?).');
                setText(status, message);
                toast('info', message);
            }
            invalidateOverviewCaches();
            await load(true);
        } catch (err) {
            setText(status, (err && err.message) ? err.message : String(err));
            toast('error', (err && err.message) ? err.message : String(err));
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function releaseDevice(mac) {
        if (!mac) return;
        try {
            const outcome = await postJSON(
                '/admin/api/anomaly/ips/blocked/' + encodeURIComponent(mac) + '/release',
                {}
            );
            if (outcome && outcome.success === true) {
                toast('success', _('admin.anomaly.released', 'Device released.'));
            } else {
                toast('error', _('An error occurred. Please try again.', 'An error occurred. Please try again.'));
            }
            invalidateIpsCaches();
            await loadIps(true);
        } catch (err) {
            toast('error', (err && err.message) ? err.message : String(err));
        }
    }

    function applyOverview(data, meta) {
        if (!data) return;
        renderStats(data.stats);
        renderAlerts(data.alerts || []);
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    async function load(force = false) {
        const loading = el('anomaly-alerts-loading');
        const errorBox = el('anomaly-load-error');
        const errorDetail = el('anomaly-load-error-detail');

        let hydrated = false;
        if (!mockOn() && window.InstantCache) {
            hydrated = window.InstantCache.hydrate(CACHE_KEY_OVERVIEW, applyOverview, CACHE_OPTS);
        }
        if (!hydrated) show(loading);
        hide(errorBox);
        try {
            const results = await Promise.all([
                getJSON('/admin/api/anomaly/stats', {
                    swrKey: SWR_KEY_STATS,
                    swrForce: force
                }),
                getJSON('/admin/api/anomaly/alerts?limit=50', {
                    swrKey: SWR_KEY_ALERTS,
                    swrForce: force
                }),
            ]);
            const overview = { stats: results[0], alerts: results[1] || [] };
            applyOverview(overview);
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY_OVERVIEW, overview, CACHE_OPTS);
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            hide(loading);
            if (window.PageFreshness) window.PageFreshness.markFailed();
            setText(errorDetail, (err && err.message) ? err.message : String(err));
            show(errorBox);
            const alertsError = el('anomaly-alerts-error');
            const alertsErrorDetail = el('anomaly-alerts-error-detail');
            const alertsLoading = el('anomaly-alerts-loading');
            hide(alertsLoading);
            setText(alertsErrorDetail, (err && err.message) ? err.message : String(err));
            show(alertsError);
        }
    }

    function revealLinkedSection() {
        if (pageSignal && pageSignal.aborted) return;
        const allowed = new Set(['anomaly-alerts-label', 'anomaly-ips-blocked-label', 'anomaly-model-health', 'anomaly-settings-form', 'anomaly-ips-settings']);
        let id;
        try { id = decodeURIComponent(window.location.hash.slice(1)); } catch (_) { return; }
        if (['', 'events', 'settings', 'training'].includes(id)) {
            window.GadnetAnomalyWorkspace?.activate(id || 'events');
            return;
        }
        if (!allowed.has(id)) return;
        const target = el(id);
        if (!target || !target.closest('.anomaly-page')) return;
        if (window.GadnetAnomalyWorkspace && typeof window.GadnetAnomalyWorkspace.reveal === 'function') window.GadnetAnomalyWorkspace.reveal(id);
        let details = target.closest('details');
        while (details) { details.open = true; details = details.parentElement.closest('details'); }
        target.scrollIntoView({ block: 'start', behavior: 'auto' });
        if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
        target.focus({ preventScroll: true });
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        const refresh = el('anomaly-refresh');
        if (!refresh) return;

        refresh.addEventListener('click', async function () {
            if (refresh.disabled) return;
            refresh.disabled = true;
            try { await loadTab(document.querySelector('[data-anomaly-tab][aria-pressed="true"]')?.dataset.anomalyTab, true); }
            finally { refresh.disabled = false; }
        });

        const tbody = el('anomaly-alerts-tbody');
        if (tbody) {
            tbody.addEventListener('click', function (ev) {
                const btn = ev.target && ev.target.closest && ev.target.closest('button[data-action]');
                if (!btn || btn.disabled) return;
                const action = btn.getAttribute('data-action');
                const alertId = btn.getAttribute('data-alert-id');
                handleAction(action, alertId);
            });
        }

        const ipsForm = el('ips-settings-form');
        if (ipsForm) {
            ipsForm.addEventListener('submit', function (ev) {
                ev.preventDefault();
                saveIpsSettings();
            });
        }
        const modeSelect = el('ips-mode-select');
        if (modeSelect) modeSelect.addEventListener('change', updateIpsAutoWarning);
        ['ips-auto-types-input', 'ips-auto-critical-toggle'].forEach(function (id) {
            const node = el(id);
            if (node) node.addEventListener('input', updateIpsAutoWarning);
        });
        const retrainBtn = el('ips-retrain-btn');
        if (retrainBtn) retrainBtn.addEventListener('click', retrainBaseline);

        const blockedTbody = el('ips-blocked-tbody');
        if (blockedTbody) {
            blockedTbody.addEventListener('click', function (ev) {
                const btn = ev.target && ev.target.closest && ev.target.closest('button[data-mac]');
                if (!btn || btn.disabled) return;
                releaseDevice(btn.getAttribute('data-mac'));
            });
        }

        if (ctx && typeof ctx.addEventListener === 'function') ctx.addEventListener(window, 'hashchange', revealLinkedSection);
        document.querySelectorAll?.('[data-anomaly-tab]').forEach(button => {
            button.addEventListener('anomaly:tab-open', () => loadTab(button.dataset.anomalyTab));
        });
        if (window.GadnetAnomalyWorkspace) window.GadnetAnomalyWorkspace.init();
        else loadTab('events');
        revealLinkedSection();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('anomaly', init);
    } else {
        document.addEventListener('DOMContentLoaded', init);
    }
})();
