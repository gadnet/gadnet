'use strict';

(function () {
    const REPORT_WEIGHT = { info: 0, ok: 1, attention: 2, problem: 3 };
    const CERT_WARN_DAYS = 7;

    const t = (key, fallback, params) => {
        if (window.i18n && typeof window.i18n.t === 'function') {
            return window.i18n.t(key, fallback, params);
        }
        if (typeof window.t === 'function') {
            const text = window.t(key, fallback, params);
            if (text && text !== key) return text;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) =>
            params && n in params ? String(params[n]) : m
        );
    };

    function sensorLabel(name) {
        const labels = {
            files: t('plugins.wpAgent.sensorFiles', 'File check'),
            live_files: t('plugins.wpAgent.sensorLiveFiles', 'Live file watch'),
            database: t('plugins.wpAgent.sensorDatabase', 'Database'),
            processes: t('plugins.wpAgent.sensorProcesses', 'Processes'),
            plugin_checksums: t('plugins.wpAgent.sensorPluginChecksums', 'Official plugin checksums'),
            web_log: t('plugins.wpAgent.sensorWebLog', 'Access log'),
        };
        return Object.hasOwn(labels, name) ? labels[name] : name;
    }

    function reportStatusLabel(status) {
        const labels = {
            ok: t('plugins.wpAgent.reportOk', 'OK'),
            attention: t('plugins.wpAgent.reportAttention', 'Needs attention'),
            problem: t('plugins.wpAgent.reportProblem', 'Problem'),
            info: t('plugins.wpAgent.reportInfo', 'For information'),
        };
        return labels[status];
    }

    function localTime(iso) {
        const date = new Date(iso || '');
        if (Number.isNaN(date.getTime())) return '-';
        return date.toLocaleString(document.documentElement.lang || undefined, {
            dateStyle: 'medium',
            timeStyle: 'short',
        });
    }

    function sensorDetailText(detail) {
        const text = String(detail || '');
        if (text === 'no web server or PHP process is visible to the agent') {
            return t('plugins.wpAgent.detailNoWebProcess', 'The agent sees no PHP or web server process. This is normal when it runs in a container of its own.');
        }
        if (text === 'no baseline to compare with; run baseline init') {
            return t('plugins.wpAgent.detailNoBaseline', 'There is no baseline to compare the files with. Run "baseline init" on the host.');
        }
        const fixed = {
            'wp-config.php computes the value or loads it from another file': () => t('plugins.wpAgent.detailComputed', 'wp-config.php computes this value or takes it from the environment or a file the agent cannot see.'),
            'wp-config.php cannot be read': () => t('plugins.wpAgent.detailNoConfig', 'The agent cannot read wp-config.php.'),
            'the site has a local address': () => t('plugins.wpAgent.detailLocalAddress', 'The site has a local address, so this cannot be judged.'),
            'the database is not checked': () => t('plugins.wpAgent.detailNoDatabase', 'The agent does not read the database.'),
            'the process probe does not report': () => t('plugins.wpAgent.detailNoProbe', 'The container that watches PHP (wp-probe) does not report. Check that it is running.'),
        };
        if (Object.hasOwn(fixed, text)) return fixed[text]();
        let m = text.match(/^no permission to read the program path and connections of (\d+) of (\d+) web processes$/);
        if (m) {
            return t('plugins.wpAgent.detailHiddenProcesses', 'No permission to inspect {hidden} of {total} web processes.', { hidden: m[1], total: m[2] });
        }
        m = text.match(/^cannot read (\d+) path\(s\), first: (.*)$/);
        if (m) {
            return t('plugins.wpAgent.detailUnreadable', 'Paths the agent cannot read: {count}. First: {path}', { count: m[1], path: m[2] });
        }
        m = text.match(/^(\d+) directories are checked by the periodic scan only: (.*)$/);
        if (m) {
            return t('plugins.wpAgent.detailPeriodicOnly', 'Directories checked only by the periodic scan: {count}. Reason: {reason}', { count: m[1], reason: m[2] });
        }
        m = text.match(/^(\d+) of (\d+) plugins have no WordPress\.org checksums, only the baseline: (.*)$/);
        if (m) {
            return t('plugins.wpAgent.detailUncheckedPlugins', 'Plugins without official checksums, compared only with the baseline: {count} of {total}: {names}.', { count: m[1], total: m[2], names: m[3] });
        }
        const webLog = {
            'the format of the log is not known; use the combined format': () => t('plugins.wpAgent.detailLogFormat', 'The format of the log is not known. Set the combined format in the web server.'),
            'the log shows the address of a proxy instead of the visitors': () => t('plugins.wpAgent.detailLogProxy', 'The log shows the address of a proxy, for example Cloudflare, instead of the visitors. Set the web server to restore their addresses.'),
        };
        if (Object.hasOwn(webLog, text)) return webLog[text]();
        if (text === 'no WordPress.org checksums; run baseline init --fetch-wp-checksums') {
            return t('plugins.wpAgent.detailNoChecksums', 'There are no official checksums. Run "baseline init --fetch-wp-checksums" on the host.');
        }
        return text;
    }

    function openAlertsNote(open) {
        return t('plugins.wpAgent.reportOpenAlerts', 'Alerts waiting for review: {count}, serious: {severe}. Latest ({time}): {summary}', {
            count: open.length,
            severe: open.filter(isSevere).length,
            time: localTime(open[0].observed_at),
            summary: window.GadnetWpAgentAlerts.describe([open[0]]).title,
        });
    }

    function isSevere(alert) {
        return alert.severity === 'high' || alert.severity === 'critical';
    }

    function connectionItem(agent) {
        const seen = localTime(agent.last_seen_at);
        const item = {
            title: t('plugins.wpAgent.reportConnection', 'Connection with the router'),
            what: t('plugins.wpAgent.reportConnectionWhat', 'The agent reports every minute. When it goes silent, nobody watches the site and you get an alert.'),
        };
        if (agent.status === 'revoked') {
            item.status = 'problem';
            item.comment = agent.ca_revocation_failed
                ? t('plugins.wpAgent.caRevocationFailed', 'Disconnected, but the certificate is not on the revocation list yet. Try again.')
                : t('plugins.wpAgent.reportRevoked', 'Access of this agent was revoked. The site is not monitored.');
        } else if (agent.status === 'pending') {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportPending', 'The agent has not connected for the first time yet.');
        } else if (agent.connected) {
            item.status = 'ok';
            item.comment = t('plugins.wpAgent.reportConnected', 'Connected. Last report: {time}.', { time: seen });
        } else {
            item.status = 'problem';
            item.comment = t('plugins.wpAgent.reportDisconnected', 'Not connected. Last report: {time}. Results below may be out of date.', { time: seen });
        }
        return item;
    }

    function coreItem(agent, alerts, baselinePending) {
        const item = {
            title: t('plugins.wpAgent.reportCore', 'Official WordPress files'),
            what: t('plugins.wpAgent.reportCoreWhat', 'Compares WordPress and plugins from WordPress.org with their official checksums, so a replaced file is noticed.'),
            alerts,
        };
        if (agent.release_ok === null || agent.release_ok === undefined) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportCoreUnknown', 'No result yet. It appears after the next file scan.');
        } else if (agent.release_ok) {
            item.status = 'ok';
            item.comment = t('plugins.wpAgent.reportCoreOk', 'Files match the official WordPress {version}.', { version: agent.wp_version || '' });
        } else if (baselinePending && !alerts.some(isSevere)) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportCoreWaits', 'The result becomes final after you approve the baseline. Files outside the official list: {count}.', { count: agent.release_diff_count || 0 });
        } else {
            item.status = 'problem';
            item.comment = t('plugins.wpAgent.reportCoreFailed', 'Verification failed. Differing files: {count}. Check them before you trust the site.', { count: agent.release_diff_count || 0 });
        }
        const unchecked = (agent.sensors || []).find((s) => s.name === 'plugin_checksums' && s.state !== 'ok');
        if (unchecked) {
            if (item.status === 'ok') item.status = 'attention';
            item.comment += ' ' + sensorDetailText(unchecked.detail);
        }
        if (agent.release_checked_at) {
            item.comment += ' ' + t('plugins.wpAgent.reportCoreChecked', 'Checked: {time}.', { time: localTime(agent.release_checked_at) });
        }
        if (alerts.length && item.status === 'ok') item.status = 'attention';
        return item;
    }

    function baselineItem(agent, pending) {
        const item = {
            title: t('plugins.wpAgent.reportBaseline', 'Approved state of files (baseline)'),
            what: t('plugins.wpAgent.reportBaselineWhat', 'A record of all site files that you confirmed as good. Later changes are compared with it.'),
        };
        if (!agent.latest_baseline_hash) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportBaselineNone', 'The agent has not sent a baseline. Run "baseline init" on the host.');
        } else if (pending && !agent.pinned_baseline_hash) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportBaselineFirst', 'The first baseline waits for approval: {hash}. Look through the alerts of this host first, then approve it in the host table.', { hash: agent.latest_baseline_hash.slice(0, 12) });
        } else if (pending) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportBaselinePending', 'A new baseline waits for approval: {hash}. Approve it in the host table only if you created it.', { hash: agent.latest_baseline_hash.slice(0, 12) });
        } else {
            item.status = 'ok';
            item.comment = t('plugins.wpAgent.reportBaselineOk', 'Approved: {hash}.', { hash: agent.latest_baseline_hash.slice(0, 12) });
        }
        return item;
    }

    function sensorItem(agent, name, title, what, okText, alerts) {
        const item = { title, what, alerts };
        const found = (agent.sensors || []).filter((s) => s.name === name);
        const bad = found.find((s) => s.state === 'error') || found.find((s) => s.state !== 'ok');
        if (!found.length) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportSensorMissing', 'The agent does not report this check. It is turned off in the agent settings, or the agent is older than 0.2.');
        } else if (bad && bad.state === 'error') {
            item.status = 'problem';
            item.comment = t('plugins.wpAgent.reportSensorError', 'Not working since {time}. {detail}', { time: localTime(bad.since), detail: sensorDetailText(bad.detail) });
        } else if (bad) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportSensorLimited', 'Works only in part. {detail}', { detail: sensorDetailText(bad.detail) });
        } else {
            item.status = 'ok';
            item.comment = okText;
        }
        if (found.length && !agent.connected && item.status === 'ok') {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportSensorStale', 'It worked at the last report, but the agent is not connected now.');
        }
        if (alerts.some(isSevere)) item.status = 'problem';
        else if (alerts.length && item.status === 'ok') item.status = 'attention';
        return item;
    }

    function webLogItem(agent, alerts) {
        const item = sensorItem(agent, 'web_log', t('plugins.wpAgent.reportWebLog', 'Attacks in the access log'),
            t('plugins.wpAgent.reportWebLogWhat', 'Looks for password guessing, downloaded backups and programs started from the uploads directory. Addresses of ordinary visitors stay on the server.'),
            t('plugins.wpAgent.reportWebLogOk', 'The agent reads the access log.'), alerts);
        if (!alerts.length && !(agent.sensors || []).some((s) => s.name === 'web_log')) {
            item.status = 'info';
            item.comment = t('plugins.wpAgent.reportWebLogOff', 'Turned off. The agent instructions say how to turn it on.');
        }
        return item;
    }

    function certificateItem(agent, now) {
        const item = {
            title: t('plugins.wpAgent.reportCert', 'Agent certificate'),
            what: t('plugins.wpAgent.reportCertWhat', 'Proves to the router that the reports come from this host. The agent renews it by itself.'),
        };
        const until = new Date(agent.cert_not_after || '').getTime();
        const params = { time: localTime(agent.cert_not_after) };
        if (Number.isNaN(until)) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportCertNone', 'No certificate has been issued yet.');
        } else if (until <= now) {
            item.status = 'problem';
            item.comment = t('plugins.wpAgent.reportCertExpired', 'Expired: {time}. Enrol the host again.', params);
        } else if (until - now < CERT_WARN_DAYS * 86400000) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.reportCertSoon', 'Expires soon: {time}. It should have been renewed by now.', params);
        } else {
            item.status = 'ok';
            item.comment = t('plugins.wpAgent.reportCertOk', 'Valid until {time}.', params);
        }
        return item;
    }

    function softwareName(item) {
        return (item.slug + ' ' + item.version).trim();
    }

    function softwareAdvice(item) {
        if (!item.fixed_in) {
            return t('plugins.wpAgent.vulnNoFix', 'No fixed version is known. Turn it off or replace it.');
        }
        return item.fixed_after
            ? t('plugins.wpAgent.vulnFixAfter', 'Update to a version newer than {version}.', { version: item.fixed_in })
            : t('plugins.wpAgent.vulnFix', 'Update to version {version} or newer.', { version: item.fixed_in });
    }

    function softwareNotes(software, by) {
        const names = (list) => list.map(softwareName).join(', ');
        const notes = [];
        if (by.pending.length) {
            notes.push(t('plugins.wpAgent.vulnPending', 'Still waiting for the database: {names}.', { names: names(by.pending) }));
        }
        if (by.unclear.length) {
            notes.push(t('plugins.wpAgent.vulnUnclear', 'The database entry does not say clearly whether this version is affected: {names}.', { names: names(by.unclear) }));
        }
        if (by.not_listed.length) {
            notes.push(t('plugins.wpAgent.vulnNotListed', 'Not in the database, so not checked (for example paid or own ones): {names}.', { names: names(by.not_listed) }));
        }
        if (by.not_checkable.length) {
            notes.push(t('plugins.wpAgent.vulnNotCheckable', 'Unusual name or version, so not checked: {names}.', { names: names(by.not_checkable) }));
        }
        const closed = software.items.filter((i) => i.closed && i.state !== 'vulnerable');
        if (closed.length) {
            notes.push(t('plugins.wpAgent.vulnClosed', 'Closed on WordPress.org, so without further updates: {names}.', { names: names(closed) }));
        }
        if (software.omitted) {
            notes.push(t('plugins.wpAgent.vulnOmitted', 'The host has more plugins and themes than the agent can send. Left out: {count}.', { count: software.omitted }));
        }
        return { notes, closed: closed.length > 0 };
    }

    function softwareItem(software, alerts) {
        const item = {
            title: t('plugins.wpAgent.reportVuln', 'Known security holes in plugins and themes'),
            what: t('plugins.wpAgent.reportVulnWhat', 'Compares the installed versions with the public WPVulnerability database. Old versions with a published hole are the most common way into a site.'),
            alerts,
            software: [],
        };
        if (!software) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.vulnUnavailable', 'The result could not be read. Open the report again.');
            return item;
        }
        if (!software.enabled) {
            item.status = 'info';
            item.comment = t('plugins.wpAgent.vulnOff', 'Turned off in the settings of the plugin.');
            return item;
        }
        if (!software.inventory_at) {
            item.status = 'attention';
            item.comment = t('plugins.wpAgent.vulnNoList', 'The agent has not sent its list of plugins. It needs version 0.4.0 or newer.');
            return item;
        }
        const by = { vulnerable: [], clean: [], unclear: [], not_listed: [], pending: [], not_checkable: [] };
        for (const entry of software.items) (by[entry.state] || by.unclear).push(entry);
        const { notes, closed } = softwareNotes(software, by);
        item.software = by.vulnerable;
        if (by.vulnerable.length) {
            item.status = by.vulnerable.some(isSevere) ? 'problem' : 'attention';
            notes.unshift(t('plugins.wpAgent.vulnFound', 'To update: {count}.', { count: by.vulnerable.length }));
        } else {
            const partly = by.pending.length || by.unclear.length || by.not_checkable.length || software.omitted || closed;
            item.status = partly || (!by.clean.length && software.items.length) ? 'attention' : 'ok';
            if (by.clean.length) {
                notes.unshift(t('plugins.wpAgent.vulnClean', 'Plugins and themes without a known hole: {count}.', { count: by.clean.length }));
            } else if (!software.items.length) {
                notes.unshift(t('plugins.wpAgent.vulnNothing', 'The host has no plugins or themes to check.'));
            }
        }
        if (software.database_error) {
            if (item.status === 'ok') item.status = 'attention';
            notes.push(software.checked_at
                ? t('plugins.wpAgent.vulnDbDown', 'The database does not answer now. Last answer: {time}.', { time: localTime(software.checked_at) })
                : t('plugins.wpAgent.vulnDbNever', 'The database has not answered yet.'));
        } else if (software.checked_at) {
            notes.push(t('plugins.wpAgent.reportCoreChecked', 'Checked: {time}.', { time: localTime(software.checked_at) }));
        }
        if (alerts.some(isSevere)) item.status = 'problem';
        item.comment = notes.join(' ');
        return item;
    }

    function siteItem(agent, alerts) {
        const off = agent.settings && agent.settings.site_check_enabled === false;
        let status = 'info';
        let comment = '';
        if (off) {
            comment = t('plugins.wpAgent.reportSiteOff', 'Turned off in the settings of the host.');
        } else if (alerts.length) {
            status = 'problem';
        } else if (agent.site_check_state === 'ok' && agent.site_checked_at) {
            status = 'ok';
            comment = t('plugins.wpAgent.reportSiteOk', 'The site answered and its certificate is valid. Checked: {time}.', {
                time: localTime(agent.site_checked_at),
            });
        } else if (agent.site_check_state === 'http_only' && agent.site_checked_at) {
            comment = t('plugins.wpAgent.reportSiteHttp', 'The site answered over HTTP. The certificate is not checked. Checked: {time}.', {
                time: localTime(agent.site_checked_at),
            });
        } else if (agent.site_check_state === 'local') {
            comment = t('plugins.wpAgent.reportSiteLocal', 'Not checked because the site uses a local address.');
        } else {
            comment = t('plugins.wpAgent.reportSiteOn', 'No open alert. A site with a local address is not checked.');
        }
        return {
            title: t('plugins.wpAgent.reportSite', 'The site seen from outside'),
            what: t('plugins.wpAgent.reportSiteWhat', 'Every few minutes the router opens the site and looks at its certificate.'),
            status,
            comment,
            alerts,
        };
    }

    const PROTECTION = {
        wordfence: 'Wordfence',
        patchstack: 'Patchstack',
        webarx: 'Patchstack',
        'malcare-security': 'MalCare',
        'better-wp-security': 'Solid Security',
        'ithemes-security-pro': 'Solid Security Pro',
        'all-in-one-wp-security-and-firewall': 'All-In-One Security',
        'sucuri-scanner': 'Sucuri',
        ninjafirewall: 'NinjaFirewall',
        'wp-simple-firewall': 'Shield Security',
        'wp-cerber': 'WP Cerber',
        cloudflare: 'Cloudflare',
        'jetpack-protect': 'Jetpack Protect',
        'wp-defender': 'Defender Security',
    };

    function blockingComment(software) {
        const parts = [t('plugins.wpAgent.reportBlockingComment', 'The agent only reports. It does not delete files, block accounts or stop the site. You decide what to do.')];
        if (software && software.enabled && software.inventory_at) {
            const names = software.items
                .filter((i) => i.kind === 'plugin' && Object.hasOwn(PROTECTION, i.slug))
                .map((i) => PROTECTION[i.slug]);
            parts.push(names.length
                ? t('plugins.wpAgent.protectionFound', 'Installed protection: {names}. Check in WordPress that it is active.', { names: [...new Set(names)].join(', ') })
                : t('plugins.wpAgent.protectionNone', 'No known protection plugin was found. New holes are attacked within hours, so turn on automatic updates and consider virtual patches, for example Patchstack. The hosting may have a protection the agent cannot see.'));
        }
        return parts.join(' ');
    }

    function buildAgentReport(agent, alerts, now, software) {
        const open = (alerts || []).filter((a) => !a.acknowledged)
            .sort((a, b) => String(b.observed_at).localeCompare(String(a.observed_at)));
        const of = (...categories) => open.filter((a) => categories.includes(a.category));
        const pending = Boolean(agent.latest_baseline_hash) && agent.latest_baseline_hash !== agent.pinned_baseline_hash;
        const health = of('health', 'seq_anomaly', 'offline');
        const releases = of('release').filter((a) => a.reason !== 'baseline_hash_changed');
        return [
            connectionItem(agent),
            siteItem(agent, of('site')),
            coreItem(agent, releases, pending),
            softwareItem(software, of('vuln')),
            baselineItem(agent, pending),
            sensorItem(agent, 'files', sensorLabel('files'),
                t('plugins.wpAgent.reportFilesWhat', 'Checks all site files for changes, hidden scripts, backdoors and PHP planted among uploads.'),
                t('plugins.wpAgent.reportFilesOk', 'The agent can read all site files.'), of('fim')),
            sensorItem(agent, 'live_files', sensorLabel('live_files'),
                t('plugins.wpAgent.reportLiveWhat', 'Notices a changed file at once, without waiting for the next full scan.'),
                t('plugins.wpAgent.reportLiveOk', 'All watched directories are covered.'), []),
            sensorItem(agent, 'database', t('plugins.wpAgent.reportDb', 'Accounts and settings in the database'),
                t('plugins.wpAgent.reportDbWhat', 'Watches administrators, their passwords, application passwords and e-mails, user roles, the site address, active plugins and scheduled tasks.'),
                t('plugins.wpAgent.reportDbOk', 'The agent reads accounts and settings. It cannot change them.'), of('db')),
            sensorItem(agent, 'processes', t('plugins.wpAgent.reportProc', 'PHP processes and their connections'),
                t('plugins.wpAgent.reportProcWhat', 'Looks for a shell started by PHP, programs run from temporary directories and connections to unknown servers.'),
                t('plugins.wpAgent.reportProcOk', 'The agent sees the web server processes.'), of('proc')),
            webLogItem(agent, of('web')),
            {
                title: t('plugins.wpAgent.reportHealth', 'Delivery of reports'),
                what: t('plugins.wpAgent.reportHealthWhat', 'Shows whether reports were lost, repeated or rejected, or the agent went silent.'),
                status: health.length ? 'attention' : 'ok',
                comment: health.length ? '' : t('plugins.wpAgent.reportHealthOk', 'No lost or rejected reports to review.'),
                alerts: health,
            },
            certificateItem(agent, now),
            {
                title: t('plugins.wpAgent.reportTunnel', 'Access to wp-admin through the router'),
                what: t('plugins.wpAgent.reportTunnelWhat', 'Opens the WordPress panel only for the signed-in router administrator.'),
                status: 'info',
                comment: agent.tunnel_enabled
                    ? t('plugins.wpAgent.reportTunnelOn', 'On. It gives full access to WordPress, including changes.')
                    : t('plugins.wpAgent.reportTunnelOff', 'Off.'),
            },
            {
                title: t('plugins.wpAgent.reportContent', 'Posts, comments and orders'),
                what: t('plugins.wpAgent.reportContentWhat', 'Content written by you and your visitors.'),
                status: 'info',
                comment: t('plugins.wpAgent.reportContentComment', 'Not checked, on purpose: the agent has no access to it. It will not notice a malicious script pasted into a post.'),
            },
            {
                title: t('plugins.wpAgent.reportBlocking', 'Blocking an attack'),
                what: t('plugins.wpAgent.reportBlockingWhat', 'What happens after something suspicious is found.'),
                status: 'info',
                comment: blockingComment(software),
            },
        ];
    }

    function siteAddressText(site) {
        if (!site) return t('plugins.wpAgent.factUnknown', 'could not be checked');
        return {
            ok: (site.addresses || []).join(', '),
            local: t('plugins.wpAgent.factLocal', 'local address of the server itself'),
            unresolved: t('plugins.wpAgent.factUnresolved', 'the name was not found in DNS'),
            no_address: '-',
        }[site.state] || '-';
    }

    function siteCertificateText(site, now) {
        if (!site) return t('plugins.wpAgent.factUnknown', 'could not be checked');
        const cert = site.certificate;
        if (site.state !== 'ok') return '-';
        if (!cert) return t('plugins.wpAgent.factNoHttps', 'none, the site does not use HTTPS');
        if (cert.state === 'unreachable') return t('plugins.wpAgent.factUnreachable', 'the site did not answer');
        const params = {
            time: localTime(cert.not_after),
            days: Math.floor((Date.parse(cert.not_after) - now) / 86400000),
            issuer: cert.issuer || '-',
        };
        if (params.days < 0) return t('plugins.wpAgent.factCertExpired', 'expired: {time} (issuer: {issuer})', params);
        const text = t('plugins.wpAgent.factCertValid', 'valid until {time}, days left: {days} (issuer: {issuer})', params);
        return cert.state === 'trusted'
            ? text
            : text + '. ' + t('plugins.wpAgent.factCertUntrusted', 'Browsers do not trust it: {problem}', { problem: cert.problem });
    }

    window.GadnetWpAgentReport = {
        build: buildAgentReport,
        siteAddressText,
        siteCertificateText,
        sensorDetailText,
        softwareAdvice,
        softwareName,
        reportStatusLabel,
        localTime,
        openAlertsNote,
        isSevere,
        REPORT_WEIGHT,
    };
})();
