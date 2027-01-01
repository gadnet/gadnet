'use strict';

(function () {
    const SEVERITIES = ['low', 'medium', 'high', 'critical'];

    function t(key, fallback, params) {
        if (typeof window.t === 'function') {
            const text = window.t(key, fallback, params);
            if (text && text !== key) return text;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, name) => (params && name in params ? String(params[name]) : m));
    }

    const SAME_AS = {
        unexpected_symlink: 'unexpected_link',
        unexpected_special_file: 'unexpected_link',
        php_polyglot_in_uploads: 'php_in_uploads',
        malicious_svg_in_uploads: 'php_in_uploads',
        executable_in_uploads: 'php_in_uploads',
        unexpected_sensitive_file: 'sensitive_file',
        sensitive_file_modified: 'sensitive_file',
        suspicious_php_in_plugin_or_theme: 'suspicious_script',
        suspicious_untracked_script: 'suspicious_script',
        unexpected_script_in_root: 'suspicious_script',
        new_super_admin: 'new_admin_user',
        super_admin_removed: 'admin_removed',
        option_created: 'option_changed',
        option_deleted: 'option_changed',
        option_value_changed: 'option_changed',
        user_roles_definition_changed: 'user_roles_changed',
        user_roles_definition_created: 'user_roles_changed',
        rce_deleted_binary: 'web_shell',
        rce_reverse_shell_fd: 'web_shell',
        rce_tmp_or_upload_exec: 'web_shell',
        rce_web_spawned_shell: 'web_shell',
        c2_raw_ip_outbound: 'c2_connection',
        c2_outbound_connection: 'c2_connection',
    };

    const TEXTS = {
        baseline_hash_changed: () => [
            t('plugins.wpAgent.alertBaselineHashChanged', 'Site files have a new reference state'),
            t('plugins.wpAgent.alertBaselineHashChangedWhat', 'Someone ran "baseline init" on the server. If it was you, for example after an update, approve it. If not, check who has access to the server.'),
        ],
        release_failed: () => [
            t('plugins.wpAgent.alertReleaseFailed', 'Files differ from the official WordPress'),
            t('plugins.wpAgent.alertReleaseFailedWhat', 'A file was changed, removed or added compared with the official version. Check the listed files. If you did not change them, restore them from a clean copy.'),
        ],
        component_files_changed: () => [
            t('plugins.wpAgent.alertComponentFilesChanged', 'A plugin or theme was updated'),
            t('plugins.wpAgent.alertComponentFilesChangedWhat', 'Many files of one plugin or theme changed at once. This is normal after an update. If you did not update anything, check it.'),
        ],
        core_file_modified: () => [
            t('plugins.wpAgent.alertCoreFileModified', 'A WordPress system file was changed'),
            t('plugins.wpAgent.alertCoreFileModifiedWhat', 'These files change only during a WordPress update. Without an update it can mean a break-in: restore the file from a clean copy.'),
        ],
        unexpected_file_in_core: () => [
            t('plugins.wpAgent.alertUnexpectedFileInCore', 'An unknown file appeared among WordPress files'),
            t('plugins.wpAgent.alertUnexpectedFileInCoreWhat', 'WordPress does not ship this file. If you did not put it there, treat it as a break-in.'),
        ],
        unexpected_link: () => [
            t('plugins.wpAgent.alertUnexpectedLink', 'An unusual link or special file appeared'),
            t('plugins.wpAgent.alertUnexpectedLinkWhat', 'It can lead outside the site directory. If you did not create it, remove it and check who did.'),
        ],
        php_in_uploads: () => [
            t('plugins.wpAgent.alertPhpInUploads', 'A program was placed among uploaded files'),
            t('plugins.wpAgent.alertPhpInUploadsWhat', 'The uploads directory should hold only pictures and documents. This is a common sign of a break-in. Remove the file and check the site.'),
        ],
        file_permissions_changed: () => [
            t('plugins.wpAgent.alertFilePermissionsChanged', 'File permissions were changed'),
            t('plugins.wpAgent.alertFilePermissionsChangedWhat', 'Someone changed who can read or write the file. Check that it was intended.'),
        ],
        unexpected_new_file: () => [
            t('plugins.wpAgent.alertUnexpectedNewFile', 'A new file appeared'),
            t('plugins.wpAgent.alertUnexpectedNewFileWhat', 'The file was not in the approved state. This is normal after installing something. Otherwise check where it came from.'),
        ],
        file_modified: () => [
            t('plugins.wpAgent.alertFileModified', 'A file was changed'),
            t('plugins.wpAgent.alertFileModifiedWhat', 'The file differs from the approved state. If you did not change it, compare it with a backup.'),
        ],
        sensitive_file: () => [
            t('plugins.wpAgent.alertSensitiveFile', 'An important settings file was changed'),
            t('plugins.wpAgent.alertSensitiveFileWhat', 'Files such as wp-config.php or .htaccess decide about passwords and redirects. If it was not you, act at once.'),
        ],
        suspicious_script: () => [
            t('plugins.wpAgent.alertSuspiciousScript', 'A suspicious script was found'),
            t('plugins.wpAgent.alertSuspiciousScriptWhat', 'The code contains elements typical of malicious programs. Check the file before you trust the site.'),
        ],
        baseline_file_deleted: () => [
            t('plugins.wpAgent.alertBaselineFileDeleted', 'A file was deleted'),
            t('plugins.wpAgent.alertBaselineFileDeletedWhat', 'The file was in the approved state and is gone. This is normal after removing a plugin.'),
        ],
        new_admin_user: () => [
            t('plugins.wpAgent.alertNewAdminUser', 'A new administrator appeared'),
            t('plugins.wpAgent.alertNewAdminUserWhat', 'This account can do everything on the site. If you did not create it, remove it and change all passwords.'),
        ],
        role_escalated_to_admin: () => [
            t('plugins.wpAgent.alertRoleEscalatedToAdmin', 'An account received administrator rights'),
            t('plugins.wpAgent.alertRoleEscalatedToAdminWhat', 'An existing account can now do everything on the site. If it was not intended, take the rights away.'),
        ],
        admin_removed: () => [
            t('plugins.wpAgent.alertAdminRemoved', 'An administrator was removed'),
            t('plugins.wpAgent.alertAdminRemovedWhat', 'The account was deleted or lost its rights. Check that it was intended.'),
        ],
        admin_password_changed: () => [
            t('plugins.wpAgent.alertAdminPasswordChanged', 'An administrator password was changed'),
            t('plugins.wpAgent.alertAdminPasswordChangedWhat', 'Ask the owner of the account. If they did not change it, someone may have taken it over.'),
        ],
        admin_email_changed: () => [
            t('plugins.wpAgent.alertAdminEmailChanged', 'An administrator e-mail was changed'),
            t('plugins.wpAgent.alertAdminEmailChangedWhat', 'The e-mail can be used to reset the password. If it was not intended, restore the old one.'),
        ],
        admin_activation_key_set: () => [
            t('plugins.wpAgent.alertAdminActivationKeySet', 'A password reset was requested for an administrator'),
            t('plugins.wpAgent.alertAdminActivationKeySetWhat', 'Someone used "Lost your password?". If it was not the owner of the account, watch it more closely.'),
        ],
        admin_app_password_added: () => [
            t('plugins.wpAgent.alertAdminAppPasswordAdded', 'An administrator has a new application password'),
            t('plugins.wpAgent.alertAdminAppPasswordAddedWhat', 'It gives access to the site without the main password, also after that one is changed. If nobody needs it, remove it in the user profile.'),
        ],
        user_spike: () => [
            t('plugins.wpAgent.alertUserSpike', 'Many new accounts appeared at once'),
            t('plugins.wpAgent.alertUserSpikeWhat', 'This is usually automatic spam registration. Consider turning registration off or adding a captcha.'),
        ],
        active_plugins_changed: () => [
            t('plugins.wpAgent.alertActivePluginsChanged', 'A plugin was turned on or off'),
            t('plugins.wpAgent.alertActivePluginsChangedWhat', 'If it was not you, check who has access to the WordPress panel.'),
        ],
        option_changed: () => [
            t('plugins.wpAgent.alertOptionChanged', 'An important WordPress setting was changed'),
            t('plugins.wpAgent.alertOptionChangedWhat', 'It concerns for example the site address, registration or scheduled tasks. Check that it was intended.'),
        ],
        user_roles_changed: () => [
            t('plugins.wpAgent.alertUserRolesChanged', 'Rights of user roles were changed'),
            t('plugins.wpAgent.alertUserRolesChangedWhat', 'A role can now do more or less than before. Some plugins do it when installed. Otherwise check the roles.'),
        ],
        db_state_missing: () => [
            t('plugins.wpAgent.alertDbStateMissing', 'The remembered state of the database is gone'),
            t('plugins.wpAgent.alertDbStateMissingWhat', 'Changes made in the meantime were not checked. Look through the administrator accounts once.'),
        ],
        web_shell: () => [
            t('plugins.wpAgent.alertWebShell', 'The web server started a suspicious program'),
            t('plugins.wpAgent.alertWebShellWhat', 'A web page should not start such programs. This often means a break-in in progress. Disconnect the site and check it.'),
        ],
        c2_connection: () => [
            t('plugins.wpAgent.alertC2Connection', 'The site connects to an unknown server'),
            t('plugins.wpAgent.alertC2ConnectionWhat', 'Malicious code reports to its owner this way. If you do not know this address, check the site.'),
        ],
        agent_state_recreated: () => [
            t('plugins.wpAgent.alertAgentStateRecreated', 'The agent started from scratch'),
            t('plugins.wpAgent.alertAgentStateRecreatedWhat', 'Its memory was removed, for example by a reinstallation. Changes made in between were not checked.'),
        ],
        seq_rollback: () => [
            t('plugins.wpAgent.alertSeqRollback', 'Old reports were sent again'),
            t('plugins.wpAgent.alertSeqRollbackWhat', 'This happens after restoring the server from a backup. If you did not restore it, check the server.'),
        ],
        sensor_error: () => [
            t('plugins.wpAgent.alertSensorError', 'Part of the monitoring stopped'),
            t('plugins.wpAgent.alertSensorErrorWhat', 'The agent cannot do this check. The reason is in the details and in the host report.'),
        ],
        reports_lost: () => [
            t('plugins.wpAgent.alertReportsLost', 'Some reports were lost'),
            t('plugins.wpAgent.alertReportsLostWhat', 'The agent was offline for too long and its queue filled up. Look through the site for that time.'),
        ],
        reports_rejected: () => [
            t('plugins.wpAgent.alertReportsRejected', 'The router could not read some reports'),
            t('plugins.wpAgent.alertReportsRejectedWhat', 'The versions of the agent and the router usually differ. Update both.'),
        ],
        file_unreadable: () => [
            t('plugins.wpAgent.alertFileUnreadable', 'The agent cannot read some files'),
            t('plugins.wpAgent.alertFileUnreadableWhat', 'They are not checked, so a change in them would go unnoticed. Give the agent the right to read them.'),
        ],
        official_update: () => [
            t('plugins.wpAgent.alertOfficialUpdate', 'WordPress or a plugin was updated'),
            t('plugins.wpAgent.alertOfficialUpdateWhat', 'The new files match the official ones from WordPress.org. You do not have to do anything.'),
        ],
        suspicious_code_in_baseline: () => [
            t('plugins.wpAgent.alertSuspiciousInBaseline', 'Suspicious code was already on the site'),
            t('plugins.wpAgent.alertSuspiciousInBaselineWhat', 'It was there when the reference state was made, and no official checksum confirms the file. It can be a break-in from before the installation, or unusual code of a paid plugin. Compare it with a clean copy from the author.'),
        ],
        plugin_removed: () => [
            t('plugins.wpAgent.alertPluginRemoved', 'A plugin was removed'),
            t('plugins.wpAgent.alertPluginRemovedWhat', 'Its whole directory is gone. If you did it, run "baseline init" on the server. If not, check who has access: attackers remove security plugins first.'),
        ],
        official_new_plugin: () => [
            t('plugins.wpAgent.alertOfficialNewPlugin', 'A new plugin was installed'),
            t('plugins.wpAgent.alertOfficialNewPluginWhat', 'It comes from WordPress.org and its files match the official ones. If you did not install it, check who has access to the WordPress panel.'),
        ],
        known_vulnerability: () => [
            t('plugins.wpAgent.alertKnownVulnerability', 'A plugin or theme has a known security hole'),
            t('plugins.wpAgent.alertKnownVulnerabilityWhat', 'Attackers look for such versions automatically. Update it. If there is no fixed version, turn it off. The host report shows which version is safe. This alert ends by itself after the update.'),
        ],
        insecure_wordpress: () => [
            t('plugins.wpAgent.alertInsecureWordpress', 'This WordPress version has known security holes'),
            t('plugins.wpAgent.alertInsecureWordpressWhat', 'WordPress.org marks it as insecure. Make a backup and update WordPress. This alert ends by itself after the update.'),
        ],
        password_guessing: () => [
            t('plugins.wpAgent.alertPasswordGuessing', 'Somebody is guessing passwords'),
            t('plugins.wpAgent.alertPasswordGuessingWhat', 'Many wrong passwords came in a short time. No successful sign-in was seen. Use long passwords and two-step sign-in, and limit the number of attempts with a plugin or in the web server.'),
        ],
        login_after_guessing: () => [
            t('plugins.wpAgent.alertLoginAfterGuessing', 'Somebody signed in after many wrong passwords'),
            t('plugins.wpAgent.alertLoginAfterGuessingWhat', 'The password may have been guessed. If it was not you or somebody from your team, change the administrator passwords and check the accounts now.'),
        ],
        sensitive_file_served: () => [
            t('plugins.wpAgent.alertSensitiveFileServed', 'Somebody downloaded a file with secrets'),
            t('plugins.wpAgent.alertSensitiveFileServedWhat', 'The web server handed out a backup, a log or a settings file. Remove it from the site directory and change every password and key it contains.'),
        ],
        uploaded_php_ran: () => [
            t('plugins.wpAgent.alertUploadedPhpRan', 'A program among the uploaded files was started'),
            t('plugins.wpAgent.alertUploadedPhpRanWhat', 'Only pictures and documents belong there. This often means a break-in in progress. Disconnect the site and check it.'),
        ],
        server_error_spike: () => [
            t('plugins.wpAgent.alertServerErrorSpike', 'The site answers with many errors'),
            t('plugins.wpAgent.alertServerErrorSpikeWhat', 'It can be a failed update, an overloaded server or an attack. Open the site and look into its error log.'),
        ],
        site_down: () => [
            t('plugins.wpAgent.alertSiteDown', 'The site does not work'),
            t('plugins.wpAgent.alertSiteDownWhat', 'The router opened its address several times and got no page. Check the hosting, the domain and the last changes. This alert ends by itself when the site answers again.'),
        ],
        site_certificate: () => [
            t('plugins.wpAgent.alertSiteCertificate', 'The certificate of the site needs attention'),
            t('plugins.wpAgent.alertSiteCertificateWhat', 'It ends soon, has expired or browsers do not trust it. Visitors then see a warning instead of the site. Renew it at the hosting provider. This alert ends by itself afterwards.'),
        ],
        offline: () => [
            t('plugins.wpAgent.alertOffline', 'The agent went silent'),
            t('plugins.wpAgent.alertOfflineWhat', 'Nobody watches the site while it is silent. Check that the server and the agent are running.'),
        ],
    };

    function codeOf(alert) {
        if (alert.category === 'release') {
            return alert.reason === 'baseline_hash_changed' ? alert.reason : 'release_failed';
        }
        const code = alert.anomaly_type || alert.reason || alert.category;
        return Object.hasOwn(SAME_AS, code) ? SAME_AS[code] : code;
    }

    function titleOf(code) {
        const known = Object.hasOwn(SAME_AS, code) ? SAME_AS[code] : code;
        return Object.hasOwn(TEXTS, known) ? TEXTS[known]()[0] : '';
    }

    function subjectsOf(alert) {
        if (alert.category === 'release') {
            if (alert.reason === 'baseline_hash_changed') return [];
            const listed = String(alert.diff_summary || '').split('; ')[1];
            return listed ? listed.split(', ').map((item) => item.replace(/^[a-z_]+:/, '')) : [];
        }
        const one = alert.path || alert.user_login || alert.option_name || alert.remote_addr || alert.process_name;
        return one ? [one] : [];
    }

    function baselineNote(alerts) {
        const counts = alerts.map((a) => String(a.diff_summary || '').match(/changed=(\d+) unverified=(\d+)/));
        const changed = counts.filter((m) => m && Number(m[1]) > 0)
            .sort((x, y) => Number(y[1]) - Number(x[1]))[0];
        if (changed) {
            return t('plugins.wpAgent.baselineDiffers', 'Changed files: {changed}, of which not confirmed by WordPress.org: {unverified}.', { changed: changed[1], unverified: changed[2] });
        }
        return counts.every(Boolean)
            ? t('plugins.wpAgent.baselineSame', 'No file differs from the previous state.')
            : '';
    }

    function sameSizeNote(alert) {
        return /^size \+0B(;|$)/.test(alert.diff_summary || '')
            ? t('plugins.wpAgent.sameSize', 'The size is the same, but the content is different.')
            : '';
    }

    function sizeFact(delta) {
        const count = Math.abs(delta);
        if (!delta) return t('plugins.wpAgent.sameSize', 'The size is the same, but the content is different.');
        return delta > 0
            ? t('plugins.wpAgent.factGrew', 'The file is larger. Bytes added: {count}.', { count })
            : t('plugins.wpAgent.factShrank', 'The file is smaller. Bytes removed: {count}.', { count });
    }

    function linesFact(delta) {
        const count = Math.abs(delta);
        if (!delta) return t('plugins.wpAgent.factSameLines', 'The number of lines is the same, so existing lines were rewritten.');
        return delta > 0
            ? t('plugins.wpAgent.factMoreLines', 'There are more lines than before: {count}.', { count })
            : t('plugins.wpAgent.factFewerLines', 'There are fewer lines than before: {count}.', { count });
    }

    const FACTS = [
        [/^size ([+-]\d+)B$/, (m) => sizeFact(Number(m[1]))],
        [/^lines ([+-]\d+)$/, (m) => linesFact(Number(m[1]))],
        [/^new file (\d+)B$/, (m) => t('plugins.wpAgent.factNewFile', 'The file is new. Size in bytes: {count}.', { count: m[1] })],
        [/^mode (\S*)->(\S*) uid (\S*)->(\S*)$/, (m) => [
            m[1] === m[2] ? '' : t('plugins.wpAgent.factMode', 'Permissions: {before} → {after}.', { before: m[1] || '?', after: m[2] || '?' }),
            m[3] === m[4] ? '' : t('plugins.wpAgent.factOwner', 'Owner: {before} → {after}.', { before: m[3] || '?', after: m[4] || '?' }),
        ].filter(Boolean).join(' ')],
        [/^new_sinks=\[(.*)\]$/, (m) => t('plugins.wpAgent.factSinks', 'New calls that can run code or programs: {items}.', { items: m[1] })],
        [/^new_sources=\[(.*)\]$/, (m) => t('plugins.wpAgent.factSources', 'New code that reads what a visitor sends: {items}.', { items: m[1] })],
        [/^new_hosts=\[(.*)\]$/, (m) => t('plugins.wpAgent.factHosts', 'New addresses in the code: {items}.', { items: m[1] })],
    ];

    function webFacts(alert) {
        const count = String(alert.diff_summary || '').match(/^count=(\d+)$/);
        const facts = [];
        if (count && Number(count[1]) > 1) facts.push(t('plugins.wpAgent.factWebCount', 'At least so many times: {count}.', { count: count[1] }));
        if ((alert.remote_addrs || []).length) {
            facts.push(t('plugins.wpAgent.factWebFrom', 'From: {items}.', { items: alert.remote_addrs.join(', ') }));
        } else if (/proxy/.test(alert.reason || '')) {
            facts.push(t('plugins.wpAgent.factWebProxy', 'The log shows only the address of a proxy, so the source is not known.'));
        } else if (/many addresses/.test(alert.reason || '')) {
            facts.push(t('plugins.wpAgent.factWebMany', 'From many addresses, a few times from each.'));
        }
        return facts;
    }

    function changeFacts(alert) {
        const summary = String(alert.diff_summary || '');
        if (!summary && alert.category !== 'web') return [];
        if (alert.category === 'web') return webFacts(alert);
        if (alert.category !== 'fim') return [summary];
        return summary.split('; ').map((part) => {
            for (const [pattern, text] of FACTS) {
                const m = part.match(pattern);
                if (m) return text(m);
            }
            return part;
        }).filter(Boolean);
    }

    function describe(alerts) {
        const code = codeOf(alerts[0]);
        if (!Object.hasOwn(TEXTS, code)) return { title: alerts[0].summary, what: '' };
        const [title, what] = TEXTS[code]();
        const note = code === 'baseline_hash_changed' ? baselineNote(alerts) : sameSizeNote(alerts[0]);
        return { title, what: note ? note + ' ' + what : what };
    }

    const newestFirst = (a, b) => (Date.parse(b.observed_at) || 0) - (Date.parse(a.observed_at) || 0);

    function group(alerts) {
        const groups = new Map();
        for (const alert of alerts) {
            const code = codeOf(alert);
            const own = Object.hasOwn(TEXTS, code) ? '' : alert.summary;
            const key = JSON.stringify([alert.category, code, alert.site_id || '', own]);
            if (!groups.has(key)) groups.set(key, { key, code, alerts: [] });
            groups.get(key).alerts.push(alert);
        }
        const rank = (alert) => SEVERITIES.indexOf(alert.severity);
        const out = [...groups.values()].map((g) => {
            g.alerts.sort(newestFirst);
            const latest = g.alerts[0];
            const worst = g.alerts.reduce((a, b) => (rank(b) > rank(a) ? b : a));
            return {
                ...g,
                ...describe(g.alerts),
                severity: worst.severity,
                first: g.alerts[g.alerts.length - 1].observed_at,
                last: latest.observed_at,
                subjects: [...new Set(g.alerts.flatMap(subjectsOf))],
            };
        });
        return out.sort((a, b) => rank(b) - rank(a) || newestFirst(a.alerts[0], b.alerts[0]));
    }

    function severityLabel(severity) {
        const labels = {
            critical: t('plugins.wpAgent.severityCritical', 'Critical'),
            high: t('plugins.wpAgent.severityHigh', 'High'),
            medium: t('plugins.wpAgent.severityMedium', 'Medium'),
            low: t('plugins.wpAgent.severityLow', 'Low'),
        };
        return labels[severity] || severity;
    }

    window.GadnetWpAgentAlerts = { describe, group, severityLabel, changeFacts, titleOf };
})();
