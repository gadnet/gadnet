'use strict';

(function () {
    function t(key, fallback, params) {
        if (typeof window.t === 'function') {
            const text = window.t(key, fallback, params);
            if (text && text !== key) return text;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, name) => (params && name in params ? String(params[name]) : m));
    }

    const CATEGORIES = {
        A01: () => [
            t('plugins.wpAgent.owaspA01', 'Access control'),
            t('plugins.wpAgent.owaspA01What', 'Whether somebody can see or change more than they should.'),
        ],
        A02: () => [
            t('plugins.wpAgent.owaspA02', 'Security settings'),
            t('plugins.wpAgent.owaspA02What', 'Settings, leftover files and permissions that make a break-in easier.'),
        ],
        A03: () => [
            t('plugins.wpAgent.owaspA03', 'Software from others'),
            t('plugins.wpAgent.owaspA03What', 'WordPress, PHP, plugins and themes with known security holes or without updates.'),
        ],
        A04: () => [
            t('plugins.wpAgent.owaspA04', 'Encryption'),
            t('plugins.wpAgent.owaspA04What', 'Protection of passwords and of data on its way to the visitor.'),
        ],
        A05: () => [
            t('plugins.wpAgent.owaspA05', 'Injected code'),
            t('plugins.wpAgent.owaspA05What', 'Commands smuggled in through page addresses and forms, and programs started by the site.'),
        ],
        A06: () => [
            t('plugins.wpAgent.owaspA06', 'Insecure design'),
            t('plugins.wpAgent.owaspA06What', 'Mistakes in how the site was planned, for example an order that can be changed after payment.'),
        ],
        A07: () => [
            t('plugins.wpAgent.owaspA07', 'Signing in'),
            t('plugins.wpAgent.owaspA07What', 'Password guessing, taken over accounts and changes of administrator passwords.'),
        ],
        A08: () => [
            t('plugins.wpAgent.owaspA08', 'Integrity of files'),
            t('plugins.wpAgent.owaspA08What', 'Whether the site still runs the code you approved.'),
        ],
        A09: () => [
            t('plugins.wpAgent.owaspA09', 'Logs and alerts'),
            t('plugins.wpAgent.owaspA09What', 'Whether an attack would be noticed at all.'),
        ],
        A10: () => [
            t('plugins.wpAgent.owaspA10', 'Handling of errors'),
            t('plugins.wpAgent.owaspA10What', 'Whether errors reveal details to visitors or suddenly become frequent.'),
        ],
    };

    const CHECKS = {
        open_registration: () => [
            t('plugins.wpAgent.checkOpenRegistration', 'Registration of accounts'),
            t('plugins.wpAgent.checkOpenRegistrationBad', 'Anyone can create an account with more rights than a reader.'),
            t('plugins.wpAgent.checkOpenRegistrationDo', 'In the WordPress general settings choose the role Subscriber for new accounts, or turn registration off.'),
        ],
        file_editor: () => [
            t('plugins.wpAgent.checkFileEditor', 'File editor in the WordPress panel'),
            t('plugins.wpAgent.checkFileEditorBad', 'The code of the site can be changed from the WordPress panel, so a stolen password is enough to take it over.'),
            t('plugins.wpAgent.checkFileEditorDo', "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php."),
        ],
        exposed_files: () => [
            t('plugins.wpAgent.checkExposedFiles', 'Backups and settings among the site files'),
            t('plugins.wpAgent.checkExposedFilesBad', 'Copies, archives or settings lie among the site files. Unless the web server refuses them, anyone can download them.'),
            t('plugins.wpAgent.checkExposedFilesDo', 'Move them out of the site directory.'),
        ],
        public_logs: () => [
            t('plugins.wpAgent.checkPublicLogs', 'Error logs among the site files'),
            t('plugins.wpAgent.checkPublicLogsBad', 'An error log lies among the site files. It can reveal paths, addresses and keys.'),
            t('plugins.wpAgent.checkPublicLogsDo', 'Delete it and set WP_DEBUG_LOG to a file outside the site directory.'),
        ],
        admin_tools: () => [
            t('plugins.wpAgent.checkAdminTools', 'Leftover tools'),
            t('plugins.wpAgent.checkAdminToolsBad', 'A database tool, an installer or a phpinfo page lies among the site files.'),
            t('plugins.wpAgent.checkAdminToolsDo', 'Delete it. Attackers look for such files first.'),
        ],
        world_writable: () => [
            t('plugins.wpAgent.checkWorldWritable', 'Files anyone may change'),
            t('plugins.wpAgent.checkWorldWritableBad', 'Every account of the server may change some files or directories of the site.'),
            t('plugins.wpAgent.checkWorldWritableDo', 'Set 755 for directories and 644 for files, never 777.'),
        ],
        config_readable: () => [
            t('plugins.wpAgent.checkConfigReadable', 'Access to wp-config.php'),
            t('plugins.wpAgent.checkConfigReadableBad', 'Every account of the server can read wp-config.php with the database password.'),
            t('plugins.wpAgent.checkConfigReadableDo', 'Set 640 or 600 for this file and check that the site still works.'),
        ],
        auto_updates: () => [
            t('plugins.wpAgent.checkAutoUpdates', 'Automatic security updates'),
            t('plugins.wpAgent.checkAutoUpdatesBad', 'Automatic updates of WordPress are turned off in wp-config.php.'),
            t('plugins.wpAgent.checkAutoUpdatesDo', 'Turn them on, or make sure somebody updates the site every week.'),
        ],
        secret_keys: () => [
            t('plugins.wpAgent.checkSecretKeys', 'Secret keys in wp-config.php'),
            t('plugins.wpAgent.checkSecretKeysBad', 'Some secret keys are missing, short, repeated or still the sample ones. They protect signed-in accounts.'),
            t('plugins.wpAgent.checkSecretKeysDo', 'Generate new ones at api.wordpress.org/secret-key/1.1/salt/. Everybody will have to sign in again.'),
        ],
        site_https: () => [
            t('plugins.wpAgent.checkSiteHttps', 'HTTPS'),
            t('plugins.wpAgent.checkSiteHttpsBad', 'The site address starts with http://, so passwords can be read on the way.'),
            t('plugins.wpAgent.checkSiteHttpsDo', 'Install a certificate and change both addresses in the WordPress general settings to https://.'),
        ],
        password_hashes: () => [
            t('plugins.wpAgent.checkPasswordHashes', 'How administrator passwords are stored'),
            t('plugins.wpAgent.checkPasswordHashesBad', 'Some passwords are stored in an old, weaker way.'),
            t('plugins.wpAgent.checkPasswordHashesDo', 'With WordPress 6.8 or newer it is enough that these people sign in once.'),
        ],
        admin_login: () => [
            t('plugins.wpAgent.checkAdminLogin', 'Account name "admin"'),
            t('plugins.wpAgent.checkAdminLoginBad', 'An administrator is called "admin", the first name attackers try.'),
            t('plugins.wpAgent.checkAdminLoginDo', 'Create another administrator, then delete this one and give its posts to the new one.'),
        ],
        errors_shown: () => [
            t('plugins.wpAgent.checkErrorsShown', 'Errors shown to visitors'),
            t('plugins.wpAgent.checkErrorsShownBad', 'Debug mode shows errors of the site to every visitor.'),
            t('plugins.wpAgent.checkErrorsShownDo', 'Set WP_DEBUG to false in wp-config.php.'),
        ],
        wordpress_version: () => [
            t('plugins.wpAgent.checkWordpressVersion', 'WordPress version'),
            t('plugins.wpAgent.checkWordpressVersionBad', 'WordPress is not up to date.'),
            t('plugins.wpAgent.checkWordpressVersionDo', 'Update WordPress.'),
        ],
        php_version: () => [
            t('plugins.wpAgent.checkPhpVersion', 'PHP version'),
            t('plugins.wpAgent.checkPhpVersionBad', 'The authors of PHP no longer fix this version.'),
            t('plugins.wpAgent.checkPhpVersionDo', 'Choose a newer one at the hosting provider. Debian and Ubuntu may still fix it themselves. A server with several versions can use another one for the site.'),
        ],
        php_fixes: () => [
            t('plugins.wpAgent.checkPhpFixes', 'Security fixes of PHP'),
            t('plugins.wpAgent.checkPhpFixesBad', 'PHP lacks published security fixes.'),
            t('plugins.wpAgent.checkPhpFixesDo', 'Update PHP to the newest release of the same line. With Docker, download the newest image. On shared hosting ask the provider.'),
        ],
        known_vulnerabilities: () => [
            t('plugins.wpAgent.checkKnownVulnerabilities', 'Known security holes in plugins and themes'),
            t('plugins.wpAgent.checkKnownVulnerabilitiesBad', 'Plugins or themes with a known security hole: {count}.'),
            t('plugins.wpAgent.checkKnownVulnerabilitiesDo', 'The names and safe versions are in the host report, in the part about plugins and themes.'),
        ],
        software_not_checked: () => [
            t('plugins.wpAgent.checkSoftwareNotChecked', 'Plugins and themes the database does not know well enough: {count}'),
        ],
        official_files: () => [
            t('plugins.wpAgent.checkOfficialFiles', 'Comparison with the official files'),
            t('plugins.wpAgent.checkOfficialFilesBad', 'Files of the site differ from the official ones.'),
            t('plugins.wpAgent.checkOfficialFilesDo', 'The part of the host report about official WordPress files says how many.'),
        ],
        approved_baseline: () => [t('plugins.wpAgent.checkApprovedBaseline', 'Baseline approved by you')],
        agent_reports: () => [
            t('plugins.wpAgent.checkAgentReports', 'Reports of the agent'),
            t('plugins.wpAgent.checkAgentReportsBad', 'The agent does not report, so nobody watches the site.'),
            t('plugins.wpAgent.checkAgentReportsDo', 'Check that the server and the agent are running.'),
        ],
        sensor_files: () => sensor(t('plugins.wpAgent.checkSensorFiles', 'File scan')),
        sensor_live_files: () => sensor(t('plugins.wpAgent.checkSensorLiveFiles', 'Live file watch')),
        sensor_database: () => sensor(t('plugins.wpAgent.checkSensorDatabase', 'Accounts and settings in the database')),
        sensor_processes: () => sensor(t('plugins.wpAgent.checkSensorProcesses', 'Programs started by the site')),
        sensor_web_log: () => sensor(t('plugins.wpAgent.checkSensorWebLog', 'Access log of the web server')),
    };

    function sensor(name) {
        return [
            name,
            t('plugins.wpAgent.checkSensorBad', '{name}: the check does not work.', { name }),
            t('plugins.wpAgent.checkSensorDo', 'The reason is in the host report.'),
        ];
    }

    const WATCHES = /^(sensor_|agent_reports$)/;

    const ATTEMPTS = {
        sql_injection: () => t('plugins.wpAgent.attemptSql', 'database commands: {count}'),
        cross_site_scripting: () => t('plugins.wpAgent.attemptScript', 'foreign scripts: {count}'),
        code_execution: () => t('plugins.wpAgent.attemptCommand', 'running commands: {count}'),
        path_traversal: () => t('plugins.wpAgent.attemptTraversal', 'reading other files: {count}'),
        file_search: () => t('plugins.wpAgent.attemptFiles', 'looking for backups and settings: {count}'),
        user_enumeration: () => t('plugins.wpAgent.attemptUsers', 'collecting account names: {count}'),
        failed_logins: () => t('plugins.wpAgent.attemptLogins', 'wrong passwords: {count}'),
        server_errors: () => t('plugins.wpAgent.attemptErrors', 'server errors: {count}'),
    };

    const STATES = {
        problem: () => t('plugins.wpAgent.owaspProblem', 'Problem'),
        attention: () => t('plugins.wpAgent.owaspAttention', 'To improve'),
        partial: () => t('plugins.wpAgent.owaspPartial', 'Checked in part'),
        unchecked: () => t('plugins.wpAgent.owaspUnchecked', 'Not checked'),
        not_checkable: () => t('plugins.wpAgent.owaspNotCheckable', 'Needs a person'),
        ok: () => t('plugins.wpAgent.owaspMetOne', 'Met'),
    };

    const GROUPS = { problem: 'bad', attention: 'bad', ok: 'good' };

    const ROUTER_CHECKS = /^(wordpress_version|php_version|php_fixes|known_vulnerabilities|software_not_checked|official_files|approved_baseline)$/;

    function detailText(finding) {
        const detail = String(finding.detail || '');
        let m;
        switch (finding.code) {
        case 'exposed_files':
        case 'public_logs':
        case 'admin_tools':
            return detail.replace(/ and (\d+) more$/, ', +$1');
        case 'world_writable':
            m = detail.match(/^(\d+) in total, first: (.*)$/);
            return m ? t('plugins.wpAgent.checkCountFirst', '{count}, first: {path}', {
                count: m[1],
                path: m[2] === '.' ? t('plugins.wpAgent.checkSiteRoot', 'the main directory of the site') : m[2],
            }) : '';
        case 'secret_keys':
            m = detail.match(/: ([A-Z_, ]+)$/);
            return m ? m[1] : '';
        case 'wordpress_version':
        case 'php_fixes':
            m = detail.match(/^(\S+) -> (\S+)$/);
            return m ? t('plugins.wpAgent.checkVersions', 'installed {installed}, current {current}', { installed: m[1], current: m[2] }) : '';
        case 'php_version':
            m = detail.match(/^(\S+), (\S+)$/);
            return m ? t('plugins.wpAgent.checkPhpUntil', '{version}, support until {date}', { version: m[1], date: m[2] }) : detail;
        default:
            return '';
        }
    }

    function fill(text, finding) {
        return String(text || '').replace('{count}', String(finding.count));
    }

    function buildReason(finding, sites) {
        const where = sites > 1 && finding.site_id ? ' (' + finding.site_id + ')' : '';
        if (finding.kind === 'alert') {
            const title = window.GadnetWpAgentAlerts.titleOf(finding.code) || finding.code;
            return { text: title + where + '.', detail: '', advice: '', alerts: finding.count, severity: finding.severity };
        }
        const known = Object.hasOwn(CHECKS, finding.code) ? CHECKS[finding.code]() : [finding.code];
        const failed = finding.state === 'fail';
        return {
            text: fill((failed && known[1]) || known[0], finding) + where,
            detail: detailText(finding),
            advice: failed ? fill(known[2], finding) : '',
            alerts: 0,
            severity: finding.severity,
        };
    }

    function unknownReason(finding, report, explain) {
        const { code, detail } = finding;
        if (detail && !ROUTER_CHECKS.test(code)) return explain(detail);
        if (code === 'sensor_web_log') {
            return t('plugins.wpAgent.whyWebLog', 'The agent does not read this log yet. Turn it on in the settings of the agent on the server.');
        }
        if (WATCHES.test(code)) return t('plugins.wpAgent.checkSensorDo', 'The reason is in the host report.');
        if (code === 'approved_baseline') return t('plugins.wpAgent.whyBaseline', 'Choose Approve baseline in the menu of the host.');
        if (code === 'php_fixes' && detail) {
            return t('plugins.wpAgent.whyPhpFixes', 'Debian, Ubuntu and similar systems add the fixes without changing the number. Install the updates of the system. If PHP does not come from the system, update it.');
        }
        if (code === 'php_version' && !detail) return t('plugins.wpAgent.whyPhpVersion', 'The agent does not know the version. In Docker it needs the wp-probe container.');
        if (ROUTER_CHECKS.test(code)) return '';
        if (!report.posture_at) return t('plugins.wpAgent.whyOldAgent', 'Needs agent 0.6.0 or newer.');
        return report.stale
            ? t('plugins.wpAgent.whyStale', 'The last result is more than two days old.')
            : t('plugins.wpAgent.whyUnclear', 'The agent could not tell for sure.');
    }

    function lineOf(category, failed, counts) {
        if (failed.length) {
            return failed[0].text + (failed.length > 1 ? ' ' + t('plugins.wpAgent.owaspMore', 'And {count} more.', { count: failed.length - 1 }) : '');
        }
        if (category.state === 'not_checkable') return t('plugins.wpAgent.owaspA06Line', 'No program can judge this.');
        if (!counts.done) return t('plugins.wpAgent.owaspNoneDone', 'Checks done: 0 of {all}.', counts);
        return t('plugins.wpAgent.owaspSomeDone', 'Checks done: {done} of {all}, no problems.', counts);
    }

    function build(report, explain = String) {
        const sites = new Set(report.categories.flatMap((c) => c.findings.map((f) => f.site_id)).filter(Boolean)).size;
        return report.categories.map((category) => {
            const [title, what] = CATEGORIES[category.id]();
            const of = (state, watching) => category.findings
                .filter((f) => f.state === state && (watching === undefined || watching === WATCHES.test(f.code)))
                .map((f) => buildReason(f, sites));
            const failed = of('fail');
            const all = category.findings.length;
            return {
                id: category.id,
                title,
                what,
                state: category.state,
                group: GROUPS[category.state] || 'unknown',
                label: STATES[category.state](),
                line: lineOf(category, failed, { all, done: category.findings.filter((f) => f.state !== 'unknown').length }),
                note: category.state === 'not_checkable'
                    ? t('plugins.wpAgent.owaspA06Note', 'No program can judge this. Ask the person who built the site to go through its most important functions.')
                    : '',
                failed,
                unknown: category.findings.filter((f) => f.state === 'unknown')
                    .map((f) => ({ ...buildReason(f, sites), advice: unknownReason(f, report, explain) })),
                passed: of('pass', false),
                watched: of('pass', true),
            };
        });
    }

    function summary(report, agentVersion, explain) {
        const entries = build(report, explain);
        const count = (group) => entries.filter((e) => e.group === group).length;
        const counts = { bad: count('bad'), unknown: count('unknown'), good: count('good') };
        let state = counts.unknown ? 'unknown' : 'good';
        let headline = counts.unknown
            ? t('plugins.wpAgent.owaspHeadUnknown', 'No problems found, but not everything was checked.')
            : t('plugins.wpAgent.owaspHeadGood', 'All points are met.');
        if (counts.bad) {
            state = 'bad';
            headline = t('plugins.wpAgent.owaspHeadBad', 'Points to fix: {count}.', { count: counts.bad });
        }
        let action = '';
        if (!report.posture_at) {
            action = t('plugins.wpAgent.owaspUpdateAgent', 'The agent on the server is too old for most checks (version {version}). Update it to 0.6.0 or newer to see the full result.', { version: agentVersion || '-' });
        } else if (report.stale) {
            action = t('plugins.wpAgent.owaspStale', 'The last settings checks are more than two days old, so they do not count.');
        }
        return { entries, counts, state, headline, action };
    }

    function limitsText() {
        return t('plugins.wpAgent.owaspLimits', 'This is an overview of settings, versions and events, not a penetration test. It does not find unknown mistakes in the code of plugins.');
    }

    function attemptsText(report) {
        if (!report.attempts) {
            return t('plugins.wpAgent.owaspNoLog', 'The access log of the web server is not read, so attempts to break in are not visible. The agent instructions say how to turn it on.');
        }
        const { requests, counts } = report.attempts;
        const seen = Object.keys(ATTEMPTS).filter((k) => counts[k]).map((k) => ATTEMPTS[k]().replace('{count}', String(counts[k])));
        return seen.length
            ? t('plugins.wpAgent.owaspAttempts', 'Last 24 hours, requests: {requests}. Counted attempts: {list}. Every site gets them; you only get an alert when something may have worked.', { requests, list: seen.join(', ') })
            : t('plugins.wpAgent.owaspNoAttempts', 'Last 24 hours, requests: {requests}. No attempts to break in.', { requests });
    }

    window.GadnetWpAgentOwasp = { build, summary, attemptsText, limitsText, CODES: Object.keys(CHECKS) };
})();
