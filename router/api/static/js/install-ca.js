/**
 * Install CA Page - Platform Detection and Tab Switching
 * GADNET Zero Trust Router
 *
 * This script handles:
 * - Automatic platform detection (iOS, Android, Windows, macOS)
 * - Tab switching for installation instructions
 * - Accessibility support (keyboard navigation, ARIA)
 *
 * @version 2.0.0
 * @license AGPL-3.0-only
 */
(function() {
    'use strict';

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function detectPlatform() {
        const ua = navigator.userAgent.toLowerCase();

        if (/iphone|ipad|ipod/.test(ua)) {
            return 'ios';
        }

        if (/android/.test(ua)) {
            return 'android';
        }

        if (/windows/.test(ua)) {
            return 'windows';
        }

        if (/macintosh|mac os x/.test(ua)) {
            return 'macos';
        }

        if (/linux/.test(ua)) {
            return 'linux';
        }

        return 'windows';
    }

    function escapeText(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function getPlatformName(platform) {
        const names = {
            'ios': 'iOS / iPhone',
            'android': 'Android',
            'windows': 'Windows',
            'macos': 'macOS',
            'linux': 'Linux'
        };
        return names[platform] || platform;
    }

    function getPlatformDownloadConfig(platform) {
        const configs = {
            'ios': {
                href: '/ca.mobileconfig',
                filename: 'gadnet-ca.mobileconfig',
                label: _('setup.ca.downloadIosProfile', 'Download iOS Profile'),
                description: _('setup.ca.iosProfileDesc', 'iOS Configuration Profile (auto-trust)')
            },
            'android': {
                href: '/ca.der',
                filename: 'gadnet-root-ca.der',
                label: _('setup.ca.downloadCa', 'Download CA Certificate'),
                description: _('setup.ca.derDesc', 'DER format (Android preferred)')
            },
            'windows': {
                href: '/ca.crt',
                filename: 'gadnet-root-ca.crt',
                label: _('setup.ca.downloadCa', 'Download CA Certificate'),
                description: _('setup.ca.crtDesc', 'CRT format (Windows native)')
            },
            'macos': {
                href: '/ca.pem',
                filename: 'gadnet-root-ca.pem',
                label: _('setup.ca.downloadCa', 'Download CA Certificate'),
                description: _('portal.http.format.pem', 'PEM format')
            },
            'linux': {
                href: '/ca.pem',
                filename: 'gadnet-root-ca.pem',
                label: _('setup.ca.downloadCa', 'Download CA Certificate'),
                description: _('portal.http.format.pem', 'PEM format')
            }
        };
        return configs[platform] || configs['windows'];
    }

    function initTabs() {
        const tabs = document.querySelectorAll('.portal-tab');
        const contents = document.querySelectorAll('.portal-tab-content');

        if (tabs.length === 0) return;

        tabs.forEach((tab, index) => {
            tab.setAttribute('role', 'tab');
            tab.setAttribute('aria-selected', tab.classList.contains('active') ? 'true' : 'false');
            tab.setAttribute('tabindex', tab.classList.contains('active') ? '0' : '-1');

            tab.addEventListener('click', () => {
                activateTab(tab, tabs, contents);
            });

            tab.addEventListener('keydown', (e) => {
                handleTabKeydown(e, tabs, index);
            });
        });

        contents.forEach(content => {
            content.setAttribute('role', 'tabpanel');
            content.setAttribute('tabindex', '0');
        });
    }

    function activateTab(tab, tabs, contents) {
        tabs.forEach(t => {
            t.classList.remove('active');
            t.setAttribute('aria-selected', 'false');
            t.setAttribute('tabindex', '-1');
        });

        contents.forEach(c => {
            c.classList.remove('active');
        });

        tab.classList.add('active');
        tab.setAttribute('aria-selected', 'true');
        tab.setAttribute('tabindex', '0');
        tab.focus();

        const platform = tab.dataset.platform;
        const targetId = tab.getAttribute('aria-controls');
        const content = targetId ? document.getElementById(targetId) : null;
        if (content) {
            content.classList.add('active');
        }

        const detectedDisplay = document.querySelector('[id$="-detected-msg"]');
        if (detectedDisplay) {
            detectedDisplay.textContent = getPlatformName(platform);
        }
    }

    function handleTabKeydown(e, tabs, currentIndex) {
        let newIndex = currentIndex;

        switch (e.key) {
            case 'ArrowLeft':
            case 'ArrowUp':
                e.preventDefault();
                newIndex = currentIndex > 0 ? currentIndex - 1 : tabs.length - 1;
                break;
            case 'ArrowRight':
            case 'ArrowDown':
                e.preventDefault();
                newIndex = currentIndex < tabs.length - 1 ? currentIndex + 1 : 0;
                break;
            case 'Home':
                e.preventDefault();
                newIndex = 0;
                break;
            case 'End':
                e.preventDefault();
                newIndex = tabs.length - 1;
                break;
            default:
                return;
        }

        tabs[newIndex].click();
    }

    function autoSelectPlatform() {
        const platform = detectPlatform();
        const tab = document.querySelector(`[data-platform="${platform}"]`);

        if (tab) {
            const tabs = document.querySelectorAll('.portal-tab');
            const contents = document.querySelectorAll('.portal-tab-content');
            activateTab(tab, tabs, contents);

            const detectedMsg = document.querySelector('[id$="-detected-msg"]');
            if (detectedMsg) {
                detectedMsg.textContent = _('portal.http.detected', 'Detected: {platform}', { platform: getPlatformName(platform) });
            }
        }

        updateDownloadButton(platform);
    }

    function updateDownloadButton(platform) {
        const downloadBtn = document.getElementById('download-ca-btn');
        const fileInfo = document.getElementById('download-file-info');

        if (!downloadBtn) return;

        const config = getPlatformDownloadConfig(platform);

        downloadBtn.href = config.href;
        downloadBtn.setAttribute('download', config.filename);

        const icon = downloadBtn.querySelector('img');
        if (icon) {
            downloadBtn.innerHTML = '';
            downloadBtn.appendChild(icon);
            downloadBtn.appendChild(document.createTextNode(' ' + config.label));
        } else {
            downloadBtn.textContent = config.label;
        }

        if (fileInfo) {
            fileInfo.textContent = _('portal.http.fileInfo', 'File: {filename} ({format})', { filename: config.filename, format: config.description });
        }

        DebugLogger.log(`Download configured for ${platform}: ${config.href}`);
    }

    function showPlatformReminder() {
        const platform = detectPlatform();
        const reminders = (window.GadnetIcons && window.GadnetIcons.PLATFORM_REMINDERS) || {};
        const reminder = reminders[platform];
        const container = document.getElementById('ca-platform-reminder');

        if (container && reminder) {
            while (container.firstChild) {
                container.removeChild(container.firstChild);
            }

            const iconDiv = document.createElement('div');
            iconDiv.className = 'reminder-icon';
            if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
                iconDiv.appendChild(
                    window.GadnetIcons.buildPngIcon(reminder.iconName, reminder.iconAlt)
                );
            }
            container.appendChild(iconDiv);

            const contentDiv = document.createElement('div');
            contentDiv.className = 'reminder-content';
            const strong = document.createElement('strong');
            strong.textContent = reminder.title;
            contentDiv.appendChild(strong);
            const p = document.createElement('p');
            p.textContent = reminder.message;
            contentDiv.appendChild(p);
            container.appendChild(contentDiv);

            container.className = 'portal-reminder portal-reminder--' + reminder.type;
            container.classList.add('show');
        }
    }

    function initDownloadTracking() {
        const downloadBtn = document.getElementById('download-ca-btn');

        if (downloadBtn) {
            downloadBtn.addEventListener('click', function() {
                DebugLogger.log('CA certificate download initiated');

                const originalText = downloadBtn.innerHTML;
                downloadBtn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span> ' + escapeText(_('setup.ca.startingDownload', 'Starting download...'));

                setTimeout(function() {
                    downloadBtn.innerHTML = originalText;
                }, 1500);

                showPlatformReminder();
            });
        }

        const secondaryBtns = document.querySelectorAll('.portal-btn-group .portal-btn--secondary');
        secondaryBtns.forEach(function(btn) {
            btn.addEventListener('click', function() {
                DebugLogger.log('CA certificate download initiated (secondary)');
                const originalText = btn.innerHTML;
                btn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span>';
                setTimeout(function() {
                    btn.innerHTML = originalText;
                }, 1500);
                showPlatformReminder();
            });
        });
    }

    function initCollapsibles() {
        document.addEventListener('click', function(e) {
            const toggle = e.target.closest('.portal-collapsible-toggle');
            if (!toggle) return;
            const expanded = toggle.getAttribute('aria-expanded') === 'true';
            toggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
            const content = toggle.nextElementSibling;
            if (content) content.classList.toggle('show');
        });
    }

    function initContinueProbe() {
        const continueLink = document.getElementById('continue-btn');
        if (!continueLink) return;

        continueLink.addEventListener('click', function(e) {
            const targetHref = continueLink.href;
            if (!targetHref || targetHref === '#' || targetHref.endsWith('#')) {
                return;
            }
            if (!targetHref.startsWith('https://')) {
                return;
            }
            e.preventDefault();
            const fallback = document.getElementById('continue-fallback');
            fetch(targetHref, {
                method: 'HEAD',
                mode: 'no-cors',
                cache: 'no-store',
                credentials: 'omit',
            }).then(function() {
                if (fallback) fallback.classList.add('hidden');
                window.location.href = targetHref;
            }).catch(function(err) {
                DebugLogger.log('HTTPS reachability probe failed; surfacing recovery hint: ' + err);
                if (fallback) {
                    fallback.classList.remove('hidden');
                    try {
                        fallback.scrollIntoView({ behavior: 'smooth', block: 'center' });
                    } catch (_) { }
                } else {
                    window.location.href = targetHref;
                }
            });
        });
    }

    function init() {
        initTabs();
        autoSelectPlatform();
        initDownloadTracking();
        initCollapsibles();
        initContinueProbe();

        DebugLogger.log('Install CA page initialized');
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

})();
