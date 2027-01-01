'use strict';

(function () {
    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function getCsrfToken() {
        const field = document.getElementById('csrf-token-field');
        return (field && field.value) || '';
    }

    function isUserAuthenticated() {
        const container = document.querySelector('[data-user-authenticated]');
        return !!container && container.getAttribute('data-user-authenticated') === 'true';
    }

    document.addEventListener('DOMContentLoaded', async () => {
        const btnActivate = document.getElementById('btn-activate');
        const btnGenerateCert = document.getElementById('btn-generate-cert');
        const statusContainer = document.getElementById('status-container');
        const permissionHelp = document.getElementById('permission-help');

        if (!btnActivate) return;

        if (btnGenerateCert) {
            btnGenerateCert.addEventListener('click', async () => {
                btnGenerateCert.disabled = true;
                btnGenerateCert.textContent = _('Generating Keypair Locally...', 'Generating Keypair Locally...');

                try {
                    if (typeof forge === 'undefined') {
                        throw new Error(_('Crypto library (forge) failed to load. Please refresh the page.', 'Crypto library (forge) failed to load. Please refresh the page.'));
                    }

                    const keys = await new Promise((resolve, reject) => {
                        forge.pki.rsa.generateKeyPair({ bits: 3072, workers: -1 }, function (err, keypair) {
                            if (err) reject(err);
                            else resolve(keypair);
                        });
                    });

                    btnGenerateCert.textContent = _('Requesting Signature...', 'Requesting Signature...');

                    const csr = forge.pki.createCertificationRequest();
                    csr.publicKey = keys.publicKey;
                    csr.setSubject([{
                        name: 'commonName',
                        value: 'gadnet-device-pending'
                    }]);
                    csr.sign(keys.privateKey, forge.md.sha256.create());
                    const csrPem = forge.pki.certificationRequestToPem(csr);

                    const fingerprint = `${navigator.platform} | ${navigator.userAgent}`;
                    const csrfToken = getCsrfToken();

                    const response = await fetch('/api/v1/provisioning/request-certificate', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            'X-CSRF-Token': csrfToken
                        },
                        body: JSON.stringify({
                            device_mac: 'auto-detect',
                            csr_pem: csrPem,
                            device_fingerprint: fingerprint
                        })
                    });

                    const result = await response.json();

                    if (!response.ok || !result.success) {
                        throw new Error(result.detail || result.error || _('Server rejected CSR', 'Server rejected CSR'));
                    }

                    btnGenerateCert.textContent = _('Packaging Security Bundle...', 'Packaging Security Bundle...');

                    const certResp = await fetch(`/api/v1/provisioning/download/${result.token}`);
                    if (!certResp.ok) throw new Error(_('Failed to retrieve signed certificate', 'Failed to retrieve signed certificate'));
                    const clientCertPem = await certResp.text();

                    const caResp = await fetch('/ca.crt');
                    let caCertPem = null;
                    if (caResp.ok) {
                        caCertPem = await caResp.text();
                    }

                    const password = prompt(_(
                        'Enter a secure password to protect your certificate file. You will need this password when installing it on your device:',
                        'Enter a secure password to protect your certificate file. You will need this password when installing it on your device:'
                    ));
                    if (password === null) {
                        throw new Error(_('Password required to secure certificate bundle.', 'Password required to secure certificate bundle.'));
                    }

                    const p12Bytes = window.GadnetP12Export.buildPkcs12({
                        privateKeyPem: forge.pki.privateKeyToPem(keys.privateKey),
                        certificatePem: clientCertPem,
                        caChainPem: caCertPem || '',
                        passphrase: password,
                        friendlyName: result.common_name
                    });

                    const blob = new Blob([p12Bytes], { type: 'application/x-pkcs12' });

                    document.getElementById('personal-cert-container').classList.add('hidden');
                    const downloadArea = document.getElementById('cert-download-area');
                    const downloadLink = document.getElementById('link-download-personal');

                    downloadLink.href = URL.createObjectURL(blob);
                    downloadLink.download = `identity_${result.common_name.replace(/[^a-z0-9]/gi, '_')}.p12`;
                    downloadArea.classList.remove('hidden');

                    showStatus(_('Certificate secured and ready for installation.', 'Certificate secured and ready for installation.'), 'success');

                    keys.privateKey = null;

                } catch (error) {
                    (window.DebugLogger || console).error('Cert generation error:', error);
                    showStatus(_('Error:', 'Error:') + ' ' + error.message, 'error');
                    btnGenerateCert.disabled = false;
                    btnGenerateCert.textContent = _('Software Key (Windows/Android/Linux)', 'Software Key (Windows/Android/Linux)');
                }
            });
        }

        if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
            showStatus(_('Your browser does not support Web Push notifications.', 'Your browser does not support Web Push notifications.'), 'error');
            btnActivate.disabled = true;
            btnActivate.classList.add('portal-btn--disabled');
            return;
        }

        let vapidPublicKey = null;
        try {
            const response = await fetch('/api/v1/push/vapid-public-key');
            if (response.ok) {
                const data = await response.json();
                vapidPublicKey = data.public_key;
            } else {
                (window.DebugLogger || console).error('Failed to get VAPID key');
            }
        } catch (e) {
            (window.DebugLogger || console).error('Error fetching VAPID key:', e);
        }

        await renderExistingSubscriptionState();

        btnActivate.addEventListener('click', async () => {
            btnActivate.disabled = true;
            btnActivate.textContent = _('Processing...', 'Processing...');
            hidePermissionHelp();

            let permission;
            try {
                permission = await Notification.requestPermission();
            } catch (error) {
                await handleSubscribeFailure(error);
                return;
            }

            if (permission === 'granted') {
                await subscribeAndRegister();
                return;
            }

            const isBrave = await detectBrave();
            const browser = await detectBrowser(isBrave);

            if (permission === 'denied') {
                reportPushDiag('permission_denied', permissionSignal(permission), isBrave, browser);
                showStatus(permissionDeniedMessage(browser), 'error');
                resetButton();
                return;
            }

            reportPushDiag('permission_default', permissionSignal(permission), isBrave, browser);
            showPermissionHelp();
            watchForPermissionDecision();
        });

        async function subscribeAndRegister() {
            try {
                const registration = await navigator.serviceWorker.register('/sw.js');
                await withTimeout(navigator.serviceWorker.ready, 15000, 'service worker ready');

                if (!vapidPublicKey) {
                    throw new Error(_('Missing VAPID public key from server.', 'Missing VAPID public key from server.'));
                }

                const doSubscribe = () => registration.pushManager.subscribe({
                    userVisibleOnly: true,
                    applicationServerKey: urlBase64ToUint8Array(vapidPublicKey)
                });

                const pinnedSub = await registration.pushManager.getSubscription();
                if (pinnedSub && !subscriptionMatchesKey(pinnedSub, vapidPublicKey)) {
                    await pinnedSub.unsubscribe();
                }

                let subscription;
                try {
                    subscription = await withTimeout(doSubscribe(), 20000, 'push subscribe');
                } catch (e) {
                    if (e.name === 'AbortError' || e.name === 'InvalidStateError') {
                        const existingSub = await registration.pushManager.getSubscription();
                        if (existingSub) {
                            await existingSub.unsubscribe();
                            subscription = await withTimeout(doSubscribe(), 20000, 'push subscribe');
                        } else {
                            throw e;
                        }
                    } else {
                        throw e;
                    }
                }

                const response = await postSubscriptionToServer(subscription);

                if (!response.ok) {
                    throw new Error(_('Error saving subscription on the server.', 'Error saving subscription on the server.'));
                }

                hidePermissionHelp();
                showStatus(_('Notifications have been successfully enabled.', 'Notifications have been successfully enabled.'), 'success');
                markButtonActive();

                setTimeout(() => window.location.reload(), 1500);

            } catch (error) {
                await handleSubscribeFailure(error);
            }
        }

        async function handleSubscribeFailure(error) {
            (window.DebugLogger || console).error(error);
            const isBrave = await detectBrave();
            const browser = await detectBrowser(isBrave);
            const stage = (error && error.name === 'TimeoutError') ? 'subscribe_timeout' : 'subscribe';
            reportPushDiag(stage, error, isBrave, browser);
            hidePermissionHelp();
            showStatus(pushErrorMessage(error, isBrave, browser), 'error');
            resetButton();
        }

        function showStatus(message, type) {
            statusContainer.classList.remove('hidden');
            if (type === 'error') {
                statusContainer.innerHTML = '<span class="portal-status-error"></span>';
                statusContainer.firstChild.textContent = message;
            } else {
                statusContainer.innerHTML = '<span class="portal-status-success" style="font-weight: 500;"></span>';
                statusContainer.firstChild.textContent = message;
            }
        }

        function resetButton() {
            btnActivate.disabled = false;
            btnActivate.textContent = _('Enable System Notifications', 'Enable System Notifications');
        }

        function markButtonActive() {
            btnActivate.disabled = true;
            btnActivate.textContent = _('Notifications enabled', 'Notifications enabled');
            btnActivate.style.backgroundColor = 'var(--portal-success)';
            btnActivate.style.borderColor = 'var(--portal-success)';
        }

        async function postSubscriptionToServer(subscription) {
            const csrfToken = getCsrfToken();
            const endpoint = isUserAuthenticated() ? '/api/v1/push/subscribe' : '/api/v1/push/subscribe-guest';
            return fetch(endpoint, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken
                },
                body: JSON.stringify({
                    endpoint: subscription.endpoint,
                    keys: {
                        p256dh: arrayBufferToBase64(subscription.getKey('p256dh')),
                        auth: arrayBufferToBase64(subscription.getKey('auth'))
                    },
                    user_agent: navigator.userAgent
                })
            });
        }

        async function renderExistingSubscriptionState() {
            try {
                if (Notification.permission !== 'granted') return false;
                const registration = await navigator.serviceWorker.getRegistration();
                if (!registration) return false;
                const existing = await registration.pushManager.getSubscription();
                if (!existing) return false;

                try {
                    await postSubscriptionToServer(existing);
                } catch (_postErr) {
                    (window.DebugLogger || console).warn(
                        'Could not refresh the push subscription record', _postErr
                    );
                }

                markButtonActive();
                showStatus(_('Notifications are enabled on this browser.', 'Notifications are enabled on this browser.'), 'success');
                return true;
            } catch (_e) {
                return false;
            }
        }

        var permissionWatchCleanup = null;
        var PERMISSION_WAIT_MS = 120000;
        var PERMISSION_POLL_MS = 1000;

        function showPermissionHelp() {
            if (permissionHelp) permissionHelp.classList.remove('hidden');
        }

        function hidePermissionHelp() {
            if (permissionHelp) permissionHelp.classList.add('hidden');
        }

        function stopPermissionWatch() {
            if (typeof permissionWatchCleanup === 'function') {
                permissionWatchCleanup();
                permissionWatchCleanup = null;
            }
        }

        async function onPermissionResolved(state) {
            stopPermissionWatch();
            hidePermissionHelp();
            if (state === 'granted') {
                await subscribeAndRegister();
                return;
            }
            const isBrave = await detectBrave();
            const browser = await detectBrowser(isBrave);
            showStatus(permissionDeniedMessage(browser), 'error');
            resetButton();
        }

        function onPermissionWaitTimeout() {
            stopPermissionWatch();
            hidePermissionHelp();
            showStatus(_(
                'We did not get an answer to the notification prompt. Click Enable System Notifications again when you are ready.',
                'We did not get an answer to the notification prompt. Click Enable System Notifications again when you are ready.'
            ), 'error');
            resetButton();
        }

        function watchForPermissionDecision() {
            stopPermissionWatch();

            const deadline = setTimeout(onPermissionWaitTimeout, PERMISSION_WAIT_MS);
            const poll = setInterval(() => {
                const current = Notification.permission;
                if (current !== 'default') onPermissionResolved(current);
            }, PERMISSION_POLL_MS);

            let status = null;
            const onChange = () => {
                if (status && status.state !== 'prompt') {
                    onPermissionResolved(status.state === 'granted' ? 'granted' : 'denied');
                }
            };

            permissionWatchCleanup = () => {
                clearTimeout(deadline);
                clearInterval(poll);
                if (status) status.removeEventListener('change', onChange);
            };

            try {
                if (navigator.permissions && navigator.permissions.query) {
                    navigator.permissions.query({ name: 'notifications' }).then((result) => {
                        if (!permissionWatchCleanup) return;
                        status = result;
                        status.addEventListener('change', onChange);
                        onChange();
                    }).catch(() => { });
                }
            } catch (_e) {
            }
        }

        function permissionSignal(permission) {
            return { name: 'NotificationPermission', message: 'permission=' + permission };
        }

        function permissionDeniedMessage(browser) {
            const name = browser || _('your browser', 'your browser');
            return _(
                'Notifications are blocked for this site in {browser}. Open the site permissions from the icon at the left of the address bar, set Notifications to Allow, then click Enable again.',
                'Notifications are blocked for this site in {browser}. Open the site permissions from the icon at the left of the address bar, set Notifications to Allow, then click Enable again.'
            ).replace('{browser}', name);
        }

        async function detectBrave() {
            try {
                return !!(navigator.brave && (await navigator.brave.isBrave()));
            } catch (_e) {
                return false;
            }
        }

        async function detectBrowser(isBrave) {
            if (isBrave) return 'Brave';
            const ua = navigator.userAgent || '';
            if (/Edg\//.test(ua)) return 'Edge';
            if (/OPR\/|Opera/.test(ua)) return 'Opera';
            if (/Firefox\//.test(ua)) return 'Firefox';
            if (/Chrome\//.test(ua)) return 'Chrome';
            if (/Safari\//.test(ua)) return 'Safari';
            return '';
        }

        function isPushServiceError(e) {
            if (!e) return false;
            const msg = String(e.message || '');
            return e.name === 'AbortError'
                || e.name === 'TimeoutError'
                || /push service/i.test(msg)
                || /registration failed/i.test(msg);
        }

        function withTimeout(promise, ms, label) {
            let timer;
            const timeout = new Promise((_resolve, reject) => {
                timer = setTimeout(() => {
                    const err = new Error('Timed out waiting for ' + label);
                    err.name = 'TimeoutError';
                    reject(err);
                }, ms);
            });
            return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
        }

        function pushServiceName(browser) {
            if (browser === 'Edge') {
                return _('Windows Notification Service (WNS)', 'Windows Notification Service (WNS)');
            }
            if (browser === 'Firefox') {
                return _('Mozilla autopush', 'Mozilla autopush');
            }
            if (browser === 'Safari') {
                return _('Apple Push Notification service (APNs)', 'Apple Push Notification service (APNs)');
            }
            return _('Google FCM', 'Google FCM');
        }

        function pushErrorMessage(error, isBrave, browser) {
            const name = browser || _('your browser', 'your browser');
            if (isPushServiceError(error)) {
                if (isBrave) {
                    return _(
                        'Brave blocks Google push messaging by default, so notifications cannot be registered. Enable it in Settings → Privacy and security → "Use Google services for push messaging", then fully quit and restart Brave — or use Chrome or Edge.',
                        'Brave blocks Google push messaging by default, so notifications cannot be registered. Enable it in Settings → Privacy and security → "Use Google services for push messaging", then fully quit and restart Brave — or use Chrome or Edge.'
                    );
                }
                return _(
                    '{browser} could not reach its push service ({service}). Fully quit the browser — not just this window; it keeps a background process — and reopen it, since the push connection is only established at startup. Also check that notifications are allowed for this site and enabled in Windows notification settings.',
                    '{browser} could not reach its push service ({service}). Fully quit the browser — not just this window; it keeps a background process — and reopen it, since the push connection is only established at startup. Also check that notifications are allowed for this site and enabled in Windows notification settings.'
                ).replace('{browser}', name).replace('{service}', pushServiceName(browser));
            }
            return _('An error occurred in {browser}:', 'An error occurred in {browser}:')
                .replace('{browser}', name) + ' '
                + ((error && error.message) ? error.message : String(error || ''));
        }

        var PUSH_DIAG_KEY = 'gadnet:push-diag';
        var PUSH_DIAG_KEEP = 5;

        function storePushDiag(entry) {
            try {
                const raw = window.localStorage.getItem(PUSH_DIAG_KEY);
                const parsed = raw ? JSON.parse(raw) : [];
                const log = Array.isArray(parsed) ? parsed : [];
                log.push(entry);
                window.localStorage.setItem(
                    PUSH_DIAG_KEY,
                    JSON.stringify(log.slice(-PUSH_DIAG_KEEP))
                );
            } catch (_e) {
            }
        }

        function reportPushDiag(stage, error, isBrave, browser) {
            const payload = {
                stage: stage,
                error_name: (error && error.name) || '',
                error_message: (error && error.message) || String(error || ''),
                is_brave: !!isBrave,
                browser: browser || '',
                user_agent: navigator.userAgent
            };
            storePushDiag(Object.assign({ at: new Date().toISOString() }, payload));
            try {
                const csrfToken = getCsrfToken();
                if (!csrfToken) return;
                const ctrl = (typeof AbortController === 'function') ? new AbortController() : null;
                if (ctrl) setTimeout(() => ctrl.abort(), 5000);
                fetch('/api/v1/push/client-error', {
                    method: 'POST',
                    keepalive: true,
                    signal: ctrl ? ctrl.signal : undefined,
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-Token': csrfToken
                    },
                    body: JSON.stringify(payload)
                }).catch(() => { });
            } catch (_e) {
            }
        }

        function subscriptionMatchesKey(subscription, base64Key) {
            const pinned = subscription.options && subscription.options.applicationServerKey;
            if (!pinned) return true;

            const current = urlBase64ToUint8Array(base64Key);
            const bytes = new Uint8Array(pinned);
            if (bytes.length !== current.length) return false;
            for (let i = 0; i < bytes.length; i++) {
                if (bytes[i] !== current[i]) return false;
            }
            return true;
        }

        function urlBase64ToUint8Array(base64String) {
            const padding = '='.repeat((4 - base64String.length % 4) % 4);
            const base64 = (base64String + padding)
                .replace(/\-/g, '+')
                .replace(/_/g, '/');
            const rawData = window.atob(base64);
            const outputArray = new Uint8Array(rawData.length);
            for (let i = 0; i < rawData.length; ++i) {
                outputArray[i] = rawData.charCodeAt(i);
            }
            return outputArray;
        }

        function arrayBufferToBase64(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.byteLength; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        }
    });
})();
