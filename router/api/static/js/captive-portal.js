(function() {
    'use strict';

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    let certificateContent = null;
    let deviceMac = null;
    let deviceIp = null;
    let statusIntervalId = null;

    window.addEventListener('load', () => {
        initializeCaptivePortal();
    });

    async function initializeCaptivePortal() {
        await setupPasskeySection();

        setupFileInput();

        setupFormSubmission();

        detectDeviceInfo();

        startStatusChecking();
    }

    async function setupPasskeySection() {
        const passkeySection = document.getElementById('passkey-section');
        const certDetails = document.getElementById('cert-details');
        let hasWebAuthn = false;

        try {
            if (window.PublicKeyCredential &&
                typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
                hasWebAuthn = await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
            }
        } catch (e) {
        }

        if (hasWebAuthn && passkeySection) {
            passkeySection.classList.remove('setup-hidden');
            if (certDetails) certDetails.removeAttribute('open');

            const passkeyBtn = document.getElementById('passkey-signin-btn');
            if (passkeyBtn) {
                passkeyBtn.addEventListener('click', handlePasskeySignIn);
            }
        } else {
            if (certDetails) certDetails.setAttribute('open', '');
        }
    }

    async function handlePasskeySignIn() {
        const passkeyBtn = document.getElementById('passkey-signin-btn');
        if (passkeyBtn) {
            passkeyBtn.disabled = true;
            passkeyBtn.textContent = _('portal.captive.authenticating', 'Authenticating...');
        }

        try {
            const csrfToken = getCsrfToken();

            const challengeResponse = await fetch('/auth/user-context/passkey-challenge', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken || ''
                }
            });

            if (!challengeResponse.ok) {
                throw new Error(_('portal.captive.challengeFailed', 'Could not get authentication challenge'));
            }

            const challengeData = await challengeResponse.json();

            const options = challengeData.publicKey;
            options.challenge = _base64urlToBuffer(options.challenge);
            if (options.allowCredentials) {
                options.allowCredentials = options.allowCredentials.map(cred => ({
                    ...cred,
                    id: _base64urlToBuffer(cred.id)
                }));
            }

            const credential = await navigator.credentials.get({ publicKey: options });

            const assertionResponse = await fetch('/auth/user-context/passkey-verify', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken || ''
                },
                body: JSON.stringify({
                    id: credential.id,
                    rawId: _bufferToBase64url(credential.rawId),
                    response: {
                        authenticatorData: _bufferToBase64url(credential.response.authenticatorData),
                        clientDataJSON: _bufferToBase64url(credential.response.clientDataJSON),
                        signature: _bufferToBase64url(credential.response.signature),
                        userHandle: credential.response.userHandle ?
                            _bufferToBase64url(credential.response.userHandle) : null
                    },
                    type: credential.type
                })
            });

            const result = await assertionResponse.json();

            if (assertionResponse.ok && result.success) {
                showMessage(_('portal.captive.successRedirecting', 'Authorization successful! Redirecting...'), 'success');
                document.title = _('portal.captive.successTitle', 'Success');
                setTimeout(() => {
                    window.location.href = getRedirectUrl();
                }, 2000);
            } else {
                const errorMsg = result.detail || result.message || _('portal.captive.authFailed', 'Authentication failed');
                showMessage(_('portal.captive.passkeyFailed', 'Passkey authentication failed: {error}', { error: errorMsg }), 'error');
                if (passkeyBtn) {
                    passkeyBtn.disabled = false;
                    passkeyBtn.textContent = _('portal.captive.signInBiometrics', 'Sign in with Biometrics');
                }
            }
        } catch (error) {
            if (error.name === 'NotAllowedError') {
                showMessage(_('portal.captive.cancelled', 'Authentication cancelled or timed out.'), 'warning');
            } else {
                showMessage(_('portal.captive.passkeyError', 'Passkey authentication error. Try certificate sign-in instead.'), 'error');
            }
            if (passkeyBtn) {
                passkeyBtn.disabled = false;
                passkeyBtn.textContent = _('portal.captive.signInBiometrics', 'Sign in with Biometrics');
            }
        }
    }

    function _base64urlToBuffer(base64url) {
        const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
        const padding = '='.repeat((4 - base64.length % 4) % 4);
        const binary = atob(base64 + padding);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function _bufferToBase64url(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    function setupFileInput() {
        const fileInput = document.getElementById('certificateFile');
        const fileNameEl = document.getElementById('fileName');
        const submitButton = document.getElementById('submitButton');

        if (!fileInput || !fileNameEl || !submitButton) {
            DebugLogger.error('Required elements not found');
            return;
        }

        fileInput.addEventListener('change', function(e) {
            const file = e.target.files[0];

            if (file) {
                const allowedExtensions = ['.pem', '.crt', '.cer'];
                const fileExt = file.name.substring(file.name.lastIndexOf('.')).toLowerCase();

                if (!allowedExtensions.includes(fileExt)) {
                    showMessage(_('portal.captive.invalidFileType', 'Invalid file type. Allowed: {types}', { types: allowedExtensions.join(', ') }), 'error');
                    fileInput.setAttribute('aria-invalid', 'true');
                    const fileButton = document.querySelector('.portal-file-button');
                    if (fileButton) {
                        fileButton.classList.add('portal-shake');
                        setTimeout(() => fileButton.classList.remove('portal-shake'), 300);
                    }
                    fileInput.value = '';
                    return;
                }

                const maxSize = 10 * 1024;
                if (file.size > maxSize) {
                    showMessage(_('portal.captive.fileTooLarge', 'Certificate file too large (max 10KB)'), 'error');
                    fileInput.setAttribute('aria-invalid', 'true');
                    const fileButton = document.querySelector('.portal-file-button');
                    if (fileButton) {
                        fileButton.classList.add('portal-shake');
                        setTimeout(() => fileButton.classList.remove('portal-shake'), 300);
                    }
                    fileInput.value = '';
                    return;
                }

                fileNameEl.textContent = _('portal.captive.fileSelected', 'Selected: {name}', { name: file.name });
                fileInput.removeAttribute('aria-invalid');

                const reader = new FileReader();
                reader.onload = function(e) {
                    certificateContent = e.target.result;
                    submitButton.disabled = false;
                    showMessage(_('portal.captive.certLoaded', 'Certificate loaded successfully'), 'info');
                };
                reader.onerror = function() {
                    showMessage(_('portal.captive.certReadError', 'Error reading certificate file'), 'error');
                    fileInput.value = '';
                };
                reader.readAsText(file);
            } else {
                fileNameEl.textContent = _('portal.captive.noFile', 'No file selected');
                submitButton.disabled = true;
                certificateContent = null;
            }
        });
    }

    function setupFormSubmission() {
        const form = document.getElementById('authForm');

        if (!form) {
            DebugLogger.error('Auth form not found');
            return;
        }

        form.addEventListener('submit', async function(e) {
            e.preventDefault();

            if (!certificateContent) {
                showMessage(_('portal.captive.selectFile', 'Please select a certificate file'), 'error');
                return;
            }

            const certPinInput = document.getElementById('certPin');
            const certPin = certPinInput ? certPinInput.value : '';

            if (!certPin || !/^\d{4,8}$/.test(certPin)) {
                showMessage(_('portal.captive.invalidPin', 'Please enter a valid PIN (4-8 digits)'), 'error');
                if (certPinInput) {
                    certPinInput.setAttribute('aria-invalid', 'true');
                    certPinInput.focus();
                }
                return;
            }

            const submitButton = document.getElementById('submitButton');
            submitButton.disabled = true;
            while (submitButton.firstChild) submitButton.removeChild(submitButton.firstChild);
            const spinner = document.createElement('span');
            spinner.className = 'portal-spinner';
            submitButton.appendChild(spinner);
            submitButton.appendChild(document.createTextNode(' Authorizing...'));

            try {
                if (!deviceMac) {
                    await detectDeviceInfo();
                }

                const csrfToken = getCsrfToken();

                const formData = new FormData();
                formData.append('cert_pem', certificateContent);
                formData.append('cert_pin', certPin);
                formData.append('device_mac', deviceMac || '00:00:00:00:00:00');
                formData.append('ip_address', deviceIp || '0.0.0.0');

                if (csrfToken) {
                    formData.append('csrf_token', csrfToken);
                }

                if (certPinInput) {
                    certPinInput.value = '';
                }

                const response = await fetch('/auth/user-context/login-certificate', {
                    method: 'POST',
                    headers: {
                        'X-CSRF-Token': csrfToken || ''
                    },
                    body: formData
                });

                const result = await response.json();

                if (response.ok && result.success) {
                    showMessage(_('portal.captive.successRedirecting', 'Authorization successful! Redirecting...'), 'success');
                    document.title = _('portal.captive.successTitle', 'Success');

                    setTimeout(() => {
                        const sessionInfo =
                            _('portal.captive.loggedInAs', 'Logged in as: {username}', { username: result.session.username }) + '\n' +
                            _('portal.captive.sessionZone', 'Zone: {zone}', { zone: result.session.zone }) + '\n' +
                            _('portal.captive.sessionId', 'Session: {id}', { id: result.session.session_id });
                        showMessage(sessionInfo, 'success');
                    }, 1000);

                    const targetUrl = getRedirectUrl();
                    const healthUrl = new URL('/health', targetUrl).toString();
                    
                    showMessage(_('portal.captive.successWaitingDns', 'Authorization successful! Waiting for network/DNS refresh...'), 'success');
                    
                    let attempts = 0;
                    const maxAttempts = 45;
                    
                    const checkTargetHealth = async () => {
                        try {
                            const controller = new AbortController();
                            const timeoutId = setTimeout(() => controller.abort(), 1500);
                            const res = await fetch(healthUrl, { mode: 'no-cors', cache: 'no-store', signal: controller.signal });
                            clearTimeout(timeoutId);
                            showMessage(_('portal.captive.networkReady', 'Network ready! Redirecting...'), 'success');
                            window.location.href = targetUrl;
                            return;
                        } catch (err) {
                            attempts++;
                            if (attempts < maxAttempts) {
                                if (attempts === 5) {
                                    showMessage(_('portal.captive.waitingDns', 'Waiting for DNS to update. Please wait...'), 'info');
                                } else if (attempts === 10) {
                                    showMessage(_('portal.captive.dnsSlow', 'DNS update is taking longer than expected. You can try disconnecting and reconnecting to Wi-Fi.'), 'warning');
                                }
                                setTimeout(checkTargetHealth, 2000);
                            } else {
                                showMessage(_('portal.captive.networkTimeout', 'Network refresh timeout. Please disconnect and reconnect to the Wi-Fi network, then open {url}', { url: targetUrl }), 'error');
                            }
                        }
                    };
                    
                    setTimeout(checkTargetHealth, 2000);

                } else {
                    const errorMessage = result.detail || result.message || _('toast.unknownError', 'Unknown error');
                    showMessage(_('portal.captive.authorizationFailed', 'Authorization failed: {error}', { error: errorMessage }), 'error');
                    submitButton.disabled = false;
                    submitButton.textContent = _('portal.captive.signIn', 'Sign In');
                }

            } catch (error) {
                DebugLogger.error('Authentication error:', error);
                showMessage(_('portal.captive.serverError', 'Server connection error'), 'error');
                submitButton.disabled = false;
                submitButton.textContent = _('portal.captive.signIn', 'Sign In');
            }
        });
    }

    function getCsrfToken() {
        if (typeof window.PortalUtils !== 'undefined' && window.PortalUtils.getCsrfToken) {
            return window.PortalUtils.getCsrfToken();
        }

        const cookies = document.cookie.split('; ');
        const csrfCookie =
            cookies.find(row => row.startsWith('__Host-csrf_token='))
            || cookies.find(row => row.startsWith('csrf_token='));
        return csrfCookie ? csrfCookie.split('=')[1] : null;
    }

    function getRedirectUrl() {
        const DEFAULT_URL = 'https://admin.gadnet.lan:8443/admin/';

        if (typeof window.RedirectValidator !== 'undefined') {
            return window.RedirectValidator.getFromMeta('redirect-url', DEFAULT_URL);
        }

        console.warn('[GADNET] RedirectValidator not loaded, using default URL');
        return DEFAULT_URL;
    }

    function showMessage(message, type) {
        if (typeof window.PortalUtils !== 'undefined' && window.PortalUtils.MessageManager) {
            window.PortalUtils.MessageManager.showStatus(message, type);
            return;
        }

        const messageEl = document.getElementById('statusMessage');
        if (!messageEl) return;

        messageEl.textContent = message;

        const validTypes = ['success', 'error', 'info', 'warning'];
        const safeType = validTypes.includes(type) ? type : 'info';

        messageEl.className = `portal-message portal-message--${safeType} show`;
    }

    async function detectDeviceInfo() {
        const skeleton = document.getElementById('tech-info-skeleton');
        const content = document.getElementById('tech-info-content');

        try {
            const response = await fetch('/captive-portal/detect-device');
            const data = await response.json();

            deviceIp = data.ip_address || _('portal.captive.unknown', 'Unknown');
            updateDisplay('ipAddress', deviceIp);

            if (data.detected) {
                deviceMac = data.mac_address;
                updateDisplay('macAddress', deviceMac);
                updateDisplay('deviceStatus', _('portal.captive.readyForAuth', 'Ready for authorization'));
            } else {
                deviceMac = '00:00:00:00:00:00';
                updateDisplay('macAddress', _('portal.captive.waitingDhcp', 'Waiting for DHCP...'));
                updateDisplay('deviceStatus', data.message || _('portal.captive.detecting', 'Detecting...'));
            }

            if (skeleton) skeleton.style.display = 'none';
            if (content) content.style.display = 'block';

        } catch (error) {
            DebugLogger.error('Device detection error:', error);
            updateDisplay('deviceStatus', _('portal.captive.detectionError', 'Detection error'));

            if (skeleton) skeleton.style.display = 'none';
            if (content) content.style.display = 'block';
        }
    }

    function updateDisplay(elementId, content) {
        const element = document.getElementById(elementId);
        if (element) {
            element.textContent = content;
        }
    }

    function stopStatusChecking() {
        if (statusIntervalId) {
            clearInterval(statusIntervalId);
            statusIntervalId = null;
        }
    }

    function startStatusChecking() {
        stopStatusChecking();

        let backoffDelay = 5000;
        const MAX_BACKOFF = 60000;

        statusIntervalId = setInterval(async () => {
            if (deviceMac && deviceMac !== '00:00:00:00:00:00') {
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), 5000);

                try {
                    const response = await fetch(`/captive-portal/status/${deviceMac}`, {
                        signal: controller.signal
                    });
                    clearTimeout(timeoutId);
                    const status = await response.json();

                    if (status.status === 'authorized') {
                        stopStatusChecking();
                        showMessage(_('portal.captive.deviceAuthorized', 'Device authorized!'), 'success');
                        document.title = _('portal.captive.successTitle', 'Success');
                        setTimeout(() => {
                            window.location.href = getRedirectUrl();
                        }, 2000);
                    }
                    backoffDelay = 5000;
                } catch (error) {
                    clearTimeout(timeoutId);
                    backoffDelay = Math.min(backoffDelay * 2, MAX_BACKOFF);
                }
            }
        }, 5000);

        window.addEventListener('beforeunload', stopStatusChecking);
    }

    if (typeof window !== 'undefined') {
        window.GadnetCaptivePortal = {
            detectDeviceInfo: detectDeviceInfo,
            showMessage: showMessage,
            getRedirectUrl: getRedirectUrl
        };
    }

})();

