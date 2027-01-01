'use strict';

(function() {
    let setupData = null;
    const ALLOWED_STATUS_TYPES = ['info', 'success', 'error', 'warning'];

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function csrfHeaderIfAvailable() {
        const headers = { 'Content-Type': 'application/json' };
        try {
            const cookieMatch = document.cookie.match(/__Host-csrf_token=([^;]+)/);
            if (cookieMatch) {
                headers['X-CSRF-Token'] = decodeURIComponent(cookieMatch[1]);
            }
        } catch (_err) { }
        return headers;
    }

    function detectDeviceType() {
        const ua = navigator.userAgent;
        const isMobile = /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini/i.test(ua);
        const isTablet = /iPad|Android(?!.*Mobile)/i.test(ua);

        let os = 'Unknown';
        if (/Android/i.test(ua)) {
            const match = ua.match(/Android\s+([\d.]+)/);
            os = 'Android ' + (match ? match[1] : '');
        } else if (/iPhone|iPad|iPod/i.test(ua)) {
            const match = ua.match(/OS\s+([\d_]+)/);
            os = 'iOS ' + (match ? match[1].replace(/_/g, '.') : '');
        } else if (/Windows/i.test(ua)) {
            os = 'Windows';
        } else if (/Mac/i.test(ua)) {
            os = 'macOS';
        } else if (/Linux/i.test(ua)) {
            os = 'Linux';
        }

        let browser = 'Unknown';
        if (/Chrome/i.test(ua) && !/Edge|Edg/i.test(ua)) {
            const match = ua.match(/Chrome\/([\d.]+)/);
            browser = 'Chrome ' + (match ? match[1].split('.')[0] : '');
        } else if (/Safari/i.test(ua) && !/Chrome/i.test(ua)) {
            const match = ua.match(/Version\/([\d.]+)/);
            browser = 'Safari ' + (match ? match[1] : '');
        } else if (/Firefox/i.test(ua)) {
            const match = ua.match(/Firefox\/([\d.]+)/);
            browser = 'Firefox ' + (match ? match[1].split('.')[0] : '');
        } else if (/Edge|Edg/i.test(ua)) {
            const match = ua.match(/Edg(?:e)?\/([\d.]+)/);
            browser = 'Edge ' + (match ? match[1].split('.')[0] : '');
        }

        return {
            isMobile: isMobile || isTablet,
            isTablet: isTablet,
            deviceType: isTablet ? 'Tablet' : (isMobile ? 'Phone' : 'Desktop'),
            os: os,
            browser: browser
        };
    }

    function enableSetupButtons() {
        const setupStep = document.querySelector('.setup-step:last-of-type');
        if (setupStep) {
            setupStep.classList.remove('setup-hidden');
        }
    }

    function hideSetupButtons() {
        const setupStep = document.querySelector('.setup-step:last-of-type');
        if (setupStep) {
            setupStep.classList.add('setup-hidden');
        }
    }

    function scrollToSetupAction() {
        const btn = document.getElementById('btn-qr-setup');
        if (btn && typeof btn.scrollIntoView === 'function') {
            btn.scrollIntoView({ block: 'center' });
        }
    }

    function showStatus(message, type = 'info') {
        const statusSection = document.getElementById('status-section');
        if (!statusSection) return;

        const safeType = ALLOWED_STATUS_TYPES.includes(type) ? type : 'info';

        const statusDiv = document.createElement('div');
        statusDiv.className = `status ${safeType}`;
        statusDiv.textContent = message;

        statusSection.innerHTML = '';
        statusSection.appendChild(statusDiv);
    }

    function showButtonLoading(button) {
        if (!button) return;
        button.disabled = true;
        button.dataset.originalText = button.textContent;
        button.innerHTML = '<span class="setup-loading-spinner"></span> ' + _('setup.generating', 'Generating...');
    }

    function hideButtonLoading(button) {
        if (!button) return;
        button.disabled = false;
        if (button.dataset.originalText) {
            button.textContent = button.dataset.originalText;
        }
    }

    function hideGenerateButton() {
        const btn = document.getElementById('btn-qr-setup');
        if (btn) {
            btn.style.display = 'none';
        }
    }

    async function showQRSetup() {
        const generateBtn = document.getElementById('btn-qr-setup');
        showButtonLoading(generateBtn);

        try {
            showStatus(_('setup.generatingCode', 'Generating secure setup code...'), 'warning');

            const response = await fetch('/admin/api/generate-setup-qr-initial', {
                method: 'POST',
                headers: csrfHeaderIfAvailable(),
                body: JSON.stringify({ device_name: 'Admin Mobile Device' })
            });

            if (response.status === 403) {
                showStatus(_('setup.adminAlreadyExists', 'An admin account already exists on this router. To set up another device, sign in on a device that already has admin access and use "Invite device" there. If you have lost access, factory-reset the router to start over.'), 'warning');
                return;
            }

            if (!response.ok) {
                throw new Error(`Setup failed: ${response.status}`);
            }

            setupData = await response.json();

            if (setupData.success) {
                const setupIdElement = document.getElementById('setup-id');
                if (setupIdElement) {
                    const setupUrl = setupData.setup_url || '';
                    const token = setupUrl.split('/').pop() || '';

                    setupIdElement.innerHTML = '';

                    const instructions = document.createElement('div');
                    instructions.className = 'setup-instructions';
                    const instructionP = document.createElement('p');
                    const strongText = document.createElement('strong');
                    strongText.textContent = _('setup.onThisDevice', 'On this device?');
                    instructionP.appendChild(strongText);
                    instructionP.appendChild(document.createTextNode(' ' + _('setup.copyUrlInstruction', 'Copy the URL below and paste it in your browser:')));
                    instructions.appendChild(instructionP);
                    setupIdElement.appendChild(instructions);

                    const urlWrapper = document.createElement('div');
                    urlWrapper.className = 'setup-token-wrapper';

                    const urlCode = document.createElement('code');
                    urlCode.className = 'setup-url-code';
                    urlCode.textContent = setupUrl;
                    urlWrapper.appendChild(urlCode);

                    const copyUrlBtn = document.createElement('button');
                    copyUrlBtn.className = 'setup-copy-btn';
                    copyUrlBtn.textContent = _('setup.copyUrlBtn', 'Copy URL');
                    copyUrlBtn.addEventListener('click', async function() {
                        try {
                            await navigator.clipboard.writeText(setupUrl);
                            if (window.Toast) {
                                window.Toast.success(_('setup.copiedToast', 'URL copied to clipboard'));
                            }
                            this.textContent = _('setup.copiedBtn', 'Copied!');
                            setTimeout(() => { this.textContent = _('setup.copyUrlBtn', 'Copy URL'); }, 2000);
                        } catch (err) {
                            console.error('Failed to copy URL:', err);
                            if (window.Toast) {
                                window.Toast.error(_('setup.copyFailedToast', 'Failed to copy URL. Please copy manually.'));
                            }
                        }
                    });
                    urlWrapper.appendChild(copyUrlBtn);
                    setupIdElement.appendChild(urlWrapper);

                    const tokenLabel = document.createElement('p');
                    tokenLabel.className = 'setup-token-label';
                    const tokenSmall = document.createElement('small');
                    tokenSmall.appendChild(document.createTextNode(_('setup.orUseToken', 'Or use just the token: ')));
                    const tokenCode = document.createElement('code');
                    tokenCode.textContent = token;
                    tokenSmall.appendChild(tokenCode);
                    tokenLabel.appendChild(tokenSmall);
                    setupIdElement.appendChild(tokenLabel);
                }

                const qrSection = document.getElementById('qr-section');
                if (qrSection) {
                    qrSection.classList.remove('setup-hidden');
                }

                const qrCodeContainer = document.getElementById('qr-code');
                if (qrCodeContainer) {
                    while (qrCodeContainer.firstChild) {
                        qrCodeContainer.removeChild(qrCodeContainer.firstChild);
                    }

                    if (setupData.qr_code) {
                        const qrImg = document.createElement('img');
                        qrImg.src = 'data:image/png;base64,' + setupData.qr_code;
                        qrImg.alt = _('setup.qrAltText', 'Setup QR Code - scan with your mobile device');
                        qrImg.className = 'setup-qr-image';
                        qrCodeContainer.appendChild(qrImg);
                    } else {
                        const qrDiv = document.createElement('div');
                        qrDiv.className = 'setup-qr-fallback';
                        qrDiv.textContent = _('setup.urlFallback', 'Setup URL: ') + (setupData.setup_url || '');
                        qrCodeContainer.appendChild(qrDiv);
                    }
                }

                showStatus(_('setup.qrGenerated', 'QR code generated successfully. Scan with your device.'), 'success');

                hideGenerateButton();

                const setupId = setupData.setup_url ? setupData.setup_url.split('/').pop() : null;
                if (setupId) {
                    pollSetupStatus(setupId);
                }
            } else {
                showStatus(_('setup.generationFailed', 'Setup generation failed: ') + setupData.message, 'error');
                hideButtonLoading(generateBtn);
            }
        } catch (error) {
            showStatus(_('setup.error', 'Setup error: ') + window.extractError(error).message, 'error');
            hideButtonLoading(generateBtn);
        }
    }

    async function pollSetupStatus(setupId) {
        const maxAttempts = 30;
        const MIN_DELAY_MS = 5000;
        const MAX_DELAY_MS = 30000;
        let attempts = 0;
        let pendingController = null;
        let timer = null;

        const cancelPending = () => {
            if (pendingController) {
                try { pendingController.abort(); } catch (_) { }
                pendingController = null;
            }
            if (timer) {
                clearTimeout(timer);
                timer = null;
            }
        };

        const scheduleNext = () => {
            attempts++;
            if (attempts < maxAttempts) {
                const delay = Math.min(
                    MAX_DELAY_MS,
                    MIN_DELAY_MS * Math.pow(2, Math.floor(attempts / 3))
                );
                timer = setTimeout(checkStatus, delay);
            } else {
                showStatus(_('setup.timeout', 'Setup timeout. Please try again.'), 'warning');
            }
        };

        const checkStatus = async () => {
            cancelPending();
            pendingController = new AbortController();
            try {
                const response = await fetch(`/admin/api/setup/status/${encodeURIComponent(setupId)}`, {
                    credentials: 'include',
                    signal: pendingController.signal
                });
                if (!response.ok) {
                    throw new Error(`Status check failed (${response.status})`);
                }
                const status = await response.json();

                if (status.completed) {
                    showStatus(_('setup.completed', 'Setup completed successfully! Redirecting to admin panel...'), 'success');
                    setTimeout(() => {
                        window.location.href = '/admin/';
                    }, 2000);
                    return;
                }

                scheduleNext();
            } catch (error) {
                if (error && error.name === 'AbortError') return;
                showStatus(
                    _('setup.statusCheckRetrying', 'Status check failed, retrying: ')
                        + window.extractError(error).message,
                    'warning'
                );
                scheduleNext();
            }
        };

        checkStatus();
    }

    async function detectWebAuthn() {
        try {
            if (window.PublicKeyCredential &&
                typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
                return await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
            }
        } catch (e) {
        }
        return false;
    }

    async function init() {
        const device = detectDeviceType();
        const hasWebAuthn = await detectWebAuthn();

        if (device.isMobile) {
            const mobileInfo = document.getElementById('device-info-mobile');
            const deviceDetails = document.getElementById('device-details');
            if (mobileInfo && deviceDetails) {
                deviceDetails.textContent = device.deviceType + ': ' + device.os + ', ' + device.browser;
                mobileInfo.classList.remove('setup-hidden');
            }
            enableSetupButtons();
            showStatus(_('setup.mobileDetected', 'Mobile device detected. Choose a setup option.'), 'success');

            if (hasWebAuthn) {
                const authOk = document.getElementById('auth-info-webauthn-ok');
                if (authOk) authOk.classList.remove('setup-hidden');
            } else {
                const authWarn = document.getElementById('auth-warning-no-webauthn');
                if (authWarn) authWarn.classList.remove('setup-hidden');
            }
        } else {
            if (hasWebAuthn) {
                const desktopOk = document.getElementById('device-info-desktop-ok');
                if (desktopOk) desktopOk.classList.remove('setup-hidden');
                showStatus(_('setup.desktopWithPasskey', 'Desktop with passkey support detected. Choose a setup option.'), 'success');

                const authOk = document.getElementById('auth-info-webauthn-ok');
                if (authOk) authOk.classList.remove('setup-hidden');
            } else {
                const desktopWarning = document.getElementById('device-warning-desktop');
                const authWarn = document.getElementById('auth-warning-no-webauthn');

                if (desktopWarning) {
                    desktopWarning.classList.remove('setup-hidden');
                }
                if (authWarn) {
                    authWarn.classList.add('setup-hidden');
                }
                showStatus(_('setup.desktopNoPasskey', 'Desktop detected. No passkey support - we recommend using a phone.'), 'warning');

                const continueBtn = document.getElementById('btn-continue-anyway');
                if (continueBtn) {
                    continueBtn.addEventListener('click', function() {
                        if (desktopWarning) desktopWarning.classList.add('setup-hidden');
                        if (authWarn) authWarn.classList.add('setup-hidden');
                        showStatus(_('setup.chooseOption', 'Choose a setup option.'), 'info');
                        scrollToSetupAction();
                    });
                }
            }
        }

        const btnQrSetup = document.getElementById('btn-qr-setup');

        if (btnQrSetup) {
            btnQrSetup.addEventListener('click', showQRSetup);
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (typeof window !== 'undefined') {
        window.GadnetSetupPage = {
            showStatus: showStatus,
            showQRSetup: showQRSetup,
            detectDeviceType: detectDeviceType
        };
    }
})();
