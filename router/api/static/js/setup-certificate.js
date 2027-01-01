(function() {
    'use strict';

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function getAdminHost() {
        return document.getElementById('admin-host')?.value || 'admin.gadnet.lan:8443';
    }

    async function redirectWithDnsCheck(targetUrl, opts = {}) {
        const { maxRetries = 45, intervalMs = 2000, probeTimeoutMs = 5000 } = opts;
        const statusDiv = document.getElementById('finalize-status-text');
        const adminProbeUrl = new URL('manifest.json', targetUrl).href;

        for (let attempt = 1; attempt <= maxRetries; attempt++) {
            try {
                const controller = new AbortController();
                const tid = setTimeout(() => controller.abort(), probeTimeoutMs);
                const resp = await fetch(adminProbeUrl, { mode: 'no-cors', signal: controller.signal, cache: 'no-store' });
                clearTimeout(tid);

                if (resp.ok || resp.type === 'opaque') {
                    console.log('[GADNET] Admin panel reachable at', adminProbeUrl);
                    window.location.href = targetUrl;
                    return;
                }
            } catch {
            }

            const msg = _('setup.cert.waitingForService', 'Waiting for service... ({attempt}/{max})', { attempt, max: maxRetries });
            console.log('[GADNET] waiting for service', attempt, maxRetries);
            if (statusDiv) statusDiv.textContent = msg;

            if (attempt < maxRetries) {
                await new Promise(r => setTimeout(r, intervalMs));
            }
        }
        showAdminFallback(targetUrl);
    }

    function showAdminFallback(originalUrl) {
        showError(_('setup.cert.adminUnreachable', "Couldn't reach the admin panel automatically."));

        const manualInfo = document.getElementById('finalize-manual-info');
        if (manualInfo) {
            const safeOriginal = escapeHtmlLocal(originalUrl);
            manualInfo.innerHTML =
                '<p style="margin: 8px 0; font-size: 0.95rem; font-weight: bold; color: var(--portal-warning);">' + escapeHtmlLocal(_('setup.cert.adminAccessRequired', 'Admin Access Required')) + '</p>' +
                '<a href="' + safeOriginal + '" class="portal-btn portal-btn--primary" style="margin: 12px 0; display: block;">' +
                escapeHtmlLocal(_('setup.cert.openAdminPanel', 'Open Admin Panel ({url})', { url: originalUrl })) + '</a>' +
                '<div style="margin: 16px 0 8px; font-size: 0.85rem; color: var(--portal-text-secondary); text-align: left; padding: 12px; background: rgba(0,0,0,0.1); border-radius: 6px;">' +
                '<strong>' + escapeHtmlLocal(_('setup.cert.linkFailedTitle', 'If the link above does not work:')) + '</strong><br>' +
                escapeHtmlLocal(_('setup.cert.dnsNotUpdated', 'Your device DNS has not updated yet.')) + ' <strong>' +
                escapeHtmlLocal(_('setup.cert.doNotUseIp', 'Do not use the router IP address')) + '</strong>' +
                escapeHtmlLocal(_('setup.cert.passkeyNeedsDomain', ', as secure passkeys require the exact domain name to function.')) + '<br><br>' +
                '<em>' + escapeHtmlLocal(_('setup.cert.fixLabel', 'Fix:')) + '</em> ' +
                escapeHtmlLocal(_('setup.cert.flushDnsHint', 'Try disconnecting and reconnecting to the Wi-Fi network, or run {windowsCmd} (Windows) / {macCmd} (macOS).'))
                    .replace('{windowsCmd}', '<code>ipconfig /flushdns</code>')
                    .replace('{macCmd}', '<code>sudo dscacheutil -flushcache</code>') +
                '</div>';
            manualInfo.classList.remove('hidden');
        }
    }

    function escapeHtmlLocal(s) {
        if (s === null || s === undefined) return '';
        return String(s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    async function waitForSetupReady(maxWaitMs = 120000) {
        const start = Date.now();
        const statusDiv = document.getElementById('finalize-status-text');
        const intervalMs = 2000;

        while (Date.now() - start < maxWaitMs) {
            try {
                const data = await window.APIClient.get('/registration/certificate/setup-ready', {
                    absolute: true,
                    cache: 'no-store',
                    timeout: 5000,
                    silentError: true,
                });
                if (data && data.ready) {
                    console.log('[GADNET] All services ready - safe to redirect');
                    if (statusDiv) statusDiv.textContent = finalizeMessage('ready');
                    return true;
                }
                if (data && data.blocker === 'zones_failed') {
                    console.error('[GADNET] zone creation failed', data);
                    return await showRetryZonesUI(data, statusDiv);
                }
                if (statusDiv && data && data.message) {
                    statusDiv.textContent = data.message;
                }
            } catch {
                if (statusDiv) {
                    statusDiv.textContent = finalizeMessage('waiting');
                }
            }

            await new Promise(r => setTimeout(r, intervalMs));
        }

        console.warn('[GADNET] Setup ready timeout - services not fully ready');
        return false;
    }

    function showRetryZonesUI(data, statusDiv) {
        const correlationId = data.correlation_id || 'n/a';
        const errorText = data.error || _('toast.unknownError', 'Unknown error');
        if (statusDiv) {
            statusDiv.textContent =
                _('setup.cert.zonesFailed', 'Zone creation failed. Click Retry to try again. If it keeps failing, share this id with support: {id}', { id: correlationId });
        }
        const host = document.getElementById('finalize-status') ||
                     statusDiv?.parentElement || document.body;
        return new Promise((resolve) => {
            if (host.querySelector('[data-gadnet-retry-zones]')) return;
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.setAttribute('data-gadnet-retry-zones', '1');
            btn.className = 'btn btn-primary mt-3';
            btn.textContent = _('setup.cert.retryZones', 'Retry zone creation');
            btn.addEventListener('click', async () => {
                btn.disabled = true;
                if (statusDiv) statusDiv.textContent = _('setup.cert.retryingZones', 'Retrying zone creation...');
                try {
                    const resp = await window.APIClient.post(
                        '/registration/certificate/retry-zones',
                        {},
                        { absolute: true, timeout: 10000, silentError: true }
                    );
                    if (resp && resp.success) {
                        btn.remove();
                        resolve(await waitForSetupReady());
                    } else {
                        btn.disabled = false;
                        if (statusDiv) {
                            statusDiv.textContent =
                                _('setup.cert.retryFailed', 'Retry failed: {error}', { error: (resp && resp.message) || errorText });
                        }
                    }
                } catch (e) {
                    btn.disabled = false;
                    console.error('[GADNET] retry-zones POST failed', e);
                    if (statusDiv) statusDiv.textContent = _('setup.cert.retryRequestFailed', 'Retry request failed - see console.');
                }
            });
            host.appendChild(btn);
        });
    }

    const CONFIG = {
        REQUEST_TIMEOUT: 30000,
        UI_TRANSITION_DELAY: 1500,
        POLL_INTERVAL: 2000,
        POLL_INTERVAL_TRANSITION: 3000,
        TRANSITION_TIMEOUT: 5 * 60 * 1000,
        STATUS_CHECK_TIMEOUT: 5000,
        COPY_FEEDBACK_DURATION: 2000,

        MAX_POLL_ATTEMPTS: 60,
        MAX_RETRIES: 3,
        RETRY_BASE_DELAY: 1000,
        RETRY_MAX_DELAY: 4000,
        GENERATE_MAX_RETRIES: 20,

        SESSION_LIVE_TIMEOUT: 2000,
        SESSION_LIVE_INTERVAL: 200,

        MIN_PIN_LENGTH_HARDWARE: 4,
        MIN_PIN_LENGTH_SOFTWARE: 6,
        MAX_PIN_LENGTH: 8,

        DEBOUNCE_DELAY: 800
    };

    const activeIntervals = new Set();
    const activeTimeouts = new Set();

    function createTrackedInterval(callback, delay) {
        const id = setInterval(callback, delay);
        activeIntervals.add(id);
        return id;
    }

    function createTrackedTimeout(callback, delay) {
        const id = setTimeout(() => {
            activeTimeouts.delete(id);
            callback();
        }, delay);
        activeTimeouts.add(id);
        return id;
    }

    function clearTrackedInterval(id) {
        if (id) {
            clearInterval(id);
            activeIntervals.delete(id);
        }
    }

    function clearTrackedTimeout(id) {
        if (id) {
            clearTimeout(id);
            activeTimeouts.delete(id);
        }
    }

    function cleanupAllTimers() {
        activeIntervals.forEach(id => clearInterval(id));
        activeIntervals.clear();
        activeTimeouts.forEach(id => clearTimeout(id));
        activeTimeouts.clear();
    }

    window.addEventListener('beforeunload', cleanupAllTimers);
    window.addEventListener('beforeunload', clearSensitiveData);

    async function fetchWithRetry(url, options = {}, maxRetries = CONFIG.MAX_RETRIES, timeout = CONFIG.REQUEST_TIMEOUT, onRetry = null) {
        const csrfToken = (typeof PortalUtils !== 'undefined' && PortalUtils.getCsrfToken)
            ? PortalUtils.getCsrfToken()
            : document.getElementById('csrf-token-field')?.value
              || document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)?.[1]
              || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/)?.[1]
              || '';

        options.headers = options.headers || {};
        options.headers['X-CSRF-Token'] = csrfToken;

        for (let attempt = 0; attempt < maxRetries; attempt++) {
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), timeout);

            try {
                const response = await fetch(url, {
                    ...options,
                    signal: controller.signal
                });
                clearTimeout(timeoutId);
                return response;
            } catch (error) {
                clearTimeout(timeoutId);

                if (error.name === 'AbortError') {
                    console.error(`[GADNET] Request timeout after ${timeout}ms`);
                    if (attempt === maxRetries - 1) {
                        throw new Error(_('setup.cert.requestTimeout', 'Request timeout ({seconds}s). Check your network connection.', { seconds: timeout / 1000 }));
                    }
                } else if (attempt === maxRetries - 1) {
                    throw error;
                }

                const delay = Math.min(CONFIG.RETRY_BASE_DELAY * Math.pow(2, attempt), CONFIG.RETRY_MAX_DELAY);
                console.log(`[GADNET] Network error, retry ${attempt + 1}/${maxRetries} after ${delay}ms...`);
                if (typeof onRetry === 'function') {
                    try { onRetry(attempt + 1, maxRetries, delay); } catch (_) { }
                }
                await new Promise(resolve => setTimeout(resolve, delay));
            }
        }
    }

    async function waitForSessionLive(timeoutMs = CONFIG.SESSION_LIVE_TIMEOUT) {
        await new Promise(res => setTimeout(res, 500));
        
        const deadline = Date.now() + timeoutMs;
        let attempt = 0;
        while (Date.now() < deadline) {
            attempt++;
            try {
                const resp = await fetch('/api/me', {
                    credentials: 'include',
                    cache: 'no-store',
                    headers: { 'Accept': 'application/json' }
                });
                if (resp.ok) {
                    const data = await resp.json().catch(() => null);
                    if (data && data.username) {
                        console.log(`[GADNET] Session live after ${attempt} probe(s)`);
                        return true;
                    }
                }
            } catch (_) {
            }
            await new Promise(res => setTimeout(res, CONFIG.SESSION_LIVE_INTERVAL));
        }
        console.warn(`[GADNET] waitForSessionLive timed out after ${timeoutMs}ms`);
        return false;
    }

    let keyPair = null;
    let certificatePem = null;
    let caChainPem = null;
    let privateKeyPem = null;
    let deviceUuid = null;
    let certPin = null;
    let certPinSalt = null;
    let exportPassphrase = null;
    let isHardwareKey = false;
    let passkeyCompleted = false;
    let p12Downloaded = false;
    let keystoreVerified = false;
    let lastProbeFailure = null;
    let supersedeProof = null;
    let mobileSetupId = null;
    let mobilePollingActive = false;
    let verificationToken = null;
    let hardwareSecurityInfo = null;
    let confirmPinGroup = null;
    let isPinConfirmVisible = false;
    let showConfirmDebounceTimer = null;

    function getMinPinLength() {
        if (hardwareSecurityInfo && hardwareSecurityInfo.minPinLength !== undefined) {
            return hardwareSecurityInfo.minPinLength || CONFIG.MIN_PIN_LENGTH_HARDWARE;
        }
        if (!isHardwareKey) {
            return CONFIG.MIN_PIN_LENGTH_SOFTWARE;
        }
        return CONFIG.MIN_PIN_LENGTH_HARDWARE;
    }

    function escapeHtml(str) {
        if (typeof HTMLSecurity !== 'undefined' && HTMLSecurity.escapeHtml) {
            return HTMLSecurity.escapeHtml(str);
        }
        return escapeHtmlLocal(str);
    }

    function clearSensitiveData() {
        certPin = null;
        certPinSalt = null;
        exportPassphrase = null;
        const shown = document.getElementById('export-passphrase');
        if (shown) shown.textContent = '';
        const ack = document.getElementById('passphrase-saved-ack');
        if (ack) ack.checked = false;
    }

    let stepQR, stepKeygen, stepPin, stepDownload, stepVerify, stepTransition;
    let keygenMessage, keygenInfo, keygenType, keygenDetails;
    let certPinInput, certPinConfirm, pinSubmitBtn;
    let errorDiv, successDiv;

    const ExpandablePinInput = {
        MIN_LENGTH: 4,
        MAX_LENGTH: 8,
        instances: [],

        init(inputId, boxesContainerId) {
            const input = document.getElementById(inputId);
            const boxesContainer = document.getElementById(boxesContainerId);

            if (!input || !boxesContainer) {
                console.warn('[GADNET] ExpandablePinInput: Missing elements', inputId, boxesContainerId);
                return null;
            }

            const instance = {
                input: input,
                boxesContainer: boxesContainer,
                boxes: boxesContainer.querySelectorAll('.pin-box')
            };

            input.addEventListener('input', (e) => this.handleInput(instance, e));
            input.addEventListener('keydown', (e) => this.handleKeydown(instance, e));
            input.addEventListener('paste', (e) => this.handlePaste(instance, e));

            input.addEventListener('focus', () => {
                boxesContainer.classList.add('focused');
                this.updateDisplay(instance);
            });
            input.addEventListener('blur', () => {
                boxesContainer.classList.remove('focused');
            });

            boxesContainer.addEventListener('click', () => {
                input.focus();
                this.updateDisplay(instance);
            });

            this.updateDisplay(instance);

            this.instances.push(instance);
            return instance;
        },

        handleInput(instance, e) {
            const value = instance.input.value.replace(/\D/g, '').slice(0, this.MAX_LENGTH);
            instance.input.value = value;
            this.updateDisplay(instance);
            this.updateExpandableBoxes(instance);

            if (instance.input.id === 'cert-pin') {
                if (showConfirmDebounceTimer) {
                    clearTimeout(showConfirmDebounceTimer);
                    showConfirmDebounceTimer = null;
                }

                if (value.length >= getMinPinLength()) {
                    if (value.length >= this.MAX_LENGTH) {
                        showConfirmPinField({ moveFocus: true });
                    } else {
                        showConfirmDebounceTimer = setTimeout(() => {
                            showConfirmPinField({ moveFocus: false });
                        }, 800);
                    }
                }
            }
        },

        handleKeydown(instance, e) {
            if (['Backspace', 'Delete', 'ArrowLeft', 'ArrowRight', 'Tab'].includes(e.key)) {
                return;
            }
            if (!/^\d$/.test(e.key)) {
                e.preventDefault();
            }
        },

        handlePaste(instance, e) {
            e.preventDefault();
            const pastedText = (e.clipboardData || window.clipboardData).getData('text');
            const digits = pastedText.replace(/\D/g, '').slice(0, this.MAX_LENGTH);
            instance.input.value = digits;
            this.updateDisplay(instance);
            this.updateExpandableBoxes(instance);
        },

        updateExpandableBoxes(instance) {
            const length = instance.input.value.length;
            instance.boxes.forEach((box, index) => {
                if (index >= this.MIN_LENGTH) {
                    if (index <= length) {
                        box.classList.add('visible');
                    } else {
                        box.classList.remove('visible');
                    }
                }
            });
        },

        updateDisplay(instance) {
            const value = instance.input.value;
            instance.boxes.forEach((box, index) => {
                box.textContent = value[index] ? '•' : '';
                box.classList.toggle('filled', !!value[index]);
                const isVisible = index < this.MIN_LENGTH || box.classList.contains('visible');
                box.classList.toggle('active', index === value.length && index < this.MAX_LENGTH && isVisible);
            });
        },

        clear() {
            this.instances.forEach(instance => {
                instance.input.value = '';
                this.updateDisplay(instance);
                this.updateExpandableBoxes(instance);
            });
        }
    };

    function cacheDomElements() {
        stepQR = document.getElementById('step-qr');
        stepKeygen = document.getElementById('step-keygen');
        stepPin = document.getElementById('step-pin');
        stepDownload = document.getElementById('step-download');
        stepVerify = document.getElementById('step-verify');
        stepTransition = document.getElementById('step-transition');

        keygenMessage = document.getElementById('keygen-message');
        keygenInfo = document.getElementById('keygen-info');
        keygenType = document.getElementById('keygen-type');
        keygenDetails = document.getElementById('keygen-details');

        certPinInput = document.getElementById('cert-pin');
        certPinConfirm = document.getElementById('cert-pin-confirm');
        pinSubmitBtn = document.getElementById('pin-submit-btn');
        confirmPinGroup = document.getElementById('confirm-pin-group');

        errorDiv = document.getElementById('error-message');
        successDiv = document.getElementById('success-message');
    }

    async function init() {
        cacheDomElements();

        const pinForm = document.getElementById('cert-pin-form');
        if (pinForm) {
            pinForm.addEventListener('submit', handlePinSubmit);
        }

        ExpandablePinInput.init('cert-pin', 'cert-pin-boxes');
        ExpandablePinInput.init('cert-pin-confirm', 'cert-pin-confirm-boxes');
        ExpandablePinInput.init('verify-pin', 'verify-pin-boxes');

        const downloadBtn = document.getElementById('download-p12-btn');
        if (downloadBtn) {
            downloadBtn.addEventListener('click', handleDownload);
        }

        const continueBtn = document.getElementById('continue-btn');
        if (continueBtn) {
            continueBtn.addEventListener('click', handleContinue);
        }

        const verifyInstallBtn = document.getElementById('verify-install-btn');
        if (verifyInstallBtn) {
            verifyInstallBtn.addEventListener('click', handleShowVerifyStep);
        }

        const doVerifyBtn = document.getElementById('do-verify-btn');
        if (doVerifyBtn) {
            doVerifyBtn.addEventListener('click', handleVerifyInstallation);
        }

        const retryVerifyBtn = document.getElementById('retry-verify-btn');
        if (retryVerifyBtn) {
            retryVerifyBtn.addEventListener('click', handleVerifyInstallation);
        }

        const skipMobileBtn = document.getElementById('skip-mobile-btn');
        if (skipMobileBtn) {
            skipMobileBtn.addEventListener('click', handleDesktopCertificateSetup);
        }

        const desktopCertGenerateBtn = document.getElementById('desktop-cert-generate-btn');
        if (desktopCertGenerateBtn) {
            desktopCertGenerateBtn.addEventListener('click', function() {
                mobilePollingActive = false;
                goToCertificateWithPin();
            });
        }

        const copyUrlBtn = document.getElementById('copy-url-btn');
        if (copyUrlBtn) {
            copyUrlBtn.addEventListener('click', handleCopyUrl);
        }

        setupInstallGuideTabs();

        const copyPassphraseBtn = document.getElementById('copy-passphrase-btn');
        if (copyPassphraseBtn) {
            copyPassphraseBtn.addEventListener('click', handleCopyPassphrase);
        }
        const passphraseAck = document.getElementById('passphrase-saved-ack');
        if (passphraseAck) {
            passphraseAck.addEventListener('change', updateDownloadButtonGate);
        }
        const installedAck = document.getElementById('p12-installed-ack');
        if (installedAck) {
            installedAck.addEventListener('change', updateVerifyStepGate);
        }
        const regenerateBtn = document.getElementById('regenerate-cert-btn');
        if (regenerateBtn) {
            regenerateBtn.addEventListener('click', handleRegenerateCertificate);
        }

        document.addEventListener('keydown', (event) => {
            if (event.key !== 'Escape') return;
            const errorShown = errorDiv && errorDiv.classList.contains('show');
            const successShown = successDiv && successDiv.classList.contains('show');
            if (errorShown || successShown) {
                hideMessages();
            }
        });

        const resumeToken = document.getElementById('resume-verification-token')?.value;
        const resumeDeviceUuid = document.getElementById('resume-device-uuid')?.value;
        if (resumeToken && resumeDeviceUuid) {
            supersedeProof = { device_uuid: resumeDeviceUuid, verification_token: resumeToken };
            hideAllSteps();
            updateStepper(2);
            goToCertificateWithPin();
            return;
        }

        const isMobile = detectMobileDevice();

        if (isMobile && stepQR) {
            await handleMobileDirectSetup();
        } else if (stepQR) {
            await handleDesktopAutoDetect();
        } else {
            await generateKeyPair();
        }
    }

    function detectMobileDevice() {
        const ua = navigator.userAgent.toLowerCase();
        return /iphone|ipad|ipod|android|mobile|webos|blackberry|opera mini|iemobile/.test(ua);
    }

    async function handleMobileDirectSetup() {
        if (stepQR) stepQR.style.display = 'none';

        if (typeof HardwareSecurityDetector !== 'undefined') {
            hardwareSecurityInfo = await HardwareSecurityDetector.detect();
            console.log('[GADNET] Hardware security detection:', hardwareSecurityInfo);

            showSecurityLevelInfo(hardwareSecurityInfo);

            switch (hardwareSecurityInfo.recommended) {
                case 'passkey':
                    showPasskeyDirectStep();
                    break;

                case 'scep_certificate':
                    if (hardwareSecurityInfo.platform === 'ios') {
                        showSCEPSetupStep();
                    } else {
                        goToCertificateWithPin(_('setup.cert.usingHardwareCert', 'Using certificate with hardware security'));
                    }
                    break;

                case 'p12_certificate':
                    if (hardwareSecurityInfo.platform === 'android') {
                        showAndroidCertificateStep();
                    } else {
                        goToCertificateWithPin(_('setup.cert.usingHardwareCert', 'Using certificate with hardware security'));
                    }
                    break;

                case 'tpm_webauthn':
                    showPasskeyDirectStep();
                    break;

                case 'software_certificate':
                default:
                    showSoftwareCertificateWarning();
                    goToCertificateWithPin();
                    break;
            }
        } else {
            console.warn('[GADNET] HardwareSecurityDetector not available, using legacy detection');

            const hasWebAuthn = typeof window.PublicKeyCredential !== 'undefined';
            let hasBiometrics = false;

            if (hasWebAuthn) {
                try {
                    hasBiometrics = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
                } catch (e) {
                    console.warn('[GADNET] Biometrics check failed:', e);
                }
            }

            console.log('[GADNET] Mobile direct setup - WebAuthn:', hasWebAuthn, 'Biometrics:', hasBiometrics);

            if (hasBiometrics) {
                showPasskeyDirectStep();
            } else {
                goToCertificateWithPin();
            }
        }
    }

    function showSecurityLevelInfo(securityInfo) {
        const securityBanner = document.getElementById('security-level-banner');
        if (!securityBanner) return;

        const badgeVariant = {
            4: 'portal-info-box--success',
            3: 'portal-info-box--success',
            2: 'portal-info-box--info',
            1: 'portal-info-box--warning'
        }[securityInfo.securityLevel] || 'portal-info-box--warning';

        const badgeText = {
            4: _('setup.cert.level.hardwareBiometrics', 'Hardware + Biometrics'),
            3: _('setup.cert.level.hardwareProtected', 'Hardware Protected'),
            2: _('setup.cert.level.tpmAvailable', 'TPM Available'),
            1: _('setup.cert.level.softwareOnly', 'Software Only')
        }[securityInfo.securityLevel] || _('setup.cert.level.softwareOnly', 'Software Only');

        securityBanner.innerHTML = `
            <div class="portal-info-box ${badgeVariant}">
                <strong>${getSecurityIcon(securityInfo.securityLevel)} ${escapeHtml(badgeText)}</strong>
                <p>${escapeHtml(securityInfo.securityDescription)}</p>
            </div>
        `;
        securityBanner.classList.remove('hidden');
    }

    function getSecurityIcon(level) {
        const icons = {
            4: '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
            3: '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
            2: '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
            1: '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>'
        };
        return icons[level] || icons[1];
    }

    async function showSCEPSetupStep() {
        console.log('[GADNET] Showing SCEP setup for iOS Secure Enclave');

        hideAllSteps();

        let stepSCEP = document.getElementById('step-scep');
        if (!stepSCEP) {
            stepSCEP = document.createElement('div');
            stepSCEP.id = 'step-scep';
            stepSCEP.className = 'setup-step';
            stepSCEP.innerHTML = `
                <div class="portal-step-header">
                    <h3>${escapeHtml(_('setup.cert.scep.title', 'Secure Certificate Setup (iOS)'))}</h3>
                    <p class="portal-text-muted">${escapeHtml(_('setup.cert.scep.subtitle', 'Your certificate key will be generated in the Secure Enclave'))}</p>
                </div>

                <div class="portal-info-box portal-info-box--success portal-info-box--with-icon">
                    <div class="portal-info-icon">${getSecurityIcon(3)}</div>
                    <div>
                        <strong>${escapeHtml(_('setup.cert.scep.maxSecurity', 'Maximum Security'))}</strong>
                        <p>${escapeHtml(_('setup.cert.scep.maxSecurityBody', 'The private key will be generated directly in your device\'s Secure Enclave hardware and will never leave your device.'))}</p>
                    </div>
                </div>

                <div class="portal-form-section">
                    <p>${escapeHtml(_('setup.cert.scep.enterUsername', 'Enter your admin username to generate the certificate profile:'))}</p>
                    <div class="portal-form-group">
                        <label for="scep-username">${escapeHtml(_('setup.cert.scep.usernameLabel', 'Admin Username'))}</label>
                        <input type="text" id="scep-username" class="portal-input"
                            placeholder="${escapeHtml(_('setup.cert.scep.usernamePlaceholder', 'Enter username'))}" required
                            pattern="[a-zA-Z][a-zA-Z0-9_-]{2,49}">
                    </div>

                    <button id="btn-generate-scep" class="portal-btn">
                        ${escapeHtml(_('setup.cert.scep.generate', 'Generate Secure Certificate Profile'))}
                    </button>
                </div>

                <div id="scep-download-section" class="hidden">
                    <div class="portal-message portal-message--success show">${escapeHtml(_('setup.cert.scep.generated', 'Profile generated! Tap to install:'))}</div>
                    <a id="scep-download-link" class="portal-btn" download>
                        ${escapeHtml(_('setup.cert.scep.install', 'Install Certificate Profile'))}
                    </a>
                    <div class="portal-info-box">
                        <h4>${escapeHtml(_('setup.cert.scep.stepsTitle', 'Installation Steps:'))}</h4>
                        <ol>
                            <li>${escapeHtml(_('setup.cert.scep.step1', 'Tap the button above to download'))}</li>
                            <li>${escapeHtml(_('setup.cert.scep.step2', 'When prompted, tap “Allow”'))}</li>
                            <li>${escapeHtml(_('setup.cert.scep.step3', 'Go to Settings > General > VPN & Device Management'))}</li>
                            <li>${escapeHtml(_('setup.cert.scep.step4', 'Tap the downloaded profile'))}</li>
                            <li>${escapeHtml(_('setup.cert.scep.step5', 'Tap “Install” and enter your device passcode'))}</li>
                        </ol>
                    </div>
                </div>

                <div class="portal-alt-action">
                    <button id="btn-skip-scep" class="portal-btn--link">
                        ${escapeHtml(_('setup.cert.scep.skip', 'Use standard certificate instead'))}
                    </button>
                </div>
            `;

            const container = document.querySelector('.setup-container') || document.body;
            container.appendChild(stepSCEP);
        }

        stepSCEP.classList.remove('hidden');
        stepSCEP.style.display = 'block';

        const generateBtn = document.getElementById('btn-generate-scep');
        if (generateBtn) {
            generateBtn.addEventListener('click', handleGenerateSCEPProfile);
        }

        const skipBtn = document.getElementById('btn-skip-scep');
        if (skipBtn) {
            skipBtn.addEventListener('click', () => {
                stepSCEP.style.display = 'none';
                goToCertificateWithPin(_('setup.cert.switchingToStandard', 'Switching to standard certificate...'));
            });
        }
    }

    async function handleGenerateSCEPProfile() {
        const usernameInput = document.getElementById('scep-username');
        const generateBtn = document.getElementById('btn-generate-scep');

        if (!usernameInput || !usernameInput.value) {
            showError(_('setup.cert.scep.usernameRequired', 'Please enter your admin username'));
            return;
        }

        const username = usernameInput.value.trim();

        if (!/^[a-zA-Z][a-zA-Z0-9_-]{2,49}$/.test(username)) {
            showError(_('setup.cert.scep.usernameInvalid', 'Username must start with a letter and contain only letters, numbers, underscores, or hyphens (3-50 characters)'));
            return;
        }

        if (generateBtn) {
            generateBtn.disabled = true;
            generateBtn.innerHTML = '<span class="portal-spinner"></span> ' + escapeHtml(_('setup.cert.scep.generating', 'Generating profile...'));
        }

        try {
            const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
            const setupId = document.getElementById('setup-id-field')?.value || '';
            const sessionToken = document.getElementById('session-token-field')?.value || '';

            const challengeResponse = await fetchWithRetry('/scep/challenge', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: username,
                    session_token: sessionToken
                })
            });

            if ([401, 403, 410].includes(challengeResponse.status)) {
                const stepSCEP = document.getElementById('step-scep');
                if (stepSCEP) stepSCEP.style.display = 'none';
                goToCertificateWithPin(_('setup.cert.switchingToStandard', 'Switching to standard certificate...'));
                return;
            }

            if (!challengeResponse.ok) {
                const error = await challengeResponse.json().catch(() => ({}));
                throw new Error(window.extractError(error).message || _('setup.cert.scep.challengeFailed', 'Failed to create SCEP challenge'));
            }

            const challengeData = await challengeResponse.json();

            const profileResponse = await fetchWithRetry(`${apiBasePath}/scep-profile`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: username,
                    setup_id: setupId,
                    session_token: sessionToken,
                    scep_url: challengeData.scep_url,
                    challenge_password: challengeData.challenge_password,
                    ca_thumbprint: challengeData.ca_thumbprint
                })
            });

            if (!profileResponse.ok) {
                const error = await profileResponse.json().catch(() => ({}));
                throw new Error(window.extractError(error).message || _('setup.cert.scep.profileFailed', 'Failed to generate profile'));
            }

            const profileData = await profileResponse.json();

            const downloadSection = document.getElementById('scep-download-section');
            const downloadLink = document.getElementById('scep-download-link');

            if (downloadSection && downloadLink) {
                const profileBytes = atob(profileData.profile_base64);
                const byteArray = new Uint8Array(profileBytes.length);
                for (let i = 0; i < profileBytes.length; i++) {
                    byteArray[i] = profileBytes.charCodeAt(i);
                }
                const blob = new Blob([byteArray], { type: 'application/x-apple-aspen-config' });
                const blobUrl = URL.createObjectURL(blob);

                downloadLink.href = blobUrl;
                downloadLink.download = `${username}_gadnet_secure.mobileconfig`;

                downloadSection.classList.remove('hidden');
            }

            if (generateBtn) {
                generateBtn.textContent = _('setup.cert.scep.ready', 'Profile Ready!');
            }

        } catch (error) {
            console.error('[GADNET] SCEP profile generation failed:', error);
            showError(_('setup.cert.scep.generateFailed', 'Failed to generate profile: {error}', { error: window.extractError(error).message }));

            if (generateBtn) {
                generateBtn.disabled = false;
                generateBtn.textContent = _('setup.cert.scep.generate', 'Generate Secure Certificate Profile');
            }
        }
    }

    function showAndroidCertificateStep() {
        console.log('[GADNET] Showing Android certificate setup');

        goToCertificateWithPin(_('setup.cert.androidKeystore', 'Setting up certificate for Android Keystore'));
    }

    function showSoftwareCertificateWarning() {
        const warningDiv = document.getElementById('security-warning') ||
            document.createElement('div');

        warningDiv.id = 'security-warning';
        warningDiv.className = 'portal-message portal-message--warning';
        warningDiv.innerHTML = `
            <strong>${escapeHtml(_('setup.cert.swWarn.title', 'Security Notice:'))}</strong> ${escapeHtml(_('setup.cert.swWarn.noHardware', 'Your device does not support hardware-backed key storage.'))}
            <br><br>
            ${escapeHtml(_('setup.cert.swWarn.intro', 'Your certificate will be stored in software. For better security:'))}
            <ul>
                <li>${escapeHtml(_('setup.cert.swWarn.strongPin', 'Use a strong PIN (6-8 digits)'))}</li>
                <li>${escapeHtml(_('setup.cert.swWarn.noExport', 'Do not export or share the certificate'))}</li>
                <li>${escapeHtml(_('setup.cert.swWarn.betterDevice', 'Consider using a device with Secure Enclave or StrongBox'))}</li>
            </ul>
        `;

        const pinForm = document.getElementById('cert-pin-form');
        if (pinForm && !document.getElementById('security-warning')) {
            pinForm.parentNode.insertBefore(warningDiv, pinForm);
        }
    }

    function hideAllSteps() {
        const steps = ['step-qr', 'step-keygen', 'step-pin', 'step-download',
                       'step-verify', 'step-transition', 'step-passkey-direct', 'step-scep'];
        steps.forEach(id => {
            const step = document.getElementById(id);
            if (step) {
                step.style.display = 'none';
                step.classList.add('hidden');
            }
        });
    }

    function goToCertificateWithPin(infoMessage) {
        console.log('[GADNET] Starting certificate + PIN flow');

        hideMessages();
        if (stepQR) stepQR.style.display = 'none';
        const stepPasskey = document.getElementById('step-passkey-direct');
        if (stepPasskey) stepPasskey.style.display = 'none';

        if (infoMessage) {
            showSuccess(infoMessage);
        }

        if (stepKeygen) {
            stepKeygen.style.display = 'block';
            stepKeygen.classList.remove('hidden');
        } else {
            showError(_('setup.cert.setupUnavailable', 'Certificate setup not available. Please refresh the page.'));
            return;
        }

        window.GadnetP12Export?.ensureForge();

        generateKeyPair().catch(error => {
            console.error('[GADNET] Key generation failed:', error);
            showError(_('setup.cert.keygenFailedSecurity', 'Security key generation failed: {error}', { error: window.extractError(error).message }));
        });
    }

    function showPasskeyDirectStep() {
        hideAllSteps();

        const stepPasskey = document.getElementById('step-passkey-direct');
        if (stepPasskey) {
            stepPasskey.style.display = 'block';
            stepPasskey.classList.remove('hidden');
        }

        const btnPasskey = document.getElementById('btn-passkey-direct');
        if (btnPasskey && !btnPasskey.dataset.gadnetBound) {
            btnPasskey.dataset.gadnetBound = '1';
            btnPasskey.addEventListener('click', registerPasskeyDirect);
        }

        const btnUseCert = document.getElementById('btn-use-cert-direct');
        if (btnUseCert && !btnUseCert.dataset.gadnetBound) {
            btnUseCert.dataset.gadnetBound = '1';
            btnUseCert.addEventListener('click', () => {
                goToCertificateWithPin(_('setup.cert.switchingToCert', 'Switching to certificate authentication...'));
            });
        }

        const btnScanPhone = document.getElementById('btn-scan-phone-direct');
        if (btnScanPhone && !btnScanPhone.dataset.gadnetBound) {
            btnScanPhone.dataset.gadnetBound = '1';
            btnScanPhone.addEventListener('click', async () => {
                hideAllSteps();
                if (stepQR) {
                    stepQR.style.display = 'block';
                    stepQR.classList.remove('hidden');
                }
                await generateMobileQR();
                showDesktopFallbackButton();
            });
        }
    }

    async function registerPasskeyDirect() {
        if (passkeyCompleted) return;

        const btn = document.getElementById('btn-passkey-direct');
        if (btn) {
            btn.disabled = true;
            btn.innerHTML = '<span class="setup-loading-spinner"></span> ' + escapeHtml(_('setup.cert.passkey.registering', 'Registering...'));
        }

        let ceremonyStartedAt = null;

        try {
            const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
            const setupId = document.getElementById('setup-id-field')?.value || '';
            const sessionToken = document.getElementById('session-token-field')?.value || '';

            const optionsResponse = await fetchWithRetry(`${apiBasePath}/direct-passkey/register-options`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ setup_id: setupId, session_token: sessionToken })
            });

            if (!optionsResponse.ok) {
                const errorData = await optionsResponse.json().catch(() => ({}));
                throw new Error(errorData.message || _('setup.cert.passkey.optionsFailed', 'Failed to get registration options'));
            }

            const options = await optionsResponse.json();

            const preflightFailure = await passkeyPreflight(options);
            if (preflightFailure) {
                throw preflightFailure;
            }

            ceremonyStartedAt = monotonicNow();
            const credential = await navigator.credentials.create({
                publicKey: prepareWebAuthnOptions(options)
            });

            const verifyResponse = await fetchWithRetry(`${apiBasePath}/direct-passkey/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    setup_id: setupId,
                    session_token: sessionToken,
                    credential: processCredentialResponse(credential)
                })
            }, 1, 120000);

            const verifyData = await verifyResponse.json();

            if (!verifyResponse.ok || !verifyData.success) {
                const rejection = new Error(verifyData.message || 'Verification failed');
                rejection.name = 'ServerRejectedError';
                rejection.serverMessage = verifyData.message || '';
                rejection.serverStatus = verifyResponse.status;
                rejection.deterministic = verifyResponse.status >= 400 && verifyResponse.status < 500;
                rejection.credentialWasCreated = true;
                throw rejection;
            }

            passkeyCompleted = true;
            isHardwareKey = true;
            
            if (verifyData.device_uuid) deviceUuid = verifyData.device_uuid;
            if (verifyData.verification_token) verificationToken = verifyData.verification_token;

            if (btn) {
                btn.textContent = templateMessage('passkey-status-text', 'saved', 'Passkey saved');
            }
            setPasskeyProgress('account');
            showSuccess(templateMessage('passkey-status-text', 'saved', 'Passkey saved on this device.'));

            const sessionReadyFromBackend = verifyData.session_ready === true;
            if (!sessionReadyFromBackend) {
                console.warn('[GADNET] verifyData.session_ready missing or false - relying on /api/me probe');
            }

            createTrackedTimeout(async () => {
                setPasskeyProgress('checking');
                await waitForSessionLive();
                updateStepper(4);
                handleVerifyInstallation(null, true);
            }, CONFIG.UI_TRANSITION_DELAY);
        } catch (error) {
            console.error('[GADNET] Passkey registration error:', error);

            reportPasskeyFailure(error, error.phase || 'create', ceremonyStartedAt);

            let autoFallback = false;
            let errorMessage = '';
            const ORPHAN_ADVICE = _('setup.cert.passkey.orphanAdvice', ' An unused passkey for this router may have been saved on this device - remove it in your system passkey settings (Windows: Settings > Accounts > Passkeys) before retrying.');
            let orphanAdvice = '';

            if (error.name === 'ServerRejectedError') {
                errorMessage = error.serverMessage || _('setup.cert.passkey.rejected', 'The router rejected this passkey.');
                orphanAdvice = ORPHAN_ADVICE;
                autoFallback = error.deterministic === true;
            } else if (error.name === 'NotAllowedError') {
                const ua = navigator.userAgent || '';
                const isIosCaptiveWebView = /iphone|ipad|ipod/i.test(ua)
                    && /applewebkit/i.test(ua)
                    && /mobile\//i.test(ua)
                    && !/safari\//i.test(ua)
                    && !/(crios|fxios|edgios|opios)\/|brave|duckduckgo|vivaldi|gsa\//i.test(ua);
                if (isIosCaptiveWebView) {
                    errorMessage = _(
                        'setup.cert.passkey.iosCaptiveWebView',
                        'This window is the iOS captive-portal popup, which blocks creating passkeys. Tap Cancel -> "Use Without Internet", open Safari, and paste this page address there.'
                    );
                } else {
                    errorMessage = _('setup.cert.passkey.notAllowed', 'The passkey was not saved: this device\'s browser or passkey provider refused the request (NotAllowedError). If you cancelled, try again. If you completed the screen lock and still see this, this device cannot store a passkey for this router - use “Certificate with PIN”.');
                }
            } else if (error.name === 'RelatedOriginsUnsupported') {
                errorMessage = _('setup.cert.passkey.noRelatedOrigins', 'This browser cannot use a passkey for this router: it does not support Related Origin Requests, which the router\'s single-label name requires (Chrome 128+, Safari 18+).');
                autoFallback = true;
            } else if (error.name === 'InvalidStateError') {
                errorMessage = _('setup.cert.passkey.orphanExists', 'This device already holds a passkey for this router that the router never accepted.');
                orphanAdvice = ORPHAN_ADVICE;
                autoFallback = false;
            } else if (error.name === 'NotSupportedError') {
                errorMessage = _('setup.cert.passkey.notSupported', 'Passkey not supported on this device.');
                autoFallback = true;
            } else if (error.name === 'SecurityError') {
                errorMessage = _('setup.cert.passkey.securityError', 'Security error - HTTPS required.');
                autoFallback = true;
            } else if (error.name === 'AbortError') {
                errorMessage = _('setup.cert.passkey.timedOut', 'Registration timed out.');
            } else if (error.name === 'ConstraintError') {
                errorMessage = _('setup.cert.passkey.constraint', 'Authenticator does not meet requirements.');
                autoFallback = true;
            } else {
                errorMessage = _('setup.cert.passkey.failed', 'Passkey registration failed.');
                autoFallback = false;
            }

            console.log('[GADNET] Passkey error:', error.name, '- showing error to user');

            if (autoFallback) {
                showError(errorMessage + orphanAdvice
                    + _('setup.cert.passkey.useOtherPaths', ' Use “Certificate with PIN” or “Scan with Phone” below to finish setup.'));
            } else {
                showError(errorMessage + orphanAdvice + _('setup.cert.passkey.retryOrCert', ' Try again or use certificate.'));
            }

            if (btn && !autoFallback) {
                btn.disabled = false;
                btn.textContent = _('setup.cert.passkey.tryAgain', 'Try again');
            } else if (btn && autoFallback) {
                btn.disabled = true;
                btn.textContent = _('setup.cert.passkey.unavailable', 'Unavailable');
            }

            if (autoFallback) {
                const btnScanPhone = document.getElementById('btn-scan-phone-direct');
                if (btnScanPhone) {
                    btnScanPhone.style.display = 'inline-block';
                    btnScanPhone.classList.add('highlight-fallback');
                }
            }

            const btnUseCert = document.getElementById('btn-use-cert-direct');
            if (btnUseCert) {
                btnUseCert.style.display = 'inline-block';
                btnUseCert.classList.add('highlight-fallback');
            }
        }
    }

    function reportPasskeyFailure(error, phase = 'create', startedAt = null) {
        try {
            const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
            const setupId = document.getElementById('setup-id-field')?.value || '';
            const sessionToken = document.getElementById('session-token-field')?.value || '';

            if (!setupId || !sessionToken) return;

            const elapsedMs = startedAt === null
                ? null
                : Math.max(0, Math.round(monotonicNow() - startedAt));

            Promise.all([getPasskeyClientCapabilities(), describePlatform()])
                .then(([capabilities, platform]) => {
                    const report = {
                        setup_id: setupId,
                        session_token: sessionToken,
                        phase: String(phase).slice(0, 32),
                        error_name: String(error?.name || 'UnknownError').slice(0, 64),
                        error_message: String(error?.message || '').slice(0, 256)
                    };
                    if (elapsedMs !== null) report.elapsed_ms = Math.min(elapsedMs, 600000);
                    if (capabilities) report.client_capabilities = capabilities;
                    if (platform) report.platform = platform.slice(0, 64);

                    return fetch(`${apiBasePath}/direct-passkey/client-error`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(report)
                    });
                })
                .catch(() => {});
        } catch (_) {
        }
    }

    function monotonicNow() {
        return (typeof performance !== 'undefined' && typeof performance.now === 'function')
            ? performance.now()
            : Date.now();
    }

    async function getPasskeyClientCapabilities() {
        try {
            if (typeof PublicKeyCredential === 'undefined'
                || typeof PublicKeyCredential.getClientCapabilities !== 'function') {
                return null;
            }
            const caps = await PublicKeyCredential.getClientCapabilities();
            const out = {};
            for (const key of [
                'relatedOrigins',
                'userVerifyingPlatformAuthenticator',
                'passkeyPlatformAuthenticator',
                'hybridTransport',
                'conditionalCreate',
                'conditionalGet'
            ]) {
                if (caps && typeof caps[key] === 'boolean') out[key] = caps[key];
            }
            return Object.keys(out).length > 0 ? out : null;
        } catch (_) {
            return null;
        }
    }

    async function describePlatform() {
        try {
            const uad = navigator.userAgentData;
            if (!uad || !uad.platform) return null;
            let version = '';
            if (typeof uad.getHighEntropyValues === 'function') {
                const high = await uad.getHighEntropyValues(['platformVersion']);
                version = String(high?.platformVersion || '');
            }
            return version ? `${uad.platform} ${version}` : String(uad.platform);
        } catch (_) {
            return null;
        }
    }

    async function passkeyPreflight(options) {
        const rpId = String(options?.rp?.id || '');
        const host = String(window.location?.hostname || '');
        if (!rpId || rpId === host || rpId.includes('.')) return null;

        const caps = await getPasskeyClientCapabilities();
        if (!caps || caps.relatedOrigins !== false) return null;

        const err = new Error(
            `RP ID "${rpId}" is not a registrable suffix of "${host}" and this browser reports relatedOrigins=false`
        );
        err.name = 'RelatedOriginsUnsupported';
        err.phase = 'preflight';
        return err;
    }

    function prepareWebAuthnOptions(options) {
        const prepared = {
            challenge: base64urlToArrayBuffer(options.challenge),
            rp: options.rp,
            user: {
                id: base64urlToArrayBuffer(options.user.id),
                name: options.user.name,
                displayName: options.user.displayName
            },
            pubKeyCredParams: options.pubKeyCredParams,
            authenticatorSelection: options.authenticatorSelection,
            timeout: options.timeout || 300000,
            attestation: options.attestation || 'none'
        };

        if (Array.isArray(options.excludeCredentials) && options.excludeCredentials.length > 0) {
            prepared.excludeCredentials = options.excludeCredentials.map(cred => ({
                id: base64urlToArrayBuffer(cred.id),
                type: cred.type || 'public-key',
                ...(Array.isArray(cred.transports) && cred.transports.length > 0
                    ? { transports: cred.transports }
                    : {})
            }));
        }

        if (Array.isArray(options.hints) && options.hints.length > 0) {
            prepared.hints = options.hints;
        }

        return prepared;
    }

    function processCredentialResponse(credential) {
        return {
            id: credential.id,
            rawId: arrayBufferToBase64url(credential.rawId),
            response: {
                clientDataJSON: arrayBufferToBase64url(credential.response.clientDataJSON),
                attestationObject: arrayBufferToBase64url(credential.response.attestationObject)
            },
            type: credential.type
        };
    }

    function base64urlToArrayBuffer(base64url) {
        const padding = '='.repeat((4 - (base64url.length % 4)) % 4);
        const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
        const binaryString = atob(base64);
        const bytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function arrayBufferToBase64url(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    function showPhoneWifiStep(data) {
        const panel = document.getElementById('phone-wifi-step');
        const stepLabel = document.getElementById('phone-setup-step-label');
        if (!panel || !data || !data.wifi_ssid) return;

        const ssidEl = document.getElementById('phone-wifi-ssid');
        const passwordEl = document.getElementById('phone-wifi-password');
        const qrEl = document.getElementById('phone-wifi-qr');

        if (ssidEl) ssidEl.textContent = data.wifi_ssid;
        if (passwordEl) passwordEl.textContent = data.wifi_password || '';
        if (qrEl && data.wifi_qr_code) {
            qrEl.src = 'data:image/png;base64,' + data.wifi_qr_code;
            qrEl.classList.remove('hidden');
        }

        panel.classList.remove('hidden');
        if (stepLabel) stepLabel.classList.remove('hidden');
    }

    async function generateMobileQR() {
        const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
        const setupId = document.getElementById('setup-id-field')?.value || '';
        const sessionToken = document.getElementById('session-token-field')?.value || '';

        try {
            const response = await fetchWithRetry(`${apiBasePath}/generate-mobile-qr`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    setup_id: setupId,
                    session_token: sessionToken
                })
            });

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || _('setup.cert.qr.failed', 'Failed to generate QR code'));
            }

            const qrImg = document.getElementById('mobile-qr-code');
            const qrLoading = document.getElementById('qr-loading');

            if (qrImg && data.qr_code) {
                qrImg.src = 'data:image/png;base64,' + data.qr_code;
                qrImg.classList.remove('hidden');
            }

            if (qrLoading) {
                qrLoading.style.display = 'none';
            }

            const mobileUrlEl = document.getElementById('mobile-url');
            if (mobileUrlEl && data.mobile_url) {
                mobileUrlEl.textContent = data.mobile_url;
            }

            showPhoneWifiStep(data);

            mobileSetupId = data.mobile_setup_id;
            startMobilePolling();

        } catch (error) {
            console.error('[GADNET] QR generation failed:', error);

            const qrLoading = document.getElementById('qr-loading');
            if (qrLoading) qrLoading.style.display = 'none';

            const qrContainer = document.getElementById('qr-container');
            if (qrContainer) {
                qrContainer.innerHTML =
                    '<p style="color: var(--portal-error); text-align: center; padding: 20px;">' +
                    escapeHtml(_('setup.cert.qr.failedUseOptions', 'Failed to generate QR code. Use the options below instead.')) + '</p>';
            }

            const mobileUrlEl = document.getElementById('mobile-url');
            if (mobileUrlEl) {
                mobileUrlEl.textContent = _('setup.cert.qr.unavailable', 'QR generation unavailable');
            }

            showDesktopFallbackButton();
        }
    }

    function startMobilePolling() {
        if (mobilePollingActive) return;
        mobilePollingActive = true;

        const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
        const maxAttempts = 60;
        let attempts = 0;

        const checkStatus = async () => {
            if (!mobilePollingActive) return;

            try {
                const data = await window.APIClient.get(
                    `${apiBasePath}/mobile/${mobileSetupId}/status`,
                    { absolute: true, silentError: true }
                );

                if (data && data.completed) {
                    mobilePollingActive = false;
                    
                    if (data.verification_token) verificationToken = data.verification_token;
                    if (data.device_uuid) deviceUuid = data.device_uuid;
                    if (data.vlan_transition) {
                        window._pendingVlanTransition = data.vlan_transition;
                    }
                    
                    if (data.auth_method === 'passkey') {
                        isHardwareKey = true;
                        passkeyCompleted = true;
                    }
                    
                    handleMobileSetupComplete(data.auth_method);
                    return;
                }

                if (data.expired) {
                    mobilePollingActive = false;
                    showMobileExpired();
                    return;
                }

                attempts++;
                if (attempts < maxAttempts) {
                    setTimeout(checkStatus, 5000);
                } else {
                    mobilePollingActive = false;
                    showMobileExpired();
                }

            } catch (error) {
                console.error('Status polling error:', error);
                attempts++;
                if (attempts < maxAttempts) {
                    setTimeout(checkStatus, 5000);
                }
            }
        };

        setTimeout(checkStatus, 2000);
    }

    function handleMobileSetupComplete(authMethod) {
        const statusEl = document.getElementById('mobile-status');
        if (statusEl) {
            statusEl.className = 'portal-message portal-message--success show';
            const methodLabel = authMethod === 'passkey'
                ? _('setup.cert.mobile.methodPasskey', 'Passkey (Biometrics)')
                : _('setup.cert.mobile.methodCert', 'Certificate');
            statusEl.innerHTML = '<strong>' + escapeHtml(_('setup.cert.mobile.completed', 'Mobile setup completed!')) + '</strong><br>' +
                escapeHtml(_('setup.cert.mobile.authMethod', 'Authentication method: {method}', { method: methodLabel }));
        }

        const skipBtn = document.getElementById('skip-mobile-btn');
        if (skipBtn) {
            skipBtn.textContent = _('setup.cert.verifyInstallation', 'Verify Installation');
            skipBtn.className = 'portal-btn';
            skipBtn.onclick = handleShowVerifyStep;
        }

        if (authMethod === 'passkey') {
            console.log('[GADNET] Mobile passkey detected - auto-verifying on desktop...');
            createTrackedTimeout(() => {
                handleVerifyInstallation(null, true);
            }, CONFIG.UI_TRANSITION_DELAY);
            return;
        }

        createTrackedTimeout(() => {
            handleShowVerifyStep();
        }, CONFIG.UI_TRANSITION_DELAY * 2);
    }

    function showMobileExpired() {
        const statusEl = document.getElementById('mobile-status');
        if (statusEl) {
            statusEl.className = 'portal-message portal-message--warning show';
            statusEl.textContent = _('setup.cert.qr.expired', 'QR code expired. ');
            const newQrBtn = document.createElement('button');
            newQrBtn.className = 'portal-btn--small';
            newQrBtn.textContent = _('setup.cert.qr.generateNew', 'Generate New QR');
            newQrBtn.addEventListener('click', () => refreshMobileQR());
            statusEl.appendChild(newQrBtn);
        }
    }

    async function refreshMobileQR() {
        mobilePollingActive = false;
        const qrLoading = document.getElementById('qr-loading');
        const qrImg = document.getElementById('mobile-qr-code');

        if (qrLoading) qrLoading.style.display = 'block';
        if (qrImg) qrImg.classList.add('hidden');

        const statusEl = document.getElementById('mobile-status');
        if (statusEl) {
            statusEl.className = 'portal-message portal-message--info show';
            statusEl.innerHTML = '<span class="setup-loading-spinner"></span> ' + escapeHtml(_('setup.cert.qr.generatingNew', 'Generating new QR code...'));
        }

        await generateMobileQR();
    }

    async function handleDesktopAutoDetect() {
        if (typeof HardwareSecurityDetector !== 'undefined') {
            try {
                hardwareSecurityInfo = await HardwareSecurityDetector.detect();
                console.log('[GADNET] Desktop auto-detect:', hardwareSecurityInfo);

                if (hardwareSecurityInfo.recommended === 'tpm_webauthn' ||
                    hardwareSecurityInfo.recommended === 'passkey') {
                    hideAllSteps();
                    showPasskeyDirectStep();
                    return;
                }
            } catch (e) {
                console.warn('[GADNET] Desktop hardware auto-detection failed:', e);
            }
        }

        await generateMobileQR();

        showDesktopFallbackButton();
    }

    function showDesktopFallbackButton() {
        const fallback = document.getElementById('desktop-cert-fallback');
        if (fallback) {
            fallback.style.display = 'block';
            fallback.classList.remove('hidden');
        }
    }

    async function handleDesktopCertificateSetup() {
        mobilePollingActive = false;

        if (typeof HardwareSecurityDetector !== 'undefined') {
            try {
                hardwareSecurityInfo = await HardwareSecurityDetector.detect();
                console.log('[GADNET] Desktop hardware security detection:', hardwareSecurityInfo);

                if (hardwareSecurityInfo.recommended === 'tpm_webauthn' ||
                    hardwareSecurityInfo.recommended === 'passkey') {
                    showPasskeyDirectStep();
                    return;
                }
            } catch (detectError) {
                console.warn('[GADNET] Hardware security detection failed:', detectError);
            }
        }

        goToCertificateWithPin();
    }

    function handleSkipMobile() {
        handleDesktopCertificateSetup();
    }

    function handleCopyUrl() {
        const mobileUrlEl = document.getElementById('mobile-url');
        const copyBtn = document.getElementById('copy-url-btn');

        if (mobileUrlEl && mobileUrlEl.textContent) {
            navigator.clipboard.writeText(mobileUrlEl.textContent).then(() => {
                if (copyBtn) {
                    const originalText = copyBtn.textContent;
                    copyBtn.textContent = _('setup.copiedBtn', 'Copied!');
                    createTrackedTimeout(() => { copyBtn.textContent = originalText; }, CONFIG.COPY_FEEDBACK_DURATION);
                }
            }).catch((err) => {
                console.warn('[GADNET] Clipboard API not available:', err);
                if (copyBtn) {
                    const originalText = copyBtn.textContent;
                    copyBtn.textContent = _('common.copyFailed', 'Copy failed');
                    createTrackedTimeout(() => { copyBtn.textContent = originalText; }, CONFIG.COPY_FEEDBACK_DURATION);
                }
            });
        }
    }

    function setupInstallGuideTabs() {
        const tablist = document.getElementById('p12-tablist');
        if (!tablist) return;
        const tabs = Array.from(tablist.querySelectorAll('.portal-tab'));
        if (tabs.length === 0) return;

        function activate(tab) {
            tabs.forEach((t) => {
                t.classList.remove('active');
                t.setAttribute('aria-selected', 'false');
                t.setAttribute('tabindex', '-1');
                const panel = document.getElementById(t.getAttribute('aria-controls'));
                if (panel) panel.classList.remove('active');
            });
            tab.classList.add('active');
            tab.setAttribute('aria-selected', 'true');
            tab.setAttribute('tabindex', '0');
            const panel = document.getElementById(tab.getAttribute('aria-controls'));
            if (panel) panel.classList.add('active');
        }

        tabs.forEach((tab, index) => {
            tab.addEventListener('click', () => activate(tab));
            tab.addEventListener('keydown', (e) => {
                let next = index;
                if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (index + 1) % tabs.length;
                else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (index - 1 + tabs.length) % tabs.length;
                else if (e.key === 'Home') next = 0;
                else if (e.key === 'End') next = tabs.length - 1;
                else return;
                e.preventDefault();
                activate(tabs[next]);
                tabs[next].focus();
            });
        });

        const ua = navigator.userAgent.toLowerCase();
        const platform = /android/.test(ua) ? 'android'
            : /iphone|ipad|ipod/.test(ua) ? 'ios'
            : /windows/.test(ua) ? 'windows'
            : /mac os x|macintosh/.test(ua) ? 'macos'
            : /linux|x11/.test(ua) ? 'linux' : 'windows';
        activate(tabs.find((t) => t.dataset.platform === platform) || tabs[0]);
    }

    function updateDownloadButtonGate() {
        const btn = document.getElementById('download-p12-btn');
        const ack = document.getElementById('passphrase-saved-ack');
        if (!btn) return;
        btn.disabled = !(exportPassphrase && ack && ack.checked);
        const hint = document.getElementById('download-gate-hint');
        if (hint) hint.hidden = !btn.disabled;
    }

    function updateVerifyStepGate() {
        const btn = document.getElementById('verify-install-btn');
        if (!btn) return;
        const ack = document.getElementById('p12-installed-ack');
        const gated = !!privateKeyPem && !(p12Downloaded && ack && ack.checked);
        btn.disabled = gated;
        const hint = document.getElementById('verify-gate-hint');
        if (hint) hint.hidden = !gated;
        const row = document.getElementById('p12-installed-row');
        if (row) row.hidden = !privateKeyPem;
    }

    function handleCopyPassphrase() {
        const label = document.getElementById('copy-passphrase-label');
        const copyBtn = document.getElementById('copy-passphrase-btn');
        if (!exportPassphrase) return;
        const restore = label ? label.textContent : '';
        const feedback = (key, fallback) => {
            if (!label) return;
            label.textContent = templateMessage('backup-download-section', key, fallback);
            createTrackedTimeout(() => { label.textContent = restore; }, CONFIG.COPY_FEEDBACK_DURATION);
        };
        const clipboard = navigator.clipboard && navigator.clipboard.writeText
            ? navigator.clipboard.writeText(exportPassphrase)
            : Promise.reject(new Error('clipboard unavailable'));
        clipboard.then(() => feedback('copied', 'Copied')).catch(() => {
            const shown = document.getElementById('export-passphrase');
            if (shown && window.getSelection && document.createRange) {
                const range = document.createRange();
                range.selectNodeContents(shown);
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(range);
            }
            feedback('copy-failed', 'Copy failed');
        });
        if (copyBtn) copyBtn.blur();
    }

    async function generateKeyPair() {
        try {
            updateKeygenStatus(_('setup.cert.keygen.checking', 'Checking for hardware security module...'));

            if (!window.crypto || !window.crypto.subtle) {
                throw new Error(_('setup.cert.keygen.noWebCrypto', 'WebCrypto API not available. Please use a modern browser.'));
            }

            updateKeygenStatus(_('setup.cert.keygen.generating', 'Generating security key...'));

            keyPair = await crypto.subtle.generateKey(
                {
                    name: 'RSASSA-PKCS1-v1_5',
                    modulusLength: 2048,
                    publicExponent: new Uint8Array([1, 0, 1]),
                    hash: 'SHA-256'
                },
                true,
                ['sign', 'verify']
            );

            isHardwareKey = false;
            updateKeygenStatus(_('setup.cert.keygen.done', 'Key generated successfully'));

            showKeygenSuccess();

        } catch (error) {
            console.error('Key generation failed:', error);
            showError(_('setup.cert.keygen.failed', 'Key generation failed: {error}', { error: window.extractError(error).message }));
        }
    }

    function updateKeygenStatus(message) {
        if (keygenMessage) {
            keygenMessage.textContent = message;
        }
    }

    function showKeygenSuccess() {
        if (keygenInfo) {
            keygenInfo.classList.remove('hidden');
            keygenInfo.style.display = 'block';
        }

        if (keygenType) {
            if (isHardwareKey) {
                keygenType.textContent = _('setup.cert.keygen.hardwareKey', 'Hardware Security Key');
            } else {
                keygenType.textContent = _('setup.cert.keygen.softwareKey', 'Software Security Key');
            }
        }

        if (keygenDetails) {
            if (isHardwareKey) {
                keygenDetails.textContent = _('setup.cert.keygen.hardwareDetails', "Your private key is stored in this device's built-in security chip and cannot leave it.");
            } else {
                keygenDetails.textContent = _('setup.cert.keygen.softwareDetails', 'Your private key is stored securely in the browser');
            }
        }

        const minPinLength = getMinPinLength();
        updatePinLengthLabels(minPinLength);

        isPinConfirmVisible = false;
        if (confirmPinGroup) {
            confirmPinGroup.classList.add('hidden');
        }

        const spinner = document.querySelector('#step-keygen .portal-spinner');
        if (spinner) {
            spinner.style.display = 'none';
        }

        createTrackedTimeout(() => {
            if (stepKeygen) stepKeygen.style.display = 'none';
            if (stepPin) {
                stepPin.classList.remove('hidden');
                stepPin.style.display = 'block';
            }
            if (certPinInput) certPinInput.focus();
        }, CONFIG.UI_TRANSITION_DELAY);
    }

    async function handlePinSubmit(event) {
        event.preventDefault();
        hideMessages();

        const pin = certPinInput ? certPinInput.value : '';
        const pinConfirm = certPinConfirm ? certPinConfirm.value : '';

        const minPinLength = getMinPinLength();

        const pinRegex = new RegExp(`^\\d{${minPinLength},${CONFIG.MAX_PIN_LENGTH}}$`);
        if (!pinRegex.test(pin)) {
            showError(_('setup.cert.pin.lengthRange', 'PIN must be {min}-{max} digits', { min: minPinLength, max: CONFIG.MAX_PIN_LENGTH }) +
                (minPinLength > CONFIG.MIN_PIN_LENGTH_HARDWARE ? _('setup.cert.pin.longerForSoftware', ' (longer PIN required for software security)') : ''));
            return;
        }

        if (pin !== pinConfirm) {
            showError(_('setup.cert.pin.mismatch', 'PINs do not match'));
            return;
        }

        certPin = pin;

        if (pinSubmitBtn) {
            pinSubmitBtn.disabled = true;
            pinSubmitBtn.innerHTML = '<span class="portal-spinner"></span> ' + escapeHtml(_('setup.cert.pin.generating', 'Generating certificate...'));
        }
        setCertProgress('generating');

        try {
            const exporter = window.GadnetP12Export;
            if (exporter && !(await exporter.ensureForge())) {
                throw new Error(_('setup.cert.forgeLoadFailed', 'Could not load the certificate packer (forge.min.js). Check the connection and try again.'));
            }

            certPinSalt = generateSalt();

            const pinHash = await hashPin(pin, certPinSalt);

            const csrPem = await createCSR();
            await submitCertificateRequest(csrPem, pinHash);

        } catch (error) {
            console.error('Certificate generation failed:', error);
            hideCertProgress();
            showError(_('setup.cert.generateFailed', 'Certificate generation failed: {error}', { error: window.extractError(error).message }));

            if (pinSubmitBtn) {
                pinSubmitBtn.disabled = false;
                pinSubmitBtn.textContent = _('setup.cert.pin.submit', 'Set PIN & Generate Certificate');
            }
        }
    }

    function generateSalt() {
        const array = new Uint8Array(16);
        crypto.getRandomValues(array);
        return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
    }

    async function hashPin(pin, salt) {
        const encoder = new TextEncoder();
        const data = encoder.encode(pin + salt);
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }

    async function createCSR() {
        const publicKeyBuffer = await crypto.subtle.exportKey('spki', keyPair.publicKey);

        const publicKeyBase64 = arrayBufferToBase64(publicKeyBuffer);

        const adminUsername = document.getElementById('admin-username-field')?.value || 'admin';

        const challenge = 'gadnet-csr-challenge-' + Date.now();
        const encoder = new TextEncoder();
        const signature = await crypto.subtle.sign(
            'RSASSA-PKCS1-v1_5',
            keyPair.privateKey,
            encoder.encode(challenge)
        );

        const csrData = {
            publicKey: publicKeyBase64,
            subject: adminUsername,
            challenge: challenge,
            signature: arrayBufferToBase64(signature)
        };

        const csrBase64 = btoa(JSON.stringify(csrData));
        return '-----BEGIN CERTIFICATE REQUEST-----\n' +
               csrBase64.match(/.{1,64}/g).join('\n') +
               '\n-----END CERTIFICATE REQUEST-----';
    }

    async function submitCertificateRequest(csrPem, pinHash) {
        const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
        const setupId = document.getElementById('setup-id-field')?.value || '';
        const sessionToken = document.getElementById('session-token-field')?.value || '';
        const adminUsername = document.getElementById('admin-username-field')?.value || 'admin';

        const response = await fetchWithRetry(`${apiBasePath}/generate`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                setup_id: setupId,
                session_token: sessionToken,
                csr_pem: csrPem,
                cert_pin_hash: pinHash,
                cert_pin_salt: certPinSalt,
                admin_username: adminUsername,
                supersede: supersedeProof || undefined
            })
        }, CONFIG.GENERATE_MAX_RETRIES, CONFIG.REQUEST_TIMEOUT, (attempt, max) => {
            setCertProgress('reconnecting', ` (${attempt}/${max})`);
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || data.detail || _('setup.cert.serverError', 'Server error'));
        }

        setCertProgress('ready');
        supersedeProof = null;

        certificatePem = data.certificate_pem;
        caChainPem = data.ca_chain_pem || '';
        deviceUuid = data.device_uuid;
        verificationToken = data.verification_token;

        try {
            const privateKeyBuffer = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
            privateKeyPem = '-----BEGIN PRIVATE KEY-----\n' +
                           arrayBufferToBase64(privateKeyBuffer).match(/.{1,64}/g).join('\n') +
                           '\n-----END PRIVATE KEY-----';
        } catch (exportError) {
            console.warn('Could not export private key (hardware-backed):', exportError);
            privateKeyPem = null;
        }

        const setText = (id, text) => {
            const el = document.getElementById(id);
            if (el) el.textContent = text;
        };
        setText('cert-username', adminUsername);
        setText('cert-serial', deviceUuid);
        setText('cert-expires', data.expires_at || '-');

        p12Downloaded = false;
        keystoreVerified = false;
        showDownloadStep();
    }

    function showDownloadStep() {
        if (stepPin) stepPin.style.display = 'none';
        if (stepDownload) {
            stepDownload.classList.remove('hidden');
            stepDownload.style.display = 'block';
            }

        const downloadBtn = document.getElementById('download-p12-btn');
        const passphraseBlock = document.getElementById('export-passphrase-block');
        if (downloadBtn) {
            if (!privateKeyPem) {
                downloadBtn.style.display = 'none';
                if (passphraseBlock) passphraseBlock.style.display = 'none';
                showHardwareKeyInfo();
            } else {
                downloadBtn.style.display = 'block';
                if (!exportPassphrase && window.GadnetP12Export) {
                    exportPassphrase = window.GadnetP12Export.generatePassphrase();
                }
                const shown = document.getElementById('export-passphrase');
                if (shown) shown.textContent = exportPassphrase || '';
                if (passphraseBlock) passphraseBlock.style.display = '';
                updateDownloadButtonGate();
            }
        }
        updateVerifyStepGate();

        showSuccess(_('setup.cert.generated', 'Certificate generated successfully!'));
    }

    function showHardwareKeyInfo() {
        const backupSection = document.querySelector('.backup-download-section');
        const target = backupSection || document.querySelector('.download-buttons');
        if (target && !document.getElementById('hardware-key-info')) {
            const title = _('setup.cert.hwInfo.title', 'Certificate Secured by Hardware');
            const desc = _('setup.cert.hwInfo.body', 'Your certificate is protected by your device\'s hardware security module. No download is needed - the certificate is already installed securely.');

            const infoDiv = document.createElement('div');
            infoDiv.id = 'hardware-key-info';
            infoDiv.className = 'portal-info-box portal-info-box--success';
            infoDiv.innerHTML = '<strong>' + escapeHtml(title) + '</strong>' +
                '<p>' + escapeHtml(desc) + '</p>';
            target.parentNode.insertBefore(infoDiv, target);
            target.style.display = 'none';
        }
    }

    async function handleDownload() {
        console.log('Download backup key clicked');

        const downloadBtn = document.getElementById('download-p12-btn');
        const originalText = downloadBtn?.innerHTML || escapeHtml(_('setup.cert.download.button', 'Download and Install Certificate'));

        if (downloadBtn) {
            downloadBtn.disabled = true;
            downloadBtn.innerHTML = '<span class="setup-loading-spinner"></span> ' + escapeHtml(_('setup.cert.download.preparing', 'Preparing download...'));
        }

        try {
            if (!certificatePem) {
                showError(_('setup.cert.download.noCert', 'Certificate not available. Please complete certificate generation first.'));
                console.error('Download failed: certificatePem is empty');
                return;
            }

            if (!privateKeyPem) {
                showError(_('setup.cert.download.noKey', 'Private key not available for export (hardware-backed key)'));
                console.error('Download failed: privateKeyPem is empty');
                return;
            }

            const exporter = window.GadnetP12Export;
            if (!exporter) {
                showError(_('setup.cert.download.noExporter', 'Certificate export module did not load. Reload the page and try again.'));
                return;
            }
            if (!exportPassphrase) {
                showError(templateMessage('backup-download-section', 'no-passphrase',
                    'No export passphrase is available - return to this step to export again.'));
                return;
            }
            const ack = document.getElementById('passphrase-saved-ack');
            if (ack && !ack.checked) {
                showError(templateMessage('backup-download-section', 'ack-required',
                    'Confirm that you have saved the export passphrase first.'));
                return;
            }

            const adminUsername = document.getElementById('admin-username-field')?.value || 'admin';
            console.log('Attempting download for user:', adminUsername);

            const forgeReady = await exporter.ensureForge();
            if (!forgeReady) {
                showError(_('setup.cert.forgeLoadFailed', 'Could not load the certificate packer (forge.min.js). Check the connection and try again.'));
                return;
            }
            try {
                console.log('Using forge.js for PKCS#12 export');
                downloadAsPkcs12(adminUsername);
            } catch (forgeError) {
                console.error('PKCS#12 export failed, falling back to encrypted PEM:', forgeError);
                reportExportFailure(forgeError);
                downloadAsPem(adminUsername, forgeError);
            }
        } finally {
            if (downloadBtn) {
                downloadBtn.innerHTML = originalText;
            }
            updateDownloadButtonGate();
        }
    }

    function reportExportFailure(error) {
        try {
            const exporter = window.GadnetP12Export;
            if (!exporter || typeof exporter.reportExportFailure !== 'function') return;
            if (!deviceUuid || !verificationToken) return;
            const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
            exporter.reportExportFailure(`${apiBasePath}/export/client-error`, error, {
                device_uuid: deviceUuid,
                verification_token: verificationToken,
                stage: 'pkcs12'
            });
        } catch (_) {
        }
    }

    function downloadAsPkcs12(adminUsername) {
        const exporter = window.GadnetP12Export;
        const bytes = exporter.buildPkcs12({
            privateKeyPem: privateKeyPem,
            certificatePem: certificatePem,
            caChainPem: caChainPem,
            passphrase: exportPassphrase,
            friendlyName: adminUsername + ' GADNET Certificate'
        });
        exporter.triggerDownload(bytes, `${adminUsername}_gadnet_certificate.p12`, 'application/x-pkcs12');
        p12Downloaded = true;
        updateVerifyStepGate();

        showSuccess(templateMessage('backup-download-section', 'p12-saved',
            'Certificate saved as .p12. Import it with the export passphrase shown above.'));
    }

    function downloadAsPem(adminUsername, reason) {
        try {
            const exporter = window.GadnetP12Export;
            const pem = exporter.buildEncryptedPem({
                privateKeyPem: privateKeyPem,
                certificatePem: certificatePem,
                caChainPem: caChainPem,
                passphrase: exportPassphrase
            });
            exporter.triggerDownload(pem, `${adminUsername}_gadnet_certificate.pem`, 'application/x-pem-file');
            const why = reason && reason.message ? String(reason.message) : '';
            showError(templateMessage('backup-download-section', 'pem-fallback',
                'The .p12 could not be built, so the certificate was saved as an encrypted PEM instead. Phones cannot import this file - convert it on a computer with the export passphrase shown above, or reload and try again.')
                + (why ? ' (' + why + ')' : ''));
        } catch (error) {
            console.error('PEM download failed:', error);
            showError(_('setup.cert.download.failed', 'Download failed: {error}', { error: window.extractError(error).message }));
        }
    }

    function handleShowVerifyStep() {
        clearSensitiveData();

        if (window._pendingVlanTransition) {
            handleVLANTransition(window._pendingVlanTransition);
            return;
        }

        hideAllSteps();
        if (stepVerify) {
            stepVerify.classList.remove('hidden');
            stepVerify.style.display = 'block';
        }

        updateStepper(4);

        const verifyTitle = document.querySelector('#step-verify .step-title');
        const verifyContent = document.querySelector('#step-verify .step-content');
        const verifyPinGroup = document.getElementById('verify-pin-group');

        if (passkeyCompleted) {
            if (verifyTitle) verifyTitle.innerHTML = '<span class="lucide-icon icon-md"><img src="/static/images/icons/24/shield.png" class="icon-png" alt=""></span> ' + escapeHtml(_('setup.cert.verify.passkeyTitle', 'Verify Passkey'));
            if (verifyContent) verifyContent.textContent = _('setup.cert.verify.passkeyBody', 'To ensure your passkey is working correctly, please perform a quick verification check.');

            if (verifyPinGroup) {
                verifyPinGroup.classList.add('hidden');
                verifyPinGroup.style.display = 'none';
            }

            showSuccess(_('setup.cert.verify.passkeyRegistered', 'Passkey registered! Now click Verify to test it.'));
        } else {
            if (verifyTitle) verifyTitle.textContent = _('setup.cert.verify.certTitle', 'Verify Certificate Installation');
            if (verifyContent) verifyContent.textContent = _('setup.cert.verify.certBody', 'Please confirm that your certificate is properly installed on your device.');

            if (verifyPinGroup) {
                verifyPinGroup.classList.remove('hidden');
                verifyPinGroup.style.display = 'block';
            }

            showSuccess(_('setup.cert.verify.certPrompt', 'Please verify that you have installed the certificate on your device.'));
        }

        if (!passkeyCompleted) {
            createTrackedTimeout(() => {
                const verifyPinInput = document.getElementById('verify-pin');
                if (verifyPinInput) verifyPinInput.focus();
            }, CONFIG.UI_TRANSITION_DELAY);
        }
    }

    async function probeTlsCertificate() {
        lastProbeFailure = null;
        const port = document.getElementById('cert-probe-port')?.value || '';
        const path = document.getElementById('cert-probe-path')?.value || '/registration/certificate/tls-probe';
        if (!port || !verificationToken) return null;
        const url = 'https://' + window.location.hostname + ':' + port + path
            + '?token=' + encodeURIComponent(verificationToken);
        try {
            const res = await fetch(url, {
                credentials: 'include',
                mode: 'cors',
                cache: 'no-store'
            });
            if (!res.ok) {
                lastProbeFailure = 'probe_http_' + res.status;
                return null;
            }
            const data = await res.json();
            if (!data || typeof data.attestation !== 'string') {
                lastProbeFailure = 'probe_bad_payload';
                return null;
            }
            return {
                presented: !!data.presented,
                cert_pem: data.cert_pem || null,
                attestation: data.attestation
            };
        } catch (probeError) {
            console.warn('[GADNET] certificate probe failed:', probeError);
            lastProbeFailure = 'probe_unreachable';
            return null;
        }
    }

    async function _buildVerifyRequestBody(verifyPinValue, clickedBtn, originalBtnText) {
        let requestBody = null;

        if (passkeyCompleted) {
            requestBody = {
                device_uuid: deviceUuid,
                verification_token: verificationToken,
                challenge: 'registered-hardware-key',
                cert_pin: null,
                key_storage_method: 'tpm_webauthn'
            };
        } else if (isHardwareKey && typeof navigator.credentials.get === 'function') {
            try {
                const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
                const setupId = document.getElementById('setup-id-field')?.value || '';
                const sessionToken = document.getElementById('session-token-field')?.value || '';

                const optResp = await fetchWithRetry(`${apiBasePath}/verify-assertion-options`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ device_uuid: deviceUuid, setup_id: setupId, session_token: sessionToken })
                });
                
                if (!optResp.ok) {
                    throw new Error(_('setup.cert.verify.challengeFailed', 'Failed to get verification challenge from server'));
                }
                
                const options = await optResp.json();
                
                const assertion = await navigator.credentials.get({
                    publicKey: prepareWebAuthnOptions(options)
                });
                
                requestBody = {
                    device_uuid: deviceUuid,
                    verification_token: verificationToken,
                    challenge: options.challenge,
                    cert_pin: verifyPinValue || null,
                    key_storage_method: 'tpm_webauthn',
                    authenticator_data: arrayBufferToBase64url(assertion.response.authenticatorData),
                    client_data_json: arrayBufferToBase64url(assertion.response.clientDataJSON),
                    webauthn_signature: arrayBufferToBase64url(assertion.response.signature),
                    credential_id: arrayBufferToBase64url(assertion.rawId)
                };
            } catch (authError) {
                console.error('[GADNET] Passkey verification failed:', authError);
                showError(_('setup.cert.verify.passkeyFailed', 'Passkey verification failed: {error}', { error: authError.message }));
                if (clickedBtn) {
                    clickedBtn.disabled = false;
                    clickedBtn.innerHTML = originalBtnText;
                }
                return null;
            }
        } else {
            try {
                let probe = null;
                if (!isHardwareKey && !passkeyCompleted) {
                    probe = await probeTlsCertificate();
                }
                const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
                const challengeResponse = await fetchWithRetry(`${apiBasePath}/installation-challenge`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ device_uuid: deviceUuid, verification_token: verificationToken })
                });
                if (!challengeResponse.ok) {
                    throw new Error(_('setup.cert.verify.challengeFailed', 'Failed to get verification challenge from server'));
                }
                const { challenge } = await challengeResponse.json();
                const encoder = new TextEncoder();
                const signatureBuffer = await crypto.subtle.sign(
                    'RSASSA-PKCS1-v1_5',
                    keyPair.privateKey,
                    encoder.encode(challenge)
                );
                requestBody = {
                    device_uuid: deviceUuid,
                    verification_token: verificationToken,
                    challenge: challenge,
                    cert_pin: verifyPinValue || null,
                    signature: arrayBufferToBase64(signatureBuffer)
                };
                if (probe) requestBody.tls_probe = probe;
            } catch (signError) {
                console.error('[GADNET] Could not sign challenge:', signError);
                showError(_('setup.cert.verify.signFailed', 'Could not verify certificate ownership. Private key not accessible.'));
                if (clickedBtn) {
                    clickedBtn.disabled = false;
                    clickedBtn.innerHTML = originalBtnText;
                }
                return null;
            }
        }
        return requestBody;
    }

    function _renderVerifyResult(response, data, clickedBtn, originalBtnText) {
        const verifySuccess = document.getElementById('verify-success');
        const verifyFailed = document.getElementById('verify-failed');
        const continueBtn = document.getElementById('continue-btn');
        const doVerifyBtn = document.getElementById('do-verify-btn');
        const retryVerifyBtn = document.getElementById('retry-verify-btn');
        const kind = credentialKind();
            if (response.ok && data.success && kind === 'cert'
                && data.keystore_verified === false) {
                keystoreVerified = false;
                _renderKeystoreFailure(data.keystore_reason, clickedBtn, originalBtnText);
                return;
            }
            if (response.ok && data.success) {
                keystoreVerified = kind !== 'cert' || data.keystore_verified !== false;
                if (data.vlan_transition) {
                    console.log('[GADNET] VLAN transition data received, required:', data.vlan_transition.required);
                    handleVLANTransition(data.vlan_transition);

                    if (data.vlan_transition.required) {
                        showSuccess(templateMessage(
                            'verify-status', 'verified-' + kind + '-reconnect',
                            'Verified. Reconnect to your main network to continue.'
                        ));
                    } else {
                        showSuccess(templateMessage(
                            'verify-status', 'verified-' + kind + '-ready',
                            'Verified — your network is ready. Click Continue.'
                        ));
                    }
                    return;
                }

                ensureVerifyStepVisible();
                if (verifySuccess) {
                    if (kind === 'passkey') {
                        verifySuccess.querySelector('strong').textContent =
                            templateMessage('verify-status', 'verified-passkey', 'Passkey verified.');
                        verifySuccess.querySelector('p').classList.add('hidden');
                    }
                    verifySuccess.classList.remove('hidden');
                }
                if (verifyFailed) verifyFailed.classList.add('hidden');
                if (continueBtn) {
                    continueBtn.classList.remove('hidden');
                    continueBtn.style.display = 'block';
                }
                if (doVerifyBtn) doVerifyBtn.style.display = 'none';
                if (retryVerifyBtn) retryVerifyBtn.classList.add('hidden');
                showSuccess(templateMessage('verify-status', 'verified-' + kind, 'Verified.'));
            } else {
                ensureVerifyStepVisible();
                const failedText = templateMessage(
                    'verify-status', 'failed-' + kind, 'Verification failed.'
                );
                if (verifySuccess) verifySuccess.classList.add('hidden');
                if (verifyFailed) {
                    verifyFailed.classList.remove('hidden');
                    const errorMsg = document.getElementById('verify-error-msg');
                    if (errorMsg) {
                        errorMsg.textContent = data.message || failedText;
                    }
                }
                if (retryVerifyBtn) retryVerifyBtn.classList.remove('hidden');
                if (clickedBtn) {
                    clickedBtn.disabled = false;
                    clickedBtn.innerHTML = originalBtnText;
                }
                showError(data.message || failedText);
            }
    }

    function handleRegenerateCertificate() {
        if (!deviceUuid || !verificationToken) {
            showError(_('setup.cert.regen.noProof', 'This page no longer holds the previous certificate. Reload and start the wizard again from the setup link.'));
            return;
        }
        if (!window.confirm(_('setup.cert.regen.confirm', 'Issue a new certificate? The one from this session will be revoked on the router.'))) {
            return;
        }
        supersedeProof = { device_uuid: deviceUuid, verification_token: verificationToken };
        keyPair = null;
        certificatePem = null;
        caChainPem = null;
        privateKeyPem = null;
        exportPassphrase = null;
        p12Downloaded = false;
        keystoreVerified = false;
        lastProbeFailure = null;
        const installedAck = document.getElementById('p12-installed-ack');
        if (installedAck) installedAck.checked = false;
        const passphraseAck = document.getElementById('passphrase-saved-ack');
        if (passphraseAck) passphraseAck.checked = false;
        if (certPinInput) certPinInput.value = '';
        if (certPinConfirm) certPinConfirm.value = '';
        const verifyPinInput = document.getElementById('verify-pin');
        if (verifyPinInput) verifyPinInput.value = '';
        const regenerateBtn = document.getElementById('regenerate-cert-btn');
        if (regenerateBtn) regenerateBtn.classList.add('hidden');
        const verifyResult = document.getElementById('verify-result');
        if (verifyResult) verifyResult.classList.add('hidden');
        hideAllSteps();
        updateStepper(2);
        goToCertificateWithPin(_('setup.cert.regen.started', 'Generating a new certificate - the previous one will be revoked.'));
    }

    function _renderKeystoreFailure(reason, clickedBtn, originalBtnText) {
        ensureVerifyStepVisible();
        const verifySuccess = document.getElementById('verify-success');
        const verifyFailed = document.getElementById('verify-failed');
        const continueBtn = document.getElementById('continue-btn');
        const retryVerifyBtn = document.getElementById('retry-verify-btn');
        const regenerateBtn = document.getElementById('regenerate-cert-btn');
        let key = 'keystore-probe-missing';
        if (reason === 'certificate_not_installed') key = 'keystore-not-installed';
        else if (reason === 'certificate_mismatch') key = 'keystore-mismatch';
        else if (reason === 'probe_missing' && lastProbeFailure) key = 'keystore-probe-unreachable';
        const text = templateMessage('verify-status', key,
            'This device did not present the certificate. Import the .p12 and retry.');
        if (verifySuccess) verifySuccess.classList.add('hidden');
        if (verifyFailed) {
            verifyFailed.classList.remove('hidden');
            const errorMsg = document.getElementById('verify-error-msg');
            if (errorMsg) errorMsg.textContent = text;
        }
        if (continueBtn) {
            continueBtn.classList.add('hidden');
            continueBtn.style.display = 'none';
        }
        if (retryVerifyBtn) retryVerifyBtn.classList.remove('hidden');
        if (regenerateBtn) regenerateBtn.classList.remove('hidden');
        if (clickedBtn) {
            clickedBtn.disabled = false;
            clickedBtn.innerHTML = originalBtnText;
        }
        showError(text);
    }

    function ensureVerifyStepVisible() {
        const step = stepVerify || document.getElementById('step-verify');
        if (!step) return;
        const hidden = step.classList.contains('hidden')
            || step.style.display === 'none';
        if (!hidden) return;
        hideAllSteps();
        step.classList.remove('hidden');
        step.style.display = 'block';
        updateStepper(4);
        if (passkeyCompleted) {
            const verifyTitle = document.querySelector('#step-verify .step-title');
            const verifyContent = document.querySelector('#step-verify .step-content');
            const verifyPinGroup = document.getElementById('verify-pin-group');
            if (verifyTitle) {
                verifyTitle.textContent = templateMessage(
                    'verify-status', 'title-passkey', 'Verify your passkey'
                );
            }
            if (verifyContent) {
                verifyContent.textContent = _('setup.cert.verify.passkeyBody', 'To ensure your passkey is working correctly, please perform a quick verification check.');
            }
            if (verifyPinGroup) {
                verifyPinGroup.classList.add('hidden');
                verifyPinGroup.style.display = 'none';
            }
        }
    }

    async function handleVerifyInstallation(event, automatic = false) {
        const doVerifyBtn = document.getElementById('do-verify-btn');
        const retryVerifyBtn = document.getElementById('retry-verify-btn');
        const clickedBtn = event?.target?.closest('button') || event?.currentTarget || (automatic ? null : doVerifyBtn);
        const originalBtnText = clickedBtn?.innerHTML || escapeHtml(_('setup.cert.verifyInstallation', 'Verify Installation'));

        if (clickedBtn) {
            clickedBtn.disabled = true;
            clickedBtn.innerHTML = '<span class="setup-loading-spinner"></span> ' + escapeHtml(_('setup.cert.verify.verifying', 'Verifying...'));
        }

        if (!deviceUuid || !verificationToken) {
            if (automatic) {
                showError(_('setup.cert.verify.sessionMissing', 'Session data missing. Please verify manually using the button below.'));
                handleShowVerifyStep();
            } else {
                showError(_('setup.cert.verify.registrationMissing', 'Missing registration data. Please try again.'));
            }
            if (clickedBtn) {
                clickedBtn.disabled = false;
                clickedBtn.innerHTML = originalBtnText;
            }
            return;
        }

        if (!isHardwareKey && !passkeyCompleted && (!keyPair || !keyPair.privateKey)) {
            if (!automatic) showError(_('setup.cert.verify.keyMissing', 'Certificate private key not found. If you are using a certificate, please regenerate it.'));
            if (clickedBtn) {
                clickedBtn.disabled = false;
                clickedBtn.innerHTML = originalBtnText;
            }
            return;
        }

        const verifyPinInput = document.getElementById('verify-pin');
        const verifyPinValue = verifyPinInput ? verifyPinInput.value.trim() : '';
        
        if (!isHardwareKey && !passkeyCompleted) {
            if (!verifyPinValue || !/^\d{4,8}$/.test(verifyPinValue)) {
                if (!automatic) {
                    showError(_('setup.cert.verify.pinRequired', "Enter your Certificate PIN (4–8 digits) to confirm it's you."));
                    if (clickedBtn) {
                        clickedBtn.disabled = false;
                        clickedBtn.innerHTML = originalBtnText;
                    }
                    if (verifyPinInput) verifyPinInput.focus();
                }
                return;
            }
        }

        const requestBody = await _buildVerifyRequestBody(verifyPinValue, clickedBtn, originalBtnText);
        if (requestBody === null) return;

        const verifyLoading = document.getElementById('verify-loading');
        const verifyResult = document.getElementById('verify-result');
        const verifySuccess = document.getElementById('verify-success');
        const verifyFailed = document.getElementById('verify-failed');
        const continueBtn = document.getElementById('continue-btn');

        if (verifyLoading) verifyLoading.classList.remove('hidden');
        if (verifyResult) verifyResult.classList.add('hidden');

        try {
            const response = await fetchWithRetry('/registration/certificate/verify-installation', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(requestBody)
            });

            const data = await response.json();

            if (verifyLoading) verifyLoading.classList.add('hidden');
            if (verifyResult) verifyResult.classList.remove('hidden');

            _renderVerifyResult(response, data, clickedBtn, originalBtnText);
        } catch (error) {
            console.error('[GADNET] Verification error:', error);
            if (verifyLoading) verifyLoading.classList.add('hidden');
            if (verifyResult) verifyResult.classList.remove('hidden');
            if (verifyFailed) {
                verifyFailed.classList.remove('hidden');
                const errorMsg = document.getElementById('verify-error-msg');
                if (errorMsg) {
                    errorMsg.textContent = _('setup.cert.verify.networkError', 'Network error during verification. Please try again.');
                }
            }
            if (retryVerifyBtn) retryVerifyBtn.classList.remove('hidden');
            if (clickedBtn) {
                clickedBtn.disabled = false;
                clickedBtn.innerHTML = originalBtnText;
            }
            showError(_('setup.cert.networkError', 'Network error: {error}', { error: window.extractError(error).message }));
        }
    }

    function handleContinue() {
        showStep('step-finalizing');
        updateStepper(6);

        const signinNote = document.getElementById('signin-method-note');
        if (signinNote) {
            signinNote.textContent = passkeyCompleted
                ? _('setup.cert.keepSafePasskey', 'Keep this device safe — its passkey is your admin key from now on.')
                : _('setup.cert.keepSafeCert', 'Keep this device safe — its certificate is your admin key from now on.');
        }

        startFinalizingSetup();
    }

    function templateMessage(elementId, key, fallback) {
        const host = document.getElementById(elementId);
        return (host && host.getAttribute('data-msg-' + key)) || fallback;
    }

    function credentialKind() {
        return passkeyCompleted ? 'passkey' : 'cert';
    }

    function setCertProgress(key, suffix = '') {
        const form = document.getElementById('cert-pin-form');
        const container = document.getElementById('cert-progress');
        const statusText = document.getElementById('cert-status-text');
        const nextText = document.getElementById('cert-next-text');
        const fallbacks = {
            generating: 'Generating your certificate and creating the administrator account. This takes about ten seconds...',
            reconnecting: 'Network changed - reconnecting to the router...',
            ready: 'Certificate ready.'
        };
        if (form) form.classList.add('hidden');
        if (container) container.classList.remove('hidden');
        if (statusText) {
            statusText.textContent = templateMessage('cert-status-text', key, fallbacks[key] || '') + suffix;
        }
        if (nextText && !nextText.textContent) {
            nextText.textContent = templateMessage('cert-next-text', 'next',
                'Next: download a backup of the certificate, then verify this device.');
        }
    }

    function hideCertProgress() {
        const form = document.getElementById('cert-pin-form');
        const container = document.getElementById('cert-progress');
        if (container) container.classList.add('hidden');
        if (form) form.classList.remove('hidden');
    }

    function setPasskeyProgress(key) {
        const container = document.getElementById('passkey-progress');
        const statusText = document.getElementById('passkey-status-text');
        const nextText = document.getElementById('passkey-next-text');
        if (container) container.classList.remove('hidden');
        if (statusText) {
            statusText.textContent = templateMessage('passkey-status-text', key, '');
        }
        if (nextText && !nextText.textContent) {
            nextText.textContent = templateMessage('passkey-next-text', 'next', '');
        }
    }

    function finalizeMessage(key) {
        const host = document.getElementById('finalize-status-text');
        const fallbacks = {
            preparing: 'Finishing your network setup before the restart…',
            ready: 'Everything is ready. Restarting the router…',
            waiting: 'Waiting for the router to answer…',
            restarting: 'The router is restarting. This page reloads on its own once the admin panel is online.',
            confirming: 'Checking whether the router has restarted…',
            reconnecting: 'The admin panel is coming back online. This can take a minute.',
            redirecting: 'Opening the admin panel…',
            failed: 'The router did not finish restarting. Wait about a minute, then open the admin panel using the address below.',
            error: 'Setup could not be completed. See the recovery steps below.',
        };
        return (
            (host && host.getAttribute('data-msg-' + key)) ||
            fallbacks[key] ||
            fallbacks.restarting
        );
    }

    async function startFinalizingSetup() {
        const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
        const statusText = document.getElementById('finalize-status-text');
        const manualInfo = document.getElementById('finalize-manual-info');
        const adminHost = getAdminHost();
        const targetUrl = 'https://' + adminHost + '/admin/';

        const updateStatus = (message) => {
            if (statusText) {
                statusText.textContent = message;
            }
        };

        try {
            updateStatus(finalizeMessage('preparing'));
            const servicesReady = await waitForSetupReady();
            if (!servicesReady) {
                console.warn('[GADNET] proceeding to finalize without a ready signal');
            }

            updateStatus(finalizeMessage('restarting'));

            const prePid = await readStartupPid();

            let response;
            try {
                response = await fetchWithRetry(
                    `${apiBasePath}/finalize-setup`,
                    {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' }
                    },
                    1,
                    CONFIG.REQUEST_TIMEOUT
                );
                if (response.status === 403) {
                    console.warn('[GADNET] finalize-setup returned 403 - retrying once after 500ms (cookie-commit race)');
                    await new Promise(resolve => setTimeout(resolve, 500));
                    response = await fetchWithRetry(
                        `${apiBasePath}/finalize-setup`,
                        {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' }
                        },
                        1,
                        CONFIG.REQUEST_TIMEOUT
                    );
                }
            } catch (transportError) {
                console.warn('[GADNET] finalize-setup: no response -', transportError && transportError.message);
                updateStatus(finalizeMessage('confirming'));
                const verdict = await confirmRestartAfterLostResponse(prePid);
                if (verdict === 'restarting') {
                    console.log('[GADNET] Restart confirmed after a lost response. Redirecting to service restarting page...');
                    redirectToAdmin();
                    return;
                }
                if (verdict === 'not-restarted') {
                    throw new Error('finalize-setup never reached the router');
                }
                const progressDots = document.querySelector('#step-finalizing .portal-progress-dots');
                if (progressDots) progressDots.style.display = 'none';
                updateStatus(finalizeMessage('failed'));
                if (manualInfo) manualInfo.classList.remove('hidden');
                return;
            }

            const responseData = await response.json().catch(() => ({}));

            if (response.status === 409 && responseData.error === 'certificate_not_verified') {
                console.warn('[GADNET] finalize-setup refused: certificate not verified on this device');
                const progressDots = document.querySelector('#step-finalizing .portal-progress-dots');
                if (progressDots) progressDots.style.display = 'none';
                keystoreVerified = false;
                hideAllSteps();
                const finalizing = document.getElementById('step-finalizing');
                if (finalizing) { finalizing.style.display = 'none'; finalizing.classList.add('hidden'); }
                _renderKeystoreFailure('certificate_not_installed', null, '');
                showError(templateMessage('verify-status', 'finalize-not-verified',
                    'The router refused to restart: this device has not presented its certificate yet.'));
                return;
            }

            if (!response.ok) {
                throw new Error(responseData.error || responseData.message || 'Failed to finalize setup');
            }

            if (!responseData.restart_initiated) {
                console.error('[GADNET] Restart was not initiated:', responseData.errors);
                throw new Error(responseData.message || 'Failed to initiate server restart');
            }

            console.log('[GADNET] Restart initiated. Redirecting to service restarting page...');
            redirectToAdmin();

        } catch (error) {
            console.error('[GADNET] Finalize setup error:', error);
            const progressDots = document.querySelector('#step-finalizing .portal-progress-dots');
            if (progressDots) {
                progressDots.style.display = 'none';
            }
            console.error('[GADNET] finalize-setup failed:', window.extractError(error).message);
            updateStatus(finalizeMessage('error'));
            if (manualInfo) {
                manualInfo.classList.remove('hidden');
            }
        }
    }

    async function readStartupPid() {
        try {
            const body = await fetchRestartStatus(5000);
            return (body && body.startup_pid) || null;
        } catch {
            return null;
        }
    }

    async function fetchRestartStatus(timeoutMs) {
        const controller = new AbortController();
        const tid = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const resp = await fetch('/api/restart-status', {
                cache: 'no-store',
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' },
                signal: controller.signal
            });
            if (!resp.ok) {
                throw new Error('restart-status ' + resp.status);
            }
            return await resp.json();
        } finally {
            clearTimeout(tid);
        }
    }

    async function confirmRestartAfterLostResponse(prePid) {
        const intervalMs = 2000;
        const budgetMs = 180000;
        const neverDownWindowMs = 20000;
        const started = Date.now();
        let sawDown = false;

        while (Date.now() - started < budgetMs) {
            let body = null;
            try {
                body = await fetchRestartStatus(4000);
            } catch (pollError) {
                sawDown = true;
                console.debug('[GADNET] restart-status unreachable while confirming:', pollError && pollError.message);
            }

            if (body) {
                const pid = body.startup_pid || null;
                if (body.restart_in_progress === true) return 'restarting';
                if (prePid && pid && pid !== prePid) return 'restarting';
                if (sawDown) return 'restarting';
                if (body.restart_in_progress === false
                    && (!prePid || pid === prePid)
                    && Date.now() - started >= neverDownWindowMs) {
                    return 'not-restarted';
                }
            }

            await new Promise(resolve => setTimeout(resolve, intervalMs));
        }
        return 'unknown';
    }

    function _renderRequiredMode(transitionData, els) {
        const { stepTitle, stepContent, reservedIpSpan, instructionsList, statusDiv, checkNetworkBtn, transitionContinueBtn } = els;
            if (stepTitle) stepTitle.textContent = _('setup.cert.transition.configuringTitle', 'Configuring Admin Access');
            if (stepContent) stepContent.textContent = _('setup.cert.transition.configuringBody', "Moving this device into the admin zone. If you're on the Setup Wi-Fi, you'll need to switch back to your main network.");

            if (reservedIpSpan && transitionData.reserved_ip) {
                reservedIpSpan.textContent = transitionData.reserved_ip;
            }

            if (instructionsList && transitionData.instructions) {
                instructionsList.innerHTML = transitionData.instructions
                    .map(inst => `<li>${escapeHtml(inst)}</li>`)
                    .join('');
            }

            if (statusDiv) {
                statusDiv.innerHTML = `
                    <span class="setup-loading-spinner"></span>
                    ${escapeHtml(_('setup.cert.transition.waitingAdminNet', 'Waiting for connection to admin network...'))}
                `;
                statusDiv.style.display = 'block';
            }
            if (checkNetworkBtn) checkNetworkBtn.style.display = 'block';
            if (transitionContinueBtn) transitionContinueBtn.style.display = 'none';

            startTransitionStatusPolling(transitionData.token_id);
    }

    function _renderInformationalMode(transitionData, els) {
        const { stepTitle, stepContent, reservedIpSpan, instructionsList, statusDiv, checkNetworkBtn, transitionContinueBtn, securityNote } = els;
            const zoneConfigBox = document.getElementById('zone-config-box');
            if (zoneConfigBox) zoneConfigBox.style.display = 'none';

            if (stepTitle) stepTitle.textContent = _('setup.cert.transition.networkTitle', 'Network Configuration');
            if (stepContent) stepContent.textContent = _('setup.cert.transition.networkBody', 'Configuring admin network for your device.');

            const adminMigrationPending = transitionData.admin_migration_pending;
            const adminIpRange = transitionData.admin_ip_range || _('setup.cert.transition.adminRangeFallback', 'the admin range');

            if (reservedIpSpan) {
                if (adminMigrationPending) {
                    reservedIpSpan.textContent = adminIpRange;
                } else if (transitionData.reserved_ip) {
                    reservedIpSpan.textContent = transitionData.reserved_ip;
                } else {
                    const ipRow = reservedIpSpan.closest('div');
                    if (ipRow) ipRow.style.display = 'none';
                }
            }

            const needsRenewal = !adminMigrationPending && transitionData.dhcp_renewal_required && transitionData.reserved_ip;
            if (instructionsList) {
                if (adminMigrationPending) {
                    instructionsList.innerHTML = `
                        <li>${escapeHtml(_('setup.cert.transition.connected', 'Your device is connected to the network'))}</li>
                        <li>${escapeHtml(_('setup.cert.transition.adminRulesConfigured', 'Admin firewall rules have been configured for this device'))}</li>
                        <li>${escapeHtml(_('setup.cert.transition.ipReservedFromRange', 'Your admin IP has been reserved from range'))} <strong>${escapeHtml(adminIpRange)}</strong></li>
                        <li>${escapeHtml(_('setup.cert.transition.autoReceiveIp', 'After reconnecting to your main network you will automatically receive this IP - no manual action required'))}</li>
                    `;
                } else if (needsRenewal) {
                    instructionsList.innerHTML = `
                        <li>${escapeHtml(_('setup.cert.transition.movingToAdminIp', 'Moving this device to its admin address'))} <strong>${escapeHtml(transitionData.reserved_ip)}</strong> ${escapeHtml(_('setup.cert.transition.movingTakesSeconds', '- this takes a few seconds, the connection blinks once.'))}</li>
                    `;
                } else {
                    instructionsList.innerHTML = `
                        <li>${escapeHtml(_('setup.cert.transition.alreadyOnAdminNet', 'You are already connected to the admin network'))}</li>
                        <li>${escapeHtml(_('setup.cert.transition.rulesConfigured', 'Firewall rules have been configured for this device'))}</li>
                        <li>${escapeHtml(_('setup.cert.transition.clickContinueFinish', 'Click Continue to finish configuration'))}</li>
                    `;
                }
            }

            if (statusDiv) {
                statusDiv.style.display = 'none';
                statusDiv.classList.remove('portal-message--info', 'portal-message--success', 'show');
                statusDiv.innerHTML = '';
            }
            if (checkNetworkBtn) checkNetworkBtn.style.display = 'none';

            if (transitionContinueBtn) {
                transitionContinueBtn.onclick = handleContinue;
                if (needsRenewal) {
                    transitionContinueBtn.classList.add('hidden');
                    transitionContinueBtn.style.display = 'none';
                    waitForReservedAddress(transitionData.reserved_ip, () => {
                        transitionContinueBtn.classList.remove('hidden');
                        transitionContinueBtn.style.display = 'block';
                    }, instructionsList);
                } else {
                    transitionContinueBtn.classList.remove('hidden');
                    transitionContinueBtn.style.display = 'block';
                }
            }

            if (securityNote) {
                securityNote.innerHTML = `
                    <img src="/static/images/icons/16/lock.png" alt="" class="icon-png" width="14" height="14">
                    ${escapeHtml(_('setup.cert.transition.clickContinueAdmin', 'Click Continue to proceed to the admin panel.'))}
                `;
            }
    }

    function handleVLANTransition(transitionData) {
        console.log('[GADNET] VLAN transition data:', transitionData);
        const isRequired = transitionData.required;

        showStep('step-transition');
        updateStepper(5);

        const stepTitle = document.querySelector('#step-transition .step-title');
        const stepContent = document.querySelector('#step-transition .step-content');
        const instructionsList = document.getElementById('transition-instructions-wifi');
        const lanInstructions = document.getElementById('transition-instructions-lan');
        const statusDiv = document.getElementById('transition-status');
        const checkNetworkBtn = document.getElementById('check-network-btn');
        const transitionContinueBtn = document.getElementById('transition-continue-btn');
        const securityNote = document.querySelector('#step-transition .portal-security-note');

        const setupSsid = document.getElementById('setup-ssid');
        if (setupSsid && transitionData.setup_ssid) {
            setupSsid.textContent = transitionData.setup_ssid;
        }

        const ssidSpan = document.getElementById('main-ssid') ||
            document.getElementById('target-ssid');
        if (ssidSpan && transitionData.target_ssid) {
            ssidSpan.textContent = transitionData.target_ssid;
        }

        const adminHostname = document.getElementById('admin-hostname');
        if (adminHostname && transitionData.admin_hostname) {
            adminHostname.textContent = transitionData.admin_hostname;
        }

        const reservedIpSpan = document.getElementById('reserved-ip');
        const subnetSpan = document.getElementById('target-subnet');
        if (subnetSpan && transitionData.target_subnet) {
            subnetSpan.textContent = transitionData.target_subnet;
        }

        if (lanInstructions) lanInstructions.classList.add('hidden');
        if (instructionsList) instructionsList.style.display = '';

        const els = {
            stepTitle, stepContent, reservedIpSpan, instructionsList,
            statusDiv, checkNetworkBtn, transitionContinueBtn, securityNote
        };
        if (isRequired) {
            _renderRequiredMode(transitionData, els);
        } else {
            _renderInformationalMode(transitionData, els);
        }
    }

    function waitForReservedAddress(reservedIp, onReady, instructionsList) {
        const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
        const POLL_MS = 2000;
        const MAX_POLLS = 10;
        let polls = 0;
        let done = false;

        const finish = (arrived) => {
            if (done) return;
            done = true;
            if (!arrived && instructionsList) {
                instructionsList.innerHTML = `
                    <li>${escapeHtml(_('setup.cert.transition.adminIpLabel', 'Your admin IP'))} <strong>${escapeHtml(reservedIp)}</strong> ${escapeHtml(_('setup.cert.transition.hasBeenReserved', 'has been reserved'))}</li>
                    <li>${escapeHtml(_('setup.cert.transition.renewIntro', 'To activate the new IP, renew your network connection:'))}
                        <ul style="margin-top:6px;list-style:disc;padding-left:20px;">
                            <li><strong>Windows:</strong> <code>ipconfig /release &amp;&amp; ipconfig /renew</code></li>
                            <li><strong>Mac/Linux:</strong> ${escapeHtml(_('setup.cert.transition.renewMacLinux', 'toggle Wi-Fi off/on or'))} <code>sudo dhclient -r &amp;&amp; sudo dhclient</code></li>
                            <li><strong>${escapeHtml(_('setup.cert.transition.mobileLabel', 'Mobile:'))}</strong> ${escapeHtml(_('setup.cert.transition.renewMobile', 'toggle Wi-Fi off and on'))}</li>
                        </ul>
                    </li>
                `;
            } else if (arrived && instructionsList) {
                instructionsList.innerHTML = `
                    <li>${escapeHtml(_('setup.cert.transition.arrivedAtAdminIp', 'This device now uses its admin address'))} <strong>${escapeHtml(reservedIp)}</strong></li>
                    <li>${escapeHtml(_('setup.cert.transition.clickContinueFinish', 'Click Continue to finish configuration'))}</li>
                `;
            }
            onReady();
        };

        const poll = async () => {
            polls++;
            try {
                const response = await fetchWithRetry(
                    `${apiBasePath}/transition-status/${deviceUuid}`,
                    { method: 'GET' },
                    1,
                    4000
                );
                if (response.ok) {
                    const status = await response.json();
                    if (status.at_target_ip || (status.caller_ip && status.caller_ip === reservedIp)) {
                        finish(true);
                        return;
                    }
                }
            } catch (e) {
                console.debug('[GADNET] reserved-address poll:', e && e.message);
            }
            if (polls >= MAX_POLLS) {
                finish(false);
                return;
            }
            createTrackedTimeout(poll, POLL_MS);
        };

        createTrackedTimeout(poll, POLL_MS);
    }

    function startTransitionStatusPolling(tokenId) {
        const apiBasePath = document.getElementById('api-base-path')?.value || '/registration/certificate';
        const statusDiv = document.getElementById('transition-status');
        let pollingIntervalId = null;
        let timeoutId = null;

        const poll = async () => {
            try {
                const response = await fetchWithRetry(
                    `${apiBasePath}/transition-status/${deviceUuid}`,
                    { method: 'GET' },
                    2,
                    5000
                );

                if (!response.ok) {
                    return false;
                }

                const status = await response.json();

                if (status.completed) {
                    if (statusDiv) {
                        statusDiv.innerHTML = `
                            <div class="portal-message portal-message--success">
                                <strong>${escapeHtml(_('setup.cert.transition.connectedTitle', 'Connected!'))}</strong> ${escapeHtml(status.message || _('setup.cert.transition.redirecting', 'Redirecting to admin panel...'))}
                            </div>
                        `;
                    }

                    clearTrackedInterval(pollingIntervalId);
                    clearTrackedTimeout(timeoutId);

                    const targetUrl = status.redirect_url || 'https://' + getAdminHost() + '/admin/';
                    redirectWithDnsCheck(targetUrl, { maxRetries: 30 });

                    return true;
                }

                if (status.status === 'expired') {
                    if (statusDiv) {
                        statusDiv.innerHTML = `
                            <div class="portal-message portal-message--warning">
                                ${escapeHtml(_('setup.cert.transition.expired', 'Transition expired. Please reconnect to Wi-Fi manually.'))}
                            </div>
                        `;
                    }
                    clearTrackedInterval(pollingIntervalId);
                    return true;
                }

                if (statusDiv) {
                    statusDiv.innerHTML = `
                        <div class="portal-message portal-message--info">
                            <span class="portal-spinner"></span>
                            ${escapeHtml(_('setup.cert.transition.waitingNetwork', 'Waiting for network connection...'))}
                        </div>
                    `;
                }

                return false;

            } catch (e) {
                console.log('[GADNET] Transition poll error (expected during WiFi switch):', e.message);
                if (statusDiv) {
                    statusDiv.innerHTML = `
                        <div class="portal-message portal-message--info">
                            <span class="portal-spinner"></span>
                            ${escapeHtml(_('setup.cert.transition.connecting', 'Connecting to network...'))}
                        </div>
                    `;
                }
                return false;
            }
        };

        pollingIntervalId = createTrackedInterval(async () => {
            const shouldStop = await poll();
            if (shouldStop) {
                clearTrackedInterval(pollingIntervalId);
            }
        }, CONFIG.POLL_INTERVAL_TRANSITION);

        timeoutId = createTrackedTimeout(() => {
            clearTrackedInterval(pollingIntervalId);
            if (statusDiv) {
                statusDiv.innerHTML = `
                    <div class="portal-message portal-message--warning">
                        ${escapeHtml(_('setup.cert.transition.timeout', 'Connection timeout. Please connect to Wi-Fi manually and navigate to'))}
                        <a href="/admin/">admin.gadnet.local</a>
                    </div>
                `;
            }
        }, CONFIG.TRANSITION_TIMEOUT);

        poll();
    }

    function redirectToAdmin() {
        window.location.href = '/registration/certificate/service-restarting';
    }

    function showStep(stepId) {
        hideMessages();
        hideAllSteps();
        const targetStep = document.getElementById(stepId);
        if (targetStep) {
            targetStep.classList.remove('hidden');
            targetStep.style.display = 'block';
        }
    }

    function formatStepPosition(host, current, total) {
        const template =
            (host && host.getAttribute('data-step-template')) ||
            'Step {current} of {total}';
        return template
            .replace('{current}', String(current))
            .replace('{total}', String(total));
    }

    function updateStepper(stepNumber) {
        const steps = document.querySelectorAll('.setup-stepper .step');
        const connectors = document.querySelectorAll('.setup-stepper .step-connector');

        steps.forEach((step, index) => {
            const stepNum = index + 1;
            step.classList.remove('active', 'completed');
            step.removeAttribute('aria-current');

            if (stepNum < stepNumber) {
                step.classList.add('completed');
            } else if (stepNum === stepNumber) {
                step.classList.add('active');
                step.setAttribute('aria-current', 'step');
            }
        });

        connectors.forEach((connector, index) => {
            connector.classList.toggle('completed', index + 1 < stepNumber);
        });

        const labels = Array.from(steps).map((step) => {
            const el = step.querySelector('.step-label');
            return el ? el.textContent.trim() : '';
        });
        const total = labels.length || 6;
        const current = Math.min(Math.max(stepNumber, 1), total);
        const currentLabel = labels[current - 1] || '';

        const compactCount = document.getElementById('setup-stepper-compact-count');
        const compactLabel = document.getElementById('setup-stepper-compact-label');
        const position = formatStepPosition(compactCount, current, total);
        if (compactCount) compactCount.textContent = position;
        if (compactLabel) compactLabel.textContent = currentLabel;

        const srAnnouncement = document.getElementById('setup-stepper-status');
        if (srAnnouncement) {
            const stepper = document.querySelector('.setup-stepper');
            const name = (stepper && stepper.getAttribute('aria-label')) || '';
            const srPosition = formatStepPosition(srAnnouncement, current, total);
            srAnnouncement.textContent = `${name}: ${srPosition} — ${currentLabel}`;
        }

        const activeStep = steps[current - 1];
        if (activeStep && typeof activeStep.scrollIntoView === 'function') {
            activeStep.scrollIntoView({ inline: 'center', block: 'nearest' });
        }
    }

    function updatePinLengthLabels(minLength) {
        const lengthInfo = document.getElementById('pin-length-info');
        const minLengthSpan = document.getElementById('pin-min-length');

        if (lengthInfo) {
            lengthInfo.textContent = `${minLength}-8`;
        }
        if (minLengthSpan) {
            minLengthSpan.textContent = minLength;
        }
    }

    function showConfirmPinField(options) {
        if (isPinConfirmVisible) return;

        const moveFocus = !!(options && options.moveFocus);
        const confirmGroup = document.getElementById('confirm-pin-group');
        if (confirmGroup) {
            confirmGroup.classList.remove('hidden');
            isPinConfirmVisible = true;

            if (moveFocus) {
                setTimeout(() => {
                    const confirmInput = document.getElementById('cert-pin-confirm');
                    if (confirmInput) {
                        confirmInput.focus();
                    }
                }, 100);
            }
        }
    }

    function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    function base64ToArrayBuffer(b64) {
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    async function deriveWrappingKey(pin, saltBytes, iterations) {
        const base = await crypto.subtle.importKey(
            'raw',
            new TextEncoder().encode(pin),
            'PBKDF2',
            false,
            ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
            base,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    const SUCCESS_AUTO_HIDE_MS = 6000;
    let successAutoHideTimer = null;

    function ensureBannerChrome(banner) {
        if (!banner) return null;

        let text = banner.querySelector('.portal-message-text');
        if (text) return text;

        text = document.createElement('span');
        text.className = 'portal-message-text';
        banner.textContent = '';
        banner.appendChild(text);

        const close = document.createElement('button');
        close.type = 'button';
        close.className = 'portal-message-close';
        close.setAttribute(
            'aria-label',
            banner.getAttribute('data-dismiss-label') || 'Dismiss this message'
        );
        close.textContent = '×';
        close.addEventListener('click', () => hideMessages());
        banner.appendChild(close);

        return text;
    }

    function showError(message) {
        if (errorDiv) {
            const text = ensureBannerChrome(errorDiv);
            if (text) text.textContent = message;
            errorDiv.classList.add('show');
        }
        if (successDiv) {
            successDiv.classList.remove('show');
        }
        if (successAutoHideTimer) {
            clearTimeout(successAutoHideTimer);
            successAutoHideTimer = null;
        }
    }

    function showSuccess(message) {
        if (successDiv) {
            const text = ensureBannerChrome(successDiv);
            if (text) text.textContent = message;
            successDiv.classList.add('show');

            if (successAutoHideTimer) clearTimeout(successAutoHideTimer);
            successAutoHideTimer = setTimeout(() => {
                successDiv.classList.remove('show');
                successAutoHideTimer = null;
            }, SUCCESS_AUTO_HIDE_MS);
        }
        if (errorDiv) {
            errorDiv.classList.remove('show');
        }
    }

    function hideMessages() {
        if (successAutoHideTimer) {
            clearTimeout(successAutoHideTimer);
            successAutoHideTimer = null;
        }
        if (errorDiv) errorDiv.classList.remove('show');
        if (successDiv) successDiv.classList.remove('show');
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (typeof window !== 'undefined') {
        window.GadnetCertificateSetup = {
            generateKeyPair: generateKeyPair,
            handlePinSubmit: handlePinSubmit,
            refreshQR: refreshMobileQR,
            skipMobile: handleDesktopCertificateSetup,
            handleContinue: handleContinue,
            handleVLANTransition: handleVLANTransition,
            startTransitionStatusPolling: startTransitionStatusPolling,
            registerPasskeyDirect: registerPasskeyDirect,
            prepareWebAuthnOptions: prepareWebAuthnOptions,
            showPasskeyDirectStep: showPasskeyDirectStep,
            cacheDomElements: cacheDomElements,
            handleDownload: handleDownload,
            startFinalizingSetup: startFinalizingSetup,
            handleShowVerifyStep: handleShowVerifyStep,
            getExportPassphrase: () => exportPassphrase,
            acknowledgePassphrase: () => {
                const ack = document.getElementById('passphrase-saved-ack');
                if (ack) ack.checked = true;
                updateDownloadButtonGate();
            }
        };
    }

})();
