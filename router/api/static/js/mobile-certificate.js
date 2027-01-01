(function() {
    'use strict';

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function escapeText(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    const ExpandablePinInput = {
        MIN_LENGTH: 4,
        MAX_LENGTH: 8,
        instances: [],

        init(inputId, boxesContainerId, showCursor = true) {
            const input = document.getElementById(inputId);
            const boxesContainer = document.getElementById(boxesContainerId);

            if (!input || !boxesContainer) {
                return null;
            }

            const instance = {
                input: input,
                boxesContainer: boxesContainer,
                boxes: boxesContainer.querySelectorAll('.pin-box'),
                showCursor: showCursor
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
                box.classList.toggle('active', instance.showCursor && index === value.length && index < this.MAX_LENGTH && isVisible);
            });
        }
    };

    const MobileCertificateSetup = {
        mobileSetupId: null,
        platform: null,
        adminUsername: null,
        keyPair: null,
        certPinSalt: null,
        certificatePem: null,
        caChainPem: null,
        deviceUuid: null,
        _exportPassphrase: null,

        async init() {
            this.mobileSetupId = document.getElementById('mobile-setup-id')?.value;
            this.platform = document.getElementById('platform')?.value || 'unknown';
            this.adminUsername = document.getElementById('admin-username')?.value || 'admin';

            this.setupEventListeners();

            this.updatePlatformBadge();

            await this.detectCapabilities();
        },

        setupEventListeners() {
            const btnPasskey = document.getElementById('btn-passkey');
            if (btnPasskey) {
                btnPasskey.addEventListener('click', () => this.registerPasskey());
            }

            const btnUseCert = document.getElementById('btn-use-certificate');
            if (btnUseCert) {
                btnUseCert.addEventListener('click', () => this.showCertificateStep());
            }

            const certPinForm = document.getElementById('cert-pin-form');
            if (certPinForm) {
                certPinForm.addEventListener('submit', (e) => this.handleCertificatePinSubmit(e));
            }

            ExpandablePinInput.init('cert-pin', 'cert-pin-boxes', true);
            ExpandablePinInput.init('cert-pin-confirm', 'cert-pin-confirm-boxes', false);

            const btnInstall = document.getElementById('btn-install');
            if (btnInstall) {
                btnInstall.addEventListener('click', () => this.installCertificate());
            }

            const copyBtn = document.getElementById('copy-passphrase-btn');
            if (copyBtn) {
                copyBtn.addEventListener('click', () => this.copyPassphrase());
            }
            const ack = document.getElementById('passphrase-saved-ack');
            if (ack) {
                ack.addEventListener('change', () => this.updateInstallButtonGate());
            }

            window.addEventListener('pagehide', () => this.clearExportPassphrase());
            window.addEventListener('beforeunload', () => this.clearExportPassphrase());
        },

        stepMessage(key, fallback) {
            const host = document.getElementById('step-install');
            return (host && host.getAttribute('data-msg-' + key)) || fallback;
        },

        prepareExportPassphrase() {
            if (!this._exportPassphrase && window.GadnetP12Export) {
                this._exportPassphrase = window.GadnetP12Export.generatePassphrase();
            }
            const shown = document.getElementById('export-passphrase');
            if (shown) shown.textContent = this._exportPassphrase || '';
            this.updateInstallButtonGate();
        },

        clearExportPassphrase() {
            this._exportPassphrase = null;
            ['export-passphrase', 'success-passphrase'].forEach((id) => {
                const el = document.getElementById(id);
                if (el) el.textContent = '';
            });
        },

        updateInstallButtonGate() {
            const btn = document.getElementById('btn-install');
            const ack = document.getElementById('passphrase-saved-ack');
            if (!btn) return;
            btn.disabled = !(this._exportPassphrase && ack && ack.checked);
            const hint = document.getElementById('download-gate-hint');
            if (hint) hint.hidden = !btn.disabled;
        },

        copyPassphrase() {
            const label = document.getElementById('copy-passphrase-label');
            if (!this._exportPassphrase) return;
            const restore = label ? label.textContent : '';
            const feedback = (key, fallback) => {
                if (!label) return;
                label.textContent = this.stepMessage(key, fallback);
                setTimeout(() => { label.textContent = restore; }, 2000);
            };
            const clipboard = navigator.clipboard && navigator.clipboard.writeText
                ? navigator.clipboard.writeText(this._exportPassphrase)
                : Promise.reject(new Error('clipboard unavailable'));
            clipboard.then(() => feedback('copied', 'Copied')).catch(() => feedback('copy-failed', 'Copy failed'));
        },

        updatePlatformBadge() {
            const badge = document.getElementById('platform-badge');
            const platformName = document.getElementById('platform-name');

            if (platformName) {
                const names = {
                    'ios': 'iPhone / iPad',
                    'android': 'Android',
                    'unknown': _('setup.mobile.deviceGeneric', 'Mobile Device')
                };
                platformName.textContent = names[this.platform] || _('setup.mobile.deviceGeneric', 'Mobile Device');
            }
        },

        async detectCapabilities() {
            this.showStep('detect');
            this.updateDetectStatus(_('setup.mobile.checkingBiometrics', 'Checking biometric support...'));

            await new Promise(resolve => setTimeout(resolve, 1000));

            try {
                const hasWebAuthn = typeof window.PublicKeyCredential !== 'undefined';

                if (!hasWebAuthn) {
                    this.updateDetectStatus(_('setup.mobile.passkeyUnsupported', 'Passkey not supported. Using certificate.'));
                    await new Promise(resolve => setTimeout(resolve, 500));
                    this.showCertificateStep();
                    return;
                }

                let hasBiometrics = false;
                try {
                    hasBiometrics = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
                } catch (e) {
                    console.warn('Platform authenticator check failed:', e);
                }

                if (hasBiometrics) {
                    this.updateDetectStatus(_('setup.mobile.biometricsAvailable', 'Biometric authentication available!'));
                    await new Promise(resolve => setTimeout(resolve, 500));
                    this.showStep('passkey');
                } else {
                    this.updateDetectStatus(_('setup.mobile.biometricsUnavailable', 'Biometrics not available. Using certificate.'));
                    await new Promise(resolve => setTimeout(resolve, 500));
                    this.showCertificateStep();
                }

            } catch (error) {
                console.error('Capability detection error:', error);
                this.showCertificateStep();
            }
        },

        updateDetectStatus(message) {
            const statusEl = document.getElementById('detect-status');
            if (statusEl) {
                statusEl.textContent = message;
            }
        },

        showStep(stepName) {
            const steps = document.querySelectorAll('.mobile-step');
            steps.forEach(step => step.classList.remove('active'));

            const step = document.getElementById('step-' + stepName);
            if (step) {
                step.classList.add('active');
            }
        },

        showCertificateStep() {
            this.showStep('cert-pin');
        },

        showInstallInstructions() {
            const guide = document.getElementById('install-guide');
            if (guide) guide.hidden = false;
            const shown = document.getElementById('success-passphrase');
            if (shown) shown.textContent = this._exportPassphrase || '';
            const ios = document.getElementById('ios-instructions');
            const android = document.getElementById('android-instructions');
            if (ios) ios.hidden = this.platform !== 'ios';
            if (android) android.hidden = this.platform === 'ios';
            this.wireInstallAccordion(this.platform === 'ios' ? ios : android);
        },

        wireInstallAccordion(container) {
            if (!container || container.dataset.accordionWired) return;
            container.dataset.accordionWired = '1';
            const items = Array.from(container.querySelectorAll('details.portal-accordion-item'));
            items.forEach((item) => {
                item.open = false;
                item.addEventListener('toggle', () => {
                    if (!item.open) return;
                    items.forEach((other) => {
                        if (other !== item && other.open) other.open = false;
                    });
                });
            });
        },

        async registerPasskey() {
            const btn = document.getElementById('btn-passkey');
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span> ' + escapeText(_('setup.mobile.registering', 'Registering...'));
            }

            try {
                const options = await window.APIClient.post(
                    `/registration/certificate/mobile/${this.mobileSetupId}/webauthn/register-options`,
                    undefined,
                    { absolute: true, silentError: true }
                );

                const publicKeyOptions = {
                    challenge: this.base64urlToArrayBuffer(options.challenge),
                    rp: options.rp,
                    user: {
                        id: this.base64urlToArrayBuffer(options.user.id),
                        name: options.user.name,
                        displayName: options.user.displayName
                    },
                    pubKeyCredParams: options.pubKeyCredParams,
                    authenticatorSelection: options.authenticatorSelection,
                    timeout: options.timeout,
                    attestation: options.attestation
                };

                const credential = await navigator.credentials.create({
                    publicKey: publicKeyOptions
                });

                const verifyData = await window.APIClient.post(
                    `/registration/certificate/mobile/${this.mobileSetupId}/webauthn/verify`,
                    {
                        id: credential.id,
                        rawId: this.arrayBufferToBase64url(credential.rawId),
                        response: {
                            clientDataJSON: this.arrayBufferToBase64url(credential.response.clientDataJSON),
                            attestationObject: this.arrayBufferToBase64url(credential.response.attestationObject)
                        },
                        type: credential.type
                    },
                    { absolute: true, silentError: true }
                );

                if (!verifyData || !verifyData.success) {
                    throw new Error((verifyData && verifyData.message) || _('setup.mobile.verificationFailed', 'Verification failed'));
                }

                this.showSuccess(_('setup.mobile.passkeyRegistered', 'Passkey registered!'), _('setup.mobile.passkeyRegisteredBody', 'Your admin access is now secured with biometrics.'));

            } catch (error) {
                console.error('Passkey registration error:', error);

                if (error.name === 'NotAllowedError') {
                    this.showError(_('setup.mobile.biometricCancelled', 'Biometric verification was cancelled. Try again or use certificate authentication below.'));
                } else {
                    this.showError(_('setup.mobile.passkeyFailed', 'Passkey registration failed. You can use certificate with PIN as an alternative.'));
                }

                const btnUseCert = document.getElementById('btn-use-certificate');
                if (btnUseCert) {
                    btnUseCert.classList.add('highlight-fallback');
                }

                if (btn) {
                    btn.disabled = false;
                    btn.textContent = _('setup.mobile.tryAgain', 'Try Again');
                }
            }
        },

        async handleCertificatePinSubmit(event) {
            event.preventDefault();

            const pinInput = document.getElementById('cert-pin');
            const pinConfirmInput = document.getElementById('cert-pin-confirm');
            const btn = document.getElementById('btn-generate-cert');

            const pin = pinInput?.value || '';
            const pinConfirm = pinConfirmInput?.value || '';

            if (!/^\d{4,8}$/.test(pin)) {
                this.showError(_('setup.mobile.pinLength', 'PIN must be 4-8 digits'));
                return;
            }

            if (pin !== pinConfirm) {
                this.showError(_('setup.cert.pin.mismatch', 'PINs do not match'));
                return;
            }

            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span> ' + escapeText(_('setup.mobile.generatingKey', 'Generating key...'));
            }

            this.hideError();

            try {
                const exporter = window.GadnetP12Export;
                if (exporter && !(await exporter.ensureForge())) {
                    throw new Error(_('setup.cert.forgeLoadFailed', 'Could not load the certificate packer (forge.min.js). Check the connection and try again.'));
                }

                await this.generateKeyPair();

                if (btn) {
                    btn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span> ' + escapeText(_('setup.mobile.creatingCsr', 'Creating CSR...'));
                }

                const csrPem = await this.createCSR();

                this.certPinSalt = this.generateSalt();
                const pinHash = await this.hashPin(pin, this.certPinSalt);

                if (btn) {
                    btn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span> ' + escapeText(_('setup.mobile.gettingCert', 'Getting certificate...'));
                }

                const data = await window.APIClient.post(
                    `/registration/certificate/mobile/${this.mobileSetupId}/generate-certificate`,
                    {
                        csr_pem: csrPem,
                        cert_pin_hash: pinHash,
                        cert_pin_salt: this.certPinSalt
                    },
                    { absolute: true, silentError: true }
                );

                if (!data || !data.success) {
                    throw new Error((data && data.message) || _('setup.mobile.generationFailed', 'Certificate generation failed'));
                }

                this.certificatePem = data.certificate_pem;
                this.caChainPem = data.ca_chain_pem || '';
                this.deviceUuid = data.device_uuid;
                if (data.platform === 'ios') this.platform = 'ios';

                this.showStep('install');
                this.prepareExportPassphrase();

            } catch (error) {
                console.error('Certificate generation error:', error);
                this.showError(_('setup.cert.generateFailed', 'Certificate generation failed: {error}', { error: window.extractError(error).message }));

                if (btn) {
                    btn.disabled = false;
                    btn.textContent = _('setup.mobile.generateCert', 'Generate Certificate');
                }
            }
        },

        async installCertificate() {
            const btn = document.getElementById('btn-install');
            const originalText = btn ? btn.innerHTML : '';
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span class="portal-spinner" style="width: 16px; height: 16px;"></span> ' + escapeText(_('setup.mobile.preparingCert', 'Preparing certificate...'));
            }

            try {
                if (!this.certificatePem || !this.keyPair) {
                    throw new Error(_('setup.mobile.certOrKeyMissing', 'Certificate or key not available'));
                }
                const exporter = window.GadnetP12Export;
                if (!exporter) {
                    throw new Error(_('setup.mobile.exporterMissing', 'Certificate export module did not load'));
                }
                if (!this._exportPassphrase) {
                    this.prepareExportPassphrase();
                }
                const ack = document.getElementById('passphrase-saved-ack');
                if (ack && !ack.checked) {
                    this.showError(this.stepMessage('ack-required', 'Confirm that you have saved the export passphrase first.'));
                    return;
                }
                if (!(await exporter.ensureForge())) {
                    this.showError(this.stepMessage('packer-missing', 'Could not load the certificate packer. Check the connection and tap again.'));
                    return;
                }

                const privateKeyBuffer = await crypto.subtle.exportKey('pkcs8', this.keyPair.privateKey);
                const privateKeyPem = '-----BEGIN PRIVATE KEY-----\n' +
                    this.arrayBufferToBase64(privateKeyBuffer).match(/.{1,64}/g).join('\n') +
                    '\n-----END PRIVATE KEY-----';

                let message;
                let packFailure = null;
                try {
                    const bytes = exporter.buildPkcs12({
                        privateKeyPem: privateKeyPem,
                        certificatePem: this.certificatePem,
                        caChainPem: this.caChainPem,
                        passphrase: this._exportPassphrase,
                        friendlyName: this.adminUsername + ' GADNET Certificate'
                    });
                    exporter.triggerDownload(bytes, `${this.adminUsername}_gadnet_certificate.p12`, 'application/x-pkcs12');
                    message = this.stepMessage('p12-saved', 'Certificate saved as a .p12 file. Install it with the export passphrase below.');
                } catch (packError) {
                    console.error('PKCS#12 export failed, falling back to encrypted PEM:', packError);
                    packFailure = packError;
                    this.reportExportFailure(packError);
                    const pem = exporter.buildEncryptedPem({
                        privateKeyPem: privateKeyPem,
                        certificatePem: this.certificatePem,
                        caChainPem: this.caChainPem,
                        passphrase: this._exportPassphrase
                    });
                    exporter.triggerDownload(pem, `${this.adminUsername}_gadnet_certificate.pem`, 'application/x-pem-file');
                    message = this.stepMessage('pem-fallback', 'The .p12 could not be built, so the certificate was saved as an encrypted PEM instead. This phone cannot import that file - convert it on a computer with the export passphrase below, or reload and try again.');
                }

                this.notifyCompletion('certificate_installed');

                if (packFailure) {
                    const why = packFailure.message ? String(packFailure.message) : '';
                    this.showError(message + (why ? ' (' + why + ')' : ''));
                } else {
                    this.showSuccess(_('setup.mobile.certDownloaded', 'Certificate Downloaded!'), message);
                }
                this.showInstallInstructions();

            } catch (error) {
                console.error('Certificate install error:', error);
                this.showError(_('setup.mobile.installFailed', 'Certificate installation failed: {error}', { error: window.extractError(error).message }));

                if (btn) {
                    btn.textContent = _('setup.mobile.tryAgain', 'Try Again');
                }
            } finally {
                if (btn && btn.textContent !== _('setup.mobile.tryAgain', 'Try Again')) {
                    btn.innerHTML = originalText;
                }
                this.updateInstallButtonGate();
            }
        },

        async notifyCompletion(status) {
            try {
                await window.APIClient.post(
                    `/registration/certificate/mobile/${this.mobileSetupId}/complete`,
                    { status: status },
                    { absolute: true, silentError: true }
                );
            } catch (error) {
                console.warn('Failed to notify completion:', error);
            }
        },

        showSuccess(title, message) {
            this.showStep('success');

            const titleEl = document.getElementById('success-title');
            const messageEl = document.getElementById('success-message');

            if (titleEl) titleEl.textContent = title;
            if (messageEl) messageEl.textContent = message;
        },

        showError(message) {
            const errorEl = document.getElementById('error-message');
            if (errorEl) {
                errorEl.textContent = message;
                errorEl.classList.add('show');
            }
        },

        reportExportFailure(error) {
            try {
                const exporter = window.GadnetP12Export;
                if (!exporter || typeof exporter.reportExportFailure !== 'function') return;
                if (!this.mobileSetupId || !this.deviceUuid) return;
                exporter.reportExportFailure('/registration/certificate/export/client-error', error, {
                    device_uuid: this.deviceUuid,
                    mobile_setup_id: this.mobileSetupId,
                    stage: 'pkcs12'
                });
            } catch (_) {
            }
        },

        hideError() {
            const errorEl = document.getElementById('error-message');
            if (errorEl) {
                errorEl.classList.remove('show');
            }
        },

        async generateKeyPair() {
            if (!window.crypto || !window.crypto.subtle) {
                throw new Error(_('setup.mobile.noWebCrypto', 'WebCrypto API not available'));
            }

            this.keyPair = await crypto.subtle.generateKey(
                {
                    name: 'RSASSA-PKCS1-v1_5',
                    modulusLength: 2048,
                    publicExponent: new Uint8Array([1, 0, 1]),
                    hash: 'SHA-256'
                },
                true,
                ['sign', 'verify']
            );

            return this.keyPair;
        },

        generateSalt() {
            const array = new Uint8Array(16);
            crypto.getRandomValues(array);
            return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
        },

        async hashPin(pin, salt) {
            const encoder = new TextEncoder();
            const data = encoder.encode(pin + salt);
            const hashBuffer = await crypto.subtle.digest('SHA-256', data);
            const hashArray = Array.from(new Uint8Array(hashBuffer));
            return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        },

        async createCSR() {
            if (!this.keyPair) {
                throw new Error(_('setup.mobile.noKeyPair', 'Key pair not generated'));
            }

            const publicKeyBuffer = await crypto.subtle.exportKey('spki', this.keyPair.publicKey);
            const publicKeyBase64 = this.arrayBufferToBase64(publicKeyBuffer);

            const challenge = 'gadnet-mobile-csr-' + Date.now();
            const encoder = new TextEncoder();
            const signature = await crypto.subtle.sign(
                'RSASSA-PKCS1-v1_5',
                this.keyPair.privateKey,
                encoder.encode(challenge)
            );

            const csrData = {
                publicKey: publicKeyBase64,
                subject: this.adminUsername,
                challenge: challenge,
                signature: this.arrayBufferToBase64(signature)
            };

            const csrBase64 = btoa(JSON.stringify(csrData));
            return '-----BEGIN CERTIFICATE REQUEST-----\n' +
                   csrBase64.match(/.{1,64}/g).join('\n') +
                   '\n-----END CERTIFICATE REQUEST-----';
        },

        arrayBufferToBase64(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.length; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary);
        },

        base64urlToArrayBuffer(base64url) {
            const padding = '='.repeat((4 - (base64url.length % 4)) % 4);
            const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
            const binaryString = atob(base64);
            const bytes = new Uint8Array(binaryString.length);
            for (let i = 0; i < binaryString.length; i++) {
                bytes[i] = binaryString.charCodeAt(i);
            }
            return bytes.buffer;
        },

        arrayBufferToBase64url(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.length; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            const base64 = btoa(binary);
            return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => MobileCertificateSetup.init());
    } else {
        MobileCertificateSetup.init();
    }

    if (typeof window !== 'undefined') {
        window.MobileCertificateSetup = MobileCertificateSetup;
    }

})();
