(function() {
    'use strict';

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    const PIN_LENGTH = 6;

    let pinValidity = 90;

    const PRE_FETCH_THRESHOLD = 5;
    const AGGRESSIVE_POLL_INTERVAL = 300;
    const AGGRESSIVE_POLL_MAX = 10;

    let pinValidated = false;
    let isLocked = false;

    let elements = {
        pinInput: null,
        pinBoxes: null,
        pinForm: null,
        downloadBtn: null,
        continueBtn: null,
        cancelBtn: null,
        verifyBtn: null,
        timerDiv: null,
        countdown: null,
        progressBar: null,
        errorMessage: null,
        successMessage: null
    };

    function getSetupConfig() {
        return {
            setupId: document.getElementById('setup-id-field')?.value || '',
            setupIp: document.getElementById('setup-ip-field')?.value || '192.168.100.1',
            httpsPort: document.getElementById('https-port-field')?.value || '8443',
            setupDomain: document.getElementById('setup-domain-field')?.value || window.location.hostname,
            setupAltDomain: document.getElementById('setup-alt-domain-field')?.value || ''
        };
    }

    function getCsrfToken() {
        if (typeof window.PortalUtils !== 'undefined' && window.PortalUtils.getCsrfToken) {
            return window.PortalUtils.getCsrfToken();
        }

        const csrfField = document.getElementById('csrf-token-field');
        if (csrfField && csrfField.value) {
            return csrfField.value;
        }

        const cookies = document.cookie.split('; ');
        const csrfCookie = cookies.find(function(row) {
            return row.startsWith('csrf_token=');
        });
        return csrfCookie ? csrfCookie.split('=')[1] : null;
    }

    const PlatformDetector = {
        detect() {
            const ua = navigator.userAgent.toLowerCase();
            if (/iphone|ipad|ipod/.test(ua)) return 'ios';
            if (/android/.test(ua)) return 'android';
            if (/windows/.test(ua)) return 'windows';
            if (/macintosh|mac os x/.test(ua)) return 'macos';
            if (/linux/.test(ua)) return 'linux';
            return 'windows';
        },

        getName(platform) {
            const names = {
                'ios': 'iOS',
                'android': 'Android',
                'windows': 'Windows',
                'macos': 'macOS',
                'linux': 'Linux'
            };
            return names[platform] || platform;
        },

        getDownloadConfig(platform) {
            const configs = {
                'ios': { href: '/ca.mobileconfig', filename: 'gadnet-root-ca.mobileconfig', description: 'iOS Profile' },
                'android': { href: '/ca.der', filename: 'gadnet-root-ca.der', description: _('portal.http.format.der', 'DER format') },
                'windows': { href: '/ca.crt', filename: 'gadnet-root-ca.crt', description: _('portal.http.format.crt', 'CRT format') },
                'macos': { href: '/ca.pem', filename: 'gadnet-root-ca.pem', description: _('portal.http.format.pem', 'PEM format') },
                'linux': { href: '/ca.pem', filename: 'gadnet-root-ca.pem', description: _('portal.http.format.pem', 'PEM format') }
            };
            return configs[platform] || configs['windows'];
        },

        updateDownloadButton(platform) {
            const downloadBtn = document.getElementById('download-ca-btn');
            const fileInfo = document.getElementById('download-file-info');
            if (!downloadBtn) return;

            const config = this.getDownloadConfig(platform);
            downloadBtn.href = config.href;
            downloadBtn.setAttribute('download', config.filename);
            if (fileInfo) {
                fileInfo.textContent = _('portal.http.fileInfo', 'File: {filename} ({format})', { filename: config.filename, format: config.description });
            }
        },

        autoSelectPlatform() {
            const platform = this.detect();
            const tab = document.querySelector('[data-platform="' + platform + '"]');
            const tabs = document.querySelectorAll('.portal-tab');
            const contents = document.querySelectorAll('.portal-tab-content');

            if (tab) {
                tabs.forEach(function(t) {
                    t.classList.remove('active');
                    t.setAttribute('aria-selected', 'false');
                });
                contents.forEach(function(c) {
                    c.classList.remove('active');
                });

                tab.classList.add('active');
                tab.setAttribute('aria-selected', 'true');
                const content = document.getElementById('platform-' + platform + '-instructions');
                if (content) content.classList.add('active');
            }

            this.updateDownloadButton(platform);

            const detectedMsg = document.getElementById('platform-detected-msg');
            if (detectedMsg) {
                detectedMsg.textContent = _('portal.http.detected', 'Detected: {platform}', { platform: this.getName(platform) });
            }

            const iosContainer = document.getElementById('ios-download-container');
            if (iosContainer && platform === 'ios') {
                iosContainer.classList.remove('hidden');
            }
        }
    };

    const StepProgress = {
        get stepCount() {
            return document.querySelectorAll('.setup-stepper .step').length || 3;
        },

        updateStepIndicator(stepNumber, state) {
            const indicator = document.getElementById('step-' + stepNumber + '-indicator');
            if (!indicator) return;

            indicator.classList.remove('active', 'completed');
            indicator.removeAttribute('aria-current');

            if (state === 'active') {
                indicator.classList.add('active');
                indicator.setAttribute('aria-current', 'step');
            } else if (state === 'completed') {
                indicator.classList.add('completed');
            }

            this.syncConnectors();
            this.announce();
        },

        syncConnectors() {
            const steps = document.querySelectorAll('.setup-stepper .step');
            const connectors = document.querySelectorAll('.setup-stepper .step-connector');
            connectors.forEach((connector, index) => {
                const before = steps[index];
                connector.classList.toggle(
                    'completed',
                    !!before && before.classList.contains('completed')
                );
            });
        },

        announce() {
            const status = document.getElementById('setup-stepper-status');
            if (!status) return;

            const steps = Array.from(document.querySelectorAll('.setup-stepper .step'));
            const activeIndex = steps.findIndex((step) => step.classList.contains('active'));
            if (activeIndex < 0) return;

            const label = steps[activeIndex].querySelector('.step-label');
            const name = document.querySelector('.setup-stepper')?.getAttribute('aria-label') || '';
            const position = (
                status.getAttribute('data-step-template') || 'Step {current} of {total}'
            )
                .replace('{current}', String(activeIndex + 1))
                .replace('{total}', String(steps.length));

            status.textContent = `${name}: ${position} - ${label ? label.textContent.trim() : ''}`;
        },

        updateStepCard(stepNumber, state) {
            const card = document.getElementById('step-' + stepNumber);
            if (!card) return;

            card.classList.remove('active', 'completed');

            if (state === 'active') {
                card.classList.add('active');
            } else if (state === 'completed') {
                card.classList.add('completed');
            }
        },

        completeStep(completedStep) {
            this.updateStepIndicator(completedStep, 'completed');
            this.updateStepCard(completedStep, 'completed');

            const nextStep = completedStep + 1;
            if (nextStep <= this.stepCount) {
                this.updateStepIndicator(nextStep, 'active');
                this.updateStepCard(nextStep, 'active');
            }
        }
    };

    const CAVerification = {

        showPlatformReminder() {
            const platform = PlatformDetector.detect();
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
        },

        showContinueButton() {
            this.showPlatformReminder();

            const continueToStep2Btn = document.getElementById('continue-to-step-2-btn');
            if (continueToStep2Btn) {
                continueToStep2Btn.classList.remove('hidden');
            }
        }
    };

    const QRSetup = {
        qrData: null,

        async init() {
            if (PlatformDetector.detect() !== 'windows') return;

            const section = document.getElementById('phone-setup-section');
            if (!section) return;

            if (typeof QRCode === 'undefined') {
                try {
                    await new Promise(function(resolve, reject) {
                        const script = document.createElement('script');
                        script.src = section.dataset.qrLibrary || '/static/js/qrcode.min.js';
                        script.onload = resolve;
                        script.onerror = reject;
                        document.head.appendChild(script);
                    });
                } catch (e) {
                    console.error('[GADNET] Failed to load QR library:', e);
                    return;
                }
            }

            try {
                const controller = new AbortController();
                const timeoutId = setTimeout(function() { controller.abort(); }, 10000);

                const response = await fetch('/qr-codes', { signal: controller.signal });
                clearTimeout(timeoutId);

                const data = await response.json();
                if (!data.success) {
                    console.warn('[GADNET] QR codes not available:', data.message);
                    return;
                }

                this.qrData = data;
                section.classList.remove('hidden');
                this.initTabs();
                this.generateQRCodes();
            } catch (e) {
                console.error('[GADNET] Failed to load QR data:', e);
            }
        },

        initTabs() {
            const self = this;
            const tabs = document.querySelectorAll('.qr-tab');
            const nextBtns = document.querySelectorAll('.qr-next-btn');

            tabs.forEach(function(tab) {
                tab.addEventListener('click', function() {
                    const target = this.getAttribute('data-qr-tab');
                    self.switchTab(target);
                });
            });

            nextBtns.forEach(function(btn) {
                btn.addEventListener('click', function() {
                    const next = this.getAttribute('data-next');
                    self.switchTab(next);
                });
            });
        },

        switchTab(tabId) {
            document.querySelectorAll('.qr-tab').forEach(function(t) {
                t.classList.remove('active');
                t.setAttribute('aria-selected', 'false');
            });
            document.querySelectorAll('.qr-content').forEach(function(c) {
                c.classList.remove('active');
            });

            const tab = document.querySelector('[data-qr-tab="' + tabId + '"]');
            const content = document.getElementById('qr-' + tabId);

            if (tab) {
                tab.classList.add('active');
                tab.setAttribute('aria-selected', 'true');
            }
            if (content) {
                content.classList.add('active');
            }
        },

        generateQRCodes() {
            if (typeof QRCode === 'undefined') {
                console.warn('[GADNET] QRCode library not loaded');
                return;
            }

            const qrOptions = {
                width: 200,
                height: 200,
                colorDark: '#000000',
                colorLight: '#ffffff',
                correctLevel: QRCode.CorrectLevel.M
            };

            const wifiContainer = document.getElementById('qr-wifi-code');
            if (wifiContainer && this.qrData.wifi_qr) {
                new QRCode(wifiContainer, Object.assign({}, qrOptions, {
                    text: this.qrData.wifi_qr
                }));
            }

            const caContainer = document.getElementById('qr-ca-code');
            if (caContainer && this.qrData.ca_url) {
                new QRCode(caContainer, Object.assign({}, qrOptions, {
                    text: this.qrData.ca_url
                }));
            }

            const setupContainer = document.getElementById('qr-setup-code');
            if (setupContainer && this.qrData.setup_url) {
                new QRCode(setupContainer, Object.assign({}, qrOptions, {
                    text: this.qrData.setup_url
                }));
            }
        },

        updateSetupQR(newUrl) {
            const setupContainer = document.getElementById('qr-setup-code');
            if (!setupContainer || typeof QRCode === 'undefined') return;

            while (setupContainer.firstChild) setupContainer.removeChild(setupContainer.firstChild);

            new QRCode(setupContainer, {
                text: newUrl,
                width: 200,
                height: 200,
                colorDark: '#000000',
                colorLight: '#ffffff',
                correctLevel: QRCode.CorrectLevel.M
            });

            if (this.qrData) {
                this.qrData.setup_url = newUrl;
            }
        }
    };

    const TabSystem = {
        init() {
            const tabs = document.querySelectorAll('.portal-tab');
            const contents = document.querySelectorAll('.portal-tab-content');

            tabs.forEach(function(tab) {
                tab.addEventListener('click', function() {
                    const platform = this.getAttribute('data-platform');

                    tabs.forEach(function(t) {
                        t.classList.remove('active');
                        t.setAttribute('aria-selected', 'false');
                    });
                    this.classList.add('active');
                    this.setAttribute('aria-selected', 'true');

                    contents.forEach(function(c) {
                        c.classList.remove('active');
                    });
                    const targetContent = document.getElementById('platform-' + platform + '-instructions');
                    if (targetContent) {
                        targetContent.classList.add('active');
                    }

                    PlatformDetector.updateDownloadButton(platform);
                });
            });
        }
    };

    const PinInput = {
        init() {
            elements.pinInput = document.getElementById('pin-input');
            elements.pinBoxes = document.getElementById('pin-boxes');
            elements.pinForm = document.getElementById('pin-form');

            if (!elements.pinInput) return;

            elements.pinInput.addEventListener('input', this.handleInput.bind(this));
            elements.pinInput.addEventListener('paste', this.handlePaste.bind(this));

            if (elements.pinBoxes) {
                elements.pinInput.addEventListener('focus', function() {
                    elements.pinBoxes.classList.add('focused');
                });
                elements.pinInput.addEventListener('blur', function() {
                    elements.pinBoxes.classList.remove('focused');
                });
            }

            elements.pinInput.focus({ preventScroll: true });

            if (elements.pinBoxes) {
                elements.pinBoxes.addEventListener('click', this.handleBoxClick.bind(this));
                this.updateDisplay();
            }

            if (elements.pinForm) {
                elements.pinForm.addEventListener('submit', PinVerification.verify.bind(PinVerification));
            }
        },

        updateDisplay() {
            if (!elements.pinBoxes) return;

            const value = elements.pinInput ? elements.pinInput.value : '';
            const boxes = elements.pinBoxes.querySelectorAll('.pin-box');

            boxes.forEach(function(box, index) {
                box.textContent = '';
                box.classList.remove('active', 'filled');

                if (index < value.length) {
                    box.textContent = value[index];
                    box.classList.add('filled');
                } else if (index === value.length && !isLocked) {
                    box.classList.add('active');
                }
            });
        },

        handleInput(e) {
            const input = e.target;
            input.value = input.value.replace(/\D/g, '').slice(0, PIN_LENGTH);
            this.updateDisplay();
        },

        handlePaste(e) {
            e.preventDefault();
            const pastedText = (e.clipboardData || window.clipboardData).getData('text');
            const digits = pastedText.replace(/\D/g, '').slice(0, PIN_LENGTH);
            if (elements.pinInput) {
                elements.pinInput.value = digits;
                this.updateDisplay();
            }
        },

        handleBoxClick() {
            if (elements.pinInput && !elements.pinInput.disabled && !isLocked) {
                elements.pinInput.focus();
            }
        }
    };

    const PinVerification = {
        verify(event) {
            if (event) event.preventDefault();
            if (isLocked) return;

            elements.verifyBtn = document.getElementById('verify-btn');
            const pin = elements.pinInput ? elements.pinInput.value : '';

            if (pin.length !== PIN_LENGTH) {
                this.showError(_('portal.http.pinIncomplete', 'Enter all 6 digits of the PIN shown on your router.'));
                if (elements.pinBoxes) {
                    elements.pinBoxes.classList.add('shake');
                    setTimeout(function() { elements.pinBoxes.classList.remove('shake'); }, 300);
                }
                return;
            }

            if (window.GadnetUI && window.GadnetUI.setBusy) {
                window.GadnetUI.setBusy(elements.verifyBtn, true, _('portal.http.verifying', 'Verifying...'));
            } else {
                elements.verifyBtn.disabled = true;
                elements.verifyBtn.textContent = _('portal.http.verifying', 'Verifying...');
            }

            const config = getSetupConfig();

            const csrfToken = getCsrfToken();

            const controller = new AbortController();
            const timeoutId = setTimeout(function() { controller.abort(); }, 10000);

            fetch('/validate-pin', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken || ''
                },
                body: JSON.stringify({ pin: pin, setup_id: config.setupId }),
                signal: controller.signal,
                credentials: 'include'
            })
            .then(function(response) {
                clearTimeout(timeoutId);
                return response.json();
            })
            .then(this.handleResponse.bind(this))
            .catch(this.handleError.bind(this));
        },

        handleResponse(data) {
            if (data.success) {
                this.handleSuccess(data);
            } else {
                this.handleFailure(data);
            }
        },

        handleSuccess(data) {
            pinValidated = true;
            this.showSuccess(_('portal.http.pinVerified', 'PIN verified! You can now continue to setup.'));

            StepProgress.completeStep(2);

            CountdownTimer.stop();
            elements.timerDiv = document.getElementById('pin-timer');
            if (elements.timerDiv) {
                elements.timerDiv.style.display = 'none';
            }

            const step3Desc = document.querySelector('#step-3 .portal-step-description');
            if (step3Desc) {
                step3Desc.textContent = _('portal.http.readyProceed', 'Ready! Click below to proceed.');
            }

            const continueHelp = document.getElementById('continue-help');
            if (continueHelp) {
                continueHelp.style.display = 'none';
            }

            elements.continueBtn = document.getElementById('continue-btn');
            if (elements.continueBtn) {
                elements.continueBtn.classList.remove('disabled');
                elements.continueBtn.removeAttribute('aria-disabled');
                elements.continueBtn.removeAttribute('tabindex');

                const config = getSetupConfig();

                const setupId = data.setup_id || (document.getElementById('setup-id') ? document.getElementById('setup-id').value : '');
                const sessionToken = data.session_token || '';
                let fallbackUrl = 'https://' + config.setupDomain + ':' + config.httpsPort + '/registration/certificate/setup';
                if (setupId && sessionToken) {
                    fallbackUrl += '?setup_id=' + encodeURIComponent(setupId) + '&token=' + encodeURIComponent(sessionToken);
                }
                console.log('[GADNET] Fallback URL built:', fallbackUrl);

                if (typeof window.RedirectValidator !== 'undefined') {
                    RedirectValidator.addTrustedHost(config.setupIp);
                    RedirectValidator.addTrustedHost(config.setupDomain);
                    elements.continueBtn.href = window.RedirectValidator.validateAndReturn(
                        data.redirect_url,
                        fallbackUrl
                    );
                    console.log('[GADNET] RedirectValidator chose:', elements.continueBtn.href);
                } else {
                    if (data.redirect_url) {
                        if ((data.redirect_url.startsWith('/') && !data.redirect_url.startsWith('//')) ||
                            data.redirect_url.startsWith('https://' + config.setupIp + ':') ||
                            data.redirect_url.startsWith('https://' + config.setupDomain + ':') ||
                            data.redirect_url.startsWith('https://' + String(config.setupDomain || '').replace(/^setup\./, 'admin.') + ':') ||
                            data.redirect_url.startsWith('https://admin.gadnet.lan:') ||
                            data.redirect_url.startsWith('https://admin.gadnet:')) {
                            elements.continueBtn.href = data.redirect_url;
                        } else {
                            console.warn('[GADNET SECURITY] Blocked redirect to unknown URL, using fallback');
                            elements.continueBtn.href = fallbackUrl;
                        }
                    } else {
                        elements.continueBtn.href = fallbackUrl;
                    }
                    console.log('[GADNET] Final continue URL:', elements.continueBtn.href);
                }

                elements.continueBtn.classList.remove('disabled');
                elements.continueBtn.removeAttribute('aria-disabled');
                elements.continueBtn.removeAttribute('tabindex');
                elements.continueBtn.textContent = _('portal.http.continueToSetup', 'Continue to Setup');

                const urlDisplay = document.getElementById('setup-url-display');
                if (urlDisplay) {
                    urlDisplay.textContent = elements.continueBtn.href;
                }

                QRSetup.updateSetupQR(elements.continueBtn.href);
            }

            if (elements.pinInput) {
                elements.pinInput.disabled = true;
            }
            if (elements.verifyBtn) {
                elements.verifyBtn.style.display = 'none';
            }
            isLocked = true;
            PinInput.updateDisplay();
        },

        handleFailure(data) {
            this.showError(data.message || _('portal.http.pinMismatch', "That PIN didn't match. Check the PIN on the router and try again."));
            if (elements.pinBoxes) {
                elements.pinBoxes.classList.add('shake');
                setTimeout(function() { elements.pinBoxes.classList.remove('shake'); }, 300);
            }

            if (data.retry_after) {
                isLocked = true;
                elements.verifyBtn.disabled = true;
                setTimeout(function() {
                    isLocked = false;
                    if (window.GadnetUI && window.GadnetUI.setBusy) {
                        window.GadnetUI.setBusy(elements.verifyBtn, false);
                    } else {
                        elements.verifyBtn.disabled = false;
                        elements.verifyBtn.textContent = _('portal.http.verify', 'Verify');
                    }
                    if (elements.pinInput) {
                        elements.pinInput.value = '';
                        elements.pinInput.focus();
                    }
                    PinInput.updateDisplay();
                }, data.retry_after * 1000);
            } else {
                if (window.GadnetUI && window.GadnetUI.setBusy) {
                    window.GadnetUI.setBusy(elements.verifyBtn, false);
                } else {
                    elements.verifyBtn.disabled = false;
                    elements.verifyBtn.textContent = _('portal.http.verify', 'Verify');
                }
                if (elements.pinInput) {
                    elements.pinInput.value = '';
                    elements.pinInput.focus();
                }
                PinInput.updateDisplay();
            }
        },

        handleError() {
            this.showError(_('portal.http.routerUnreachable', "Couldn't reach the router. Check your connection to the setup network and try again."));
            if (elements.verifyBtn) {
                if (window.GadnetUI && window.GadnetUI.setBusy) {
                    window.GadnetUI.setBusy(elements.verifyBtn, false);
                } else {
                    elements.verifyBtn.disabled = false;
                    elements.verifyBtn.textContent = _('portal.http.verify', 'Verify');
                }
            }
        },

        showError(text) {
            if (typeof window.PortalUtils !== 'undefined' && window.PortalUtils.MessageManager) {
                window.PortalUtils.MessageManager.showError(text, 5000);
                return;
            }

            elements.errorMessage = document.getElementById('error-message');
            elements.successMessage = document.getElementById('success-message');

            if (elements.errorMessage) {
                elements.errorMessage.textContent = text;
                elements.errorMessage.classList.add('show');
            }
            if (elements.successMessage) {
                elements.successMessage.classList.remove('show');
            }

            setTimeout(function() {
                if (elements.errorMessage) elements.errorMessage.classList.remove('show');
            }, 5000);
        },

        showSuccess(text) {
            if (typeof window.PortalUtils !== 'undefined' && window.PortalUtils.MessageManager) {
                window.PortalUtils.MessageManager.showSuccess(text, 0);
                return;
            }

            elements.errorMessage = document.getElementById('error-message');
            elements.successMessage = document.getElementById('success-message');

            if (elements.successMessage) {
                elements.successMessage.textContent = text;
                elements.successMessage.classList.add('show');
            }
            if (elements.errorMessage) {
                elements.errorMessage.classList.remove('show');
            }
        }
    };

    const CountdownTimer = {
        _remaining: 0,
        _pollInterval: null,
        _tickInterval: null,
        _nextData: null,
        _aggressiveTimer: null,
        _aggressivePolls: 0,
        _zeroElapsedMs: 0,
        _timerEl: null,
        _countdownEl: null,
        _progressBarEl: null,

        start() {
            this._nextData = null;
            this._zeroElapsedMs = 0;
            this._timerEl = document.getElementById('pin-timer');
            this._countdownEl = document.getElementById('countdown');
            this._progressBarEl = document.getElementById('progress-bar');
            this._stopAggressivePoll();
            this.fetchFromServer();
            this._pollInterval = setInterval(this.fetchFromServer.bind(this), 10000);
            this._tickInterval = setInterval(this.tick.bind(this), 1000);
        },

        stop() {
            if (this._pollInterval) {
                clearInterval(this._pollInterval);
                this._pollInterval = null;
            }
            if (this._tickInterval) {
                clearInterval(this._tickInterval);
                this._tickInterval = null;
            }
            this._stopAggressivePoll();
            this._nextData = null;
        },

        _adopt(data) {
            if (data.validity_seconds) {
                pinValidity = data.validity_seconds;
            }
            this._remaining = data.remaining_seconds;
            this._nextData = null;
            this._zeroElapsedMs = 0;
            this._stopAggressivePoll();
            this.updateDisplay(this._remaining);
        },

        tick() {
            if (pinValidated) return;

            if (this._remaining > 0) {
                this._remaining--;
            }

            if (this._remaining <= PRE_FETCH_THRESHOLD && this._remaining > 0 && !this._nextData) {
                this.prefetch();
            }

            if (this._remaining <= 0) {
                if (this._nextData && this._nextData.remaining_seconds > 0) {
                    this._adopt(this._nextData);
                    return;
                }
                this._zeroElapsedMs += 1000;
                this._startAggressivePoll();
            } else {
                this._zeroElapsedMs = 0;
            }
            this.updateDisplay(this._remaining);
        },

        prefetch() {
            if (pinValidated) return;

            const self = this;
            const controller = new AbortController();
            const timeoutId = setTimeout(function() { controller.abort(); }, 2000);

            fetch('/pin-status', { signal: controller.signal })
                .then(function(response) {
                    clearTimeout(timeoutId);
                    return response.json();
                })
                .then(function(data) {
                    if (pinValidated || !data) return;
                    if (data.validity_seconds) {
                        pinValidity = data.validity_seconds;
                    }
                    if (data.active && data.remaining_seconds > PRE_FETCH_THRESHOLD) {
                        self._nextData = data;
                    }
                })
                .catch(function() {
                });
        },

        _startAggressivePoll() {
            if (this._aggressiveTimer) return;

            const self = this;
            this._aggressivePolls = 0;
            this._aggressiveTimer = setInterval(function() {
                if (pinValidated) { self._stopAggressivePoll(); return; }

                self._aggressivePolls++;
                if (self._aggressivePolls > AGGRESSIVE_POLL_MAX) {
                    self._stopAggressivePoll();
                    return;
                }

                const controller = new AbortController();
                const timeoutId = setTimeout(function() { controller.abort(); }, 2000);
                fetch('/pin-status', { signal: controller.signal })
                    .then(function(response) {
                        clearTimeout(timeoutId);
                        return response.json();
                    })
                    .then(function(data) {
                        if (pinValidated || !data) return;
                        if (data.validity_seconds) {
                            pinValidity = data.validity_seconds;
                        }
                        if (data.active && data.remaining_seconds > 0) {
                            self._adopt(data);
                        }
                    })
                    .catch(function() {
                    });
            }, AGGRESSIVE_POLL_INTERVAL);
        },

        _stopAggressivePoll() {
            if (this._aggressiveTimer) {
                clearInterval(this._aggressiveTimer);
                this._aggressiveTimer = null;
            }
            this._aggressivePolls = 0;
        },

        fetchFromServer() {
            if (pinValidated) return;

            const self = this;
            const controller = new AbortController();
            const timeoutId = setTimeout(function() { controller.abort(); }, 5000);

            fetch('/pin-status', { signal: controller.signal })
                .then(function(response) {
                    clearTimeout(timeoutId);
                    return response.json();
                })
                .then(function(data) {
                    if (pinValidated) return;

                    if (data.validity_seconds) {
                        pinValidity = data.validity_seconds;
                    }
                    if (data.active && data.remaining_seconds > 0) {
                        self._adopt(data);
                    } else {
                        self._remaining = 0;
                        self.updateDisplay(0);
                        self._startAggressivePoll();
                    }
                })
                .catch(function() {
                });
        },

        updateDisplay(remaining) {
            const timerDiv = this._timerEl;
            const countdown = this._countdownEl;
            const progressBar = this._progressBarEl;

            if (remaining > 0) {
                if (countdown) {
                    countdown.textContent = _('portal.http.pinExpiresIn', 'PIN expires in: {seconds}s', { seconds: remaining });
                }
                if (progressBar) {
                    const percentage = (remaining / pinValidity) * 100;
                    progressBar.style.width = percentage + '%';
                }
                if (timerDiv) {
                    if (remaining <= 10) {
                        timerDiv.classList.add('warning');
                    } else {
                        timerDiv.classList.remove('warning');
                    }
                }
            } else {
                if (countdown && this._zeroElapsedMs >= 1500) {
                    countdown.textContent = _('portal.http.refreshingPin', 'Refreshing PIN...');
                }
                if (progressBar) progressBar.style.width = '0%';
                if (timerDiv) timerDiv.classList.add('warning');
            }
        }
    };

    async function handleCancelSetup() {
        let confirmed = false;

        if (typeof window.DOMBuilder !== 'undefined' && typeof window.DOMBuilder.confirm === 'function') {
            confirmed = await window.DOMBuilder.confirm(
                _('portal.http.cancel.title', 'Cancel Setup'),
                _('portal.http.cancel.confirm', 'Are you sure you want to cancel the setup process?'),
                {
                    confirmText: _('portal.http.cancel.yes', 'Yes, Cancel'),
                    cancelText: _('portal.http.cancel.no', 'Continue Setup'),
                    type: 'warning'
                }
            );
        } else {
            confirmed = confirm(_('portal.http.cancel.confirm', 'Are you sure you want to cancel the setup process?'));
        }

        if (confirmed) {
            window.close();

            setTimeout(function() {
                document.body.textContent = '';
                document.body.style.cssText = 'display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;text-align:center;padding:20px;background:linear-gradient(135deg,#f8fafc 0%,#e2e8f0 100%);font-family:system-ui,-apple-system,sans-serif;margin:0;';

                const container = document.createElement('div');
                container.style.cssText = 'max-width:400px;';

                const heading = document.createElement('h1');
                heading.textContent = _('portal.http.cancel.done', 'Setup Cancelled');
                heading.style.cssText = 'color:#1f2937;margin:0 0 16px 0;font-size:1.5rem;';

                const message = document.createElement('p');
                message.textContent = _('portal.http.cancel.closeTab', 'You can close this tab manually or disconnect from the setup network.');
                message.style.cssText = 'color:#4b5563;margin:0 0 24px 0;line-height:1.5;';

                const hint = document.createElement('p');
                hint.textContent = _('portal.http.cancel.restartHint', 'To restart setup, reconnect to the setup Wi-Fi network.');
                hint.style.cssText = 'color:#6b7280;font-size:0.875rem;margin:0;';

                container.appendChild(heading);
                container.appendChild(message);
                container.appendChild(hint);
                document.body.appendChild(container);
            }, 100);
        }
    }

    function initCollapsibleToggles() {
        document.addEventListener('click', function(e) {
            const toggle = e.target.closest('[data-toggle="collapse"]');
            if (toggle) {
                const expanded = toggle.getAttribute('aria-expanded') === 'true';
                toggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
                const content = toggle.nextElementSibling;
                if (content) content.classList.toggle('show');
            }
        });
    }

    function initDownloadButtons() {
        function showBtnSpinner(btn, text) {
            const savedNodes = Array.from(btn.childNodes).map(function(n) { return n.cloneNode(true); });
            while (btn.firstChild) btn.removeChild(btn.firstChild);
            const spinner = document.createElement('span');
            spinner.className = 'portal-spinner';
            spinner.style.cssText = 'width: 16px; height: 16px;';
            btn.appendChild(spinner);
            if (text) btn.appendChild(document.createTextNode(' ' + text));
            setTimeout(function() {
                while (btn.firstChild) btn.removeChild(btn.firstChild);
                savedNodes.forEach(function(n) { btn.appendChild(n); });
            }, 1500);
        }

        const downloadBtn = document.getElementById('download-ca-btn');
        if (downloadBtn) {
            downloadBtn.addEventListener('click', function() {
                showBtnSpinner(downloadBtn, _('portal.http.downloading', 'Downloading...'));
                CAVerification.showContinueButton();
            });
        }

        const iosDownloadBtn = document.getElementById('download-ios-btn');
        if (iosDownloadBtn) {
            iosDownloadBtn.addEventListener('click', function() {
                showBtnSpinner(iosDownloadBtn, _('portal.http.downloading', 'Downloading...'));
                CAVerification.showContinueButton();
            });
        }

        const secondaryBtns = document.querySelectorAll('.portal-btn-group .portal-btn--secondary');
        secondaryBtns.forEach(function(btn) {
            btn.addEventListener('click', function() {
                showBtnSpinner(btn, null);
                CAVerification.showContinueButton();
            });
        });
    }

    function initContinueToStep2Button() {
        const continueToStep2Btn = document.getElementById('continue-to-step-2-btn');
        if (continueToStep2Btn) {
            continueToStep2Btn.addEventListener('click', function() {
                StepProgress.completeStep(1);

                const step2 = document.getElementById('step-2');
                const pinInput = document.getElementById('pin-input');
                const verifyBtn = document.getElementById('verify-btn');

                if (step2) {
                    step2.classList.remove('disabled');

                    setTimeout(function() {
                        step2.scrollIntoView({ behavior: 'smooth', block: 'center' });
                    }, 100);
                }

                if (pinInput) {
                    pinInput.removeAttribute('disabled');
                    setTimeout(function() {
                        pinInput.focus();
                    }, 500);
                }
                if (verifyBtn) {
                    verifyBtn.removeAttribute('disabled');
                }
            });
        }
    }

    function initCancelButton() {
        const cancelBtn = document.getElementById('cancel-setup-btn');
        if (cancelBtn) {
            cancelBtn.addEventListener('click', handleCancelSetup);
        }
    }

    const SETUP_PROBE_TIMEOUT_MS = 2500;

    function probeHttpsOrigin(origin) {
        if (typeof fetch !== 'function' || typeof AbortController !== 'function') {
            return Promise.resolve(true);
        }
        const controller = new AbortController();
        const timer = setTimeout(function() { controller.abort(); }, SETUP_PROBE_TIMEOUT_MS);
        return fetch(origin + '/health', {
            mode: 'no-cors',
            cache: 'no-store',
            credentials: 'omit',
            signal: controller.signal
        }).then(function() {
            return true;
        }).catch(function() {
            return false;
        }).then(function(reachable) {
            clearTimeout(timer);
            return reachable;
        });
    }

    function swapUrlHost(href, fromHost, toHost) {
        try {
            const parsed = new URL(href);
            parsed.hostname = toHost;
            return parsed.toString();
        } catch (err) {
            return href.replace('://' + fromHost, '://' + toHost);
        }
    }

    function revealContinueFallback(panelId, href, urlText) {
        const panel = document.getElementById(panelId);
        if (!panel) {
            window.location.href = href;
            return;
        }
        const link = document.getElementById(panelId + '-link');
        if (link) {
            link.href = href;
        }
        const urlNode = document.getElementById(panelId + '-url');
        if (urlNode && urlText) {
            urlNode.textContent = urlText;
        }
        panel.classList.remove('hidden');
        if (typeof panel.scrollIntoView === 'function') {
            panel.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
    }

    function routeContinueClick(targetHref) {
        const config = getSetupConfig();
        const primaryOrigin = 'https://' + config.setupDomain + ':' + config.httpsPort;
        probeHttpsOrigin(primaryOrigin).then(function(primaryReachable) {
            if (primaryReachable) {
                window.location.href = targetHref;
                return;
            }
            const alt = config.setupAltDomain;
            if (!alt || alt === config.setupDomain) {
                revealContinueFallback('continue-fallback', targetHref, null);
                return;
            }
            const altOrigin = 'https://' + alt + ':' + config.httpsPort;
            probeHttpsOrigin(altOrigin).then(function(altReachable) {
                if (!altReachable) {
                    revealContinueFallback('continue-fallback', targetHref, null);
                    return;
                }
                if (typeof window.RedirectValidator !== 'undefined' &&
                    window.RedirectValidator.addTrustedHost) {
                    window.RedirectValidator.addTrustedHost(alt);
                }
                revealContinueFallback(
                    'continue-fallback-dns',
                    swapUrlHost(targetHref, config.setupDomain, alt),
                    altOrigin + '/'
                );
            });
        });
    }

    function initContinueLinkGuard() {
        const continueLink = document.getElementById('continue-btn');
        if (continueLink) {
            continueLink.addEventListener('click', function(e) {
                if (continueLink.getAttribute('aria-disabled') === 'true' ||
                    continueLink.classList.contains('disabled')) {
                    e.preventDefault();
                    e.stopPropagation();
                    return;
                }
                const targetHref = continueLink.href;
                if (!targetHref || targetHref === '#' || targetHref.endsWith('#')) {
                    return;
                }
                if (!targetHref.startsWith('https://')) {
                    return;
                }
                e.preventDefault();
                routeContinueClick(targetHref);
            });
        }
    }

    function initCopyHandlers() {
        if (!window.GadnetCopy) return;

        const copySetupUrlBtn = document.getElementById('copy-setup-url-btn');
        if (!copySetupUrlBtn) return;

        copySetupUrlBtn.addEventListener('click', function() {
            const continueBtn = document.getElementById('continue-btn');
            const urlDisplay = document.getElementById('setup-url-display');
            const setupUrl = ((continueBtn && continueBtn.href && continueBtn.href !== '#' && !continueBtn.href.endsWith('#'))
                ? continueBtn.href
                : (urlDisplay ? urlDisplay.textContent : '')).trim();

            function flash(label, ms) {
                copySetupUrlBtn.textContent = label;
                setTimeout(function() {
                    if (copySetupUrlBtn.textContent === label) copySetupUrlBtn.textContent = _('setup.copyUrlBtn', 'Copy URL');
                }, ms);
            }

            window.GadnetCopy.copyText(setupUrl).then(function(ok) {
                if (ok) {
                    flash(_('setup.copiedBtn', 'Copied!'), 2000);
                    return;
                }
                if (urlDisplay) window.GadnetCopy.selectNodeContents(urlDisplay);
                flash(_('portal.http.copyManually', 'Select & copy manually'), 3000);
            });
        });
    }

    function initSetupUrlDisplay() {
        const setupUrlDisplay = document.getElementById('setup-url-display');
        if (setupUrlDisplay) {
            const config = getSetupConfig();
            setupUrlDisplay.textContent = 'https://' + config.setupDomain + ':' + config.httpsPort + '/';
        }
    }

    function initIpAlreadyValidatedFlow() {
        const ipAlreadyValidated = document.getElementById('ip-already-validated')?.value === 'true';
        if (ipAlreadyValidated) {
            console.log('[GADNET] IP already validated - fetching session token');
            pinValidated = true;

            StepProgress.completeStep(2);

            CountdownTimer.stop();
            const timerDiv = document.getElementById('pin-timer');
            if (timerDiv) {
                timerDiv.style.display = 'none';
            }

            const continueBtn = document.getElementById('continue-btn');
            if (continueBtn) {
                continueBtn.classList.add('disabled');
                continueBtn.setAttribute('aria-disabled', 'true');
                continueBtn.setAttribute('tabindex', '-1');
                continueBtn.textContent = _('portal.http.loadingSession', 'Loading session...');

                fetch('/get-session-token')
                    .then(function(response) { return response.json(); })
                    .then(function(data) {
                        if (data.success && data.session_token && data.setup_id) {
                            const config = getSetupConfig();
                            const setupUrl = 'https://' + config.setupDomain + ':' + config.httpsPort +
                                '/registration/certificate/setup?setup_id=' + encodeURIComponent(data.setup_id) +
                                '&token=' + encodeURIComponent(data.session_token);

                            if (typeof window.RedirectValidator !== 'undefined') {
                                RedirectValidator.addTrustedHost(config.setupIp);
                                RedirectValidator.addTrustedHost(config.setupDomain);
                                continueBtn.href = window.RedirectValidator.validateAndReturn(setupUrl, setupUrl);
                            } else {
                                continueBtn.href = setupUrl;
                            }
                            continueBtn.classList.remove('disabled');
                            continueBtn.removeAttribute('aria-disabled');
                            continueBtn.removeAttribute('tabindex');
                            continueBtn.textContent = _('portal.http.continueToSetup', 'Continue to Setup');
                            const urlDisplay = document.getElementById('setup-url-display');
                            if (urlDisplay) {
                                urlDisplay.textContent = setupUrl;
                            }
                            console.log('[GADNET] Session token retrieved, Continue button ready');
                        } else {
                            console.warn('[GADNET] No valid session token for this IP:', data.message);
                            const pinForm = document.getElementById('pin-form');
                            const successMsg = document.querySelector('.portal-message--success.show');
                            if (pinForm) {
                                pinForm.classList.remove('hidden');
                            }
                            if (successMsg) {
                                successMsg.classList.remove('show');
                            }
                            pinValidated = false;
                            continueBtn.classList.add('disabled');
                            continueBtn.setAttribute('aria-disabled', 'true');
                            continueBtn.setAttribute('tabindex', '-1');
                            continueBtn.textContent = _('portal.http.continueToSetup', 'Continue to Setup');
                            CountdownTimer.start();
                            if (timerDiv) {
                                timerDiv.style.display = 'block';
                            }
                        }
                    })
                    .catch(function(error) {
                        console.error('[GADNET] Failed to fetch session token:', error);
                        continueBtn.classList.add('disabled');
                        continueBtn.setAttribute('aria-disabled', 'true');
                        continueBtn.setAttribute('tabindex', '-1');
                        continueBtn.textContent = _('portal.http.sessionError', 'Session error - reload page');
                    });
            }
        }
    }

    function applyStep2Gate() {
        const ipValidated = document.getElementById('ip-already-validated')?.value === 'true';
        const caDownloaded = document.getElementById('ca-already-downloaded')?.value === 'true';
        if (ipValidated) {
            return;
        }
        if (caDownloaded) {
            StepProgress.completeStep(1);
            return;
        }
        document.getElementById('step-2')?.classList.add('disabled');
        document.getElementById('pin-input')?.setAttribute('disabled', '');
        document.getElementById('verify-btn')?.setAttribute('disabled', '');
    }

    function init() {
        applyStep2Gate();
        initCollapsibleToggles();

        TabSystem.init();

        PlatformDetector.autoSelectPlatform();

        PinInput.init();

        CountdownTimer.start();

        QRSetup.init();

        initDownloadButtons();
        initContinueToStep2Button();
        initCancelButton();
        initContinueLinkGuard();
        initCopyHandlers();
        initSetupUrlDisplay();
        initIpAlreadyValidatedFlow();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (typeof window !== 'undefined') {
        window.GadnetHttpCaptivePortal = {
            PlatformDetector: PlatformDetector,
            CAVerification: CAVerification,
            PinVerification: PinVerification,
            CountdownTimer: CountdownTimer,
            StepProgress: StepProgress,
            QRSetup: QRSetup,
            getSetupConfig: getSetupConfig
        };
    }
})();
