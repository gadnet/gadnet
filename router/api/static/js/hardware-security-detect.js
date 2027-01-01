(function() {
    'use strict';

    const HardwareSecurityDetector = {
        _cache: null,

        async detect() {
            if (this._cache) {
                return this._cache;
            }

            const result = {
                passkey: false,
                secureEnclave: false,
                strongBox: false,
                tpm: false,

                platform: 'unknown',
                platformVersion: null,
                isMobile: false,

                browser: 'unknown',
                isSecureContext: window.isSecureContext || false,

                recommended: 'software_certificate',

                securityLevel: 1,

                minPinLength: 6,

                securityDescription: ''
            };

            try {
                this._detectPlatform(result);

                await this._checkPasskeySupport(result);

                await this._checkPlatformSecurity(result);

                this._determineRecommendation(result);

                this._setSecurityDescription(result);

            } catch (error) {
                console.error('[GADNET] Hardware security detection error:', error);
                result.recommended = 'software_certificate';
                result.securityLevel = 1;
                result.minPinLength = 6;
            }

            this._cache = result;

            console.log('[GADNET] Hardware security detection:', result);
            return result;
        },

        _detectPlatform(result) {
            const ua = navigator.userAgent;
            const uaLower = ua.toLowerCase();

            result.isMobile = /iphone|ipad|ipod|android|mobile|webos|blackberry|opera mini|iemobile/i.test(ua);

            if (/iphone|ipad|ipod/i.test(ua)) {
                result.platform = 'ios';
                result.secureEnclave = true;

                const match = ua.match(/OS (\d+)_(\d+)/i);
                if (match) {
                    result.platformVersion = `${match[1]}.${match[2]}`;
                }
            }
            else if (/android/i.test(ua)) {
                result.platform = 'android';

                const match = ua.match(/Android (\d+)(?:\.(\d+))?/i);
                if (match) {
                    const majorVersion = parseInt(match[1], 10);
                    result.platformVersion = match[2] ? `${match[1]}.${match[2]}` : match[1];

                    result.strongBox = majorVersion >= 9;
                }
            }
            else if (/macintosh|mac os x/i.test(ua)) {
                result.platform = 'macos';
                result.secureEnclave = this._checkMacSecureEnclave();
            }
            else if (/windows/i.test(ua)) {
                result.platform = 'windows';
                result.tpm = true;

                const match = ua.match(/Windows NT (\d+\.\d+)/i);
                if (match) {
                    result.platformVersion = match[1];
                }
            }
            else if (/linux/i.test(ua)) {
                result.platform = 'linux';
            }

            if (/edg/i.test(ua)) {
                result.browser = 'edge';
            } else if (/chrome/i.test(ua)) {
                result.browser = 'chrome';
            } else if (/safari/i.test(ua) && !/chrome/i.test(ua)) {
                result.browser = 'safari';
            } else if (/firefox/i.test(ua)) {
                result.browser = 'firefox';
            }
        },

        _checkMacSecureEnclave() {
            if (navigator.platform === 'MacIntel' && window.PublicKeyCredential) {
                return true;
            }
            return false;
        },

        async _checkPasskeySupport(result) {
            if (!window.PublicKeyCredential) {
                result.passkey = false;
                return;
            }

            if (!result.isSecureContext) {
                result.passkey = false;
                return;
            }

            try {
                result.passkey = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
            } catch (error) {
                console.warn('[GADNET] Passkey availability check failed:', error);
                result.passkey = false;
            }
        },

        async _checkPlatformSecurity(result) {

            if (result.platform === 'windows' && result.passkey) {
                result.tpm = true;
            }
        },

        _determineRecommendation(result) {

            if (result.platform === 'ios') {
                if (result.passkey) {
                    result.recommended = 'passkey';
                    result.securityLevel = 3;
                    result.minPinLength = 0;
                } else {
                    result.recommended = 'software_certificate';
                    result.securityLevel = 1;
                    result.minPinLength = 6;
                }
                return;
            }

            if (result.platform === 'android' && result.passkey) {
                result.recommended = 'passkey';
                result.securityLevel = 3;
                result.minPinLength = 0;
                return;
            }

            if (result.platform === 'android' && result.strongBox) {
                result.recommended = 'p12_certificate';
                result.securityLevel = 4;
                result.minPinLength = 4;
                return;
            }

            if (result.platform === 'macos' && result.secureEnclave) {
                result.recommended = 'tpm_webauthn';
                result.securityLevel = 4;
                result.minPinLength = 4;
                return;
            }

            if (result.platform === 'windows' && result.tpm && result.passkey) {
                result.recommended = 'tpm_webauthn';
                result.securityLevel = 4;
                result.minPinLength = 4;
                return;
            }

            if (result.platform === 'windows' && result.tpm) {
                result.recommended = 'tpm_webauthn';
                result.securityLevel = 3;
                result.minPinLength = 4;
                return;
            }

            if (result.passkey) {
                result.recommended = 'passkey';
                result.securityLevel = 3;
                result.minPinLength = 0;
                return;
            }

            result.recommended = 'software_certificate';
            result.securityLevel = 1;
            result.minPinLength = 6;
        },

        _setSecurityDescription(result) {
            const _ = (key, fallback) => (typeof window.t === 'function' ? window.t(key, fallback) : fallback);
            const descriptions = {
                passkey: {
                    4: _('setup.hwsec.desc.passkey', 'Your device supports biometric authentication (Touch ID, Face ID, or Windows Hello). ' +
                       'Your credentials are protected by hardware security and never leave your device.'),
                },
                tpm_webauthn: {
                    4: _('setup.hwsec.desc.tpmHardware', 'Your device supports hardware-bound certificate keys. ' +
                       'The private key is stored in TPM 2.0 / Secure Enclave and cannot be extracted.'),
                    3: _('setup.hwsec.desc.tpmHello', 'Your device has TPM support. The certificate key will be stored in the TPM ' +
                       'via Windows Hello and cannot be exported or copied.'),
                },
                scep_certificate: {
                    3: _('setup.hwsec.desc.scep', 'Your iPhone/iPad will generate a certificate key in the Secure Enclave. ' +
                       'The private key never leaves the device and is protected by hardware.'),
                },
                p12_certificate: {
                    3: _('setup.hwsec.desc.p12Hardware', 'Your device supports hardware-backed key storage. ' +
                       'The certificate will be protected by Secure Enclave/StrongBox.'),
                    2: _('setup.hwsec.desc.p12Tpm', 'Your device may support TPM-backed key storage. ' +
                       'The certificate will be protected if TPM is available.'),
                },
                software_certificate: {
                    1: _('setup.hwsec.desc.software', 'Your device does not have hardware key protection. ' +
                       'The certificate will be stored in software. A stronger PIN (6+ digits) is required.'),
                }
            };

            const methodDescriptions = descriptions[result.recommended];
            if (methodDescriptions) {
                result.securityDescription = methodDescriptions[result.securityLevel] ||
                    methodDescriptions[Object.keys(methodDescriptions)[0]];
            }
        },

    };

    window.HardwareSecurityDetector = HardwareSecurityDetector;

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = HardwareSecurityDetector;
    }

})();
