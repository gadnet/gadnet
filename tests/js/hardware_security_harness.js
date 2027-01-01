'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = process.argv[2];
const source = fs.readFileSync(
    path.join(root, 'router/api', 'static', 'js', 'hardware-security-detect.js'), 'utf8');

const PROFILES = {
    android_passkey: {
        ua: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36',
        platform: 'Linux armv81', uvpa: true,
    },
    android_no_passkey: {
        ua: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36',
        platform: 'Linux armv81', uvpa: false,
    },
    iphone_passkey: {
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1',
        platform: 'iPhone', uvpa: true,
    },
    iphone_brave_passkey: {
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0.1 Mobile/15E148 Safari/604.1 Brave',
        platform: 'iPhone', uvpa: true,
    },
    iphone_no_passkey: {
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1',
        platform: 'iPhone', uvpa: false,
    },
    windows_hello: {
        ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
        platform: 'Win32', uvpa: true,
    },
};

async function run(profile) {
    const PublicKeyCredential = function () {};
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => profile.uvpa;
    const window = { isSecureContext: true, PublicKeyCredential };
    const context = {
        window,
        navigator: { userAgent: profile.ua, platform: profile.platform, maxTouchPoints: 5 },
        PublicKeyCredential,
        console: { log() {}, warn() {}, error() {} },
    };
    vm.createContext(context);
    vm.runInContext(source, context);
    const result = await window.HardwareSecurityDetector.detect();
    return { platform: result.platform, recommended: result.recommended, securityLevel: result.securityLevel };
}

(async () => {
    const cases = {};
    for (const [name, profile] of Object.entries(PROFILES)) {
        try {
            cases[name] = await run(profile);
        } catch (e) {
            cases[name] = { error: String(e && e.stack || e) };
        }
    }
    console.log(JSON.stringify({ cases }));
})();
