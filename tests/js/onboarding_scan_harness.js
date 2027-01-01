'use strict';

const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const js = (name) => fs.readFileSync(path.join(root, 'router/api', 'static', 'js', name), 'utf8');

const HOSTS = ['gadnet.lan', 'admin.gadnet.lan', 'onboarding.gadnet.lan', 'gadnet', 'onboarding.gadnet'];
const TOKEN = 'Ab3_-xYz0123456789Ab3_-xYz0123456789Ab3_-xY';
const BASE = 'https://gadnet.lan:8445/auth/enrol/';

const scan = { window: {}, URL };
vm.runInNewContext(js('onboarding-scan.js'), scan);
const classify = (text) => scan.window.GadnetQrScan.classify(text, HOSTS);

function apply(fragment) {
    const section = { hidden: true, dataset: { enrolBase: BASE }, scrollIntoView() {} };
    const button = { href: 'sign-in' };
    const secure = { dataset: { httpsUrl: 'https://onboarding.gadnet.lan:8445/' } };
    const byId = {
        'enrol-steps': section,
        'enrol-continue': button,
        'enrol-title': { focus() {} },
        'onb-continue-https': secure,
    };
    const sandbox = {
        document: { readyState: 'complete', getElementById: (id) => byId[id] || null },
        window: { location: { hash: '' }, addEventListener() {} },
    };
    vm.runInNewContext(js('onboarding.js'), sandbox);
    const opened = sandbox.window.GadnetOnboarding.applyEnrolFragment(fragment);
    return { opened, hidden: section.hidden, href: button.href, secure: secure.href };
}

const enrol = classify('http://onboarding.gadnet.lan/#enrol=' + TOKEN);

async function checkCameraCrop(useNative, width, height, expectedCrop) {
    const listeners = {};
    const elements = {};
    for (const id of ['entry', 'open', 'dialog', 'video', 'status', 'close']) {
        elements['qr-scan-' + id] = { addEventListener: (event, fn) => { listeners[id + ':' + event] = fn; } };
    }
    const video = Object.assign(elements['qr-scan-video'], {
        videoWidth: width, videoHeight: height, play: async () => {}
    });
    const dialog = Object.assign(elements['qr-scan-dialog'], {
        dataset: { allowedHosts: HOSTS.join(' '), msgAim: 'aim' },
        showModal() { this.open = true; },
        close() { this.open = false; listeners['dialog:close'](); }
    });
    const scheduled = [];
    const decoded = [];
    let crop;
    let trackStopped = false;
    let selectedCamera;
    let appliedFragment;
    const code = 'https://onboarding.gadnet.lan/#enrol=' + TOKEN;
    const pixels = new Uint8ClampedArray(0);
    const context = {
        drawImage(source, ...args) {
            assert.equal(source, video);
            crop = args;
        },
        getImageData(x, y, w, h) {
            assert.deepEqual([x, y, w, h], [0, 0, expectedCrop[6], expectedCrop[7]]);
            return { data: pixels, width: w, height: h };
        }
    };
    const canvas = { getContext: () => context };
    const window = {
        isSecureContext: true,
        addEventListener() {},
        GadnetOnboarding: { applyEnrolFragment: fragment => { appliedFragment = fragment; } }
    };
    if (useNative) {
        window.BarcodeDetector = class {
            static async getSupportedFormats() { return ['qr_code']; }
            async detect(input) {
                assert.equal(input, canvas);
                decoded.push([input.width, input.height]);
                return [{ rawValue: code }];
            }
        };
    } else {
        window.jsQR = (data, w, h) => {
            assert.equal(data, pixels);
            decoded.push([w, h]);
            return { data: code };
        };
    }
    vm.runInNewContext(js('onboarding-scan.js'), {
        window, URL,
        document: {
            readyState: 'complete',
            getElementById: id => elements[id],
            createElement: name => { assert.equal(name, 'canvas'); return canvas; }
        },
        navigator: { mediaDevices: {
            async getUserMedia(constraints) {
                selectedCamera = constraints.video.facingMode.ideal;
                return { getTracks: () => [{ stop() { trackStopped = true; } }] };
            }
        } },
        setTimeout: fn => scheduled.push(fn),
        clearTimeout() {}
    });
    listeners['open:click']();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(selectedCamera, 'environment');
    assert.equal(elements['qr-scan-status'].textContent, 'aim');
    await scheduled.shift()();
    assert.deepEqual(crop, expectedCrop);
    assert.deepEqual(decoded, [[expectedCrop[6], expectedCrop[7]]]);
    assert.equal(appliedFragment, '#enrol=' + TOKEN);
    assert.equal(trackStopped, true);
    assert.equal(video.srcObject, null);
}

async function main() {
    await checkCameraCrop(true, 1280, 720, [280, 0, 720, 720, 0, 0, 640, 640]);
    await checkCameraCrop(false, 720, 1280, [0, 280, 720, 720, 0, 0, 640, 640]);
    await checkCameraCrop(false, 320, 240, [40, 0, 240, 240, 0, 0, 240, 240]);
    console.log(JSON.stringify({
        token: TOKEN,
        enrol_http: enrol,
        enrol_https: classify('https://onboarding.gadnet.lan:8445/#enrol=' + TOKEN),
        https_link: classify(BASE + TOKEN),
        host_case: classify('https://GADNET.lan:8445/browser/pair'),
        plain_http_link: classify('http://onboarding.gadnet.lan/'),
        foreign_host: classify('https://example.com/'),
        foreign_enrol: classify('http://onboarding.evil.example/#enrol=' + TOKEN),
        lookalike_host: classify('https://gadnet.lan.evil.example/'),
        userinfo: classify('https://gadnet.lan@evil.example/'),
        wifi: classify('WIFI:T:WPA;S:home;P:secret;;'),
        javascript: classify('javascript:alert(1)'),
        app_scheme: classify('gadnet-browser://setup?host=gadnet.lan'),
        garbage: classify('not a url'),
        empty: classify(''),
        applied: apply(enrol.fragment),
        applied_bad: apply('#enrol=short'),
    }));
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
