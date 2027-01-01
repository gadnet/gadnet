(function () {
    'use strict';

    function drawSetupQr() {
        const host = document.getElementById('setup-qr');
        if (!host || typeof QRCode === 'undefined') {
            return;
        }
        const uri = host.dataset.setupUri || '';
        if (!uri) {
            return;
        }
        host.replaceChildren();
        new QRCode(host, {
            text: uri,
            width: 200,
            height: 200,
            colorDark: '#000000',
            colorLight: '#ffffff',
            correctLevel: QRCode.CorrectLevel.M
        });
    }

    const ENROL_FRAGMENT = /^#enrol=([A-Za-z0-9_-]{16,128})$/;

    function applyEnrolFragment(fragment) {
        const section = document.getElementById('enrol-steps');
        const button = document.getElementById('enrol-continue');
        if (!section || !button) {
            return false;
        }
        const match = ENROL_FRAGMENT.exec(fragment || '');
        const base = section.dataset.enrolBase || '';
        const secure = document.getElementById('onb-continue-https');
        if (secure) {
            secure.href = secure.dataset.httpsUrl + (match ? match[0] : '');
        }
        if (!match || !base.startsWith('https://')) {
            return false;
        }
        button.href = base + encodeURIComponent(match[1]);
        section.hidden = false;
        const heading = document.getElementById('enrol-title');
        if (heading) {
            heading.focus({ preventScroll: true });
        }
        section.scrollIntoView({ block: 'start' });
        return true;
    }

    function showEnrolSteps() {
        applyEnrolFragment(window.location.hash || '');
    }

    window.GadnetOnboarding = { applyEnrolFragment: applyEnrolFragment };

    function init() {
        drawSetupQr();
        showEnrolSteps();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
    window.addEventListener('hashchange', showEnrolSteps);
})();
