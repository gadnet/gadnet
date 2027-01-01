(function () {
    'use strict';

    const ENROL_FRAGMENT = /^#enrol=[A-Za-z0-9_-]{16,128}$/;
    const SCAN_INTERVAL_MS = 150;
    const MAX_SCAN_SIZE = 640;

    function classify(text, allowedHosts) {
        let url;
        try {
            url = new URL(String(text || '').trim());
        } catch (_) {
            return { kind: 'reject' };
        }
        if (url.protocol !== 'https:' && url.protocol !== 'http:') {
            return { kind: 'reject' };
        }
        if (url.username || url.password) {
            return { kind: 'reject' };
        }
        if (!allowedHosts.includes(url.hostname.toLowerCase())) {
            return { kind: 'reject' };
        }
        if (ENROL_FRAGMENT.test(url.hash)) {
            return { kind: 'enrol', fragment: url.hash };
        }
        if (url.protocol !== 'https:') {
            return { kind: 'reject' };
        }
        return { kind: 'navigate', url: url.href };
    }

    window.GadnetQrScan = { classify: classify };

    if (typeof document === 'undefined') {
        return;
    }

    let activeScan = null;
    let lastRejected = '';

    function loadScript(src) {
        return new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = src;
            script.onload = resolve;
            script.onerror = () => reject(new Error('decoder unavailable'));
            document.head.appendChild(script);
        });
    }

    async function getDecoder(dialog) {
        if (typeof window.BarcodeDetector === 'function') {
            try {
                const formats = await window.BarcodeDetector.getSupportedFormats();
                if (formats.includes('qr_code')) {
                    const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
                    return async (canvas) => {
                        const codes = await detector.detect(canvas);
                        return codes.length ? codes[0].rawValue : '';
                    };
                }
            } catch (_) {
            }
        }
        if (typeof window.jsQR !== 'function') {
            await loadScript(dialog.dataset.decoderSrc);
        }
        return (canvas, context) => {
            const frame = context.getImageData(0, 0, canvas.width, canvas.height);
            const code = window.jsQR(frame.data, frame.width, frame.height, {
                inversionAttempts: 'attemptBoth'
            });
            return code ? code.data : '';
        };
    }

    function drawScanArea(video, canvas, context) {
        const { videoWidth, videoHeight } = video;
        const side = Math.min(videoWidth, videoHeight);
        const size = Math.min(side, MAX_SCAN_SIZE);
        if (canvas.width !== size || canvas.height !== size) {
            canvas.width = size;
            canvas.height = size;
        }
        context.drawImage(video, (videoWidth - side) / 2, (videoHeight - side) / 2,
            side, side, 0, 0, size, size);
    }

    function stop(video) {
        const scan = activeScan;
        activeScan = null;
        if (scan) {
            clearTimeout(scan.timer);
            scan.stream?.getTracks().forEach((track) => track.stop());
        }
        if (video) {
            video.srcObject = null;
        }
    }

    function handle(text, dialog, status) {
        const hosts = (dialog.dataset.allowedHosts || '').toLowerCase().split(/\s+/).filter(Boolean);
        const verdict = classify(text, hosts);
        if (verdict.kind === 'enrol') {
            dialog.close();
            if (window.GadnetOnboarding) {
                window.GadnetOnboarding.applyEnrolFragment(verdict.fragment);
            }
            return true;
        }
        if (verdict.kind === 'navigate') {
            dialog.close();
            window.location.assign(verdict.url);
            return true;
        }
        if (text !== lastRejected) {
            lastRejected = text;
            status.textContent = dialog.dataset.msgForeign || '';
        }
        return false;
    }

    function cameraError(error, dialog) {
        const name = error && error.name;
        if (name === 'NotAllowedError' || name === 'SecurityError') {
            return dialog.dataset.msgDenied || '';
        }
        if (name === 'NotFoundError' || name === 'OverconstrainedError') {
            return dialog.dataset.msgNoCamera || '';
        }
        return dialog.dataset.msgFailed || '';
    }

    async function start(dialog, video, status) {
        stop(video);
        const scan = { stream: null, timer: null };
        activeScan = scan;
        const isCurrent = () => activeScan === scan && dialog.open;
        lastRejected = '';
        status.textContent = dialog.dataset.msgStarting || '';
        dialog.showModal();
        try {
            const stream = await navigator.mediaDevices.getUserMedia({
                video: { facingMode: { ideal: 'environment' } },
                audio: false
            });
            if (!isCurrent()) {
                stream.getTracks().forEach((track) => track.stop());
                return;
            }
            scan.stream = stream;
            video.srcObject = stream;
            await video.play();
            if (!isCurrent()) return;
            const decode = await getDecoder(dialog);
            if (!isCurrent()) return;
            const canvas = document.createElement('canvas');
            const context = canvas.getContext('2d', { willReadFrequently: true });
            if (!context) throw new Error('canvas unavailable');
            status.textContent = dialog.dataset.msgAim || '';
            const tick = async () => {
                if (!isCurrent()) return;
                let text = '';
                if (video.videoWidth && video.videoHeight) {
                    try {
                        drawScanArea(video, canvas, context);
                        text = await decode(canvas, context);
                    } catch (_) {
                        text = '';
                    }
                }
                if (!isCurrent() || (text && handle(text, dialog, status))) return;
                scan.timer = setTimeout(tick, SCAN_INTERVAL_MS);
            };
            scan.timer = setTimeout(tick, SCAN_INTERVAL_MS);
        } catch (error) {
            if (!isCurrent()) return;
            stop(video);
            status.textContent = cameraError(error, dialog);
        }
    }

    function init() {
        const entry = document.getElementById('qr-scan-entry');
        const open = document.getElementById('qr-scan-open');
        const dialog = document.getElementById('qr-scan-dialog');
        const video = document.getElementById('qr-scan-video');
        const status = document.getElementById('qr-scan-status');
        const close = document.getElementById('qr-scan-close');
        if (!entry || !open || !dialog || !video || !status || !close) {
            return;
        }
        const usable = window.isSecureContext
            && navigator.mediaDevices
            && typeof navigator.mediaDevices.getUserMedia === 'function'
            && typeof dialog.showModal === 'function';
        if (!usable) {
            return;
        }
        entry.hidden = false;
        const hint = document.getElementById('qr-scan-hint');
        if (hint) {
            hint.hidden = false;
        }
        open.addEventListener('click', () => {
            if (!dialog.open) {
                start(dialog, video, status);
            }
        });
        close.addEventListener('click', () => dialog.close());
        dialog.addEventListener('close', () => {
            if (!dialog.open) stop(video);
        });
        window.addEventListener('pagehide', () => stop(video));
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
