'use strict';

(function () {
    const ESCROW_STATUS_PATH = '/admin/escrow/status';
    const ESCROW_CONFIRM_PATH = '/admin/escrow/confirm';
    const RECOVERY_GENERATE_PATH = '/admin/generate-recovery-seed';

    const CACHE_KEY = 'recovery:state';
    const CACHE_OPTS = { storage: 'session' };

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    function el(id) {
        return document.getElementById(id);
    }

    function setBtnBusy(button, busy, busyText) {
        if (!button) return;
        const label = button.querySelector('.btn-label');
        if (busy) {
            if (label && !button.dataset.origLabel) {
                button.dataset.origLabel = label.textContent;
            }
            button.disabled = true;
            if (label && busyText) label.textContent = busyText;
        } else {
            button.disabled = false;
            if (label && button.dataset.origLabel !== undefined) {
                label.textContent = button.dataset.origLabel;
                delete button.dataset.origLabel;
            }
        }
    }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function readUsername() {
        const meta = document.querySelector('meta[name="gadnet-username"]');
        return meta ? meta.getAttribute('content') : null;
    }

    function renderEscrowBadge(escrowed) {
        const host = el('escrow-status');
        if (!host) return;
        host.textContent = '';
        const badge = document.createElement('span');
        badge.classList.add('badge', escrowed ? 'badge-green' : 'badge-red');
        badge.textContent = escrowed
            ? _('admin.recovery.statusConfirmed', 'Confirmed')
            : _('admin.recovery.statusNotConfirmed', 'Not confirmed');
        host.appendChild(badge);
        host.dataset.escrowed = String(escrowed);
    }

    function applyEscrowState(sanitized, meta) {
        renderEscrowBadge(Boolean(sanitized && sanitized.escrowed));
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    async function loadEscrowStatus() {
        const errorBox = el('escrow-error');
        const errorDetail = el('escrow-error-detail');
        if (errorBox) errorBox.hidden = true;
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.hydrate(CACHE_KEY, applyEscrowState, CACHE_OPTS);
        }
        try {
            const data = (window.MockDataService && window.MockDataService.useMockData)
                ? await window.MockDataService.fetch('recovery-escrow-status', ESCROW_STATUS_PATH)
                : await window.APIClient.get(ESCROW_STATUS_PATH, { silentError: true });
            const escrowed = Boolean(data && (data.escrowed || data.escrow_confirmed));
            renderEscrowBadge(escrowed);
            if (window.PageFreshness) window.PageFreshness.mark();
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY, { escrowed: escrowed }, CACHE_OPTS);
            }
        } catch (err) {
            const host = el('escrow-status');
            if (host) host.textContent = '';
            if (errorDetail) {
                const parsed = window.extractError
                    ? window.extractError(err).message
                    : err && err.message
                        ? err.message
                        : String(err);
                errorDetail.textContent = parsed;
            }
            if (errorBox) errorBox.hidden = false;
        }
    }

    async function confirmEscrow() {
        const button = el('btn-confirm-escrow');
        setBtnBusy(button, true, _('admin.recovery.confirming', 'Confirming…'));
        try {
            if (window.MockDataService && window.MockDataService.useMockData) {
                await window.MockDataService.confirmEscrow();
            } else {
                const fileInput = el('escrow-bundle-file');
                const file = fileInput && fileInput.files ? fileInput.files[0] : null;
                if (!file) {
                    window.Toast?.error(_('admin.recovery.selectBundle', 'Select the saved recovery bundle.'));
                    return;
                }
                const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
                const sha256 = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
                await window.APIClient.post(ESCROW_CONFIRM_PATH, { confirmed: true, bundle_sha256: sha256 });
                fileInput.value = '';
            }
            await loadEscrowStatus();
            if (window.Toast) {
                window.Toast.success(
                    _('admin.recovery.escrowSaved', 'Escrow confirmation recorded.')
                );
            }
        } catch (_err) {
        } finally {
            setBtnBusy(button, false);
        }
    }

    async function downloadEscrow(event) {
        event.preventDefault();
        const input = el('escrow-passphrase');
        const passphrase = input ? input.value : '';
        if (passphrase.length < 12) {
            window.Toast?.error(
                _('admin.recovery.passphraseTooShort', 'Use at least 12 characters for the recovery bundle passphrase.')
            );
            if (input) input.focus();
            return;
        }
        const button = el('btn-download-escrow');
        setBtnBusy(button, true, _('admin.recovery.downloading', 'Downloading…'));
        input.value = '';
        try {
            const bundle = await window.APIClient.post('/admin/escrow/generate', { passphrase });
            const url = URL.createObjectURL(bundle);
            const link = document.createElement('a');
            link.href = url;
            link.download = 'gadnet-recovery.tar.gz.gpg';
            link.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (_err) {
        } finally {
            setBtnBusy(button, false);
        }
    }

    function buildSeedModal(seedData) {
        const overlay = document.createElement('div');
        overlay.className = 'recovery-modal-overlay';
        overlay.setAttribute('role', 'dialog');
        overlay.setAttribute('aria-modal', 'true');
        overlay.setAttribute('aria-labelledby', 'recovery-page-title');

        const content = document.createElement('div');
        content.className = 'recovery-modal-content';

        const title = document.createElement('h2');
        title.id = 'recovery-page-title';
        title.className = 'recovery-modal-title';
        title.textContent = _(
            'admin.recovery.modalTitle',
            'Your recovery seed phrase'
        );
        content.appendChild(title);

        const warningBox = document.createElement('div');
        warningBox.className = 'recovery-warning-box';
        const warnTitle = document.createElement('p');
        warnTitle.className = 'recovery-warning-box__title';
        warnTitle.textContent = _(
            'admin.recovery.saveWarning',
            'SAVE THESE WORDS IN A SECURE LOCATION!'
        );
        warningBox.appendChild(warnTitle);
        const warnText = document.createElement('p');
        warnText.className = 'recovery-warning-box__text';
        warnText.textContent = _(
            'admin.recovery.oneTimeUse',
            'This phrase can be used only ONCE to recover access.'
        );
        warningBox.appendChild(warnText);
        content.appendChild(warningBox);

        const seedSection = document.createElement('div');
        seedSection.className = 'recovery-seed-section';
        const seedTitle = document.createElement('h3');
        seedTitle.className = 'recovery-seed-section__title';
        seedTitle.textContent = _(
            'admin.recovery.yourPhrase',
            'Your recovery phrase:'
        );
        seedSection.appendChild(seedTitle);

        const words = Array.isArray(seedData && seedData.seed_words)
            ? seedData.seed_words
            : Array.isArray(seedData && seedData.data && seedData.data.seed_words)
                ? seedData.data.seed_words
                : null;

        if (words) {
            const wordsContainer = document.createElement('div');
            wordsContainer.className = 'recovery-seed-words';
            words.forEach((word, index) => {
                const span = document.createElement('span');
                span.className = 'recovery-seed-word';
                const strong = document.createElement('strong');
                strong.textContent = `${index + 1}. `;
                span.appendChild(strong);
                span.appendChild(document.createTextNode(word));
                wordsContainer.appendChild(span);
            });
            seedSection.appendChild(wordsContainer);
        } else {
            const pre = document.createElement('pre');
            pre.className = 'recovery-seed-words';
            pre.textContent = JSON.stringify(seedData, null, 2);
            seedSection.appendChild(pre);
        }
        content.appendChild(seedSection);

        const buttons = document.createElement('div');
        buttons.className = 'recovery-buttons';
        const understoodBtn = document.createElement('button');
        understoodBtn.type = 'button';
        understoodBtn.id = 'recovery-understood';
        understoodBtn.classList.add('btn', 'recovery-btn--understood');
        understoodBtn.textContent = _(
            'admin.recovery.savedBtn',
            'I saved the phrase offline'
        );
        buttons.appendChild(understoodBtn);
        content.appendChild(buttons);

        overlay.appendChild(content);
        return { overlay, understoodBtn };
    }

    async function showSeedModal(seedData) {
        const { overlay, understoodBtn } = buildSeedModal(seedData);
        document.body.appendChild(overlay);

        const focusTrap = window.FocusTrap ? new window.FocusTrap(overlay) : null;
        if (focusTrap) focusTrap.activate();

        const escapeBlocker = (event) => {
            if (event.key === 'Escape') {
                event.stopPropagation();
                event.preventDefault();
                if (window.Toast) {
                    window.Toast.warning(
                        _(
                            'admin.recovery.closeWarning',
                            'Use the "I saved the phrase offline" button after saving it.'
                        )
                    );
                }
            }
        };
        document.addEventListener('keydown', escapeBlocker, true);

        overlay.addEventListener('click', (event) => {
            if (event.target === overlay && window.Toast) {
                window.Toast.warning(
                    _(
                        'admin.recovery.closeWarning',
                        'Use the "I saved the phrase offline" button after saving it.'
                    )
                );
            }
        });

        understoodBtn.addEventListener('click', async () => {
            const finalConfirm = await window.DOMBuilder.confirm(
                _('admin.recovery.savedConfirmTitle', 'Confirm saved'),
                _(
                    'admin.recovery.savedConfirmBody',
                    'Are you sure you saved the recovery phrase securely? ' +
                        'After closing this window, the phrase cannot be displayed again.'
                ),
                {
                    confirmText: _('admin.recovery.savedConfirmYes', 'Yes, I saved it'),
                    type: 'primary',
                }
            );
            if (!finalConfirm) return;
            document.removeEventListener('keydown', escapeBlocker, true);
            if (focusTrap) focusTrap.deactivate();
            overlay.remove();
        });
    }

    async function generateRecoverySeed() {
        const proceed = await window.DOMBuilder.confirm(
            _('admin.recovery.confirmGenerateTitle', 'Generate Recovery Seed'),
            _(
                'admin.recovery.confirmGenerateBody',
                'Generating a new seed invalidates the previous one. ' +
                    'Save the new phrase offline immediately - it appears only once.'
            ),
            {
                confirmText: _('admin.recovery.confirmGenerateBtn', 'Generate'),
                type: 'danger',
                dangerous: true,
            }
        );
        if (!proceed) return;

        const username = readUsername();
        if (!username) {
            if (window.Toast) {
                window.Toast.error(
                    _(
                        'admin.recovery.noUsername',
                        'Cannot determine current admin username.'
                    )
                );
            }
            return;
        }

        const button = el('btn-generate-recovery');
        setBtnBusy(button, true, _('admin.recovery.generating', 'Generating…'));
        try {
            const data = (window.MockDataService && window.MockDataService.useMockData)
                ? await window.MockDataService.generateRecoverySeed()
                : await window.APIClient.post(RECOVERY_GENERATE_PATH, { username });
            await showSeedModal(data);
        } catch (_err) {
        } finally {
            setBtnBusy(button, false);
        }
    }

    function init() {
        const generateBtn = el('btn-generate-recovery');
        const confirmBtn = el('btn-confirm-escrow');
        const refreshBtn = el('btn-refresh-escrow');
        el('escrow-download-form')?.addEventListener('submit', downloadEscrow);
        if (generateBtn) generateBtn.addEventListener('click', generateRecoverySeed);
        if (confirmBtn) confirmBtn.addEventListener('click', confirmEscrow);
        if (refreshBtn) refreshBtn.addEventListener('click', loadEscrowStatus);
        loadEscrowStatus();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('recovery', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
