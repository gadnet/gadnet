'use strict';

(function(global) {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    class AdminRecovery {
        constructor(adminInstance) {
            this.admin = adminInstance;
            this._clipboardClearTimeoutIds = new Set();
            this._pagehideHandler = () => {
                this._clearAllClipboardTimeouts();
            };
            try {
                window.addEventListener('pagehide', this._pagehideHandler);
            } catch (_) { }
        }

        _scheduleClipboardClear(callback, delayMs) {
            const id = setTimeout(() => {
                this._clipboardClearTimeoutIds.delete(id);
                try { callback(); } catch (_) { }
            }, delayMs);
            this._clipboardClearTimeoutIds.add(id);
            return id;
        }

        _clearAllClipboardTimeouts() {
            for (const id of this._clipboardClearTimeoutIds) {
                try { clearTimeout(id); } catch (_) { }
            }
            this._clipboardClearTimeoutIds.clear();
        }

        teardown() {
            this._clearAllClipboardTimeouts();
            try { window.removeEventListener('pagehide', this._pagehideHandler); } catch (_) { }
        }

        async generateRecoverySeed() {
            try {
                const confirmed = await DOMBuilder.confirm(
                    _('admin.recovery.generateTitle', 'Generate Recovery Phrase'),
                    _('admin.recovery.generateWarning', 'WARNING: Generating a new recovery phrase will invalidate the previous one!') + '\n\n' +
                    _('admin.recovery.generateSaveHint', 'Save the new phrase in a secure location - it can only be used ONCE!'),
                    {
                        confirmText: _('admin.recovery.confirmGenerateBtn', 'Generate'),
                        cancelText: _('action.cancel', 'Cancel'),
                        type: 'warning',
                        dangerous: true,
                    }
                );

                if (!confirmed) {
                    return;
                }

                this.admin.showLoadingState('recovery-seed', _('admin.recovery.generatingPhrase', 'Generating recovery phrase...'));

                const currentUser = this.admin.dashboardData?.user;
                if (!currentUser || !currentUser.username) {
                    throw new Error(_('admin.recovery.noUsername', 'Cannot determine username'));
                }

                const response = await this.admin.apiCall('/generate-recovery-seed', {
                    method: 'POST',
                    body: JSON.stringify({
                        username: currentUser.username
                    })
                });

                this.admin.hideLoadingState('recovery-seed');

                if (response.success) {
                    this.showRecoverySeedModal(response.data || response);
                    this.admin.showStatus(_('admin.recovery.generated', 'Recovery phrase generated successfully'), 'success');
                } else {
                    throw new Error(response.message || _('admin.recovery.generateUnknownError', 'Unknown error generating phrase'));
                }

            } catch (error) {
                this.admin.hideLoadingState('recovery-seed');
                GadnetLogger.error('Recovery seed generation error:', error);
                this.admin.showStatus(_('admin.recovery.generateFailed', 'Error generating recovery phrase: {error}', { error: window.extractError(error).message }), 'error');
            }
        }

        showRecoverySeedModal(seedData) {
            const modal = document.createElement('div');
            modal.className = 'recovery-modal-overlay';
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', 'admin-recovery-title');

            const modalContent = document.createElement('div');
            modalContent.className = 'recovery-modal-content';

            const title = document.createElement('h2');
            title.id = 'admin-recovery-title';
            title.className = 'recovery-modal-title';
            title.textContent = _('admin.recovery.title', 'ADMINISTRATOR RECOVERY PHRASE');
            modalContent.appendChild(title);

            const warningBox = document.createElement('div');
            warningBox.className = 'recovery-warning-box';

            const warningTitle = document.createElement('p');
            warningTitle.className = 'recovery-warning-box__title';
            warningTitle.textContent = _('admin.recovery.saveWarning', 'SAVE THESE WORDS IN A SECURE LOCATION!');
            warningBox.appendChild(warningTitle);

            const warningText = document.createElement('p');
            warningText.className = 'recovery-warning-box__text';
            warningText.textContent = _('admin.recovery.oneTimeUse', 'This phrase can be used only ONCE to recover access.');
            warningBox.appendChild(warningText);

            modalContent.appendChild(warningBox);

            const seedSection = document.createElement('div');
            seedSection.className = 'recovery-seed-section';

            const seedTitle = document.createElement('h3');
            seedTitle.className = 'recovery-seed-section__title';
            seedTitle.textContent = _('admin.recovery.yourPhrase', 'Your recovery phrase:');
            seedSection.appendChild(seedTitle);

            const seedWordsContainer = document.createElement('div');
            seedWordsContainer.id = 'seed-words-container';
            seedWordsContainer.className = 'recovery-seed-words';

            seedData.seed_words.forEach((word, index) => {
                const span = document.createElement('span');
                span.className = 'recovery-seed-word';

                const strong = document.createElement('strong');
                strong.textContent = `${index + 1}. `;
                span.appendChild(strong);

                const textNode = document.createTextNode(word);
                span.appendChild(textNode);

                seedWordsContainer.appendChild(span);
            });

            seedSection.appendChild(seedWordsContainer);
            modalContent.appendChild(seedSection);

            const instructionsBox = document.createElement('div');
            instructionsBox.className = 'recovery-instructions-box';

            const instructionsTitle = document.createElement('h4');
            instructionsTitle.className = 'recovery-instructions-box__title';
            instructionsTitle.textContent = _('admin.recovery.instructions', 'Recovery instructions:');
            instructionsBox.appendChild(instructionsTitle);

            const instructionsList = document.createElement('ol');
            instructionsList.className = 'recovery-instructions-list';

            const instructions = this._instructionSteps();

            instructions.forEach(text => {
                const li = document.createElement('li');
                li.textContent = text;
                instructionsList.appendChild(li);
            });

            instructionsBox.appendChild(instructionsList);
            modalContent.appendChild(instructionsBox);

            const tipBox = document.createElement('div');
            tipBox.className = 'recovery-tip-box';

            const tipText = document.createElement('p');
            tipText.className = 'recovery-tip-box__text';
            tipText.textContent = _('admin.recovery.afterUse', 'After using the phrase, a new one will be generated. Save it again!');
            tipBox.appendChild(tipText);

            modalContent.appendChild(tipBox);

            const buttonsContainer = document.createElement('div');
            buttonsContainer.className = 'recovery-buttons';

            const printBtn = document.createElement('button');
            printBtn.id = 'print-recovery';
            printBtn.className = 'btn recovery-btn--print';
            printBtn.textContent = _('admin.recovery.printBtn', 'Print');
            buttonsContainer.appendChild(printBtn);

            const copyBtn = document.createElement('button');
            copyBtn.id = 'copy-recovery';
            copyBtn.className = 'btn recovery-btn--copy';
            copyBtn.textContent = _('admin.recovery.copyBtn', 'Copy words');
            buttonsContainer.appendChild(copyBtn);

            const understoodBtn = document.createElement('button');
            understoodBtn.id = 'recovery-understood';
            understoodBtn.className = 'btn recovery-btn--understood';
            understoodBtn.textContent = _('admin.recovery.savedBtn', 'I saved the phrase securely');
            buttonsContainer.appendChild(understoodBtn);

            modalContent.appendChild(buttonsContainer);
            modal.appendChild(modalContent);

            document.body.appendChild(modal);

            const focusTrap = new FocusTrap(modal);
            focusTrap.activate();
            this.admin.activeFocusTraps.set(modal, focusTrap);

            const escapeHandler = this.admin.addEscapeKeyHandler(modal, focusTrap);

            printBtn.addEventListener('click', () => {
                this.handlePrint(seedData);
            });

            copyBtn.addEventListener('click', () => {
                this.handleCopy(seedData, copyBtn);
            });

            understoodBtn.addEventListener('click', async () => {
                const finalConfirm = await DOMBuilder.confirm(
                    _('admin.recovery.savedConfirmTitle', 'Confirm Saved'),
                    _('admin.recovery.savedConfirmQuestion', 'Are you sure you saved the recovery phrase in a secure location?') + '\n\n' +
                    _('admin.recovery.savedConfirmFinal', 'After closing this window, it will not be possible to display this phrase again!'),
                    {
                        confirmText: _('admin.recovery.savedConfirmYes', 'Yes, I Saved It'),
                        cancelText: _('action.cancel', 'Cancel'),
                        type: 'primary',
                    }
                );

                if (finalConfirm) {
                    document.removeEventListener('keydown', escapeHandler);
                    this.admin.closeModalWithFocusTrap(modal, focusTrap);
                }
            });

            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    if (window.Toast) {
                        window.Toast.warning(_('admin.recovery.closeWithButton', 'Close this window with the "{button}" button after saving the phrase!', { button: _('admin.recovery.savedBtn', 'I saved the phrase securely') }));
                    }
                }
            });
        }

        _instructionSteps() {
            return [
                _('admin.recovery.step.goToLogin', 'In case of device loss, go to the login page'),
                _('admin.recovery.step.clickRecover', 'Click "Recover administrator access"'),
                _('admin.recovery.step.enterWords', 'Enter all 12 words in the correct order'),
                _('admin.recovery.step.invalidate', 'The system will automatically invalidate all previous devices'),
                _('admin.recovery.step.newDevice', 'Configure a new device for login'),
            ];
        }

        async handlePrint(seedData) {
            const confirmPrint = await DOMBuilder.confirm(
                _('admin.recovery.printWarningTitle', 'Security Warning'),
                _('admin.recovery.printRisks', 'Printing the recovery phrase has risks:') + '\n\n' +
                '• ' + _('admin.recovery.printRiskQueue', 'The phrase will be saved in the print queue') + '\n' +
                '• ' + _('admin.recovery.printRiskHistory', 'Print history may be accessible to other users') + '\n' +
                '• ' + _('admin.recovery.printRiskPaper', 'Paper copy may be lost or stolen') + '\n\n' +
                _('admin.recovery.printRecommendation', 'RECOMMENDATION: Write down the phrase by hand instead.'),
                {
                    confirmText: _('admin.recovery.printAnyway', 'Print Anyway'),
                    cancelText: _('action.cancel', 'Cancel'),
                    type: 'warning',
                    dangerous: true,
                }
            );

            if (!confirmPrint) {
                return;
            }

            const printWindow = window.open('', '_blank');
            if (!printWindow) {
                if (window.Toast) {
                    window.Toast.error(_('admin.recovery.popupBlocked', 'Pop-up blocked. Please allow pop-ups for this site and try again.'));
                }
                return;
            }
            const doc = printWindow.document;

            const html = doc.createElement('html');
            const head = doc.createElement('head');
            const titleEl = doc.createElement('title');
            titleEl.textContent = _('admin.recovery.printTitle', 'Recovery Phrase');
            head.appendChild(titleEl);

            const body = doc.createElement('body');
            body.style.fontFamily = 'monospace';
            body.style.whiteSpace = 'pre-line';
            body.style.padding = '20px';

            const content = [
                _('admin.recovery.printHeading', 'ADMINISTRATOR RECOVERY PHRASE - GADNET'),
                '===============================================',
                '',
                _('admin.recovery.printGenerated', 'Generated: {date}', { date: new Date().toLocaleString(document.documentElement.lang || 'en-US') }),
                _('admin.recovery.printAdministrator', 'Administrator: {name}', { name: seedData.username || _('admin.recovery.unknown', 'Unknown') }),
                '',
                _('admin.recovery.printPhraseHeading', 'RECOVERY PHRASE (12 words):')
            ];

            seedData.seed_words.forEach((word, i) => {
                content.push(`${i + 1}. ${word}`);
            });

            content.push(
                '',
                _('admin.recovery.printInstructions', 'INSTRUCTIONS:'),
                ...this._instructionSteps().map((step, i) => `${i + 1}. ${step}`),
                '',
                _('admin.recovery.printNoteOnce', 'NOTE: This phrase can be used only ONCE!'),
                _('admin.recovery.printNoteRegenerated', 'A new one will be generated after use.'),
                '',
                _('admin.recovery.printStoreSecurely', 'STORE THIS DOCUMENT IN A SECURE LOCATION')
            );

            body.textContent = content.join('\n');

            html.appendChild(head);
            html.appendChild(body);
            doc.appendChild(html);
            doc.close();
            printWindow.print();
        }

        handleCopy(seedData, copyBtn) {
            const wordsText = seedData.seed_words.join(' ');

            const copiedLabel = _('admin.recovery.copied', 'Copied!');
            const copyLabel = _('admin.recovery.copyBtn', 'Copy words');

            navigator.clipboard.writeText(wordsText).then(() => {
                copyBtn.textContent = copiedLabel;
                setTimeout(() => {
                    copyBtn.textContent = copyLabel;
                }, 2000);

                this._scheduleClipboardClear(() => {
                    navigator.clipboard.writeText('').catch(() => {
                    });
                    DebugLogger.info('SECURITY: Recovery seed cleared from clipboard after 30 seconds');
                }, 30000);

            }).catch(() => {
                try {
                    const textArea = document.createElement('textarea');
                    textArea.value = wordsText;
                    textArea.style.position = 'fixed';
                    textArea.style.opacity = '0';
                    document.body.appendChild(textArea);
                    textArea.select();
                    document.execCommand('copy');
                    document.body.removeChild(textArea);
                    copyBtn.textContent = copiedLabel;
                    setTimeout(() => {
                        copyBtn.textContent = copyLabel;
                    }, 2000);

                    this._scheduleClipboardClear(() => {
                        try {
                            const clearArea = document.createElement('textarea');
                            clearArea.value = '';
                            clearArea.style.position = 'fixed';
                            clearArea.style.opacity = '0';
                            document.body.appendChild(clearArea);
                            clearArea.select();
                            document.execCommand('copy');
                            document.body.removeChild(clearArea);
                        } catch (_) { }
                        DebugLogger.info('SECURITY: Recovery seed cleared from clipboard after 30 seconds');
                    }, 30000);
                } catch (copyErr) {
                    if (window.Toast) {
                        window.Toast.error(_('admin.recovery.copyFailed', 'Failed to copy to clipboard. Please copy the words manually.'));
                    }
                }
            });
        }
    }

    global.AdminRecovery = AdminRecovery;
})(typeof window !== 'undefined' ? window : this);
