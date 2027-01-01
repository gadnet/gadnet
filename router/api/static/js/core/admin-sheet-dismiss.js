'use strict';

(() => {
    const sheets = 'dialog:is([data-config-sheet], .switch-dialog, [aria-labelledby="posture-settings-title"], .entity-timeline-modal):modal:not([closedby="none"])';
    const legacyDismiss = new Map([
        ['add-credential-modal', 'button.modal-close'],
        ['edit-credential-modal', 'button.modal-close'],
        ['device-enrol-modal', 'button.modal-close'],
        ['mode-selection-modal', '#mode-cancel-btn'],
    ]);

    function backdrop(event) {
        const target = event.target;
        if (!(target instanceof HTMLElement)) return null;
        if (legacyDismiss.has(target.id)) return target;
        if (!target.matches(sheets)) return null;

        const bounds = target.getBoundingClientRect();
        return event.clientX < bounds.left || event.clientX >= bounds.right ||
            event.clientY < bounds.top || event.clientY >= bounds.bottom ? target : null;
    }

    let pressedBackdrop = null;
    document.addEventListener('pointerdown', event => {
        if (event.isPrimary) pressedBackdrop = event.button === 0 ? backdrop(event) : null;
    }, true);
    document.addEventListener('pointercancel', event => {
        if (event.isPrimary) pressedBackdrop = null;
    }, true);

    document.addEventListener('click', event => {
        const target = backdrop(event);
        const dismiss = target && pressedBackdrop === target;
        pressedBackdrop = null;
        if (!dismiss || event.defaultPrevented) return;

        event.preventDefault();
        event.stopPropagation();
        if (target instanceof HTMLDialogElement) {
            if (typeof target.requestClose === 'function') target.requestClose();
            else if (target.dispatchEvent(new Event('cancel', {cancelable: true}))) target.close();
        } else {
            target.querySelector(legacyDismiss.get(target.id))?.click();
        }
    }, true);
})();
