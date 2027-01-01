'use strict';
window.GadnetPostureSettings = {
    async open(scope, target, label) {
        if (!['user', 'device'].includes(scope) || !target) return;
        const t = (key, fallback) => window.t ? window.t(key, fallback) : fallback;
        const dialog = document.createElement('dialog');
        dialog.className = 'modal';
        const content = document.createElement('div'); content.className = 'modal-content';
        const title = document.createElement('h2'); title.className = 'modal-title';
        const header = document.createElement('div'); header.className = 'modal-header'; header.append(title);
        title.id = 'posture-settings-title';
        title.textContent = `${t('posture.title', 'Device security requirements')}: ${label || target}`;
        dialog.setAttribute('aria-labelledby', title.id);
        const body = document.createElement('div'); body.className = 'modal-body';
        const description = document.createElement('p'); description.className = 'form-hint';
        description.textContent = t('posture.description', 'When enabled, GADNET Browser and its remote access require a current device security report. Windows checks Defender and the firewall; Android checks the screen lock and security patch date. Missing readings do not pass. Other apps keep their existing network rules.');
        const control = document.createElement('label'); control.className = 'form-group';
        const checkbox = document.createElement('input'); checkbox.type = 'checkbox'; checkbox.disabled = true;
        const text = document.createElement('span'); text.textContent = t('posture.require', 'Require device security checks');
        control.append(checkbox, text);
        const note = document.createElement('p'); note.className = 'form-hint';
        note.textContent = t('posture.combined', 'A requirement on the user or the device is enough to apply the checks. Turning this option off does not cancel a requirement set on the other. Update GADNET Browser before enabling it.');
        const status = document.createElement('p'); status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
        const footer = document.createElement('div'); footer.className = 'modal-footer';
        const close = document.createElement('button'); close.type = 'button'; close.className = 'btn btn-secondary'; close.textContent = t('common.cancel', 'Cancel');
        const save = document.createElement('button'); save.type = 'button'; save.className = 'btn btn-primary'; save.disabled = true; save.textContent = t('common.save', 'Save');
        close.onclick = () => dialog.close();
        dialog.addEventListener('close', () => dialog.remove(), {once: true});
        footer.append(close, save); body.append(description, control, note, status); content.append(header, body, footer); dialog.append(content);
        document.body.append(dialog); dialog.showModal();
        const path = `/browser/posture/requirements/${scope}/${encodeURIComponent(target)}`;
        try {
            const data = await window.APIClient.get(path);
            if (!dialog.isConnected) return;
            checkbox.checked = data.required === true; checkbox.disabled = false; save.disabled = false;
        } catch (_) { status.textContent = t('posture.loadFailed', 'Could not load security requirements.'); }
        save.onclick = async () => {
            save.disabled = true; checkbox.disabled = true;
            try {
                await window.APIClient.put(path, {required: checkbox.checked});
                dialog.close();
            } catch (_) {
                status.textContent = t('posture.saveFailed', 'Could not save security requirements.');
                if (dialog.isConnected) { save.disabled = false; checkbox.disabled = false; }
            }
        };
    }
};
