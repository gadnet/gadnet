'use strict';

class DOMBuilder {
    static _t(key, fallback) {
        return (typeof window !== 'undefined' && typeof window.t === 'function') ? window.t(key, fallback) : fallback;
    }

    static createElement(tag, attributes = {}, children = null) {
        const element = document.createElement(tag);

        for (const [key, value] of Object.entries(attributes)) {
            if (key === 'className') {
                element.className = value;
            } else if (key === 'textContent') {
                element.textContent = value;
            } else if (key === 'innerHTML') {
                throw new Error('SECURITY: innerHTML is not allowed. Use textContent or children instead.');
            } else if (key.startsWith('on')) {
                throw new Error('SECURITY: Inline event handlers are not allowed. Use addEventListener instead.');
            } else if (key === 'style' && typeof value === 'object') {
                Object.assign(element.style, value);
            } else if (key === 'dataset' && typeof value === 'object') {
                for (const [dataKey, dataValue] of Object.entries(value)) {
                    element.dataset[dataKey] = dataValue;
                }
            } else {
                element.setAttribute(key, value);
            }
        }

        if (children !== null && children !== undefined) {
            if (Array.isArray(children)) {
                for (const child of children) {
                    if (typeof child === 'string') {
                        element.appendChild(document.createTextNode(child));
                    } else if (child instanceof Node) {
                        element.appendChild(child);
                    }
                }
            } else if (typeof children === 'string') {
                element.textContent = children;
            } else if (children instanceof Node) {
                element.appendChild(children);
            }
        }

        return element;
    }

    static replaceContent(element, content) {
        if (!element || !(element instanceof HTMLElement)) {
            throw new Error('Invalid element provided to replaceContent');
        }

        while (element.firstChild) {
            element.removeChild(element.firstChild);
        }

        if (Array.isArray(content)) {
            for (const item of content) {
                if (typeof item === 'string') {
                    element.appendChild(document.createTextNode(item));
                } else if (item instanceof Node) {
                    element.appendChild(item);
                }
            }
        } else if (typeof content === 'string') {
            element.textContent = content;
        } else if (content instanceof Node) {
            element.appendChild(content);
        }
    }

    static createButton(text, options = {}) {
        const button = document.createElement('button');
        button.type = options.type || 'button';
        button.textContent = text;

        if (options.className) button.className = options.className;
        if (options.id) button.id = options.id;
        if (options.ariaLabel) button.setAttribute('aria-label', options.ariaLabel);
        if (options.disabled) button.disabled = true;
        if (options.style) Object.assign(button.style, options.style);
        if (options.dataset) {
            for (const [key, value] of Object.entries(options.dataset)) {
                button.dataset[key] = value;
            }
        }
        if (options.onClick) button.addEventListener('click', options.onClick);

        return button;
    }

    static createInput(options = {}) {
        const input = document.createElement('input');

        const safeOptions = {
            type: options.type || 'text',
            name: options.name,
            id: options.id,
            value: options.value || '',
            placeholder: options.placeholder || '',
            required: options.required || false,
            disabled: options.disabled || false,
            maxLength: options.maxLength,
            min: options.min,
            max: options.max,
            pattern: options.pattern,
            autocomplete: options.autocomplete
        };

        for (const [key, value] of Object.entries(safeOptions)) {
            if (value !== undefined && value !== null) {
                if (typeof value === 'boolean') {
                    if (value) input.setAttribute(key, '');
                } else {
                    input.setAttribute(key, value);
                }
            }
        }

        if (options.className) input.className = options.className;
        if (options.ariaLabel) input.setAttribute('aria-label', options.ariaLabel);
        if (options.ariaDescribedby) input.setAttribute('aria-describedby', options.ariaDescribedby);
        if (options.style) Object.assign(input.style, options.style);
        if (options.dataset) {
            for (const [key, value] of Object.entries(options.dataset)) {
                input.dataset[key] = value;
            }
        }

        return input;
    }

    static createSelect(options, attributes = {}) {
        const select = document.createElement('select');

        if (attributes.id) select.id = attributes.id;
        if (attributes.name) select.name = attributes.name;
        if (attributes.className) select.className = attributes.className;
        if (attributes.required) select.required = true;
        if (attributes.disabled) select.disabled = true;
        if (attributes.ariaLabel) select.setAttribute('aria-label', attributes.ariaLabel);
        if (attributes.ariaDescribedby) select.setAttribute('aria-describedby', attributes.ariaDescribedby);
        if (attributes.style) Object.assign(select.style, attributes.style);

        for (const opt of options) {
            const option = document.createElement('option');
            option.value = opt.value;
            option.textContent = opt.label;
            if (opt.selected) option.selected = true;
            if (opt.disabled) option.disabled = true;
            select.appendChild(option);
        }

        return select;
    }

    static createLabel(text, forId = null, options = {}) {
        const label = document.createElement('label');
        label.textContent = text;

        if (forId) label.setAttribute('for', forId);
        if (options.className) label.className = options.className;
        if (options.style) Object.assign(label.style, options.style);

        return label;
    }

    static createDiv(options = {}) {
        const div = document.createElement('div');

        if (options.id) div.id = options.id;
        if (options.className) div.className = options.className;
        if (options.textContent) div.textContent = options.textContent;
        if (options.ariaLabel) div.setAttribute('aria-label', options.ariaLabel);
        if (options.ariaLive) div.setAttribute('aria-live', options.ariaLive);
        if (options.role) div.setAttribute('role', options.role);
        if (options.style) {
            if (typeof options.style === 'string') {
                div.style.cssText = options.style;
            } else {
                Object.assign(div.style, options.style);
            }
        }
        if (options.dataset) {
            for (const [key, value] of Object.entries(options.dataset)) {
                div.dataset[key] = value;
            }
        }

        return div;
    }

    static createModal(title, content, options = {}) {
        const overlay = this.createDiv({
            className: options.modalClassName || 'modal-overlay',
            role: 'dialog',
            style: options.overlayStyle
        });

        overlay.setAttribute('aria-labelledby', 'modal-title');
        overlay.setAttribute('aria-hidden', 'true');

        const container = this.createDiv({
            className: options.containerClassName || 'modal-container',
            style: options.containerStyle
        });

        const header = this.createDiv({
            className: 'modal-header'
        });

        const titleElement = document.createElement('h2');
        titleElement.id = 'modal-title';
        titleElement.className = 'modal-title';
        titleElement.textContent = title;
        header.appendChild(titleElement);

        const closeButton = this.createButton('×', {
            className: 'modal-close',
            ariaLabel: DOMBuilder._t('domBuilder.closeDialog', 'Close dialog'),
            onClick: options.onClose
        });
        header.appendChild(closeButton);

        const body = this.createDiv({
            className: 'modal-body'
        });

        if (Array.isArray(content)) {
            for (const item of content) {
                body.appendChild(item);
            }
        } else if (content instanceof Node) {
            body.appendChild(content);
        } else if (typeof content === 'string') {
            body.textContent = content;
        }

        container.appendChild(header);
        container.appendChild(body);

        if (options.footer) {
            const footer = this.createDiv({
                className: 'modal-footer'
            });
            if (Array.isArray(options.footer)) {
                for (const item of options.footer) {
                    footer.appendChild(item);
                }
            } else if (options.footer instanceof Node) {
                footer.appendChild(options.footer);
            }
            container.appendChild(footer);
        }

        overlay.appendChild(container);

        return overlay;
    }

    static createTextNode(text) {
        return document.createTextNode(String(text || ''));
    }

    static createList(items, options = {}) {
        const list = document.createElement(options.ordered ? 'ol' : 'ul');

        if (options.className) list.className = options.className;
        if (options.id) list.id = options.id;

        for (const item of items) {
            const li = document.createElement('li');
            if (typeof item === 'string') {
                li.textContent = item;
            } else if (item instanceof Node) {
                li.appendChild(item);
            }
            list.appendChild(li);
        }

        return list;
    }

    static async confirm(title, message, options = {}) {
        const {
            confirmText = DOMBuilder._t('domBuilder.confirm', 'Confirm'),
            cancelText = DOMBuilder._t('action.cancel', 'Cancel'),
            type = 'primary',
            dangerous = false
        } = options;

        return new Promise((resolve) => {
            const overlay = this.createDiv({ className: 'confirm-dialog-overlay' });
            overlay.setAttribute('role', 'alertdialog');
            overlay.setAttribute('aria-modal', 'true');
            overlay.setAttribute('aria-labelledby', 'confirm-dialog-title');
            overlay.setAttribute('aria-describedby', 'confirm-dialog-message');

            const dialogBox = this.createDiv({ className: 'confirm-dialog' });

            const header = this.createDiv({ className: 'confirm-header' });

            if (typeof LucideIcons !== 'undefined') {
                const iconName = dangerous || type === 'danger' ? 'alertTriangle' :
                                 type === 'warning' ? 'alertTriangle' : 'info';
                const iconWrapper = LucideIcons.createSafe(iconName, {
                    size: 24,
                    className: `confirm-icon confirm-icon-${dangerous || type === 'danger' ? 'danger' : type}`
                });
                header.appendChild(iconWrapper);
            }

            const h3 = document.createElement('h3');
            h3.id = 'confirm-dialog-title';
            h3.textContent = title;
            header.appendChild(h3);

            const body = this.createDiv({ className: 'confirm-body' });
            const p = document.createElement('p');
            p.id = 'confirm-dialog-message';
            p.textContent = message;
            body.appendChild(p);

            const actions = this.createDiv({ className: 'confirm-actions' });

            const cancelBtn = this.createButton(cancelText, {
                type: 'button',
                className: 'btn btn-secondary confirm-cancel'
            });

            const confirmBtn = this.createButton(confirmText, {
                type: 'button',
                className: `btn btn-${dangerous ? 'danger' : type} confirm-ok`
            });

            actions.appendChild(cancelBtn);
            actions.appendChild(confirmBtn);

            dialogBox.appendChild(header);
            dialogBox.appendChild(body);
            dialogBox.appendChild(actions);
            overlay.appendChild(dialogBox);

            const openDialogs = document.querySelectorAll('dialog[open]');
            const parent = openDialogs.length ? openDialogs[openDialogs.length - 1] : document.body;
            parent.appendChild(overlay);

            setTimeout(() => {
                if (dangerous) {
                    cancelBtn.focus();
                } else {
                    confirmBtn.focus();
                }
            }, 50);

            const keyHandler = (event) => {
                if (event.key === 'Escape') {
                    event.preventDefault();
                    event.stopPropagation();
                    handleClose(false);
                }
            };

            const handleClose = (result) => {
                document.removeEventListener('keydown', keyHandler);
                overlay.classList.add('closing');
                setTimeout(() => {
                    overlay.remove();
                    resolve(result);
                }, 150);
            };

            cancelBtn.addEventListener('click', () => handleClose(false));
            confirmBtn.addEventListener('click', () => handleClose(true));

            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) {
                    handleClose(false);
                }
            });

            document.addEventListener('keydown', keyHandler);
        });
    }

    static alert(message, type = 'info') {
        if (window.Toast) {
            window.Toast[type] ? window.Toast[type](message) : window.Toast.info(message);
            return;
        }

        const notification = this.createDiv({
            className: `alert-notification alert-${type}`,
            role: 'alert'
        });
        notification.setAttribute('aria-live', type === 'error' ? 'assertive' : 'polite');

        const text = document.createElement('span');
        text.textContent = message;
        notification.appendChild(text);

        const closeBtn = this.createButton('×', {
            className: 'alert-close',
            ariaLabel: DOMBuilder._t('action.close', 'Close')
        });
        closeBtn.addEventListener('click', () => notification.remove());
        notification.appendChild(closeBtn);

        document.body.appendChild(notification);

        setTimeout(() => {
            if (notification.parentNode) {
                notification.classList.add('closing');
                setTimeout(() => notification.remove(), 300);
            }
        }, 5000);
    }

    static async prompt(title, label, options = {}) {
        const {
            type = 'text',
            defaultValue = '',
            placeholder = '',
            confirmText = DOMBuilder._t('domBuilder.ok', 'OK'),
            cancelText = DOMBuilder._t('action.cancel', 'Cancel')
        } = options;

        return new Promise((resolve) => {
            const overlay = this.createDiv({ className: 'confirm-dialog-overlay' });
            overlay.setAttribute('role', 'dialog');
            overlay.setAttribute('aria-modal', 'true');
            overlay.setAttribute('aria-labelledby', 'prompt-dialog-title');

            const dialogBox = this.createDiv({ className: 'confirm-dialog' });

            const header = this.createDiv({ className: 'confirm-header' });
            const h3 = document.createElement('h3');
            h3.id = 'prompt-dialog-title';
            h3.textContent = title;
            header.appendChild(h3);

            const body = this.createDiv({ className: 'confirm-body' });

            const labelEl = this.createLabel(label, 'prompt-input', { className: 'form-label' });
            body.appendChild(labelEl);

            let inputElement;
            if (type === 'select' && options.options && options.options.length > 0) {
                inputElement = this.createSelect(options.options, {
                    id: 'prompt-input',
                    className: 'prompt-input form-select'
                });
                if (defaultValue) {
                    inputElement.value = defaultValue;
                }
            } else {
                inputElement = this.createInput({
                    type: type,
                    id: 'prompt-input',
                    value: defaultValue,
                    placeholder: placeholder,
                    className: 'prompt-input form-input'
                });
            }
            body.appendChild(inputElement);

            const actions = this.createDiv({ className: 'confirm-actions' });

            const cancelBtn = this.createButton(cancelText, {
                type: 'button',
                className: 'btn btn-secondary cancel-btn'
            });

            const confirmBtn = this.createButton(confirmText, {
                type: 'button',
                className: 'btn btn-primary confirm-btn'
            });

            actions.appendChild(cancelBtn);
            actions.appendChild(confirmBtn);

            dialogBox.appendChild(header);
            dialogBox.appendChild(body);
            dialogBox.appendChild(actions);
            overlay.appendChild(dialogBox);

            document.body.appendChild(overlay);

            setTimeout(() => {
                inputElement.focus();
                if (type !== 'select' && inputElement.select) {
                    inputElement.select();
                }
            }, 50);

            const handleClose = (result) => {
                overlay.classList.add('closing');
                setTimeout(() => {
                    overlay.remove();
                    resolve(result);
                }, 150);
            };

            confirmBtn.addEventListener('click', () => handleClose(inputElement.value));
            cancelBtn.addEventListener('click', () => handleClose(null));

            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) {
                    handleClose(null);
                }
            });

            inputElement.addEventListener('keydown', (event) => {
                if (event.key === 'Enter') {
                    event.preventDefault();
                    handleClose(inputElement.value);
                } else if (event.key === 'Escape') {
                    event.preventDefault();
                    handleClose(null);
                }
            });
        });
    }

    static async promptFields(title, fields, options = {}) {
        const {
            confirmText = DOMBuilder._t('domBuilder.ok', 'OK'),
            cancelText = DOMBuilder._t('action.cancel', 'Cancel')
        } = options;

        return new Promise((resolve) => {
            const overlay = this.createDiv({ className: 'confirm-dialog-overlay' });
            overlay.setAttribute('role', 'dialog');
            overlay.setAttribute('aria-modal', 'true');
            overlay.setAttribute('aria-labelledby', 'prompt-fields-title');

            const dialogBox = this.createDiv({ className: 'confirm-dialog' });
            const header = this.createDiv({ className: 'confirm-header' });
            const h3 = document.createElement('h3');
            h3.id = 'prompt-fields-title';
            h3.textContent = title;
            header.appendChild(h3);

            const body = this.createDiv({ className: 'confirm-body' });
            const inputs = [];
            fields.forEach((field, i) => {
                const id = `prompt-field-${i}`;
                const wrap = this.createDiv({ className: 'form-group' });
                wrap.appendChild(this.createLabel(field.label, id, { className: 'form-label' }));
                const select = this.createSelect(field.options || [], {
                    id,
                    className: 'prompt-input form-select',
                    required: !!field.required
                });
                if (field.defaultValue !== undefined && field.defaultValue !== null) {
                    select.value = field.defaultValue;
                }
                wrap.appendChild(select);
                if (field.note) {
                    const note = document.createElement('small');
                    note.className = 'form-help';
                    note.textContent = field.note;
                    wrap.appendChild(note);
                }
                body.appendChild(wrap);
                inputs.push({ field, select });
            });

            const actions = this.createDiv({ className: 'confirm-actions' });
            const cancelBtn = this.createButton(cancelText, {
                type: 'button',
                className: 'btn btn-secondary cancel-btn'
            });
            const confirmBtn = this.createButton(confirmText, {
                type: 'button',
                className: 'btn btn-primary confirm-btn'
            });
            actions.appendChild(cancelBtn);
            actions.appendChild(confirmBtn);

            dialogBox.appendChild(header);
            dialogBox.appendChild(body);
            dialogBox.appendChild(actions);
            overlay.appendChild(dialogBox);
            document.body.appendChild(overlay);

            const complete = () => inputs.every(({ field, select }) => !field.required || select.value !== '');
            const refresh = () => { confirmBtn.disabled = !complete(); };
            inputs.forEach(({ select }) => select.addEventListener('change', refresh));
            refresh();

            setTimeout(() => {
                const firstEmpty = inputs.find(({ field, select }) => field.required && select.value === '');
                (firstEmpty || inputs[0] || { select: confirmBtn }).select.focus();
            }, 50);

            const values = () => Object.fromEntries(inputs.map(({ field, select }) => [field.name, select.value]));
            const handleClose = (result) => {
                overlay.classList.add('closing');
                setTimeout(() => {
                    overlay.remove();
                    resolve(result);
                }, 150);
            };

            confirmBtn.addEventListener('click', () => {
                if (complete()) handleClose(values());
            });
            cancelBtn.addEventListener('click', () => handleClose(null));
            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) handleClose(null);
            });
            overlay.addEventListener('keydown', (event) => {
                if (event.key === 'Enter' && complete()) {
                    event.preventDefault();
                    handleClose(values());
                } else if (event.key === 'Escape') {
                    event.preventDefault();
                    handleClose(null);
                }
            });
        });
    }
}

if (typeof window !== 'undefined') {
    window.DOMBuilder = DOMBuilder;
}
