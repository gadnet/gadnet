'use strict';

class ToastManager {
    #options;
    #toasts = [];
    #container = null;
    #liveRegion = null;
    #idCounter = 0;

    constructor(options = {}) {
        this.#options = Object.freeze({
            position: options.position || 'bottom-right',
            maxToasts: options.maxToasts || 5,
            defaultDuration: options.defaultDuration || 5000,
            ...options
        });

        this.#init();
    }

    get options() {
        return this.#options;
    }

    #init() {
        this.#container = document.getElementById('toast-container');
        if (!this.#container) {
            this.#container = document.createElement('div');
            this.#container.id = 'toast-container';
            this.#container.className = 'toast-container';
            this.#container.setAttribute('role', 'region');
            this.#container.setAttribute('aria-label', this.#t('toast.notificationsLabel', 'Notifications'));
            document.body.appendChild(this.#container);
        }
        this.#container.setAttribute('aria-live', 'polite');
        this.#container.setAttribute('aria-atomic', 'true');

        this.#liveRegion = document.getElementById('toast-live-region');
        if (!this.#liveRegion) {
            this.#liveRegion = document.createElement('div');
            this.#liveRegion.id = 'toast-live-region';
            this.#liveRegion.className = 'sr-only';
            this.#liveRegion.setAttribute('role', 'status');
            this.#liveRegion.setAttribute('aria-live', 'polite');
            this.#liveRegion.setAttribute('aria-atomic', 'true');
            document.body.appendChild(this.#liveRegion);
        }

        new MutationObserver(records => {
            if (records.some(record => record.target.tagName === 'DIALOG')) {
                this.#placeContainer();
            }
        }).observe(document.body, { attributes: true, attributeFilter: ['open'], subtree: true });
    }

    #placeContainer() {
        const modal = document.activeElement?.closest('dialog:modal')
            || Array.from(document.querySelectorAll('dialog:modal')).at(-1);
        const host = modal && !modal.classList.contains('lock-screen-overlay') ? modal : document.body;
        const usePopover = host === modal && typeof this.#container.showPopover === 'function';
        if (this.#container.parentElement !== host) {
            host.append(this.#container, this.#liveRegion);
        }
        if (usePopover && this.#container.childElementCount) {
            this.#container.setAttribute('popover', 'manual');
            if (!this.#container.matches(':popover-open')) this.#container.showPopover();
        } else if (this.#container.hasAttribute('popover')) {
            this.#container.hidePopover();
            this.#container.removeAttribute('popover');
        }
    }

    #getIconElement(type) {
        const iconNames = {
            success: 'checkCircle',
            error: 'xCircle',
            warning: 'alertTriangle',
            info: 'info'
        };
        const iconName = iconNames[type] || iconNames.info;

        if (typeof LucideIcons !== 'undefined') {
            return LucideIcons.createSafe(iconName, { size: 20 });
        }

        const fallbackPng = {
            success: 'check.png',
            error: 'x.png',
            warning: 'alert-circle.png',
            info: 'alert-circle.png'
        };
        const img = document.createElement('img');
        img.src = `/static/images/icons/16/${fallbackPng[type] || fallbackPng.info}`;
        img.alt = '';
        img.className = 'icon-png';
        img.loading = 'lazy';
        img.width = 20;
        img.height = 20;
        return img;
    }

    #getCloseIconElement() {
        if (typeof LucideIcons !== 'undefined') {
            return LucideIcons.createSafe('x', { size: 16 });
        }

        const span = document.createElement('span');
        span.textContent = '×';
        return span;
    }

    #createToastElement(id, type, title, message, duration) {
        const toast = document.createElement('div');
        toast.id = `toast-${id}`;
        toast.className = `toast toast-${type}`;
        toast.setAttribute('role', 'alert');
        toast.setAttribute('aria-live', type === 'error' ? 'assertive' : 'polite');

        const iconDiv = document.createElement('div');
        iconDiv.className = 'toast-icon';
        iconDiv.setAttribute('aria-hidden', 'true');
        iconDiv.appendChild(this.#getIconElement(type));

        const contentDiv = document.createElement('div');
        contentDiv.className = 'toast-content';

        if (title) {
            const titleEl = document.createElement('p');
            titleEl.className = 'toast-title';
            titleEl.textContent = title;
            contentDiv.appendChild(titleEl);
        }

        const messageEl = document.createElement('p');
        messageEl.className = 'toast-message';
        messageEl.textContent = message;
        contentDiv.appendChild(messageEl);

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'toast-close';
        closeBtn.setAttribute('aria-label', this.#t('a11y.closeNotification', 'Close notification'));
        closeBtn.appendChild(this.#getCloseIconElement());
        closeBtn.addEventListener('click', () => this.dismiss(id));

        toast.appendChild(iconDiv);
        toast.appendChild(contentDiv);
        toast.appendChild(closeBtn);

        if (duration > 0) {
            const progressDiv = document.createElement('div');
            progressDiv.className = 'toast-progress';

            const progressBar = document.createElement('div');
            progressBar.className = 'toast-progress-bar';
            progressBar.style.animationDuration = `${duration}ms`;

            progressDiv.appendChild(progressBar);
            toast.appendChild(progressDiv);
        }

        return toast;
    }

    show(type, message, options = {}) {
        const id = ++this.#idCounter;
        const title = options.title || null;
        const duration = options.duration !== undefined ? options.duration : this.#options.defaultDuration;
        const sticky = !!options.sticky;

        while (this.#toasts.length >= this.#options.maxToasts) {
            const victim = this.#toasts.find(t => !t.sticky);
            if (!victim) break;
            this.dismiss(victim.id);
        }

        const toastElement = this.#createToastElement(id, type, title, message, duration);

        this.#container.insertBefore(toastElement, this.#container.firstChild);
        this.#placeContainer();

        requestAnimationFrame(() => {
            requestAnimationFrame(() => {
                toastElement.classList.add('toast-visible');
            });
        });

        const announcement = title ? `${title}: ${message}` : message;
        this.#liveRegion.textContent = announcement;

        const toastData = {
            id,
            element: toastElement,
            timeoutId: null,
            sticky
        };

        if (duration > 0) {
            toastData.timeoutId = setTimeout(() => {
                this.dismiss(id);
            }, duration);
        }

        this.#toasts.push(toastData);

        return id;
    }

    dismiss(id) {
        const index = this.#toasts.findIndex(t => t.id === id);
        if (index === -1) return;

        const toast = this.#toasts[index];

        if (toast.timeoutId) {
            clearTimeout(toast.timeoutId);
        }

        toast.element.classList.remove('toast-visible');
        toast.element.classList.add('toast-hiding');

        setTimeout(() => {
            if (toast.element.parentNode) {
                toast.element.parentNode.removeChild(toast.element);
            }
            if (!this.#container.childElementCount) this.#placeContainer();
        }, 300);

        this.#toasts.splice(index, 1);
    }

    update(id, type, message, options = {}) {
        const toast = this.#toasts.find(t => t.id === id);
        if (!toast) {
            return this.show(type, message, options);
        }

        const el = toast.element;
        const wasVisible = el.classList.contains('toast-visible');
        el.className = `toast toast-${type}${wasVisible ? ' toast-visible' : ''}`;
        el.setAttribute('aria-live', type === 'error' ? 'assertive' : 'polite');

        const iconDiv = el.querySelector('.toast-icon');
        if (iconDiv) iconDiv.replaceChildren(this.#getIconElement(type));

        const contentDiv = el.querySelector('.toast-content');
        const title = options.title !== undefined ? options.title : null;
        let titleEl = el.querySelector('.toast-title');
        if (title) {
            if (!titleEl && contentDiv) {
                titleEl = document.createElement('p');
                titleEl.className = 'toast-title';
                contentDiv.insertBefore(titleEl, contentDiv.firstChild);
            }
            if (titleEl) titleEl.textContent = title;
        } else if (titleEl) {
            titleEl.remove();
        }

        const messageEl = el.querySelector('.toast-message');
        if (messageEl) messageEl.textContent = message;

        this.#liveRegion.textContent = title ? `${title}: ${message}` : message;

        if (toast.timeoutId) {
            clearTimeout(toast.timeoutId);
            toast.timeoutId = null;
        }
        if (options.sticky !== undefined) toast.sticky = !!options.sticky;
        const duration = options.duration !== undefined ? options.duration : 0;

        const oldProgress = el.querySelector('.toast-progress');
        if (oldProgress) oldProgress.remove();
        if (duration > 0) {
            const progressDiv = document.createElement('div');
            progressDiv.className = 'toast-progress';
            const progressBar = document.createElement('div');
            progressBar.className = 'toast-progress-bar';
            progressBar.style.animationDuration = `${duration}ms`;
            progressDiv.appendChild(progressBar);
            el.appendChild(progressDiv);
            toast.sticky = false;
            toast.timeoutId = setTimeout(() => this.dismiss(id), duration);
        }
        return id;
    }

    success(message, options = {}) {
        return this.show('success', message, {
            title: options.title || this.#t('toast.success', 'Success'),
            ...options
        });
    }

    error(message, options = {}) {
        let body = message;
        if (options.errorReference) {
            body = `${message} (ref ${options.errorReference})`;
        }
        return this.show('error', body, {
            title: options.title || this.#t('toast.error', 'Error'),
            duration: options.duration !== undefined ? options.duration : 8000,
            ...options
        });
    }

    #t(key, fallback) {
        if (typeof window !== 'undefined' && typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) {
                return translated;
            }
        }
        return fallback;
    }

    async apiError(responseOrError, fallbackMessage, options = {}) {
        const defaultFallback = this.#t('toast.operationFailed', 'Operation failed');
        const fallback = fallbackMessage || defaultFallback;

        let body = null;
        let status = null;

        if (responseOrError && typeof responseOrError === 'object') {
            if (typeof responseOrError.json === 'function' && 'status' in responseOrError) {
                status = responseOrError.status;
                try {
                    body = await responseOrError.clone().json();
                } catch {
                    try {
                        const text = await responseOrError.clone().text();
                        body = text ? { detail: text } : null;
                    } catch {
                        body = null;
                    }
                }
            } else if (responseOrError instanceof Error) {
                body = { detail: { message: responseOrError.message } };
            } else {
                body = responseOrError;
            }
        }

        let message = fallback;
        let errorReference = null;
        if (typeof window !== 'undefined' && typeof window.extractError === 'function' && body) {
            const extracted = window.extractError(body);
            if (extracted.message && extracted.message.length > 0) {
                message = extracted.message;
            }
            if (extracted.errorReference) {
                errorReference = extracted.errorReference;
            }
        }

        if (status === 429 && message === fallback) {
            message = this.#t(
                'toast.rateLimitExceeded',
                'Rate limit exceeded - please slow down and retry shortly.'
            );
        }

        return this.error(message, { ...options, errorReference });
    }

    warning(message, options = {}) {
        return this.show('warning', message, {
            title: options.title || this.#t('toast.warning', 'Warning'),
            duration: options.duration !== undefined ? options.duration : 6000,
            ...options
        });
    }

    info(message, options = {}) {
        return this.show('info', message, {
            title: options.title || this.#t('toast.info', 'Info'),
            ...options
        });
    }

    async promise(promise, messages = {}) {
        const loadingId = this.show('info', messages.loading || this.#t('toast.loading', 'Loading...'), {
            title: null,
            duration: 0
        });

        try {
            const result = await promise;
            this.dismiss(loadingId);
            this.success(messages.success || this.#t('toast.operationCompleted', 'Operation completed successfully'));
            return result;
        } catch (error) {
            this.dismiss(loadingId);
            this.error(messages.error || error.message || this.#t('toast.operationFailed', 'Operation failed'));
            throw error;
        }
    }
}

const Toast = new ToastManager();

if (typeof window !== 'undefined') {
    window.Toast = Toast;
    window.ToastManager = ToastManager;
}

