'use strict';

class FocusTrap {
    constructor(element) {
        this.element = element;
        this.focusableSelectors = [
            'button:not([disabled])',
            'input:not([disabled])',
            'select:not([disabled])',
            'textarea:not([disabled])',
            'a[href]',
            '[tabindex]:not([tabindex="-1"])'
        ].join(', ');
        this.previousFocus = document.activeElement;
        this.isActive = false;
        this._boundHandleKeyDown = this.handleKeyDown.bind(this);
    }

    activate() {
        if (this.isActive) return;

        this.isActive = true;
        this.focusableElements = this.element.querySelectorAll(this.focusableSelectors);

        if (this.focusableElements.length > 0) {
            this.firstFocusable = this.focusableElements[0];
            this.lastFocusable = this.focusableElements[this.focusableElements.length - 1];

            this.firstFocusable.focus();

            this.element.addEventListener('keydown', this._boundHandleKeyDown);
        }
    }

    deactivate() {
        if (!this.isActive) return;

        this.isActive = false;
        this.element.removeEventListener('keydown', this._boundHandleKeyDown);

        if (this.previousFocus && typeof this.previousFocus.focus === 'function') {
            this.previousFocus.focus();
        }
    }

    handleKeyDown(event) {
        if (event.key !== 'Tab') return;

        if (event.shiftKey) {
            if (document.activeElement === this.firstFocusable) {
                event.preventDefault();
                this.lastFocusable.focus();
            }
        } else {
            if (document.activeElement === this.lastFocusable) {
                event.preventDefault();
                this.firstFocusable.focus();
            }
        }
    }
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = FocusTrap;
}

if (typeof window !== 'undefined') {
    window.FocusTrap = FocusTrap;
}
