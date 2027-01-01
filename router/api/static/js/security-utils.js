'use strict';

class HTMLSecurity {
    static #entityMap = Object.freeze({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
        '/': '&#x2F;',
        '`': '&#x60;',
        '=': '&#x3D;'
    });

    static #safeColors = Object.freeze([
        'red', 'blue', 'green', 'yellow', 'orange', 'purple', 'pink',
        'black', 'white', 'gray', 'grey', 'cyan', 'magenta', 'brown',
        'navy', 'teal', 'olive', 'maroon', 'lime', 'aqua', 'silver'
    ]);

    static #hexColorRegex = /^#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})$/;
    static #macRegex = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;
    static #ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    static #hostnameRegex = /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$/;
    static #credentialNameRegex = /^[a-zA-Z0-9\s\-_]{1,64}$/;

    static #escapeHtmlRegex = /[&<>"'`=\/]/g;
    static #scriptTagRegex = /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi;
    static #javascriptProtocolRegex = /javascript:/gi;
    static #eventHandlerRegex = /on\w+\s*=/gi;
    static #dataUrlRegex = /data:/gi;
    static #vbscriptRegex = /vbscript:/gi;

    static escapeHtml(text) {
        if (typeof text !== 'string') {
            text = String(text ?? '');
        }
        return text.replace(HTMLSecurity.#escapeHtmlRegex, (s) => HTMLSecurity.#entityMap[s]);
    }

    static sanitizeDeviceData(device) {
        const sanitized = {};
        for (const [key, value] of Object.entries(device)) {
            if (typeof value === 'string') {
                sanitized[key] = HTMLSecurity.escapeHtml(value);
            } else {
                sanitized[key] = value;
            }
        }
        return sanitized;
    }

    static sanitizeObject(obj) {
        const sanitized = {};
        for (const [key, value] of Object.entries(obj)) {
            if (typeof value === 'string') {
                sanitized[key] = HTMLSecurity.escapeHtml(value);
            } else if (value && typeof value === 'object') {
                sanitized[key] = HTMLSecurity.sanitizeObject(value);
            } else {
                sanitized[key] = value;
            }
        }
        return sanitized;
    }

    static validateMacAddress(macAddress) {
        if (!macAddress || typeof macAddress !== 'string') {
            return false;
        }
        return HTMLSecurity.#macRegex.test(macAddress);
    }

    static validateIpAddress(ipAddress) {
        if (!ipAddress || typeof ipAddress !== 'string') {
            return false;
        }
        return HTMLSecurity.#ipRegex.test(ipAddress);
    }

    static validateHostname(hostname) {
        if (!hostname || typeof hostname !== 'string') {
            return false;
        }
        return HTMLSecurity.#hostnameRegex.test(hostname) && hostname.length <= 253;
    }

    static validatePort(port) {
        const portNumber = parseInt(port, 10);
        return !Number.isNaN(portNumber) && portNumber >= 1 && portNumber <= 65535;
    }

    static validateCredentialName(name) {
        if (!name || typeof name !== 'string') {
            return false;
        }
        return HTMLSecurity.#credentialNameRegex.test(name);
    }

    static sanitizeColor(color) {
        if (!color || typeof color !== 'string') {
            return '#808080';
        }

        if (HTMLSecurity.#hexColorRegex.test(color)) {
            return color;
        }

        if (HTMLSecurity.#safeColors.includes(color.toLowerCase())) {
            return color.toLowerCase();
        }

        if (typeof DebugLogger !== 'undefined') {
            DebugLogger.security(`Invalid color value rejected: ${color}`);
        }
        return '#808080';
    }

    static sanitizeUserInput(input) {
        if (typeof input !== 'string') {
            return String(input || '');
        }

        let sanitized = input
            .replace(HTMLSecurity.#scriptTagRegex, '')
            .replace(HTMLSecurity.#javascriptProtocolRegex, '')
            .replace(HTMLSecurity.#eventHandlerRegex, '')
            .replace(HTMLSecurity.#dataUrlRegex, '')
            .replace(HTMLSecurity.#vbscriptRegex, '');

        return HTMLSecurity.escapeHtml(sanitized);
    }

}

class FormValidator {
    static validateForm(formData, rules) {
        const errors = {};
        const sanitized = {};

        for (const [field, value] of Object.entries(formData)) {
            const rule = rules[field];
            if (!rule) {
                sanitized[field] = HTMLSecurity.sanitizeUserInput(value);
                continue;
            }

            if (rule.required && (!value || value.trim() === '')) {
                errors[field] = `${field} is required`;
                continue;
            }

            if (value && rule.type) {
                switch (rule.type) {
                    case 'mac':
                        if (!HTMLSecurity.validateMacAddress(value)) {
                            errors[field] = `Invalid MAC address format`;
                            continue;
                        }
                        break;
                    case 'ip':
                        if (!HTMLSecurity.validateIpAddress(value)) {
                            errors[field] = `Invalid IP address format`;
                            continue;
                        }
                        break;
                    case 'hostname':
                        if (!HTMLSecurity.validateHostname(value)) {
                            errors[field] = `Invalid hostname format`;
                            continue;
                        }
                        break;
                    case 'port':
                        if (!HTMLSecurity.validatePort(value)) {
                            errors[field] = `Invalid port number (1-65535)`;
                            continue;
                        }
                        break;
                    case 'credential_name':
                        if (!HTMLSecurity.validateCredentialName(value)) {
                            errors[field] = `Invalid credential name (1-64 alphanumeric characters)`;
                            continue;
                        }
                        break;
                }
            }

            if (value && rule.minLength && value.length < rule.minLength) {
                errors[field] = `${field} must be at least ${rule.minLength} characters`;
                continue;
            }
            if (value && rule.maxLength && value.length > rule.maxLength) {
                errors[field] = `${field} must be no more than ${rule.maxLength} characters`;
                continue;
            }

            if (value && rule.pattern && !rule.pattern.test(value)) {
                errors[field] = rule.message || `Invalid ${field} format`;
                continue;
            }

            sanitized[field] = HTMLSecurity.sanitizeUserInput(value);
        }

        return {
            valid: Object.keys(errors).length === 0,
            errors,
            sanitized
        };
    }
}

class DebugLogger {
    static get isDebugMode() {
        return typeof window !== 'undefined' && window.DEBUG_MODE === true;
    }

    static log(message, ...args) {
        if (DebugLogger.isDebugMode) {
            console.log(`[GADNET] ${message}`, ...args);
        }
    }

    static warn(message, ...args) {
        if (DebugLogger.isDebugMode) {
            console.warn(`[GADNET WARN] ${message}`, ...args);
        }
    }

    static error(message, ...args) {
        if (DebugLogger.isDebugMode) {
            console.error(`[GADNET ERROR] ${message}`, ...args);
        } else {
            const context = typeof message === 'string' ? message.split(':')[0].trim() : 'Unknown';
            console.error(`[GADNET] Error: ${context}. Enable DEBUG_MODE for details.`);
        }
    }

    static debug(message, ...args) {
        if (DebugLogger.isDebugMode) {
            console.debug(`[GADNET DEBUG] ${message}`, ...args);
        }
    }

    static info(message, ...args) {
        if (DebugLogger.isDebugMode) {
            console.info(`[GADNET INFO] ${message}`, ...args);
        }
    }

    static security(message, ...args) {
        console.warn(`[GADNET SECURITY] ${message}`, ...args);
    }
}

if (typeof window !== 'undefined') {
    window.HTMLSecurity = HTMLSecurity;
    window.FormValidator = FormValidator;
    window.DebugLogger = DebugLogger;
}

