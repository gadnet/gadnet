'use strict';

class FirewallTerminal {
    static _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    constructor() {
        this.commandHistory = [];
        this.historyIndex = -1;
        this.maxHistory = 50;
        this.isExecuting = false;

        this.allowedCommands = [
            'nft list ruleset',
            'nft list table inet gadnet',
            'ip addr',
            'ip addr show',
            'ip link',
            'ip link show',
            'ip route',
            'ip route show',
            'ip rule',
            'ip rule show',
            'ip neigh',
            'ip neigh show',
            'tc qdisc show',
            'tc class show',
            'tc filter show',
            'help',
            'clear'
        ];

        this.allowedPrefixes = [
            'nft list table',
            'nft list chain',
            'ip addr',
            'ip link',
            'ip route',
            'ip rule',
            'ip neigh',
            'tc qdisc',
            'tc class',
            'tc filter'
        ];

        this.dangerousPatterns = /[;&|><`$(){}[\]\\'"!]/;

        this.dangerousCommands = [
            /rm\s/i,
            /dd\s/i,
            /mkfs/i,
            /format/i,
            /chmod/i,
            /chown/i,
            /wget/i,
            /curl/i,
            /nc\s/i,
            /netcat/i,
            /python/i,
            /perl/i,
            /ruby/i,
            /bash/i,
            /sh\s/i,
            /exec/i,
            /eval/i,
            /source/i,
            /\.\s+\//,
            /sudo/i,
            /doas/i,
            /su\s/i,
            /passwd/i,
            /shadow/i
        ];

        this.elements = {};
        this.init();
    }

    init() {
        this.cacheElements();
        this.setupEventListeners();
    }

    cacheElements() {
        this.elements = {
            terminal: document.getElementById('firewall-terminal'),
            output: document.getElementById('terminal-output'),
            input: document.getElementById('terminal-input'),
            autocomplete: document.getElementById('terminal-autocomplete'),
            status: document.getElementById('terminal-status'),
            closeBtn: document.querySelector('.terminal-close'),
            clearBtn: document.querySelector('.terminal-clear'),
            overlay: document.querySelector('.terminal-overlay')
        };
    }

    setupEventListeners() {
        this.elements.terminal?.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') this.close();
        });
        this.elements.input?.addEventListener('keydown', (e) => this.handleKeydown(e));
        this.elements.input?.addEventListener('input', () => this.handleInput());

        this.elements.closeBtn?.addEventListener('click', () => this.close());

        this.elements.clearBtn?.addEventListener('click', () => this.clearOutput());

        this.elements.overlay?.addEventListener('click', (e) => {
            if (e.target === this.elements.overlay) {
                this.close();
            }
        });

        this.elements.terminal?.addEventListener('click', () => {
            this.elements.input?.focus();
        });
    }

    open() {
        if (!this.elements.terminal) return;

        this.elements.terminal.hidden = false;
        this.elements.terminal.classList.remove('hidden');
        this.elements.terminal.setAttribute('aria-hidden', 'false');
        this.elements.input?.focus();
        if (typeof FocusTrap !== 'undefined') {
            this._focusTrap = new FocusTrap(this.elements.terminal);
            this._focusTrap.activate();
        }
        this.setStatus(FirewallTerminal._('firewallTerminal.status.ready', 'Ready'));
    }

    close() {
        if (!this.elements.terminal) return;

        this.elements.terminal.hidden = true;
        this.elements.terminal.classList.add('hidden');
        this.elements.terminal.setAttribute('aria-hidden', 'true');
        this.hideAutocomplete();
        this._focusTrap?.deactivate();
        this._focusTrap = null;
    }

    handleKeydown(e) {
        switch (e.key) {
            case 'Enter':
                e.preventDefault();
                this.executeCommand();
                break;

            case 'ArrowUp':
                e.preventDefault();
                this.navigateHistory(-1);
                break;

            case 'ArrowDown':
                e.preventDefault();
                this.navigateHistory(1);
                break;

            case 'Tab':
                e.preventDefault();
                this.autocomplete();
                break;

            case 'Escape':
                if (this.elements.autocomplete?.classList.contains('hidden')) {
                    this.close();
                } else {
                    this.hideAutocomplete();
                }
                break;

            case 'c':
                if (e.ctrlKey) {
                    e.preventDefault();
                    this.cancelExecution();
                }
                break;

            case 'l':
                if (e.ctrlKey) {
                    e.preventDefault();
                    this.clearOutput();
                }
                break;
        }
    }

    handleInput() {
        const value = this.elements.input?.value || '';
        this.updateAutocomplete(value);
    }

    navigateHistory(direction) {
        if (this.commandHistory.length === 0) return;

        this.historyIndex += direction;

        if (this.historyIndex < 0) {
            this.historyIndex = 0;
        } else if (this.historyIndex >= this.commandHistory.length) {
            this.historyIndex = this.commandHistory.length;
            this.elements.input.value = '';
            return;
        }

        this.elements.input.value = this.commandHistory[this.historyIndex] || '';
    }

    updateAutocomplete(value) {
        if (!value || value.length < 2) {
            this.hideAutocomplete();
            return;
        }

        const valueLower = value.toLowerCase();
        const matches = this.allowedCommands.filter(cmd =>
            cmd.toLowerCase().startsWith(valueLower) && cmd !== value
        );

        if (matches.length === 0) {
            this.hideAutocomplete();
            return;
        }

        this.showAutocomplete(matches.slice(0, 5));
    }

    showAutocomplete(matches) {
        if (!this.elements.autocomplete) return;

        this.elements.autocomplete.innerHTML = matches.map(cmd =>
            `<div class="autocomplete-item" data-command="${this.escapeHtml(cmd)}">${this.escapeHtml(cmd)}</div>`
        ).join('');

        this.elements.autocomplete.querySelectorAll('.autocomplete-item').forEach(item => {
            item.addEventListener('click', () => {
                this.elements.input.value = item.dataset.command;
                this.hideAutocomplete();
                this.elements.input.focus();
            });
        });

        this.elements.autocomplete.classList.remove('hidden');
    }

    hideAutocomplete() {
        this.elements.autocomplete?.classList.add('hidden');
    }

    autocomplete() {
        const value = this.elements.input?.value || '';
        if (!value) return;

        const valueLower = value.toLowerCase();
        const match = this.allowedCommands.find(cmd =>
            cmd.toLowerCase().startsWith(valueLower)
        );

        if (match) {
            this.elements.input.value = match;
            this.hideAutocomplete();
        }
    }

    async executeCommand() {
        const input = this.elements.input?.value.trim();
        if (!input || this.isExecuting) return;

        this.addToHistory(input);
        this.elements.input.value = '';
        this.hideAutocomplete();

        this.appendOutput(`<span class="terminal-prompt">gadnet@firewall:~$</span> ${this.escapeHtml(input)}`, 'command');

        if (input === 'help') {
            this.showHelp();
            return;
        }

        if (input === 'clear') {
            this.clearOutput();
            return;
        }

        const validation = this.validateCommand(input);
        if (!validation.valid) {
            this.appendOutput(`<span class="terminal-red">${this.escapeHtml(FirewallTerminal._('firewallTerminal.errorLabel', 'Error:'))}</span> ${this.escapeHtml(validation.error)}`, 'error');
            return;
        }

        await this.sendCommand(input);
    }

    validateCommand(command) {
        if (this.dangerousPatterns.test(command)) {
            return {
                valid: false,
                error: FirewallTerminal._('firewallTerminal.error.blockedChars', 'Command contains blocked characters (;, &, |, >, <, $, etc.) for security reasons.')
            };
        }

        for (const pattern of this.dangerousCommands) {
            if (pattern.test(command)) {
                return {
                    valid: false,
                    error: FirewallTerminal._('firewallTerminal.error.notAllowed', 'This command is not allowed for security reasons.')
                };
            }
        }

        const cmdLower = command.toLowerCase();
        const isExactMatch = this.allowedCommands.some(allowed =>
            allowed.toLowerCase() === cmdLower
        );

        const isPrefixMatch = this.allowedPrefixes.some(prefix =>
            cmdLower.startsWith(prefix.toLowerCase())
        );

        if (!isExactMatch && !isPrefixMatch) {
            return {
                valid: false,
                error: FirewallTerminal._('firewallTerminal.error.notWhitelisted', "Command not in whitelist. Type 'help' for available commands.")
            };
        }

        if (isPrefixMatch && !isExactMatch) {
            const parts = command.split(/\s+/);
            for (const part of parts) {
                if (this.dangerousPatterns.test(part)) {
                    return {
                        valid: false,
                        error: FirewallTerminal._('firewallTerminal.error.blockedArgs', 'Command arguments contain blocked characters.')
                    };
                }
            }
        }

        return { valid: true };
    }

    async sendCommand(command) {
        this.isExecuting = true;
        this.setStatus(FirewallTerminal._('firewallTerminal.status.executing', 'Executing...'));

        try {
            const csrfCookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
                || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
            const csrfToken = (csrfCookie && decodeURIComponent(csrfCookie[1])) ||
                              document.getElementById('csrf-token')?.value ||
                              document.querySelector('meta[name="csrf-token"]')?.content;

            const response = await fetch('/admin/api/firewall/terminal/execute', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken || ''
                },
                credentials: 'same-origin',
                body: JSON.stringify({ command })
            });

            if (!response.ok) {
                const error = await response.json().catch(() => ({ detail: 'Request failed' }));
                throw new Error(window.extractError(error).message || `HTTP ${response.status}`);
            }

            const result = await response.json();

            if (result.success) {
                if (result.output) {
                    this.appendOutput(this.escapeHtml(result.output), 'success');
                } else {
                    this.appendOutput(`<span class="terminal-gray">${this.escapeHtml(FirewallTerminal._('firewallTerminal.noOutput', '(no output)'))}</span>`, 'info');
                }
            } else {
                this.appendOutput(`<span class="terminal-red">${this.escapeHtml(FirewallTerminal._('firewallTerminal.errorLabel', 'Error:'))}</span> ${this.escapeHtml(result.error || FirewallTerminal._('firewallTerminal.error.commandFailed', 'Command failed'))}`, 'error');
            }

        } catch (error) {
            console.error('Terminal command error:', error);
            this.appendOutput(`<span class="terminal-red">${this.escapeHtml(FirewallTerminal._('firewallTerminal.errorLabel', 'Error:'))}</span> ${this.escapeHtml(window.extractError(error).message)}`, 'error');
        } finally {
            this.isExecuting = false;
            this.setStatus(FirewallTerminal._('firewallTerminal.status.ready', 'Ready'));
        }
    }

    showHelp() {
        const helpText = `
<span class="terminal-green">Available Commands:</span>

<span class="terminal-yellow">Firewall Rules:</span>
  nft list ruleset         Show all firewall rules
  nft list table inet gadnet
                           Show the GADNET table
  nft list chain inet gadnet CHAIN
                           Show one chain

<span class="terminal-yellow">Network:</span>
  ip addr show             Show IP addresses
  ip link show             Show network interfaces
  ip route show            Show routing table
  ip rule show             Show routing rules
  ip neigh show            Show neighbor (ARP) table

<span class="terminal-yellow">Traffic Control:</span>
  tc qdisc show            Show queuing disciplines
  tc class show            Show traffic classes
  tc filter show           Show filters

<span class="terminal-yellow">Terminal:</span>
  help                     Show this help
  clear                    Clear terminal output

<span class="terminal-gray">Note: Only read-only commands are allowed.</span>
<span class="terminal-gray">Dangerous characters (;, &, |, >, $) are blocked.</span>
`;
        this.appendOutput(helpText, 'help');
    }

    appendOutput(html, type = 'normal') {
        if (!this.elements.output) return;

        const line = document.createElement('div');
        line.className = `terminal-line terminal-${type}`;
        line.innerHTML = html;
        this.elements.output.appendChild(line);

        this.elements.output.scrollTop = this.elements.output.scrollHeight;
    }

    clearOutput() {
        if (!this.elements.output) return;

        const welcome = this.elements.output.querySelector('.terminal-welcome');
        this.elements.output.innerHTML = '';
        if (welcome) {
            this.elements.output.appendChild(welcome);
        }
    }

    addToHistory(command) {
        if (this.commandHistory[0] === command) return;

        this.commandHistory.unshift(command);
        if (this.commandHistory.length > this.maxHistory) {
            this.commandHistory.pop();
        }
        this.historyIndex = -1;
    }

    setStatus(text) {
        if (this.elements.status) {
            this.elements.status.textContent = text;
        }
    }

    cancelExecution() {
        if (this.isExecuting) {
            this.isExecuting = false;
            this.appendOutput('^C', 'error');
            this.setStatus(FirewallTerminal._('firewallTerminal.status.cancelled', 'Cancelled'));
        }
    }

    escapeHtml(text) {
        if (!text) return '';
        return HTMLSecurity.escapeHtml(text);
    }
}

window.FirewallTerminal = FirewallTerminal;
