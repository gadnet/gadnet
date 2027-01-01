'use strict';

class VMTerminal {
    static _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    static SUPPORTED_COMMANDS = ['ping', 'traceroute', 'nslookup', 'dig', 'curl', 'whoami', 'ifconfig', 'help', 'clear'];

    constructor(device) {
        this.device = device;
        this.vmId = `vm-terminal-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        this.element = null;
        this.outputEl = null;
        this.inputEl = null;
        this.commandHistory = [];
        this.historyIndex = -1;

        this._isDragging = false;
        this._dragOffset = { x: 0, y: 0 };
        this._boundDrag = this._handleDrag.bind(this);
        this._boundStopDrag = this._handleStopDrag.bind(this);
    }

    _useMockData() {
        return window.MockDataService?.useMockData ?? false;
    }

    async open() {
        await VMConfig.loadFromApi();
        this._createWindow();
        document.body.appendChild(this.element);

        window.VMWindowManager.register(this.vmId, {
            type: 'terminal',
            element: this.element,
            device: this.device
        });

        document.addEventListener('mousemove', this._boundDrag);
        document.addEventListener('mouseup', this._boundStopDrag);

        setTimeout(() => this.inputEl?.focus(), 100);
    }

    close() {
        document.removeEventListener('mousemove', this._boundDrag);
        document.removeEventListener('mouseup', this._boundStopDrag);
        window.VMWindowManager.unregister(this.vmId);
        if (this.element?.parentNode) {
            this.element.remove();
        }
        this.element = null;
    }

    _createWindow() {
        const win = document.createElement('div');
        win.className = 'vm-window vm-terminal-window';
        win.id = this.vmId;
        win.setAttribute('role', 'dialog');
        win.setAttribute('aria-label', VMTerminal._('vm.terminal.windowAria', 'VM Terminal: {name}', { name: this.device.name || VMTerminal._('vm.device', 'Device') }));

        const offset = window.VMWindowManager.count * 30;
        win.style.left = `${100 + offset}px`;
        win.style.top = `${80 + offset}px`;

        win.addEventListener('mousedown', () => {
            window.VMWindowManager.bringToFront(this.vmId);
        });

        win.appendChild(this._createHeader());

        win.appendChild(this._createSimulationBanner());

        const output = document.createElement('div');
        output.className = 'vm-terminal-output';
        output.setAttribute('role', 'log');
        output.setAttribute('aria-live', 'polite');

        this._appendWelcome(output);
        this.outputEl = output;
        win.appendChild(output);

        const inputLine = document.createElement('div');
        inputLine.className = 'vm-terminal-input-line';

        const prompt = document.createElement('span');
        prompt.className = 'vm-terminal-prompt';
        prompt.textContent = this._getPrompt();

        const input = document.createElement('input');
        input.type = 'text';
        input.className = 'vm-terminal-input';
        input.autocomplete = 'off';
        input.autocorrect = 'off';
        input.autocapitalize = 'off';
        input.spellcheck = false;
        input.setAttribute('aria-label', VMTerminal._('vm.terminal.inputAria', 'Terminal command input'));

        input.addEventListener('keydown', (e) => this._handleKeydown(e));

        this.inputEl = input;
        inputLine.appendChild(prompt);
        inputLine.appendChild(input);
        win.appendChild(inputLine);

        this.element = win;
    }

    _createHeader() {
        const header = document.createElement('div');
        header.className = 'vm-window-header';

        const titleArea = document.createElement('div');
        titleArea.className = 'vm-window-title-area';

        const icon = document.createElement('span');
        icon.className = 'vm-window-icon';
        icon.textContent = '\u25A3';
        icon.setAttribute('aria-hidden', 'true');

        const title = document.createElement('span');
        title.className = 'vm-window-title';
        title.textContent = VMTerminal._('vm.terminal.title', 'Terminal: {name}', { name: this.device.name || VMTerminal._('vm.device', 'Device') });

        const zoneBadge = document.createElement('span');
        zoneBadge.className = `vm-zone-badge zone-${VMConfig.matrixKey(this.device.zone)}`;
        zoneBadge.textContent = VMConfig.zoneLabel(this.device.zone);

        titleArea.appendChild(icon);
        titleArea.appendChild(title);
        titleArea.appendChild(zoneBadge);

        const controls = document.createElement('div');
        controls.className = 'vm-window-controls';

        const clearBtn = document.createElement('button');
        clearBtn.className = 'vm-window-btn';
        clearBtn.type = 'button';
        clearBtn.title = VMTerminal._('vm.terminal.clear', 'Clear terminal');
        clearBtn.setAttribute('aria-label', VMTerminal._('vm.terminal.clear', 'Clear terminal'));
        clearBtn.textContent = '\u232B';
        clearBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this._clearOutput();
        });

        const closeBtn = document.createElement('button');
        closeBtn.className = 'vm-window-btn vm-window-close';
        closeBtn.type = 'button';
        closeBtn.setAttribute('aria-label', VMTerminal._('vm.terminal.close', 'Close terminal'));
        closeBtn.textContent = '\u00D7';
        closeBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this.close();
        });

        controls.appendChild(clearBtn);
        controls.appendChild(closeBtn);

        header.appendChild(titleArea);
        header.appendChild(controls);

        header.style.cursor = 'move';
        header.style.userSelect = 'none';
        header.addEventListener('mousedown', (e) => {
            if (e.target.closest('.vm-window-btn')) return;
            this._isDragging = true;
            const rect = this.element.getBoundingClientRect();
            this._dragOffset = {
                x: e.clientX - rect.left,
                y: e.clientY - rect.top
            };
            e.preventDefault();
        });

        return header;
    }

    _createSimulationBanner() {
        const banner = document.createElement('div');
        banner.className = 'vm-simulation-banner';

        const icon = document.createElement('span');
        icon.className = 'vm-simulation-icon';
        if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
            icon.appendChild(window.GadnetIcons.buildPngIcon('alert-circle', ''));
        }
        icon.setAttribute('aria-hidden', 'true');

        const text = document.createElement('span');
        text.textContent = VMTerminal._('vm.terminal.simulationBanner', 'SIMULATION MODE \u2014 Test data verifying rule configuration. Not real device operation.');

        banner.appendChild(icon);
        banner.appendChild(text);
        return banner;
    }

    _appendWelcome(output) {
        const welcome = document.createElement('div');
        welcome.className = 'vm-terminal-welcome';

        const line1 = document.createElement('span');
        line1.className = 'vm-terminal-green';
        line1.textContent = `GADNET VM Terminal - ${this.device.name || 'Device'} (${VMConfig.zoneLabel(this.device.zone)})`;

        const line2 = document.createElement('span');
        line2.className = 'vm-terminal-gray';
        line2.textContent = VMTerminal._('vm.terminal.helpHint', "Type 'help' for available commands.");

        welcome.appendChild(line1);
        welcome.appendChild(document.createElement('br'));
        welcome.appendChild(line2);
        welcome.appendChild(document.createElement('br'));
        welcome.appendChild(document.createElement('br'));
        output.appendChild(welcome);
    }

    _getPrompt() {
        const name = (this.device.name || 'device').toLowerCase().replace(/\s+/g, '-');
        const zone = VMConfig.matrixKey(this.device.zone);
        return `${name}@${zone}:~$ `;
    }

    _handleKeydown(e) {
        if (e.key === 'Enter') {
            const cmd = this.inputEl.value.trim();
            if (cmd) {
                this.commandHistory.push(cmd);
                this.historyIndex = this.commandHistory.length;
                this._executeCommand(cmd);
            }
            this.inputEl.value = '';
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            if (this.historyIndex > 0) {
                this.historyIndex--;
                this.inputEl.value = this.commandHistory[this.historyIndex];
            }
        } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            if (this.historyIndex < this.commandHistory.length - 1) {
                this.historyIndex++;
                this.inputEl.value = this.commandHistory[this.historyIndex];
            } else {
                this.historyIndex = this.commandHistory.length;
                this.inputEl.value = '';
            }
        } else if (e.key === 'Tab') {
            e.preventDefault();
            this._autocomplete();
        } else if (e.key === 'l' && e.ctrlKey) {
            e.preventDefault();
            this._clearOutput();
        }
    }

    _autocomplete() {
        const partial = this.inputEl.value.trim().toLowerCase();
        if (!partial) return;

        const matches = VMTerminal.SUPPORTED_COMMANDS.filter(c => c.startsWith(partial));
        if (matches.length === 1) {
            this.inputEl.value = matches[0] + ' ';
        }
    }

    _handleDrag(e) {
        if (!this._isDragging || !this.element) return;

        const vw = window.innerWidth;
        const vh = window.innerHeight;
        const rect = this.element.getBoundingClientRect();

        let x = e.clientX - this._dragOffset.x;
        let y = e.clientY - this._dragOffset.y;

        x = Math.max(0, Math.min(x, vw - rect.width));
        y = Math.max(0, Math.min(y, vh - 50));

        this.element.style.left = `${x}px`;
        this.element.style.top = `${y}px`;
    }

    _handleStopDrag() {
        this._isDragging = false;
    }

    async _executeCommand(command) {
        this._appendPromptLine(command);

        if (command.toLowerCase() === 'clear') {
            this._clearOutput();
            return;
        }

        if (this._useMockData()) {
            const result = this._executeMockCommand(command);
            this._appendOutput(result.output, result.success);
        } else {
            await this._executeApiCommand(command);
        }

        if (this.outputEl) {
            this.outputEl.scrollTop = this.outputEl.scrollHeight;
        }
    }

    async _executeApiCommand(command) {
        try {
            const body = JSON.stringify({
                device_mac: this.device.mac_address,
                command
            });

            let data;
            if (window.GadnetAuth && typeof window.GadnetAuth.apiCall === 'function') {
                data = await window.GadnetAuth.apiCall('/vm/terminal/execute', {
                    method: 'POST',
                    body
                });
            } else {
                const csrfCookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
                    || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
                const csrfToken = (csrfCookie && decodeURIComponent(csrfCookie[1])) ||
                                  document.getElementById('csrf-token')?.value;
                const headers = { 'Content-Type': 'application/json' };
                if (csrfToken) headers['X-CSRF-Token'] = csrfToken;

                const response = await fetch('/admin/api/vm/terminal/execute', {
                    method: 'POST',
                    credentials: 'include',
                    headers,
                    body
                });

                if (!response.ok) {
                    this._appendOutput(`Error: HTTP ${response.status}`, false);
                    return;
                }
                data = await response.json();
            }

            this._appendOutput(data.output || data.error || '', data.success);
        } catch (error) {
            this._appendOutput(`Connection error: ${window.extractError(error).message}`, false);
        }
    }

    _executeMockCommand(command) {
        const parts = command.trim().split(/\s+/);
        const baseCmd = parts[0].toLowerCase();

        if (baseCmd === 'help') {
            return {
                success: true,
                output:
                    "Available commands:\n" +
                    "  ping <ip>          - Test connectivity to target\n" +
                    "  traceroute <ip>    - Trace route to target\n" +
                    "  nslookup <domain>  - DNS lookup\n" +
                    "  dig <domain>       - DNS lookup (dig format)\n" +
                    "  curl <url>         - Check URL accessibility\n" +
                    "  whoami             - Show device identity\n" +
                    "  ifconfig           - Show network interfaces\n" +
                    "  help               - Show this help\n" +
                    "  clear              - Clear terminal"
            };
        }

        if (baseCmd === 'whoami') {
            return {
                success: true,
                output:
                    `Device:     ${this.device.name || 'Unknown'}\n` +
                    `MAC:        ${this.device.mac_address || '??:??:??:??:??:??'}\n` +
                    `IP:         ${this.device.ip_address || '0.0.0.0'}\n` +
                    `Zone:       ${this.device.zone || 'unknown'}\n` +
                    `Type:       ${this.device.device_type || 'unknown'}`
            };
        }

        if (baseCmd === 'ifconfig') {
            const ip = this.device.ip_address || '0.0.0.0';
            const mac = this.device.mac_address || '00:00:00:00:00:00';
            const connType = this.device.connection_type || 'ethernet';
            const iface = (connType === 'wifi' || connType === 'wireless') ? 'wlan0' : 'eth0';
            const netmask = '255.255.255.0';
            const broadcast = ip.split('.').slice(0, 3).join('.') + '.255';
            const rxPackets = 1000 + Math.floor(Math.random() * 50000);
            const txPackets = 500 + Math.floor(Math.random() * 30000);
            const rxBytes = rxPackets * (64 + Math.floor(Math.random() * 1400));
            const txBytes = txPackets * (64 + Math.floor(Math.random() * 1400));

            return {
                success: true,
                output:
                    `${iface}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n` +
                    `        inet ${ip}  netmask ${netmask}  broadcast ${broadcast}\n` +
                    `        ether ${mac}  txqueuelen 1000  (Ethernet)\n` +
                    `        RX packets ${rxPackets}  bytes ${rxBytes} (${(rxBytes / 1048576).toFixed(1)} MiB)\n` +
                    `        TX packets ${txPackets}  bytes ${txBytes} (${(txBytes / 1024).toFixed(1)} KiB)`
            };
        }

        if (baseCmd === 'ping') {
            return this._mockPing(parts);
        }

        if (baseCmd === 'traceroute') {
            if (parts.length < 2) return { success: false, output: 'Usage: traceroute <ip_address>' };
            return this._mockTraceroute(parts[1]);
        }

        if (baseCmd === 'nslookup') {
            if (parts.length < 2) return { success: false, output: 'Usage: nslookup <domain>' };
            return this._mockNslookup(parts[1]);
        }

        if (baseCmd === 'dig') {
            if (parts.length < 2) return { success: false, output: 'Usage: dig <domain>' };
            return this._mockDig(parts[1]);
        }

        if (baseCmd === 'curl') {
            if (parts.length < 2) return { success: false, output: 'Usage: curl <url>' };
            return this._mockCurl(parts[1]);
        }

        return {
            success: false,
            output: VMTerminal._('vm.terminal.unknownCommand', "Unknown command: {cmd}. Type 'help' for available commands.", { cmd: baseCmd })
        };
    }

    _hasExplicitAllowRule(srcDevice, dstDevice) {
        const connections = window.NetworkMapApp?.networkMap?.connections || [];
        const srcMac = srcDevice.mac_address;
        const dstMac = dstDevice.mac_address;
        return connections.some(conn =>
            conn.rule_type === 'allow_communication' &&
            !conn._auto_generated &&
            ((conn.from_device === srcMac && conn.to_device === dstMac) ||
             (conn.direction === 'bidirectional' && conn.from_device === dstMac && conn.to_device === srcMac))
        );
    }

    _mockPing(parts) {
        let target = null;
        for (let i = 1; i < parts.length; i++) {
            if (parts[i] === '-c' && i + 1 < parts.length) { i++; continue; }
            target = parts[i];
        }
        if (!target) return { success: false, output: 'Usage: ping <ip_address>' };

        const devices = window.NetworkMapApp?.networkMap?.devices || [];
        const targetDev = devices.find(d => d.ip_address === target);

        if (!targetDev) {
            const srcIp = this.device.ip_address || '0.0.0.0';
            return {
                success: true,
                output:
                    `PING ${target} (${target}) 56(84) bytes of data.\n` +
                    `From ${srcIp} icmp_seq=1 Destination Host Unreachable\n` +
                    `From ${srcIp} icmp_seq=2 Destination Host Unreachable\n` +
                    `From ${srcIp} icmp_seq=3 Destination Host Unreachable\n\n` +
                    `--- ${target} ping statistics ---\n` +
                    `3 packets transmitted, 0 received, +3 errors, 100% packet loss, time 2003ms`
            };
        }

        const srcZone = VMConfig.matrixKey(this.device.zone);
        const dstZone = VMConfig.matrixKey(targetDev.zone);
        const allowed = VMConfig.getZoneCompat(srcZone, dstZone);

        if (!allowed && !this._hasExplicitAllowRule(this.device, targetDev)) {
            return {
                success: true,
                output:
                    `PING ${target} (${target}) 56(84) bytes of data.\n\n` +
                    `--- ${target} ping statistics ---\n` +
                    `4 packets transmitted, 0 received, 100% packet loss, time 3005ms\n\n` +
                    `[Zone policy: ${srcZone} -> ${dstZone} blocked]`
            };
        }

        const sameZone = srcZone === dstZone;
        const lines = [`PING ${target} (${target}) 56(84) bytes of data.`];
        for (let seq = 1; seq <= 4; seq++) {
            const rtt = sameZone
                ? (Math.random() * 4.5 + 0.5).toFixed(3)
                : (Math.random() * 13 + 2).toFixed(3);
            lines.push(`64 bytes from ${target}: icmp_seq=${seq} ttl=64 time=${rtt} ms`);
        }
        const avg = (Math.random() * 7 + 1).toFixed(3);
        lines.push('');
        lines.push(`--- ${target} ping statistics ---`);
        lines.push(`4 packets transmitted, 4 received, 0% packet loss, time 3003ms`);
        lines.push(`rtt min/avg/max/mdev = 0.5/${avg}/${(parseFloat(avg) + 2).toFixed(3)}/1.2 ms`);

        return { success: true, output: lines.join('\n') };
    }

    _mockTraceroute(target) {
        const devices = window.NetworkMapApp?.networkMap?.devices || [];
        const targetDev = devices.find(d => d.ip_address === target);
        const srcZone = VMConfig.matrixKey(this.device.zone);
        const srcIp = this.device.ip_address || '0.0.0.0';
        const gateway = srcIp.split('.').slice(0, 3).join('.') + '.1';

        if (!targetDev) {
            return {
                success: true,
                output:
                    `traceroute to ${target} (${target}), 30 hops max, 60 byte packets\n` +
                    ` 1  gateway (${gateway})  1.234 ms  1.456 ms  1.678 ms\n` +
                    ` 2  * * *\n 3  * * *\n     ...`
            };
        }

        const dstZone = VMConfig.matrixKey(targetDev.zone);
        const allowed = VMConfig.getZoneCompat(srcZone, dstZone);

        if (!allowed && !this._hasExplicitAllowRule(this.device, targetDev)) {
            return {
                success: true,
                output:
                    `traceroute to ${target} (${target}), 30 hops max, 60 byte packets\n` +
                    ` 1  gateway (${gateway})  1.234 ms  1.456 ms  1.678 ms\n` +
                    ` 2  * * *\n 3  * * *\n     [Zone policy: ${srcZone} -> ${dstZone} blocked]`
            };
        }

        if (srcZone === dstZone) {
            return {
                success: true,
                output:
                    `traceroute to ${target} (${target}), 30 hops max, 60 byte packets\n` +
                    ` 1  ${target} (${target})  ${(Math.random() * 2.5 + 0.5).toFixed(3)} ms  ${(Math.random() * 2.5 + 0.5).toFixed(3)} ms  ${(Math.random() * 2.5 + 0.5).toFixed(3)} ms`
            };
        }

        return {
            success: true,
            output:
                `traceroute to ${target} (${target}), 30 hops max, 60 byte packets\n` +
                ` 1  gateway (${gateway})  ${(Math.random() * 1.5 + 0.5).toFixed(3)} ms  ${(Math.random() * 1.5 + 0.5).toFixed(3)} ms  ${(Math.random() * 1.5 + 0.5).toFixed(3)} ms\n` +
                ` 2  ${target} (${target})  ${(Math.random() * 8 + 2).toFixed(3)} ms  ${(Math.random() * 8 + 2).toFixed(3)} ms  ${(Math.random() * 8 + 2).toFixed(3)} ms`
        };
    }

    _mockNslookup(domain) {
        const zone = VMConfig.matrixKey(this.device.zone);
        const whiteList = VMConfig.getDomainWhitelisted(zone);
        const isWhitelisted = whiteList.includes(domain);
        const blockedList = VMConfig.getDomainBlocked(zone);
        const isBlocked = !isWhitelisted && (blockedList.includes('*') || blockedList.includes(domain));

        if (isBlocked) {
            return {
                success: true,
                output:
                    `Server:     127.0.0.1\nAddress:    127.0.0.1#53\n\n` +
                    `** server can't find ${domain}: REFUSED\n\n` +
                    `[DNS filter: blocked by zone policy]`
            };
        }

        const fakeIp = `${50 + Math.floor(Math.random() * 150)}.${1 + Math.floor(Math.random() * 253)}.${1 + Math.floor(Math.random() * 253)}.${1 + Math.floor(Math.random() * 253)}`;
        return {
            success: true,
            output:
                `Server:     127.0.0.1\nAddress:    127.0.0.1#53\n\n` +
                `Non-authoritative answer:\nName:   ${domain}\nAddress: ${fakeIp}`
        };
    }

    _mockDig(domain) {
        const zone = VMConfig.matrixKey(this.device.zone);
        const whiteList = VMConfig.getDomainWhitelisted(zone);
        const isWhitelisted = whiteList.includes(domain);
        const blockedList = VMConfig.getDomainBlocked(zone);
        const isBlocked = !isWhitelisted && (blockedList.includes('*') || blockedList.includes(domain));
        const id = 10000 + Math.floor(Math.random() * 50000);

        if (isBlocked) {
            return {
                success: true,
                output:
                    `; <<>> DiG 9.18.18 <<>> ${domain}\n;; global options: +cmd\n;; Got answer:\n` +
                    `;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: ${id}\n` +
                    `;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0\n\n` +
                    `;; QUESTION SECTION:\n;${domain}.                  IN      A\n\n` +
                    `;; Query time: 1 msec\n;; SERVER: 127.0.0.1#53(127.0.0.1)\n\n` +
                    `[DNS filter: blocked by zone policy]`
            };
        }

        const fakeIp = `${50 + Math.floor(Math.random() * 150)}.${1 + Math.floor(Math.random() * 253)}.${1 + Math.floor(Math.random() * 253)}.${1 + Math.floor(Math.random() * 253)}`;
        return {
            success: true,
            output:
                `; <<>> DiG 9.18.18 <<>> ${domain}\n;; global options: +cmd\n;; Got answer:\n` +
                `;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: ${id}\n` +
                `;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n` +
                `;; QUESTION SECTION:\n;${domain}.                  IN      A\n\n` +
                `;; ANSWER SECTION:\n${domain}.           300     IN      A       ${fakeIp}\n\n` +
                `;; Query time: ${1 + Math.floor(Math.random() * 49)} msec\n;; SERVER: 127.0.0.1#53(127.0.0.1)`
        };
    }

    _mockCurl(url) {
        let domain;
        try {
            const withProto = url.includes('://') ? url : `https://${url}`;
            domain = new URL(withProto).hostname;
        } catch {
            return { success: false, output: `curl: (6) Could not resolve host: ${url}` };
        }

        const zone = VMConfig.matrixKey(this.device.zone);
        const whiteList = VMConfig.getDomainWhitelisted(zone);
        const isWhitelisted = whiteList.includes(domain);
        const blockedList = VMConfig.getDomainBlocked(zone);
        const isBlocked = !isWhitelisted && (blockedList.includes('*') || blockedList.includes(domain));

        if (isBlocked) {
            return {
                success: true,
                output: `curl: (6) Could not resolve host: ${domain}\n\n[DNS filter: blocked by zone policy]`
            };
        }

        if (!VMConfig.hasInternetAccess(zone)) {
            return {
                success: true,
                output: `curl: (7) Failed to connect to ${domain} port 443: Network is unreachable\n\n[Zone policy: ${zone} has no internet access]`
            };
        }

        return {
            success: true,
            output:
                `  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n` +
                `                                 Dload  Upload   Total   Spent    Left  Speed\n` +
                `100  1256  100  1256    0     0   4567      0 --:--:-- --:--:-- --:--:--  4567\n` +
                `<!DOCTYPE html>\n<html><head><title>${domain}</title></head>\n<body>...</body></html>`
        };
    }

    _appendPromptLine(command) {
        const line = document.createElement('div');
        line.className = 'vm-terminal-line';

        const promptSpan = document.createElement('span');
        promptSpan.className = 'vm-terminal-prompt';
        promptSpan.textContent = this._getPrompt();

        const cmdSpan = document.createElement('span');
        cmdSpan.className = 'vm-terminal-command';
        cmdSpan.textContent = command;

        line.appendChild(promptSpan);
        line.appendChild(cmdSpan);
        this.outputEl.appendChild(line);
    }

    _appendOutput(text, success = true) {
        if (!text) return;

        const wrapper = document.createElement('div');
        wrapper.className = 'vm-terminal-response';

        const badge = document.createElement('span');
        badge.className = 'vm-simulated-badge';
        badge.textContent = VMTerminal._('vm.terminal.simulatedBadge', '[SIMULATED]');
        wrapper.appendChild(badge);

        const content = document.createElement('pre');
        content.className = success ? 'vm-terminal-output-text' : 'vm-terminal-error-text';
        content.textContent = text;

        wrapper.appendChild(content);
        this.outputEl.appendChild(wrapper);
    }

    _clearOutput() {
        if (!this.outputEl) return;
        while (this.outputEl.firstChild) {
            this.outputEl.removeChild(this.outputEl.firstChild);
        }
        this._appendWelcome(this.outputEl);
    }
}

window.VMTerminal = VMTerminal;
