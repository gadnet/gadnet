const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'router/api/static/js/admin-dashboard-voice.js'), 'utf8');
const format = fs.readFileSync(path.join(root, 'router/api/static/js/core/format.js'), 'utf8');
let acceptDialog = true;
class Element {
    constructor(tagName = '') {
        this.tagName = tagName;
        this.dataset = {}; this.events = {}; this.children = []; this.value = '';
        this.textContent = ''; this.attributes = {}; this.disabled = false; this.isConnected = true;
        this.scrollHeight = 0; this.scrollTop = 0; this.clientHeight = 0;
        const classes = new Set();
        this.classList = {add: v => classes.add(v), remove: v => classes.delete(v),
            contains: v => classes.has(v), toggle: (v, enabled) => enabled ? classes.add(v) : classes.delete(v)};
    }
    addEventListener(name, cb) {this.events[name] = cb;}
    setAttribute(k, v) {this.attributes[k] = v;}
    removeAttribute(k) {delete this.attributes[k];}
    querySelector() {return this.summary ??= new Element();}
    get childElementCount() {return this.children.length;}
    append(...children) {
        this.children.push(...children);
        for (const child of children) child.parent = this;
        for (const child of children) {
            if (child.className === 'voice-turn-actions') {
                queueMicrotask(() => child.children[acceptDialog ? 1 : 0].events.click());
            }
        }
    }
    replaceChildren() {this.children = [];}
    contains(target) {return target === this;}
    closest() {return null;}
    hasAttribute(k) {return Object.hasOwn(this.attributes, k);}
    remove() {this.parent.children = this.parent.children.filter(node => node !== this);}
    focus() {Element.active = this;}
    showModal() {this.open = true;}
    close() {this.open = false; this.events.close();}
}
const helpOperations = 'get_status list_devices get_device list_users list_zones list_zone_devices list_policies list_internet_rules create_one_way_connection create_user disable_user enable_user assign_owner clear_owner move_device rename_device block_device authorize_device assign_policy remove_policy restore_policy pause_internet resume_internet restore_internet apply_internet_profile'.split(' ');
async function run({gate = false, confirmed = true, accept = true, failure, statusFailure = false, disabled = false, draft = '', readResult, wanReply, ruleId, language = 'pl', helpDevices, searchHelp = false, knowledgeHelp = false, deviceHelp = false, navigationHelp = false, contextUnavailable = [], validNavigation = false, deferredAudio, expectedSpeechLanguage = language} = {}) {
    acceptDialog = accept;
    const ids = new Map();
    const get = id => {if (!ids.has(id)) ids.set(id, new Element()); return ids.get(id);};
    get('gnVoiceBar').dataset.language = language;
    get('gnVoiceBar').dataset.assistantEnabled = String(!disabled);
    get('voiceCommandInput').value = draft;
    let sent = 0, verifications = 0, audioStarted = 0, cleared = 0, recorderOpened = 0;
    let speechOptions, finishSpeech, finishResume, speechAttempts = 0;
    const prompts = [];
    const confirmedTokens = [];
    const timers = new Set();
    const timeouts = new Map();
    let now = 0;
    const auth = {
        async apiCall(url, options) {
            if (url === '/voice/status') {
                if (statusFailure) throw new Error('status unavailable');
                return {enabled: !disabled, stt_ready: true};
            }
            if (url === '/voice/assistant/help') return {
                operations: searchHelp ? [...helpOperations, 'get_wan_address', 'get_dns_runtime'] : helpOperations,
                context: {devices: helpDevices, users: ['Alex'], zones: ['Goście i dom'], policies: ['DNS dla dzieci'], profiles: ['Nauka']},
                context_unavailable: contextUnavailable,
                read_examples: searchHelp ? {
                    get_wan_address: ['Jaki jest adres WAN?', 'What is the WAN IP?'],
                    get_dns_runtime: ['Sprawdź stan usług DNS', 'Check DNS service status'],
                } : {},
                knowledge_examples: knowledgeHelp ? [{
                    pl: 'Wyjaśnij bramę domyślną', en: 'Explain default gateway',
                    keywords: ['default route', 'trasa domyślna'],
                }] : [],
                navigation_examples: navigationHelp ? [{
                    pl: 'Otwórz sekcję „Blokowanie geograficzne”', en: 'Open section “Geographic blocking”',
                    keywords: ['geoblokadę', 'blocked countries'],
                }] : [],
                device_read_examples: deviceHelp ? {
                    dhcp_lease: ['Dzierżawa DHCP «Office i Lab»', 'DHCP lease for «Office i Lab»'],
                } : {},
            };
            if (url === '/voice/assistant/plan') {
                prompts.push(JSON.parse(options.body));
                assert.equal(get('voiceCommandInput').value, '');
                assert.match(get('voiceResult').textContent, language === 'pl' ? /Sprawdzam dane/ : /Checking data/);
                assert.equal(timers.size, 1);
                now += 31000;
                for (const tick of timers) tick();
                assert.equal(get('voiceCommandInput').value, '');
                assert.match(get('voiceResult').textContent, language === 'pl' ? /Sprawdzanie trwa dłużej/ : /Checking is taking longer/);
                if (failure === 'network') throw new TypeError('Failed to fetch');
                if (failure) throw Object.assign(new Error('Request failed'), {status: failure});
                if (readResult) return prompts.length > 1 && wanReply ? wanReply : readResult;
                return {requires_confirmation: true, confirmation_token: (prompts.length === 1 ? 'a' : 'b').repeat(32), message: 'Confirm', steps: ['Rename phone']};
            }
            if (url === '/voice/assistant/cancel') return {success: true};
            if (url === '/voice/tts') {
                speechOptions = options;
                speechAttempts++;
                if (deferredAudio?.startsWith('busy-') && (deferredAudio !== 'busy-play' || speechAttempts === 1)) {
                    const error_code = deferredAudio === 'busy-rate-limit' ? 'RATE_LIMITED' : 'VOICE_TTS_BUSY';
                    throw Object.assign(new Error('Busy'), {status: 429, body: {detail: {error_code}}});
                }
                return new Promise(resolve => { finishSpeech = resolve; });
            }
            if (url === '/voice/history') return {history: [{prompt: '<script>test</script>', speech_text: 'result', timestamp: '12:00'}]};
            if (url === '/voice/history/clear') {cleared++; return {history: []};}
            assert.equal(url, '/voice/assistant/confirm'); sent++;
            confirmedTokens.push(JSON.parse(options.body).confirmation_token);
            assert.equal(timers.size, 0, 'planning progress stops before confirmation');
            if (gate && sent === 1) throw Object.assign(new Error('gate'), {body: {detail: {error_code: 'VOICE_STEP_UP_REQUIRED'}}});
            if (ruleId) return {message: 'Zapisano regułę połączenia.', audio_base64: 'AA==', voice_feedback: true, details: {results: [{data: {rule_id: ruleId}}]}};
            return {message: 'Nie rozpoznano polecenia.', audio_base64: 'AA==', voice_feedback: true};
        },
        async getCSRFToken() {},
        async webauthnLogin() {verifications++; return confirmed;},
    };
    class AudioContext {
        state = deferredAudio?.startsWith('resume-') ? 'suspended' : 'running';
        destination = {};
        async resume() {
            if (this.state === 'running') return;
            await new Promise(resolve => { finishResume ??= resolve; });
            this.state = 'running';
        }
        async decodeAudioData() {return {};}
        createBufferSource() {return {connect() {}, stop() {}, start() {audioStarted++;}};}
    }
    const context = {
        window: {GadnetAuth: auth, SharedAuthService: {getInstance: () => auth}, GADNET_TIMEZONE: 'Pacific/Auckland',
            GadnetVoiceRecorder: class {
                setReady(ready) {get('micBtn').disabled = !ready;}
                async open() {recorderOpened++;}
            }},
        document: {readyState: 'complete', documentElement: {lang: language}, body: new Element(), getElementById: get, createElement: tag => new Element(tag), addEventListener() {}},
        AbortController, AudioContext, URL, atob: text => Buffer.from(text, 'base64').toString('binary'),
        setInterval: callback => {timers.add(callback); return callback;},
        clearInterval: callback => timers.delete(callback),
        setTimeout: (callback, delay) => {timeouts.set(callback, delay); return callback;},
        clearTimeout: callback => timeouts.delete(callback),
        Date: class extends Date {static now() {return now;}},
    };
    vm.createContext(context);
    vm.runInContext(format, context);
    vm.runInContext(source, context);
    assert.equal(get('voiceSettings').hidden, !disabled, 'initial state does not show a false enable prompt');
    assert.equal(get('voiceControls').hidden, disabled);
    await new Promise(setImmediate);
    if (helpDevices) {
        const info = get('voiceHelp');
        assert.match(info.attributes['aria-label'], language === 'pl' ? /Informacje i polecenia/ : /information and commands/);
        info.events.click();
        await new Promise(setImmediate);
        const dialog = context.document.body.children[0];
        assert.ok(dialog.hasAttribute('data-config-sheet'), 'information uses the shared right-hand sheet');
        assert.equal(Element.active, dialog.children[0].children[0].children[1]);
        dialog.events.click({target: dialog.children[0]});
        assert.equal(dialog.open, true, 'clicking inside keeps the sheet open');
        const elements = node => [node, ...node.children.flatMap(elements)];
        const examples = elements(dialog).filter(node => node.className === 'voice-help-example');
        if (contextUnavailable.length) {
            const names = elements(dialog).filter(node => node.tagName === 'dd');
            assert.equal(names[0].textContent, language === 'pl'
                ? 'Odczyt niedostępny. Wpisz nazwę w przykładzie.'
                : 'Could not load names. Enter a name in the example.');
            assert.equal(names[1].textContent, 'Alex');
        }
        if (navigationHelp) {
            const search = elements(dialog).find(node => node.id === 'voiceHelpSearch');
            search.value = language === 'pl' ? 'geoblokade' : 'blocked countries';
            search.events.input();
            const rows = elements(dialog).filter(node => node.tagName === 'li' && !node.hidden);
            assert.equal(rows.length, 1);
            const example = rows[0].children[0];
            assert.equal(example.dataset.operation, undefined);
            assert(elements(dialog).some(node => node.textContent === (language === 'pl' ? 'Gdzie w panelu' : 'Find in the admin panel')));
            example.events.click();
            assert.equal(get('voiceCommandInput').value, language === 'pl'
                ? 'Otwórz sekcję „Blokowanie geograficzne”' : 'Open section “Geographic blocking”');
            assert.equal(Element.active, get('voiceCommandInput'));
            assert.equal(prompts.length, 0);
            return;
        }
        if (deviceHelp) {
            const search = elements(dialog).find(node => node.id === 'voiceHelpSearch');
            search.value = 'dhcp office';
            search.events.input();
            const rows = elements(dialog).filter(node => node.tagName === 'li' && !node.hidden);
            assert.equal(rows.length, 1);
            assert(elements(dialog).some(node => node.textContent === (language === 'pl' ? 'Diagnoza urządzenia' : 'Device diagnostics')));
            rows[0].children[0].events.click();
            assert.equal(get('voiceCommandInput').value, language === 'pl' ? 'Dzierżawa DHCP «Office i Lab»' : 'DHCP lease for «Office i Lab»');
            assert.equal(Element.active, get('voiceCommandInput'));
            assert.equal(prompts.length, 0);
            return;
        }
        if (knowledgeHelp) {
            const search = elements(dialog).find(node => node.id === 'voiceHelpSearch');
            search.value = 'default route';
            search.events.input();
            const rows = elements(dialog).filter(node => node.tagName === 'li' && !node.hidden);
            assert.equal(rows.length, 1);
            const topic = rows[0].children[0];
            assert.equal(topic.dataset.operation, undefined);
            assert(elements(dialog).some(node => node.textContent === (language === 'pl' ? 'Sieci i bezpieczeństwo' : 'Networking and security')));
            topic.events.click();
            assert.equal(get('voiceCommandInput').value, language === 'pl' ? 'Wyjaśnij bramę domyślną' : 'Explain default gateway');
            assert.equal(Element.active, get('voiceCommandInput'));
            assert.equal(prompts.length, 0);
            return;
        }
        if (searchHelp) {
            const search = elements(dialog).find(node => node.id === 'voiceHelpSearch');
            const rows = elements(dialog).filter(node => node.tagName === 'li');
            search.value = language === 'pl' ? 'uslug DNS' : 'DNS service';
            search.events.input();
            const visible = rows.filter(node => !node.hidden);
            assert.deepEqual(visible.map(row => row.children.at(-1).dataset.operation), ['get_dns_runtime']);
            search.value = 'unmatched example';
            search.events.input();
            const empty = elements(dialog).find(node => node.attributes.role === 'status');
            assert.equal(empty.hidden, false);
            search.value = 'WAN';
            search.events.input();
            assert.equal(empty.hidden, true);
            const wan = examples.find(node => node.dataset.operation === 'get_wan_address');
            wan.events.click();
            assert.equal(get('voiceCommandInput').value, language === 'pl' ? 'Jaki jest adres WAN?' : 'What is the WAN IP?');
            assert.equal(Element.active, get('voiceCommandInput'));
            assert.equal(prompts.length, 0);
            return;
        }
        assert.deepEqual(new Set(examples.map(node => node.dataset.operation)), new Set(helpOperations));
        const connections = examples.filter(node => node.dataset.operation === 'create_one_way_connection');
        assert.equal(connections.length, 3);
        const allTraffic = connections[0];
        assert.ok(allTraffic.textContent.includes(`«${helpDevices[0]}»`));
        const peer = helpDevices[2] ?? (language === 'pl' ? 'drugie urządzenie' : 'second device');
        assert.ok(allTraffic.textContent.includes(`«${peer}»`));
        allTraffic.events.click();
        assert.equal(get('voiceCommandInput').value, allTraffic.textContent);
        assert.equal(prompts.length, 0, 'choosing an example does not send it');
        assert.equal(info.disabled, false);
        assert.equal(Element.active, get('voiceCommandInput'));
        info.events.click();
        const reopened = context.document.body.children[0];
        reopened.events.click({target: reopened});
        assert.equal(Element.active, info, 'dismissing the sheet restores focus to its trigger');
        return examples.map(node => ({
            operation: node.dataset.operation,
            prompt: node.textContent,
            language,
        }));
    }
    if (statusFailure || disabled) {
        assert.equal(get('voiceSettings').hidden, !disabled);
        assert.equal(get('voiceControls').hidden, disabled);
        assert.equal(get('micBtn').disabled, true);
        if (statusFailure && !draft) assert.match(get('voiceResult').textContent, /Nie udało się sprawdzić/);
        if (draft) assert.equal(get('voiceCommandInput').value, draft, 'status failures preserve the command being typed');
        return;
    }
    assert.equal(get('micBtn').disabled, false, 'router STT readiness enables the microphone');
    get('micBtn').events.click();
    assert.equal(recorderOpened, 1, 'microphone opens the local recorder');
    get('voiceCommandInput').value = 'test';
    await get('gnVoiceBar').events.submit({preventDefault() {}});
    assert.equal(get('voiceCommandInput').value, '');
    assert.equal(get('voiceCommandInput').readOnly, false);
    assert.equal(get('gnVoiceBar').classList.contains('voice-checking'), false);
    assert.equal(timers.size, 0, 'progress timer stops after success or failure');
    assert.equal(get('voiceResult').textContent, '', 'completed commands leave the live region empty');
    const transcript = get('voiceConversation');
    const result = transcript.children.at(-1);
    assert.equal(transcript.children[0].className, 'voice-turn voice-turn--user');
    assert.equal(transcript.children[0].children[1].textContent, 'test');
    assert.equal(result.children[0].children[0].textContent, language === 'pl' ? 'Asystent' : 'Assistant');
    const sentTime = transcript.children[0].children[0].children[1];
    const received = result.children[0].children[1];
    assert.equal(sentTime.tagName, 'time');
    assert.equal(sentTime.dateTime, '1970-01-01T00:00:00.000Z');
    const replanned = gate && accept && confirmed;
    assert.equal(received.dateTime, new Date(replanned ? 62000 : 31000).toISOString());
    const formatter = new Intl.DateTimeFormat(language === 'pl' ? 'pl-PL' : 'en-US', {
        dateStyle: 'short', timeStyle: 'medium', timeZone: 'Pacific/Auckland', hour12: false
    });
    assert.equal(sentTime.textContent, formatter.format(0));
    assert.equal(received.textContent, formatter.format(replanned ? 62000 : 31000));
    assert.equal(context.document.body.children.length, 0, 'the conversation does not open additional dialogs');
    if (deferredAudio) {
        assert.equal(result.children[1].textContent, readResult.message);
        assert.equal(audioStarted, 0, 'text is displayed while speech is pending');
        if (deferredAudio.startsWith('busy-')) {
            await new Promise(setImmediate);
            assert.equal(speechAttempts, 1, 'speech starts with one request');
            if (deferredAudio === 'busy-rate-limit') {
                assert.equal(timeouts.size, 0, 'other 429 responses are excluded from speech retries');
                return;
            }
            assert.deepEqual([...timeouts.values()], [1000], 'busy speech schedules a retry');
            if (deferredAudio === 'busy-cancel') {
                get('voiceCommandInput').value = 'WAN';
                await get('gnVoiceBar').events.submit({preventDefault() {}});
                assert.equal(timeouts.size, 0, 'a newer prompt cancels the retry timer');
                assert.equal(speechAttempts, 1);
                assert.equal(audioStarted, 0);
                return;
            }
            const delays = deferredAudio === 'busy-play' ? [1000] : [1000, 2000, 3000, 4000];
            for (const delay of delays) {
                assert.deepEqual([...timeouts.values()], [delay]);
                timeouts.keys().next().value();
                await new Promise(setImmediate);
            }
            assert.equal(speechAttempts, 1 + delays.length);
            assert.equal(timeouts.size, 0);
            if (deferredAudio === 'busy-exhausted') {
                assert.match(get('voiceResult').textContent, /still busy/);
                assert.equal(audioStarted, 0);
                return;
            }
        }
        if (deferredAudio.startsWith('resume-')) {
            assert.equal(speechOptions, undefined, 'speech waits for audio to resume');
            if (deferredAudio === 'resume-cancel') {
                get('voiceCommandInput').value = 'WAN';
                await get('gnVoiceBar').events.submit({preventDefault() {}});
            }
            finishResume();
            await new Promise(setImmediate);
            if (deferredAudio === 'resume-cancel') {
                assert.equal(speechOptions, undefined, 'replacement cancels speech waiting for audio');
                return;
            }
            assert(speechOptions, 'speech is requested after audio resumes');
        }
        assert.equal(speechOptions.headers.Accept, 'application/json');
        assert.deepEqual(JSON.parse(speechOptions.body), {text: readResult.speech_text, language: expectedSpeechLanguage});
        if (deferredAudio === 'cancel') {
            get('voiceCommandInput').value = 'WAN';
            await get('gnVoiceBar').events.submit({preventDefault() {}});
            assert(speechOptions.signal.aborted, 'a newer question cancels pending speech');
        }
        finishSpeech({audio_base64: 'AA=='});
        await new Promise(setImmediate);
        assert.equal(audioStarted, deferredAudio === 'cancel' ? 0 : 1);
        return;
    }
    if (failure) {
        assert.equal(sent, 0);
        assert.equal(audioStarted, 0);
        assert.equal(transcript.children.length, 2);
        const expected = {504: /przekroczyło czas/, 503: /niedostępny/, network: /Utracono połączenie z ruterem/};
        assert.match(result.children[1].textContent, expected[failure]);
        return;
    }
    if (readResult) {
        assert.equal(transcript.children.length, 2);
        if (readResult.message.includes('```')) {
            assert.equal(result.children[1].textContent, 'Wynik');
            assert.equal(result.children[2].tagName, 'pre');
            assert.equal(result.children[2].children[0].tagName, 'code');
            assert.equal(result.children[2].children[0].textContent, '<script>example</script>');
            return;
        }
        assert.equal(result.children[1].textContent, readResult.message);
        assert.equal(get('voiceCommandInput').placeholder, language === 'pl' ? 'Zapytaj o ruter…' : 'Ask about the router…');
        assert.equal(sent, 0, 'read results need no confirmation');
        if (readResult.details.sources) {
            const links = result.children[2].children;
            assert.equal(links.length, 2);
            assert.equal(links[0].children[0].href, 'https://csrc.nist.gov/');
            assert.equal(links[0].children[0].textContent, 'NIST');
            assert.equal(links[0].children[0].rel, 'noopener noreferrer');
            assert.equal(links[1].children[0].href, '/docs');
            assert.equal(links[1].children[0].textContent, 'GADNET API');
            assert.equal(links[1].children[0].target, '_blank');
            assert.equal(links[1].children[0].rel, 'noopener noreferrer');
            return;
        }
        if (readResult.details.navigation) {
            const navigation = readResult.details.navigation;
            if (validNavigation) {
                const link = result.children[2].children[0];
                assert.equal(link.href, navigation.path);
                assert.equal(link.textContent, navigation.label);
                if (navigation.path === '/admin/onboarding-page?view=signin') {
                    assert.equal(link.target, '_blank');
                    assert.equal(link.rel, 'noopener noreferrer');
                    assert.equal(link.hasAttribute('data-router-skip'), true);
                }
            } else {
                assert.equal(result.children.length, 2, 'reject non-panel links');
            }
            return;
        }
        const pairedCounts = readResult.details.results[1]?.data?.zone_assignment_counts;
        if (pairedCounts) {
            assert.equal(result.children.length, 4, 'both reads render in one turn');
            const zoneList = result.children[2].children;
            const assignmentList = result.children[3].children;
            assert.equal(zoneList.length, 2);
            assert.equal(assignmentList.length, 2);
            assert.equal(zoneList[0].children[0].textContent, 'Office');
            assert.equal(zoneList[0].children.length, 1, 'a saved zone name has no implied count');
            assert.equal(assignmentList[0].children[0].textContent, 'Office');
            assert.equal(assignmentList[0].children[1].children[1].textContent, '0');
            assert.equal(assignmentList[1].children[1].children[1].textContent, language === 'pl' ? 'Brak odczytu' : 'Unavailable');
            return;
        }
        const zoneCounts = readResult.details.results[0].data;
        if (Array.isArray(zoneCounts.lan_ipv4_addresses)) {
            const row = result.children[2].children[0];
            assert.equal(row.children[0].textContent, 'br-lan');
            assert.equal(row.children[1].children[1].children[0].textContent, '192.0.2.1/24');
            return;
        }
        if (Array.isArray(zoneCounts.online_device_rows)) {
            const devices = result.children[2].children;
            assert.equal(devices.length, 1);
            assert.equal(devices[0].children[0].textContent, '<img src=x onerror=alert(1)>');
            assert.equal(devices[0].children[1].children[1].textContent, language === 'pl' ? 'Zaufana' : 'Trusted');
            return;
        }
        if (zoneCounts.zone_assignment_counts || zoneCounts.zone_online_counts) {
            const zones = result.children[2].children;
            const online = Boolean(zoneCounts.zone_online_counts);
            const recent = zoneCounts.basis === 'recent_device_discovery';
            const label = online
                ? (recent ? (language === 'pl' ? 'Ostatnio widziane' : 'Recently seen')
                    : (language === 'pl' ? 'Urządzenia online' : 'Devices online'))
                : (language === 'pl' ? 'Zapisane przypisania' : 'Recorded assignments');
            assert.equal(zones.length, 2);
            assert.equal(zones[0].children[0].textContent, '<img src=x onerror=alert(1)>');
            assert.equal(zones[0].children[1].children[0].textContent, label);
            assert.equal(zones[0].children[1].children[1].textContent, '0');
            const second = online ? '2' : (language === 'pl' ? 'Brak odczytu' : 'Unavailable');
            assert.equal(zones[1].children[1].children[1].textContent, second);
            return;
        }
        if (readResult.details.results[0].data[0]?.devices) {
            const zones = result.children[2].children;
            assert.equal(zones[0].children[0].textContent, 'Zaufana');
            assert.equal(zones[0].children[1].children[0].children[0].textContent, 'Przełącznik');
            assert.equal(zones[1].children[0].textContent, 'Dla gości');
            assert.equal(zones[1].children[1].textContent, language === 'pl' ? 'Brak urządzeń' : 'No devices');
            return;
        }
        if (readResult.details.results[0].data.status) {
            assert.equal(result.children.length, 2, 'network status uses the message, without a device list');
            return;
        }
        const walk = element => [element, ...element.children.flatMap(walk)];
        const nodes = walk(transcript);
        assert.equal(nodes.some(node => node.tagName === 'pre'), false, 'results never expose raw JSON');
        assert(nodes.some(node => node.textContent === '<img src=x onerror=alert(1)>'), 'device names remain plain text');
        assert(nodes.some(node => node.tagName === 'code' && node.textContent === '192.0.2.10'));
        const addressBasis = readResult.details.results[0].data.ip_basis;
        if (addressBasis === 'cached_inventory' || addressBasis === 'device_discovery') {
            const label = addressBasis === 'cached_inventory'
                ? (language === 'pl' ? 'Ostatni znany adres IP' : 'Last known IP address')
                : (language === 'pl' ? 'Ostatnio zaobserwowany adres IP' : 'Last observed IP address');
            assert(nodes.some(node => node.tagName === 'dt' && node.textContent === label));
        }
        assert(nodes.some(node => node.textContent === 'Zaufana'));
        assert.equal(nodes.some(node => node.tagName === 'ol'), false, 'read results do not render an empty plan');
        context.document.documentElement.lang = 'en';
        context.window.GADNET_TIMEZONE = 'America/New_York';
        const nextPrompt = wanReply ? 'Jaki jest adres WAN?' : 'A w jakiej jest strefie?';
        get('voiceCommandInput').value = nextPrompt;
        await get('gnVoiceBar').events.submit({preventDefault() {}});
        assert.equal(transcript.children.length, 4);
        assert.equal(prompts[1].conversation_id, prompts[0].conversation_id);
        assert.equal(prompts[1].prompt, nextPrompt);
        const secondReply = transcript.children[3];
        assert.equal(secondReply.children[1].textContent, (wanReply || readResult).message);
        if (wanReply) assert.equal(secondReply.children.length, 2, 'WAN replies do not keep the previous device card');
        assert.equal(secondReply.children[0].children[1].textContent, new Intl.DateTimeFormat('en-US', {
            dateStyle: 'short', timeStyle: 'medium', timeZone: 'America/New_York', hour12: false
        }).format(62000));
        return;
    }
    assert.equal(verifications, gate && accept ? 1 : 0);
    assert.equal(sent, !accept ? 0 : gate && confirmed ? 2 : 1);
    await new Promise(setImmediate);
    assert.equal(audioStarted, !accept || gate && !confirmed ? 0 : 1);
    assert.equal(transcript.children.length, replanned ? 4 : 3, 'each revised plan is shown for review');
    if (replanned) {
        assert.equal(prompts.length, 2);
        assert.equal(prompts[1].prompt, prompts[0].prompt);
        assert.deepEqual(confirmedTokens, ['a'.repeat(32), 'b'.repeat(32)]);
    }
    assert.equal(transcript.children[1].children[2].children[0].textContent, 'Rename phone');
    assert.match(result.children[1].textContent, !accept ? /Anulowano/ : ruleId ? /Zapisano regułę/ : confirmed ? /Nie rozpoznano/ : /anulowane/);
    if (ruleId) {
        const fields = result.children[2].children[0].children[0].children;
        assert.equal(fields[0].textContent, 'Identyfikator reguły');
        assert.equal(fields[1].children[0].tagName, 'code');
        assert.equal(fields[1].children[0].textContent, ruleId);
    }
    const menu = get('voiceHistoryMenu'); menu.open = true; menu.events.toggle();
    await new Promise(setImmediate);
    assert.equal(get('voiceHistoryList').children[0].children[0].textContent, '<script>test</script>');
    await get('voiceHistoryClear').events.click();
    assert.equal(cleared, 1);
    assert.match(get('voiceHistoryList').children[0].textContent, /Brak/);
}
(async () => {
    if (process.argv.includes('--navigation-catalog')) {
        const catalog = JSON.parse(fs.readFileSync(0, 'utf8'));
        for (const {language, navigation} of catalog) {
            await run({
                language,
                validNavigation: true,
                readResult: {success: true, message: navigation.label, details: {navigation}},
            });
        }
        console.log(`PASS: rendered ${catalog.length} navigation replies`);
        return;
    }
    const helpDevices = ['Laptop i dom', 'LAPTOP I DOM', 'Pracownia TCP 8443'];
    const polishHelp = await run({helpDevices});
    const englishHelp = await run({helpDevices, language: 'en'});
    await run({helpDevices: ['Laptop i dom']});
    if (process.argv.includes('--help-examples')) {
        console.log(JSON.stringify([...polishHelp, ...englishHelp]));
        return;
    }
    await run({helpDevices, searchHelp: true});
    await run({helpDevices, searchHelp: true, language: 'en'});
    await run({helpDevices, knowledgeHelp: true});
    await run({helpDevices, knowledgeHelp: true, language: 'en'});
    await run({helpDevices, deviceHelp: true});
    await run({helpDevices, deviceHelp: true, language: 'en'});
    await run({helpDevices, navigationHelp: true});
    await run({helpDevices, navigationHelp: true, language: 'en'});
    await run({helpDevices: [], navigationHelp: true, contextUnavailable: ['devices']});
    await run({helpDevices: [], navigationHelp: true, contextUnavailable: ['devices'], language: 'en'});
    await run(); await run({gate: true}); await run({gate: true, confirmed: false}); await run({accept: false});
    await run({ruleId: 'conn_test_admin'});
    await run({failure: 503}); await run({failure: 504});
    await run({failure: 'network'});
    await run({statusFailure: true}); await run({disabled: true});
    await run({statusFailure: true, draft: 'Przenieś telefon admina'});
    await run({readResult: {success: true, message: 'Źródła', details: {sources: [
        {label: 'NIST', url: 'https://csrc.nist.gov/'},
        {label: 'Unsafe', url: 'javascript:alert(1)'},
        {label: 'Credentials', url: 'https://name:password@csrc.nist.gov/'},
        {label: 'Invalid', url: 'text'},
        {label: 'Local endpoint', url: '/admin/api/config/reset-defaults'},
        {label: 'Protocol-relative', url: '//example.net/docs'},
        {label: 'GADNET API', url: '/docs'},
    ]}}});
    for (const [path, validNavigation] of [
        ['/admin/certificates', true],
        ['/admin/anomaly#anomaly-ips-blocked-label', true],
        ['/admin/settings#settings-maintenance', true],
        ['/admin/settings#settings-section-security_rate_limits', true],
        ['/admin/remote-network#rn-peers-section', true],
        ['/admin/dns-filter#upstream', true],
        ['/admin/certificates#issued', true],
        ['/admin/?tab=home', true],
        ['/admin/?tab=start', true],
        ['/admin/?tab=rules', true],
        ['/admin/?tab=stats', true],
        ['/admin/?view=aura', true],
        ['/auth/emergency-recovery', true],
        ['/admin/onboarding-page?view=signin', true],
        ['/admin/onboarding-page?view=signin&redirect=https://example.org/', false],
        ['/admin/onboarding-page?view=unknown', false],
        ['/auth/emergency-recovery?alternate=true', false],
        ['/auth/emergency-recovery/extra', false],
        ['/auth/login', false],
        ['//example.org/auth/emergency-recovery', false],
        ['/admin/?tab=unknown', false],
        ['/admin/?tab=people', false],
        ['/admin/?tab=rules&force=1', false],
        ['/admin/?tab=rules#test', false],
        ['/admin/?tab=home\n', false],
        ['//example.org/admin', false],
        ['/admin/../unsafe', false],
        ['/admin/anomaly#https://example.org/', false],
        ['/admin/anomaly#%0aexample', false],
        ['/admin/settings#settings-section-security_rate_limits/../../outside', false],
        ['/admin/anomaly?tab=events#anomaly-alerts-label', false],
    ]) {
        await run({validNavigation, readResult: {success: true, message: 'Otwórz panel', details: {
            navigation: {label: 'Certyfikaty', path},
        }}});
    }
    for (const data of [[{name: '<img src=x onerror=alert(1)>', ip: '192.0.2.10', zone: 'trusted', mac: '02:00:00:00:00:01'}], {name: '<img src=x onerror=alert(1)>', ip: '192.0.2.10', zone: 'trusted', mac: '02:00:00:00:00:01'}]) {
        await run({
            readResult: {success: true, message: 'Urządzenia: 1', details: {results: [{success: true, data}]}},
            wanReply: {success: true, message: 'Adres IPv4 WAN routera (eth0): 198.51.100.10.', details: {results: [{data: {wan_ip: '198.51.100.10', wan_interface: 'eth0'}}]}},
        });
    }
    for (const basis of ['cached_inventory', 'device_discovery']) {
        await run({readResult: {success: true, message: 'Adres urządzenia', details: {results: [{data: {
            name: '<img src=x onerror=alert(1)>', ip: '192.0.2.10', zone: 'trusted', ip_basis: basis
        }}]}}});
    }
    await run({readResult: {success: true, message: 'Internet działa.\nDNS: OK · HTTPS: OK\nUrządzenia w sieci online: 4 z 9', details: {results: [{data: {status: 'online'}}]}}});
    for (const deferredAudio of ['play', 'cancel', 'resume-play', 'resume-cancel', 'busy-play', 'busy-cancel', 'busy-exhausted', 'busy-rate-limit']) {
        await run({
            language: 'en', deferredAudio,
            readResult: {success: true, message: 'Internet is up.', speech_text: 'Internet is up.', speech_pending: true},
            wanReply: {success: true, message: 'WAN address'},
        });
    }
    for (const [language, expectedSpeechLanguage, message] of [
        ['pl', 'en', 'Admin panel access'],
        ['en', 'pl', 'Dostęp do panelu administratora'],
    ]) {
        await run({
            language, expectedSpeechLanguage, deferredAudio: 'play',
            readResult: {
                success: true, message, speech_text: message, speech_pending: true, speech_language: expectedSpeechLanguage,
            },
        });
    }
    const zoneDetails = {results: [{data: [
        {name: 'Zaufana', devices: [{name: 'Przełącznik', zone: 'trusted', ip: '192.0.2.10'}]},
        {name: 'Dla gości', devices: []}
    ]}]};
    await run({readResult: {success: true, message: 'Urządzenia według stref.', details: zoneDetails}});
    await run({language: 'en', readResult: {success: true, message: 'Devices by zone.', details: zoneDetails}});
    await run({readResult: {success: true, message: 'Adres routera w LAN', details: {results: [{data: {
        lan_ipv4_addresses: [{interface: 'br-lan', address: '192.0.2.1', prefix_length: 24}],
    }}]}}});
    for (const language of ['pl', 'en']) {
        await run({language, readResult: {success: true, message: 'Online', details: {results: [{data: {
            online_device_rows: [{name: '<img src=x onerror=alert(1)>', zone: 'trusted'}],
        }}]}}});
    }
    const assignmentDetails = {results: [{data: {zone_assignment_counts: [
        {id: 'guest', name: '<img src=x onerror=alert(1)>', device_count: 0},
        {id: 'trusted', name: 'Zaufana', device_count: null},
    ]}}]};
    await run({readResult: {success: true, message: 'Zapisane przypisania urządzeń', details: assignmentDetails}});
    await run({language: 'en', readResult: {success: true, message: 'Recorded device assignments', details: assignmentDetails}});
    const savedZones = [{id: 'office', name: 'Office'}, {id: 'guest', name: 'Guest'}];
    const pairedZoneRead = {results: [
        {data: savedZones},
        {data: {zone_assignment_counts: [
            {...savedZones[0], device_count: 0},
            {...savedZones[1], device_count: null},
        ]}},
    ]};
    for (const [language, message] of [
        ['pl', 'Strefy: 2; Zapisane przypisania urządzeń'],
        ['en', 'Zones: 2; Recorded device assignments'],
    ]) {
        await run({language, readResult: {success: true, message, details: pairedZoneRead}});
    }
    const onlineDetails = {results: [{data: {zone_online_counts: [
        {name: '<img src=x onerror=alert(1)>', online_count: 0},
        {name: 'Trusted', online_count: 2},
    ]}}]};
    await run({readResult: {success: true, message: 'Urządzenia online w strefach', details: onlineDetails}});
    await run({language: 'en', readResult: {success: true, message: 'Online devices by zone', details: onlineDetails}});
    const recentDetails = {results: [{data: {
        ...onlineDetails.results[0].data,
        basis: 'recent_device_discovery',
    }}]};
    await run({readResult: {success: true, message: 'Ostatnio widziane urządzenia', details: recentDetails}});
    await run({language: 'en', readResult: {success: true, message: 'Recently seen devices', details: recentDetails}});
    await run({readResult: {success: true, message: 'Wynik\n```text\n<script>example</script>\n```'}});
    assert(!source.includes('speechSynthesis'));
    const form = fs.readFileSync(path.join(root, 'router/api/templates/partials/admin_dashboard_voice.html'), 'utf8');
    assert.match(form, /id="voiceConversation"[^>]*role="log"/);
    assert.match(form, /id="voiceResult"[^>]*role="status"/);
    const dashboard = fs.readFileSync(path.join(root, 'router/api/templates/admin_dashboard_aura.html'), 'utf8');
    assert.match(dashboard, /id="aura-agent-dialog"[^\n]+data-config-sheet/);
    console.log('PASS: continuous conversation, inline data and confirmation, passkey, audio and history');
})().catch(error => {console.error(error); process.exitCode = 1;});
