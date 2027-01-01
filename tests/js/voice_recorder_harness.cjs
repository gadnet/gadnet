const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '../..');
for (const rate of [16000, 44100, 48000]) {
    const chunks = []; let Processor;
    let flushed = false;
    class AudioWorkletProcessor {port = {postMessage: buffer => {
        if (buffer?.type === 'flushed') flushed = true;
        else chunks.push(new Int16Array(buffer));
    }};}
    vm.runInNewContext(fs.readFileSync(path.join(root, 'router/api/static/js/voice-recorder-worklet.js'), 'utf8'), {
        AudioWorkletProcessor, sampleRate: rate, registerProcessor: (name, type) => {Processor = type;},
    });
    const processor = new Processor();
    const input = new Float32Array(rate).fill(.5);
    for (let i = 0; i < input.length; i += 128) processor.process([[input.subarray(i, i + 128)]]);
    assert.equal(chunks.reduce((n, chunk) => n + chunk.length, 0), 16000);
    assert.equal(chunks[0][0], 16384);
    processor.process([[new Float32Array(128).fill(.5)]]);
    processor.port.onmessage({data: {type: 'flush'}});
    assert.equal(flushed, true);
    assert(chunks.reduce((n, chunk) => n + chunk.length, 0) > 16000, 'flush preserves the last incomplete audio chunk');
}
class Element {
    constructor() {this.events = {}; this.value = ''; this.maxLength = 1024; this.style = {setProperty() {}}; this.classList = {add() {}, remove() {}};}
    addEventListener(name, fn) {this.events[name] = fn;}
    showModal() {this.open = true;}
    close() {this.open = false; this.events.close?.();}
    focus() {}
}
async function lifecycle(cancelDuringPermission, expire = false, cancelConnecting = false, unavailable = false, approveLive = false, cancelApproval = false) {
    const elements = new Map();
    const el = id => {if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id);};
    let resolvePermission, tracksStopped = 0, frames = 0, tickets = 0, now = 0, submissions = 0;
    const timers = new Set();
    const permission = new Promise(resolve => {resolvePermission = resolve;});
    class Node {
        connect() {} disconnect() {} gain = {};
        port = {postMessage: () => queueMicrotask(() => this.port.onmessage({data: {type: 'flushed'}}))};
    }
    class WebSocket {
        static OPEN = 1;
        readyState = 0; bufferedAmount = 0;
        constructor(url) {
            assert.equal(url, 'wss://router.test/admin/api/voice/stream');
            queueMicrotask(() => {this.readyState = 1; this.onopen();});
        }
        send(data) {
            if (data === 'stop') {
                queueMicrotask(() => {this.onmessage({data: JSON.stringify({type: 'transcript', text: 'Sprawdź internet', final: true})}); this.close();});
            } else if (typeof data === 'string') {
                assert.equal(JSON.parse(data).ticket, 'test-ticket');
                queueMicrotask(() => {
                    if (cancelConnecting) el('voiceCaptureDialog').close();
                    else this.onmessage({data: JSON.stringify({type: 'ready', max_seconds: 30})});
                });
            } else {
                frames++;
                assert.equal(data.byteLength, 3200);
                this.onmessage({data: JSON.stringify({type: 'transcript', text: 'Sprawdź', final: false})});
            }
        }
        close() {this.readyState = 3; this.onclose?.();}
    }
    class AudioContext {
        state = 'running'; audioWorklet = {addModule: async () => {}}; destination = {};
        createMediaStreamSource() {return new Node();} createGain() {return new Node();}
        async resume() {} async close() {this.state = 'closed';}
    }
    const window = {isSecureContext: true, AudioWorkletNode: Node, WebSocket, location: {href: 'https://router.test/admin/'}, addEventListener() {}};
    const context = {window, navigator: {mediaDevices: {getUserMedia: () => permission}}, AudioContext, AudioWorkletNode: Node,
        document: {getElementById: el}, setTimeout, clearTimeout, URL, WebSocket, Date: {now: () => now},
        setInterval: callback => {timers.add(callback); return callback;},
        clearInterval: callback => timers.delete(callback)};
    vm.runInNewContext(fs.readFileSync(path.join(root, 'router/api/static/js/voice-recorder.js'), 'utf8'), context);
    const auth = {async apiCall(endpoint) {
        assert.equal(endpoint, '/voice/stream-ticket'); tickets++;
        if (unavailable) throw Object.assign(new Error('Request failed'), {status: 503});
        return {ticket: 'test-ticket'};
    }};
    const bar = {dataset: {recorderWorklet: '/worklet.js'}, requestSubmit() {
        submissions++;
        assert.equal(el('input').value, approveLive ? 'Sprawdź' : 'Sprawdź internet');
        assert.equal(el('voiceCaptureDialog').open, false);
    }};
    const recorder = new window.GadnetVoiceRecorder({auth, bar, input: el('input'), language: 'pl', onStatus() {}});
    recorder.setReady(true);
    assert.equal(el('micBtn').disabled, false);
    const opening = recorder.open();
    if (cancelDuringPermission) el('voiceCaptureDialog').close();
    resolvePermission({getTracks: () => [{stop() {tracksStopped++;}}]});
    await opening;
    if (cancelDuringPermission || cancelConnecting || unavailable) {
        assert.equal(tracksStopped, 1); assert.equal(recorder.recording, false);
        assert.equal(timers.size, 0);
        if (unavailable) assert.match(el('voiceCaptureStatus').textContent, /niedostępne/);
        return;
    }
    assert.equal(recorder.recording, true);
    assert.match(el('voiceCaptureCountdown').textContent, /0:30/);
    recorder.receive(new Int16Array(1600).fill(1000));
    assert.equal(frames, 1, 'audio is sent immediately without a polling interval');
    assert.equal(el('voiceLiveTranscript').value, 'Sprawdź', 'partial transcript appears before stopping');
    assert.equal(submissions, 0, 'partial speech never sends a command');
    if (approveLive) {
        if (cancelApproval) el('voiceCaptureDialog').close();
        const first = recorder.use();
        const second = recorder.use();
        assert.equal(submissions, cancelApproval ? 0 : 1, 'approved visible text is submitted synchronously without waiting for ASR');
        await Promise.all([first, second]);
        assert.equal(submissions, cancelApproval ? 0 : 1, 'live approval sends the reviewed text once, and cancellation sends nothing');
        assert.equal(tracksStopped, 1);
        assert.equal(timers.size, 0);
        return;
    }
    now = expire ? 30000 : 5000;
    recorder.updateCountdown();
    assert.match(el('voiceCaptureCountdown').textContent, expire ? /0:00/ : /0:25/);
    if (expire) await recorder.stopping;
    else await recorder.stop();
    assert.equal(tracksStopped, 1);
    assert.equal(el('voiceLiveTranscript').value, 'Sprawdź internet');
    assert.equal(submissions, 0, 'the transcript still requires review');
    el('voiceLiveTranscript').value = ' ';
    await recorder.use();
    assert.equal(submissions, 0);
    el('voiceLiveTranscript').value = 'x'.repeat(1025);
    await recorder.use();
    assert.equal(submissions, 0);
    assert.equal(el('voiceCaptureDialog').open, true);
    el('voiceLiveTranscript').value = 'Sprawdź internet';
    await Promise.all([recorder.use(), recorder.use()]);
    assert.equal(submissions, 1, 'confirming the text submits once without another Send click');
    await recorder.use();
    assert.equal(submissions, 1, 'closed dialogs cannot resubmit');
    assert.equal(el('input').value, 'Sprawdź internet');
    assert.equal(tickets, 1);
    assert.equal(timers.size, 0);
    assert.equal(el('voiceCaptureDialog').open, false);
}
(async () => {
    await lifecycle(false); await lifecycle(true); await lifecycle(false, true);
    await lifecycle(false, false, true); await lifecycle(false, false, false, true);
    await lifecycle(false, false, false, false, true);
    await lifecycle(false, false, false, false, true, true);
    console.log('PASS: PCM resampling, immediate streaming, countdown, stop/use and cancellation');
})()
    .catch(error => {console.error(error); process.exitCode = 1;});
