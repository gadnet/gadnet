(() => {
    'use strict';
    class GadnetVoiceRecorder {
        constructor({auth, bar, input, language, onStatus}) {
            Object.assign(this, {auth, bar, input, language, onStatus});
            this.el = id => document.getElementById(id);
            this.copy = (pl, en) => language === 'pl' ? pl : en;
            this.dialog = this.el('voiceCaptureDialog');
            this.transcript = this.el('voiceLiveTranscript');
            this.status = this.el('voiceCaptureStatus');
            this.ready = false;
            this.recording = false;
            this.session = 0;
            this.el('voiceCaptureTitle').textContent = this.copy('Polecenie głosowe', 'Voice command');
            this.el('voiceTranscriptLabel').textContent = this.copy('Rozpoznawany tekst', 'Live transcript');
            this.el('voiceCaptureNote').textContent = this.copy(
                'Dźwięk jest przesyłany na bieżąco do rutera. Przycisk „Zatwierdź i wyślij” wysyła widoczny tekst od razu. Sprawdź, czy zawiera całe polecenie.',
                'Audio streams directly to your router. Confirm and send submits the visible text immediately. Check that it contains the whole command.'
            );
            this.el('voiceCaptureCancel').textContent = this.copy('Anuluj', 'Cancel');
            this.el('voiceCaptureStop').textContent = this.copy('Zatrzymaj', 'Stop');
            this.el('voiceCaptureUse').textContent = this.copy('Zatwierdź i wyślij', 'Confirm and send');
            for (const id of ['voiceCaptureClose', 'voiceCaptureCancel']) {
                this.el(id).addEventListener('click', () => this.dialog.close());
            }
            this.dialog.addEventListener('close', () => { this.session++; void this.release(); });
            this.el('voiceCaptureStop').addEventListener('click', () => void this.stop());
            this.el('voiceCaptureUse').addEventListener('click', () => void this.use());
            window.addEventListener('pagehide', () => void this.release());
        }
        setReady(ready) {
            this.ready = Boolean(ready && window.isSecureContext && navigator.mediaDevices?.getUserMedia && window.AudioWorkletNode && window.WebSocket);
            const mic = this.el('micBtn');
            mic.disabled = !this.ready;
            mic.title = this.ready ? this.copy('Nagraj polecenie', 'Record a command')
                : this.copy('Lokalna transkrypcja jest niedostępna lub przeglądarka nie udostępnia mikrofonu przez HTTPS.', 'Local transcription is unavailable, or the browser cannot access the microphone over HTTPS.');
        }
        fail(message) {
            this.status.textContent = message;
            this.finishStream?.(false);
            void this.release();
            this.el('voiceCaptureStop').disabled = true;
            this.transcript.readOnly = false;
            this.el('voiceCaptureUse').disabled = !this.transcript.value.trim();
        }
        async connect(session) {
            const ticket = await this.auth.apiCall('/voice/stream-ticket', {method: 'POST', timeout: 15000});
            if (session !== this.session) return false;
            const url = new URL('/admin/api/voice/stream', window.location.href);
            url.protocol = 'wss:';
            const socket = new WebSocket(url.href);
            this.socket = socket;
            this.completed = false;
            this.finished = new Promise(resolve => { this.finishStream = resolve; });
            return new Promise((resolve, reject) => {
                const timer = setTimeout(() => {
                    socket.close(); reject(new Error(this.copy('Przekroczono czas łączenia.', 'Speech connection timed out.')));
                }, 10000);
                this.cancelConnect = () => { clearTimeout(timer); resolve(false); };
                const failed = () => {
                    clearTimeout(timer);
                    const message = this.copy('Połączenie z rozpoznawaniem mowy zostało przerwane. Spróbuj ponownie.', 'The speech connection was interrupted. Please retry.');
                    reject(new Error(message));
                    if (session === this.session && !this.completed) this.fail(message);
                };
                socket.onopen = () => {
                    if (session !== this.session) { socket.close(); return; }
                    socket.send(JSON.stringify({ticket: ticket.ticket}));
                };
                socket.onerror = failed;
                socket.onclose = () => { if (session === this.session && !this.completed) failed(); };
                socket.onmessage = event => {
                    if (session !== this.session) return;
                    let result;
                    try { result = JSON.parse(event.data); } catch { failed(); return; }
                    if (result.type === 'ready') {
                        clearTimeout(timer); resolve(true);
                    } else if (result.type === 'processing') {
                        this.status.textContent = this.recording
                            ? this.copy('Słucham i rozpoznaję mowę…', 'Listening and recognizing speech…')
                            : this.copy('Kończę rozpoznawanie…', 'Finishing transcription…');
                    } else if (result.type === 'transcript') {
                        const text = typeof result.text === 'string' ? result.text : '';
                        if (result.final || text.trim()) this.transcript.value = text;
                        this.el('voiceCaptureUse').disabled = !this.transcript.value.trim();
                        if (result.final) {
                            this.completed = true;
                            this.finishStream(true);
                            void this.release(false);
                            this.transcript.readOnly = false;
                            this.el('voiceCaptureStop').disabled = true;
                            this.status.textContent = this.transcript.value.trim()
                                ? this.copy('Sprawdź rozpoznany tekst.', 'Review the transcript.')
                                : this.copy('Nie rozpoznano mowy. Spróbuj ponownie.', 'No speech recognized. Please retry.');
                        }
                    } else if (result.type === 'error') {
                        clearTimeout(timer); this.completed = true;
                        const message = result.code === 'TRANSCRIPTION_FAILED'
                            ? this.copy('Nie udało się rozpoznać mowy. Spróbuj nagrać polecenie ponownie.', 'Speech recognition failed. Please record the command again.')
                            : this.copy('Lokalne rozpoznawanie mowy jest niedostępne lub zajęte. Spróbuj ponownie.', 'Local speech recognition is unavailable or busy. Please retry.');
                        reject(new Error(message)); this.fail(message);
                    }
                };
            });
        }
        updateCountdown() {
            const seconds = Math.max(0, Math.ceil(30 - (Date.now() - this.started) / 1000));
            this.el('voiceCaptureCountdown').textContent = `${this.copy('Pozostało', 'Time left')}: 0:${String(seconds).padStart(2, '0')}`;
            if (!seconds && this.recording) void this.stop();
        }
        async open() {
            if (!this.ready || this.dialog.open) return;
            const session = ++this.session;
            this.total = 0;
            this.transcript.value = '';
            this.transcript.readOnly = true;
            this.el('voiceCaptureStop').disabled = true;
            this.el('voiceCaptureUse').disabled = true;
            this.el('voiceCaptureCountdown').textContent = this.copy('Pozostało: 0:30', 'Time left: 0:30');
            this.status.textContent = this.copy('Zezwól na dostęp do mikrofonu…', 'Allow microphone access…');
            this.dialog.showModal();
            try {
                const stream = await navigator.mediaDevices.getUserMedia({audio: {channelCount: 1, echoCancellation: true, noiseSuppression: true}, video: false});
                if (session !== this.session || !this.dialog.open) {
                    stream.getTracks().forEach(track => track.stop());
                    return;
                }
                this.stream = stream;
                this.context = new AudioContext({sampleRate: 16000});
                await this.context.audioWorklet.addModule(this.bar.dataset.recorderWorklet);
                if (session !== this.session) return;
                this.source = this.context.createMediaStreamSource(stream);
                this.processor = new AudioWorkletNode(this.context, 'gadnet-voice-capture');
                const mute = this.context.createGain();
                mute.gain.value = 0;
                this.source.connect(this.processor);
                this.processor.connect(mute);
                mute.connect(this.context.destination);
                this.processor.port.onmessage = event => {
                    if (event.data?.type === 'flushed') this.flushed?.();
                    else this.receive(new Int16Array(event.data));
                };
                this.status.textContent = this.copy('Łączę z rozpoznawaniem mowy…', 'Connecting to speech recognition…');
                if (!await this.connect(session) || session !== this.session) return;
                await this.context.resume();
                if (session !== this.session) return;
                this.recording = true;
                this.started = Date.now();
                this.updateCountdown();
                this.el('voiceCaptureOrb').classList.add('recording');
                this.el('voiceCaptureStop').disabled = false;
                this.status.textContent = this.copy('Słucham… Dźwięk jest przesyłany na bieżąco.', 'Listening… Audio is streaming.');
                this.timer = setInterval(() => this.updateCountdown(), 250);
            } catch (error) {
                if (session !== this.session) return;
                const messages = {
                    403: this.copy('Brak dostępu do mikrofonu w panelu. Odśwież stronę i zaloguj się ponownie.', 'Speech access was denied. Refresh the panel and sign in again.'),
                    429: this.copy('Rozpoznawanie mowy jest zajęte. Poczekaj chwilę i spróbuj ponownie.', 'Speech recognition is busy. Wait a moment and retry.'),
                    503: this.copy('Lokalne rozpoznawanie mowy jest niedostępne. Sprawdź stan asystenta.', 'Local speech recognition is unavailable. Check the assistant status.'),
                };
                this.fail(error.name === 'NotAllowedError'
                    ? this.copy('Dostęp do mikrofonu został odrzucony. Zmień uprawnienia witryny i spróbuj ponownie.', 'Microphone access was denied. Update site permissions and retry.')
                    : messages[error.status] || error.message || this.copy('Nie udało się uruchomić nagrywania.', 'Recording could not start.'));
            }
        }
        receive(chunk) {
            if (!this.recording) return;
            const remaining = 480000 - this.total;
            if (remaining <= 0) { void this.stop(); return; }
            const part = chunk.slice(0, remaining);
            if (this.socket?.readyState !== WebSocket.OPEN || this.socket.bufferedAmount > 256000) {
                this.fail(this.copy('Połączenie jest zbyt wolne. Spróbuj ponownie.', 'The connection is too slow. Please retry.')); return;
            }
            this.socket.send(part.buffer);
            this.total += part.length;
            let peak = 0;
            for (const sample of part) peak = Math.max(peak, Math.abs(sample));
            this.el('voiceCaptureOrb').style.setProperty('--voice-level', String(Math.min(1, peak / 16000)));
            if (this.total >= 480000) void this.stop();
        }
        async release(closeSocket = true) {
            this.recording = false;
            clearInterval(this.timer);
            this.stream?.getTracks().forEach(track => track.stop());
            this.stream = null;
            this.processor?.disconnect();
            this.source?.disconnect();
            const context = this.context;
            this.context = null;
            if (closeSocket) {
                this.cancelConnect?.();
                this.finishStream?.(false);
                this.completed = true;
                this.socket?.close();
            }
            if (context && context.state !== 'closed') await context.close().catch(() => {});
            this.el('voiceCaptureOrb').classList.remove('recording');
        }
        async stop() {
            if (this.stopping) return this.stopping;
            const session = this.session;
            this.stopping = (async () => {
                if (this.recording && this.total < 480000) {
                    await new Promise(resolve => {
                        const timer = setTimeout(resolve, 250);
                        this.flushed = () => { clearTimeout(timer); resolve(); };
                        this.processor?.port.postMessage({type: 'flush'});
                    });
                }
                await this.release(false);
                if (session !== this.session) return;
                this.el('voiceCaptureStop').disabled = true;
                this.el('voiceCaptureUse').disabled = true;
                this.status.textContent = this.copy('Kończę rozpoznawanie…', 'Finishing transcription…');
                if (this.socket?.readyState === WebSocket.OPEN) this.socket.send('stop');
                let timer;
                const completed = await Promise.race([
                    this.finished,
                    new Promise(resolve => { timer = setTimeout(() => resolve(false), 190000); }),
                ]);
                clearTimeout(timer);
                if (session !== this.session) return;
                if (!completed) this.fail(this.copy('Nie udało się dokończyć transkrypcji. Spróbuj ponownie.', 'Transcription did not finish. Please retry.'));
                this.transcript.readOnly = false;
                this.el('voiceCaptureUse').disabled = !this.transcript.value.trim();
            })();
            try { await this.stopping; } finally { this.stopping = null; }
        }
        async use() {
            if (this.using || !this.dialog.open) return;
            this.using = true;
            const session = this.session;
            try {
                if (session !== this.session || !this.dialog.open) return;
                const text = this.transcript.value.trim();
                if (!text) return;
                if (text.length > this.input.maxLength) {
                    this.status.textContent = this.copy('Skróć tekst polecenia przed wysłaniem.', 'Shorten the command before sending it.');
                    return;
                }
                this.el('voiceCaptureUse').disabled = true;
                this.input.value = text;
                this.input.title = '';
                this.onStatus('');
                void this.release();
                this.dialog.close();
                this.input.focus();
                this.bar.requestSubmit();
            } finally {
                this.using = false;
            }
        }
    }
    window.GadnetVoiceRecorder = GadnetVoiceRecorder;
})();
