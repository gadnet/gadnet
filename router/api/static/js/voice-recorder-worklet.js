class GadnetVoiceCapture extends AudioWorkletProcessor {
    constructor() {
        super();
        this.phase = 0;
        this.sum = 0;
        this.count = 0;
        this.samples = [];
        this.port.onmessage = event => {
            if (event.data?.type !== 'flush') return;
            if (this.samples.length) {
                const pcm = Int16Array.from(this.samples);
                this.port.postMessage(pcm.buffer, [pcm.buffer]);
                this.samples = [];
            }
            this.port.postMessage({type: 'flushed'});
        };
    }
    process(inputs) {
        const channel = inputs[0]?.[0];
        if (!channel) return true;
        for (const sample of channel) {
            this.phase += 16000;
            this.sum += sample;
            this.count++;
            if (this.phase >= sampleRate) {
                this.samples.push(Math.round(Math.max(-1, Math.min(1, this.sum / this.count)) * 32767));
                this.phase -= sampleRate;
                this.sum = 0;
                this.count = 0;
            }
            if (this.samples.length >= 1600) {
                const pcm = Int16Array.from(this.samples);
                this.port.postMessage(pcm.buffer, [pcm.buffer]);
                this.samples = [];
            }
        }
        return true;
    }
}
registerProcessor('gadnet-voice-capture', GadnetVoiceCapture);
