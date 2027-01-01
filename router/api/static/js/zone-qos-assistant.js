(function () {
    'use strict';
    function recommend(download, upload, headroom = 10) {
        const rates = [download, upload].map(Number);
        const reserve = Number(headroom);
        if (rates.some(rate => !Number.isFinite(rate) || rate < 2 || rate > 10000)
            || !Number.isFinite(reserve) || reserve < 5 || reserve > 30) {
            throw new RangeError('Invalid QoS measurements');
        }
        return {
            download: Math.max(1, Math.floor(rates[0] * (100 - reserve) / 100)),
            upload: Math.max(1, Math.floor(rates[1] * (100 - reserve) / 100))
        };
    }
    window.ZoneQoSAssistant = Object.freeze({ recommend });
}());
