'use strict';

(function () {
    const STORAGE_KEY = 'gadnet:adminEventBus:lastEventId';
    const ENDPOINT = '/admin/api/events';
    const ERROR_WINDOW_MS = 30_000;
    const ERROR_THRESHOLD = 3;
    const RECONNECT_BASE_MS = 1_000;
    const RECONNECT_MAX_MS = 30_000;

    class AdminEventBus {
        constructor() {
            this._emitter = new EventEmitter();
            this._eventSource = null;
            this._channels = [];
            this._connected = false;
            this._fallbackMode = false;
            this._errorTimestamps = [];
            this._reconnectAttempts = 0;
            this._reconnectTimer = null;
        }

        connect(channels) {
            if (!Array.isArray(channels) || channels.length === 0) {
                throw new Error('AdminEventBus.connect requires a non-empty channels array');
            }
            this._channels = [...channels];
            this._openConnection();
        }

        ensureChannels(channels) {
            if (!Array.isArray(channels) || channels.length === 0) {
                return;
            }
            const have = new Set(this._channels);
            let grew = false;
            for (const ch of channels) {
                if (!have.has(ch)) {
                    have.add(ch);
                    grew = true;
                }
            }
            if (!grew && this._eventSource) {
                return;
            }
            this._channels = [...have];
            this._openConnection();
        }

        forceReconnect() {
            if (this._reconnectTimer) {
                clearTimeout(this._reconnectTimer);
                this._reconnectTimer = null;
            }
            this._errorTimestamps = [];
            this._reconnectAttempts = 0;
            if (this._channels.length > 0) {
                this._openConnection();
            }
        }

        disconnect() {
            if (this._reconnectTimer) {
                clearTimeout(this._reconnectTimer);
                this._reconnectTimer = null;
            }
            if (this._eventSource) {
                this._eventSource.close();
                this._eventSource = null;
            }
            this._connected = false;
            this._fallbackMode = false;
            this._reconnectAttempts = 0;
        }

        on(eventType, handler) {
            this._emitter.on(eventType, handler);
        }

        off(eventType, handler) {
            this._emitter.off(eventType, handler);
        }

        isConnected() {
            return this._connected;
        }

        _openConnection() {
            if (typeof EventSource === 'undefined') {
                this._enterFallbackMode('EventSource not supported');
                return;
            }
            if (this._eventSource) {
                this._eventSource.close();
                this._eventSource = null;
            }

            const url = `${ENDPOINT}?channels=${encodeURIComponent(this._channels.join(','))}`;

            try {
                this._eventSource = new EventSource(url, { withCredentials: true });
            } catch (err) {
                this._recordError(err);
                this._scheduleReconnect();
                return;
            }

            this._eventSource.addEventListener('open', () => {
                if (!this._connected) {
                    this._connected = true;
                    this._reconnectAttempts = 0;
                    if (this._fallbackMode) {
                        this._fallbackMode = false;
                        this._emitter.emit('connection_restored', {});
                    } else {
                        this._emitter.emit('connection_open', {});
                    }
                }
            });

            this._eventSource.addEventListener('error', (err) => {
                this._connected = false;
                this._recordError(err);
                if (this._isErrorRateExceeded()) {
                    this._enterFallbackMode('error rate exceeded');
                } else {
                    this._emitter.emit('connection_degraded', {});
                    this._scheduleReconnect();
                }
            });

            this._eventSource.addEventListener('message', (evt) => {
                this._dispatch('message', evt);
            });

            this._eventSource.addEventListener('ping', (evt) => {
                this._persistEventId(evt.lastEventId);
            });

            this._eventSource.addEventListener('connected', (evt) => {
                this._dispatch('connected', evt);
            });

            const knownEvents = [
                'device_added',
                'device_removed',
                'device_updated',
                'device_authorized',
                'device_blocked',
                'firewall_rule_added',
                'firewall_rule_removed',
                'zone_changed',
                'cert_revoked',
                'cert_issued',
                'cert_expiring',
                'audit_event',
                'snapshot_updated',
                'rule_added',
                'rule_removed',
                'rule_reordered',
                'session_changed',
                'user_changed',
                'zone_change_progress',
                'update_available',
                'update_state_changed',
                'update_keyset_offer',
            ];
            knownEvents.forEach((name) => {
                this._eventSource.addEventListener(name, (evt) => {
                    this._dispatch(name, evt);
                });
            });
        }

        _dispatch(eventType, evt) {
            this._persistEventId(evt.lastEventId);
            let payload = {};
            try {
                payload = evt.data ? JSON.parse(evt.data) : {};
            } catch (err) {
                payload = { _raw: evt.data };
            }
            this._emitter.emit(eventType, payload);
        }

        _persistEventId(id) {
            if (!id) return;
            try {
                sessionStorage.setItem(STORAGE_KEY, String(id));
            } catch (err) {
            }
        }

        _recordError(_err) {
            const now = Date.now();
            this._errorTimestamps.push(now);
            this._errorTimestamps = this._errorTimestamps.filter(
                (ts) => now - ts < ERROR_WINDOW_MS
            );
        }

        _isErrorRateExceeded() {
            return this._errorTimestamps.length >= ERROR_THRESHOLD;
        }

        _scheduleReconnect() {
            if (this._reconnectTimer) return;
            const delay = Math.min(
                RECONNECT_BASE_MS * Math.pow(2, this._reconnectAttempts),
                RECONNECT_MAX_MS
            );
            this._reconnectAttempts += 1;
            this._reconnectTimer = setTimeout(() => {
                this._reconnectTimer = null;
                this._openConnection();
            }, delay);
        }

        _enterFallbackMode(reason) {
            if (this._fallbackMode) return;
            this._fallbackMode = true;
            this._connected = false;
            if (this._eventSource) {
                this._eventSource.close();
                this._eventSource = null;
            }
            this._emitter.emit('connection_lost', { reason });
            this._scheduleReconnect();
        }
    }

    if (typeof window !== 'undefined') {
        if (!window.adminEventBus) {
            window.adminEventBus = new AdminEventBus();
            window.AdminEventBus = AdminEventBus;
        }
    }
})();
