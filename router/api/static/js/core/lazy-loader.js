(function (global) {
    'use strict';

    const REGISTRY = {
        network: {
            src: '/static/js/admin-network.js',
            globalName: 'AdminNetwork',
            slot: 'networkModule',
        },
        recovery: {
            src: '/static/js/admin-recovery.js',
            globalName: 'AdminRecovery',
            slot: 'recoveryModule',
        },
        wifi: {
            src: '/static/js/admin-wifi.js',
            globalName: 'AdminWiFi',
            slot: 'wifiModule',
        },
        'dns-filter-conditional': {
            src: '/static/js/dns-filter-conditional.js',
            versionSuffix: '-zone-choices-2',
            globalName: 'DNSFilterConditional',
            slot: 'conditionalController',
        },
        'dns-filter-custom': {
            src: '/static/js/dns-filter-custom.js',
            globalName: 'DNSFilterCustom',
            slot: 'customController',
        },
        'device-editor': {
            src: '/static/js/device-editor.js',
            globalName: 'DeviceEditor',
            slot: 'deviceEditor',
            passHost: false,
        },
        'connection-builder': {
            src: '/static/js/connection-builder.js',
            globalName: 'ConnectionBuilder',
            slot: 'connectionBuilder',
            passHost: false,
        },
        'device-context-menu': {
            src: '/static/js/device-context-menu.js',
            versionSuffix: '-map-sheet-1',
            globalName: 'DeviceContextMenu',
            slot: 'deviceContextMenu',
        },
        'devices-actions': {
            src: '/static/js/devices-actions.js',
            globalName: 'DevicesActions',
            slot: 'controller',
        },
        'dns-filter-categories': {
            src: '/static/js/dns-filter-categories.js',
            globalName: 'DNSFilterCategories',
            slot: 'categoriesController',
        },
    };

    class LazyLoadError extends Error {
        constructor(code, name, cause) {
            super(`LazyLoadError(${code}) for module '${name}'`);
            this.name = 'LazyLoadError';
            this.code = code;
            this.moduleName = name;
            this.cause = cause;
        }
    }

    class LazyLoader {
        constructor() {
            this._cache = new Map();
            this._scriptLoads = new Map();
        }

        loadAdminModule(name) {
            return this.loadModule(name, global.GadnetAdmin);
        }

        forgetModule(name, host) {
            const entry = REGISTRY[name];
            if (entry && host?.[entry.slot]) {
                this._cache.delete(LazyLoader._cacheKey(name, host));
            }
        }

        loadModule(name, host) {
            if (!Object.hasOwn(REGISTRY, name)) {
                return Promise.reject(new LazyLoadError('INVALID_NAME', name));
            }
            const entry = REGISTRY[name];

            const cacheKey = LazyLoader._cacheKey(name, host);
            const cached = this._cache.get(cacheKey);
            if (cached) {
                return cached;
            }

            const promise = this._loadAndInstantiate(name, entry, host).catch((err) => {
                this._cache.delete(cacheKey);
                throw err;
            });
            this._cache.set(cacheKey, promise);
            return promise;
        }

        async _loadAndInstantiate(name, entry, host) {
            if (typeof global[entry.globalName] === 'undefined') {
                await this._loadScript(name, entry);
            }

            const existing = host && host[entry.slot];
            if (existing) {
                return existing;
            }

            const Cls = global[entry.globalName];
            const instance = entry.passHost === false ? new Cls() : new Cls(host);
            if (host) {
                host[entry.slot] = instance;
            }
            return instance;
        }

        static _cacheKey(name, host) {
            if (!host || host === global.GadnetAdmin) {
                return name;
            }
            if (!host.__gadnetLazyId) {
                host.__gadnetLazyId = `host-${++LazyLoader._hostCounter}`;
            }
            return `${name}::${host.__gadnetLazyId}`;
        }

        _loadScript(name, entry) {
            const loading = this._scriptLoads.get(name);
            if (loading) {
                return loading;
            }
            const promise = this._injectScript(name, entry).finally(() => {
                this._scriptLoads.delete(name);
            });
            this._scriptLoads.set(name, promise);
            return promise;
        }

        _injectScript(name, entry) {
            return new Promise((resolve, reject) => {
                const version = LazyLoader._resolveAssetVersion();
                const script = document.createElement('script');
                script.src = `${entry.src}?v=${version}${entry.versionSuffix || ''}`;
                script.async = false;
                script.onload = () => {
                    if (typeof global[entry.globalName] === 'undefined') {
                        script.remove();
                        reject(new LazyLoadError('CLASS_MISSING', name));
                    } else {
                        resolve();
                    }
                };
                script.onerror = (err) => {
                    script.remove();
                    reject(new LazyLoadError('LOAD_FAILED', name, err));
                };
                document.head.appendChild(script);
            });
        }

        static _resolveAssetVersion() {
            try {
                const link = document.querySelector('link[rel="stylesheet"]');
                const match = link && link.href && link.href.match(/v=([^&]+)/);
                if (match) {
                    return match[1];
                }
            } catch (_) {
            }
            return document.querySelector('meta[name="frontend-version"]')?.content || '2.0.0';
        }
    }

    LazyLoader._hostCounter = 0;

    global.GadnetLazy = new LazyLoader();
    global.LazyLoadError = LazyLoadError;
})(typeof window !== 'undefined' ? window : this);
