'use strict';

if (typeof HTMLSecurity === 'undefined') {
    throw new Error('HTMLSecurity utility required. Include shared-auth.js first.');
}

if (typeof GadnetAuth !== 'function') {
    throw new Error('GadnetAuth required. Include auth.js first.');
}

const NetworkMapI18n = Object.freeze({
    _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }
});

if (!CanvasRenderingContext2D.prototype.roundRect) {
    CanvasRenderingContext2D.prototype.roundRect = function(x, y, width, height, radii) {
        let radius = 0;
        if (typeof radii === 'number') {
            radius = radii;
        } else if (Array.isArray(radii) && radii.length > 0) {
            radius = radii[0];
        }

        radius = Math.min(radius, Math.min(width, height) / 2);

        this.moveTo(x + radius, y);
        this.lineTo(x + width - radius, y);
        this.arcTo(x + width, y, x + width, y + radius, radius);
        this.lineTo(x + width, y + height - radius);
        this.arcTo(x + width, y + height, x + width - radius, y + height, radius);
        this.lineTo(x + radius, y + height);
        this.arcTo(x, y + height, x, y + height - radius, radius);
        this.lineTo(x, y + radius);
        this.arcTo(x, y, x + radius, y, radius);
        this.closePath();
    };
}

const MIN_DEVICE_TOUCH_TARGET_PX = 24;

const DEFAULT_AUTO_REFRESH_MS = 30000;

const FALLBACK_ORIGIN_X = 100;
const FALLBACK_ORIGIN_Y = 100;
const FALLBACK_COLS = 4;
const FALLBACK_SPACING = 80;
const FALLBACK_SLOTS = 32;
const LOD_DOT_MAX_ZOOM = 0.2;
const FIT_PADDING = 90;
const FIT_MIN_ZOOM = LOD_DOT_MAX_ZOOM;
const FIT_MAX_ZOOM = 1.2;

class NetworkMapRenderer {
    constructor(canvasElement) {
        this.canvas = canvasElement;
        this.ctx = this.canvas.getContext('2d');
        this.pixelRatio = window.devicePixelRatio || 1;

        this.viewport = {
            x: 0,
            y: 0,
            zoom: 1,
            minZoom: 0.1,
            maxZoom: 5.0
        };

        this.visibleDevices = new Set();
        this.isRendering = false;
        this.renderRequestId = null;
        this._deviceMap = new Map();

        this.deviceIconImages = {};
        this.iconsLoaded = false;

        this.deviceIconNames = {
            desktop: 'monitor-light',
            laptop: 'laptop-light',
            mobile: 'smartphone-light',
            tablet: 'tablet-light',
            iot: 'cpu-light',
            camera: 'camera-light',
            router: 'router-light',
            switch: 'network-light',
            server: 'server-light',
            printer: 'printer-light',
            media: 'tv-light',
            hub: 'home-light',
            sensor: 'activity-light',
            unknown: 'help-circle-light'
        };

        this.deviceIconFallback = {
            desktop: 'D',
            laptop: 'L',
            mobile: 'M',
            tablet: 'T',
            iot: 'I',
            camera: 'C',
            router: 'R',
            switch: 'S',
            server: 'V',
            printer: 'P',
            media: 'E',
            hub: 'H',
            sensor: 'N',
            unknown: '?'
        };

        const styles = getComputedStyle(document.documentElement);
        const cssColor = (varName, fallback) =>
            styles.getPropertyValue(varName).trim() || fallback;

        this.zoneColors = {
            trusted: cssColor('--zone-trusted', '#22c55e'),
            guest: cssColor('--zone-guest', '#f59e0b'),
            iot: cssColor('--zone-iot', '#8b5cf6'),
            isolated: cssColor('--zone-isolated', '#ef4444'),
            dmz: cssColor('--zone-dmz', '#06b6d4'),
            quarantine: cssColor('--zone-quarantine', '#dc2626'),
            infrastructure: cssColor('--zone-infrastructure', '#6b7280'),
            admin: cssColor('--zone-admin', '#0ea5e9'),
            management: cssColor('--zone-management', '#14b8a6')
        };

        this.zoneLightColors = {
            trusted: cssColor('--zone-trusted-light', '#86efac'),
            guest: cssColor('--zone-guest-light', '#fcd34d'),
            iot: cssColor('--zone-iot-light', '#c4b5fd'),
            isolated: cssColor('--zone-isolated-light', '#fca5a5'),
            dmz: cssColor('--zone-dmz-light', '#67e8f9'),
            quarantine: cssColor('--zone-quarantine-light', '#fca5a5'),
            infrastructure: cssColor('--zone-infrastructure-light', '#d1d5db'),
            admin: cssColor('--zone-admin-light', '#7dd3fc'),
            management: cssColor('--zone-management-light', '#5eead4')
        };

        this.zoneColors.isolation = this.zoneColors.isolated;
        this.zoneLightColors.isolation = this.zoneLightColors.isolated;

        this.zoneGlowColors = {};
        for (const [zone, color] of Object.entries(this.zoneColors)) {
            this.zoneGlowColors[zone] = this._colorToRgba(color, 0.4);
        }

        this.displayOptions = {
            showConnections: true,
            showLabels: true,
            showIps: true,
            showZones: true,
            iconScale: 1,
            lineThickness: 2
        };

        this.draggedDeviceMac = null;

        this.tagHitAreas = [];
        this.hoveredTag = null;
        this.highlightedTag = null;
        this.availableTags = [];

        this.reach = null;
        this.reachHover = null;

        this.systemFont = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";

        this.setupCanvas();
        this.setupResizeObserver();
        this.loadDeviceIcons();
    }

    setupCanvas() {
        const rect = this.canvas.getBoundingClientRect();
        this.canvas.width = rect.width * this.pixelRatio;
        this.canvas.height = rect.height * this.pixelRatio;
        this.ctx.scale(this.pixelRatio, this.pixelRatio);

        this.ctx.imageSmoothingEnabled = true;
        this.ctx.imageSmoothingQuality = 'high';

        this.ctx.textAlign = 'center';
        this.ctx.textBaseline = 'middle';
    }

    _colorToRgba(color, alpha) {
        if (color.startsWith('#')) {
            const hex = color.replace('#', '');
            const r = parseInt(hex.substring(0, 2), 16);
            const g = parseInt(hex.substring(2, 4), 16);
            const b = parseInt(hex.substring(4, 6), 16);
            return `rgba(${r}, ${g}, ${b}, ${alpha})`;
        }
        if (color.startsWith('rgb(')) {
            return color.replace('rgb(', 'rgba(').replace(')', `, ${alpha})`);
        }
        const tempCanvas = document.createElement('canvas');
        tempCanvas.width = tempCanvas.height = 1;
        const tempCtx = tempCanvas.getContext('2d');
        tempCtx.fillStyle = color;
        tempCtx.fillRect(0, 0, 1, 1);
        const [r, g, b] = tempCtx.getImageData(0, 0, 1, 1).data;
        return `rgba(${r}, ${g}, ${b}, ${alpha})`;
    }

    setupResizeObserver() {
        if (window.ResizeObserver) {
            this.resizeObserver = new ResizeObserver(entries => {
                this.setupCanvas();
                if (this._fitPending) this.fitToContent();
                this.requestRender();
            });
            this.resizeObserver.observe(this.canvas);
        }
    }

    destroy() {
        if (this.renderRequestId) {
            cancelAnimationFrame(this.renderRequestId);
            this.renderRequestId = null;
        }

        if (this.resizeObserver) {
            this.resizeObserver.disconnect();
            this.resizeObserver = null;
        }

        for (const key of Object.keys(this.deviceIconImages)) {
            this.deviceIconImages[key] = null;
        }
        this.deviceIconImages = {};

        this.devices = null;
        this.connections = null;
        this._deviceMap.clear();
        this.visibleDevices.clear();
        this.tagHitAreas = [];
        this.availableTags = [];

        this.selectedDevice = null;
        this.draggedDeviceMac = null;
        this.reach = null;
        this.reachHover = null;
        this.hoveredTag = null;
        this.highlightedTag = null;

        this.ctx = null;
        this.canvas = null;

        DebugLogger.log('[NetworkMapRenderer] Destroyed and cleaned up');
    }

    _deviceIconImage(device) {
        const picked = window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.iconName(device) : device.icon;
        const name = typeof picked === 'string' && /^[a-z0-9-]{1,32}$/.test(picked)
            ? picked : null;
        if (name) {
            const key = `icon:${name}`;
            if (!(key in this.deviceIconImages)) {
                this.deviceIconImages[key] = null;
                const img = new Image();
                img.onload = () => {
                    this.deviceIconImages[key] = img;
                    this.requestRender();
                };
                img.src = `/static/images/icons/24/${name}-light.png`;
            }
            if (this.deviceIconImages[key]) return this.deviceIconImages[key];
        }
        return this.deviceIconImages[device.device_type] || this.deviceIconImages['unknown'];
    }

    loadDeviceIcons() {
        const basePath = '/static/images/icons/24/';
        let loadedCount = 0;
        const totalIcons = Object.keys(this.deviceIconNames).length;

        for (const [deviceType, iconName] of Object.entries(this.deviceIconNames)) {
            const img = new Image();
            img.onload = () => {
                loadedCount++;
                if (loadedCount === totalIcons) {
                    this.iconsLoaded = true;
                    this.requestRender();
                }
            };
            img.onerror = () => {
                console.warn(`[NetworkMap] Failed to load icon: ${iconName}.png`);
                loadedCount++;
                if (loadedCount === totalIcons) {
                    this.iconsLoaded = true;
                    this.requestRender();
                }
            };
            img.src = basePath + iconName + '.png';
            this.deviceIconImages[deviceType] = img;
        }
    }

    requestRender() {
        if (this.renderRequestId) {
            cancelAnimationFrame(this.renderRequestId);
        }

        this.renderRequestId = requestAnimationFrame(() => {
            this.render();
        });
    }

    render() {
        if (this.isRendering) return;
        this.isRendering = true;

        try {
            this.ctx.clearRect(0, 0, this.canvas.width / this.pixelRatio, this.canvas.height / this.pixelRatio);

            this.tagHitAreas = [];

            this.ctx.save();
            this.ctx.translate(this.viewport.x, this.viewport.y);
            this.ctx.scale(this.viewport.zoom, this.viewport.zoom);

            this.updateVisibleDevices();

            if (this.displayOptions.showConnections) {
                this.renderConnections();
            }
            if (this.reach) {
                this.renderReachPaths();
            }
            this.renderDevices();

            this.ctx.restore();

            this.renderUI();
            this.renderTagTooltip();
            this.renderReachTooltip();

        } catch (error) {
            console.error('Render error:', error);
        } finally {
            this.isRendering = false;
        }
    }

    updateVisibleDevices() {
        const viewportBounds = this.getViewportBounds();
        this.visibleDevices.clear();

        if (!this.devices) return;

        for (const device of this.devices) {
            if (this.isDeviceInViewport(device, viewportBounds)) {
                this.visibleDevices.add(device.mac_address);
            }
        }
    }

    getViewportBounds() {
        const canvasWidth = this.canvas.width / this.pixelRatio;
        const canvasHeight = this.canvas.height / this.pixelRatio;

        return {
            left: -this.viewport.x / this.viewport.zoom,
            top: -this.viewport.y / this.viewport.zoom,
            right: (-this.viewport.x + canvasWidth) / this.viewport.zoom,
            bottom: (-this.viewport.y + canvasHeight) / this.viewport.zoom
        };
    }

    isDeviceInViewport(device, bounds) {
        const margin = 100;
        return (
            device.position.x >= bounds.left - margin &&
            device.position.x <= bounds.right + margin &&
            device.position.y >= bounds.top - margin &&
            device.position.y <= bounds.bottom + margin
        );
    }

    renderConnections() {
        if (!this.connections || !this.devices) return;

        this.ctx.strokeStyle = '#64748b';
        this.ctx.lineWidth = this.displayOptions.lineThickness / this.viewport.zoom;

        const sel = this.selectedDevice;

        const dimOpts = { dim: !!sel || !!this.reach };
        const emphasizeOpts = { emphasize: true };

        for (const connection of this.connections) {
            const fromDevice = this._deviceMap.get(connection.from_device);
            const toDevice = this._deviceMap.get(connection.to_device);

            if (!fromDevice || !toDevice) continue;

            if (!this.visibleDevices.has(fromDevice.mac_address) &&
                !this.visibleDevices.has(toDevice.mac_address)) {
                continue;
            }

            const isRelated = sel &&
                (connection.from_device === sel || connection.to_device === sel);
            if (isRelated) continue;
            this.renderConnection(fromDevice, toDevice, connection, dimOpts);
        }

        if (sel) {
            for (const connection of this.connections) {
                if (connection.from_device !== sel && connection.to_device !== sel) {
                    continue;
                }

                const fromDevice = this._deviceMap.get(connection.from_device);
                const toDevice = this._deviceMap.get(connection.to_device);

                if (!fromDevice || !toDevice) continue;

                if (!this.visibleDevices.has(fromDevice.mac_address) &&
                    !this.visibleDevices.has(toDevice.mac_address)) {
                    continue;
                }

                this.renderConnection(fromDevice, toDevice, connection, emphasizeOpts);
            }
        }
    }

    renderConnection(fromDevice, toDevice, connection, opts = {}) {
        const fromX = fromDevice.position.x;
        const fromY = fromDevice.position.y;
        const toX = toDevice.position.x;
        const toY = toDevice.position.y;

        this.ctx.save();

        if (connection._auto_generated) {
            this.ctx.strokeStyle = '#94a3b8';
            this.ctx.setLineDash([2, 4]);
            this.ctx.lineWidth = Math.max(1, this.displayOptions.lineThickness - 1) / this.viewport.zoom;
        } else {
            this.ctx.lineWidth = this.displayOptions.lineThickness / this.viewport.zoom;
            switch (connection.rule_type) {
                case 'allow_communication':
                    this.ctx.strokeStyle = '#22c55e';
                    this.ctx.setLineDash([]);
                    break;
                case 'block_communication':
                    this.ctx.strokeStyle = '#ef4444';
                    this.ctx.setLineDash([5, 5]);
                    break;
                case 'log_only':
                    this.ctx.strokeStyle = '#f59e0b';
                    this.ctx.setLineDash([10, 5]);
                    break;
                case 'see_network':
                    this.ctx.strokeStyle = '#3b82f6';
                    this.ctx.setLineDash([3, 3]);
                    break;
                default:
                    this.ctx.strokeStyle = '#64748b';
                    this.ctx.setLineDash([]);
            }
        }

        const { dim = false, emphasize = false } = opts;
        if (emphasize) {
            this.ctx.globalAlpha = 1;
            this.ctx.lineWidth *= 2.2;
            this.ctx.shadowColor = 'rgba(13, 148, 136, 0.7)';
            this.ctx.shadowBlur = 12 / this.viewport.zoom;
        } else if (dim) {
            this.ctx.globalAlpha = 0.12;
        }

        this.ctx.beginPath();
        this.ctx.moveTo(fromX, fromY);
        this.ctx.lineTo(toX, toY);
        this.ctx.stroke();

        if (connection.direction !== 'bidirectional') {
            this.renderDirectionArrow(fromX, fromY, toX, toY, connection.direction);
        }

        this.ctx.restore();
    }

    renderDirectionArrow(fromX, fromY, toX, toY, direction) {
        const dx = toX - fromX;
        const dy = toY - fromY;
        const length = Math.sqrt(dx * dx + dy * dy);

        if (length < 20) return;

        const unitX = dx / length;
        const unitY = dy / length;

        const arrowX = fromX + unitX * length * 0.66;
        const arrowY = fromY + unitY * length * 0.66;

        const arrowSize = 10 / this.viewport.zoom;

        this.ctx.fillStyle = this.ctx.strokeStyle;
        this.ctx.beginPath();
        this.ctx.moveTo(arrowX, arrowY);
        this.ctx.lineTo(
            arrowX - arrowSize * unitX - arrowSize * 0.5 * unitY,
            arrowY - arrowSize * unitY + arrowSize * 0.5 * unitX
        );
        this.ctx.lineTo(
            arrowX - arrowSize * unitX + arrowSize * 0.5 * unitY,
            arrowY - arrowSize * unitY - arrowSize * 0.5 * unitX
        );
        this.ctx.closePath();
        this.ctx.fill();
    }

    renderDevices() {
        if (!this.devices) return;

        const reach = this.reach;
        for (const device of this.devices) {
            if (!this.visibleDevices.has(device.mac_address)) {
                continue;
            }

            if (reach && device.mac_address !== reach.subject && !reach.peers.has(device.mac_address)) {
                this.ctx.save();
                this.ctx.globalAlpha = 0.28;
                this.renderDevice(device);
                this.ctx.restore();
                continue;
            }
            this.renderDevice(device);
        }
    }

    setReachability(overlay) {
        this.reach = overlay;
        this.requestRender();
    }

    clearReachability() {
        if (!this.reach && !this.reachHover) return;
        this.reach = null;
        this.reachHover = null;
        this.requestRender();
    }

    renderReachPaths() {
        const { subject, peers, direction, focus, listHover } = this.reach;
        const src = this._deviceMap.get(subject);
        if (!src || !peers || peers.size === 0) return;

        const zoom = this.viewport.zoom;
        const base = Math.max(1.5, this.displayOptions.lineThickness) / zoom;
        const hovered = this.reachHover?.mac || null;
        const spotlight = focus || listHover || hovered;

        for (const [mac, info] of peers) {
            const peer = this._deviceMap.get(mac);
            if (!peer) continue;
            if (!this.visibleDevices.has(src.mac_address) && !this.visibleDevices.has(mac)) {
                continue;
            }
            const highlighted = mac === focus || mac === listHover || mac === hovered;
            const [from, to] = direction === 'inbound' ? [peer, src] : [src, peer];

            this.ctx.save();
            this.ctx.strokeStyle = info.access === 'full' ? '#16a34a' : '#d97706';
            this.ctx.setLineDash(info.access === 'full' ? [] : [8 / zoom, 5 / zoom]);
            this.ctx.lineWidth = base * (highlighted ? 2.6 : 1.4);
            this.ctx.globalAlpha = spotlight && !highlighted ? 0.3 : 0.9;
            this.ctx.beginPath();
            this.ctx.moveTo(from.position.x, from.position.y);
            this.ctx.lineTo(to.position.x, to.position.y);
            this.ctx.stroke();
            this.ctx.setLineDash([]);
            this.renderDirectionArrow(from.position.x, from.position.y, to.position.x, to.position.y, 'from_to');
            this.ctx.restore();
        }
    }

    renderReachTooltip() {
        if (!this.reach) return;
        const mac = this.reachHover?.mac || this.reach.listHover || this.reach.focus;
        if (!mac || mac === this.reach.subject) return;
        const info = this.reach.peers.get(mac);
        const device = this._deviceMap.get(mac);
        if (!info || !device) return;

        const ctx = this.ctx;
        ctx.save();
        ctx.setTransform(this.pixelRatio, 0, 0, this.pixelRatio, 0, 0);
        ctx.font = `12px ${this.systemFont}`;

        const maxWidth = 280;
        const padding = 8;
        const lineHeight = 16;
        const lines = [];
        for (const text of info.lines) {
            let current = '';
            for (const word of String(text).split(' ')) {
                const candidate = current ? `${current} ${word}` : word;
                if (current && ctx.measureText(candidate).width > maxWidth) {
                    lines.push(current);
                    current = word;
                } else {
                    current = candidate;
                }
            }
            if (current) lines.push(current);
        }
        if (lines.length === 0) {
            ctx.restore();
            return;
        }
        const width = Math.min(
            maxWidth,
            Math.max(...lines.map(line => ctx.measureText(line).width))
        ) + padding * 2;
        const height = lines.length * lineHeight + padding * 2;

        const anchor = this.worldToScreen(device.position.x, device.position.y);
        const canvasWidth = this.canvas.width / this.pixelRatio;
        const canvasHeight = this.canvas.height / this.pixelRatio;
        let x = anchor.x + 24;
        let y = anchor.y - height / 2;
        if (x + width > canvasWidth - 4) x = anchor.x - width - 24;
        x = Math.max(4, x);
        y = Math.min(Math.max(4, y), canvasHeight - height - 4);

        ctx.fillStyle = 'rgba(15, 23, 42, 0.92)';
        ctx.beginPath();
        ctx.roundRect(x, y, width, height, 6);
        ctx.fill();
        ctx.fillStyle = '#ffffff';
        ctx.textAlign = 'left';
        ctx.textBaseline = 'top';
        lines.forEach((line, i) => {
            ctx.font = i === 0 ? `bold 12px ${this.systemFont}` : `12px ${this.systemFont}`;
            ctx.fillText(line, x + padding, y + padding + i * lineHeight);
        });
        ctx.restore();
    }

    _deviceCardSize(isDragged = false) {
        const zoom = this.viewport.zoom;
        const scale = this.displayOptions?.iconScale || 1;
        if (zoom < LOD_DOT_MAX_ZOOM) return { width: 8 * scale, height: 8 * scale };
        if (zoom < 0.7) return { width: 50 * scale, height: 40 * scale };
        return {
            width: (isDragged ? 88 : 80) * scale,
            height: (isDragged ? 66 : 60) * scale
        };
    }

    _zoneFill(zone) {
        if (!this.displayOptions?.showZones) return '#64748b';
        return this.zoneColors[zone || 'trusted'] || '#64748b';
    }

    renderDevice(device) {
        const x = device.position.x;
        const y = device.position.y;
        const zoom = this.viewport.zoom;

        if (zoom < LOD_DOT_MAX_ZOOM) {
            this.renderDevicePoint(device, x, y);
        } else if (zoom < 0.7) {
            this.renderDeviceIcon(device, x, y);
        } else {
            this.renderDeviceDetailed(device, x, y);
        }
    }

    renderDevicePoint(device, x, y) {
        const radius = this._deviceCardSize().width / 2;
        this.ctx.fillStyle = this._zoneFill(device.zone);
        this.ctx.beginPath();
        this.ctx.arc(x, y, radius, 0, 2 * Math.PI);
        this.ctx.fill();

        if (this.selectedDevice === device.mac_address) {
            this.ctx.strokeStyle = '#2563eb';
            this.ctx.lineWidth = 2;
            this.ctx.stroke();
        }
    }

    renderDeviceIcon(device, x, y) {
        const { width, height } = this._deviceCardSize();
        const radius = 8;
        const zone = device.zone || 'trusted';

        const shouldDim = this.highlightedTag &&
            (!device.tags || !device.tags.includes(this.highlightedTag));

        this.ctx.save();
        this.ctx.shadowColor = this.zoneGlowColors[zone] || 'rgba(100, 116, 139, 0.3)';
        this.ctx.shadowBlur = 8;

        if (shouldDim) {
            this.ctx.globalAlpha = 0.3;
        }

        this.ctx.fillStyle = this._zoneFill(zone);
        this.ctx.beginPath();
        this.ctx.roundRect(x - width / 2, y - height / 2, width, height, radius);
        this.ctx.fill();

        this.ctx.restore();

        if (shouldDim) {
            this.ctx.save();
            this.ctx.globalAlpha = 0.3;
        }

        const iconImg = this._deviceIconImage(device);
        if (iconImg && iconImg.complete && iconImg.naturalWidth > 0) {
            this.ctx.drawImage(iconImg, x - 9, y - 9, 18, 18);
        } else {
            const fallbackIcon = this.deviceIconFallback[device.device_type] ||
                                 this.deviceIconFallback.unknown;
            this.ctx.fillStyle = '#ffffff';
            this.ctx.font = `bold ${14}px ${this.systemFont}`;
            this.ctx.fillText(fallbackIcon, x, y);
        }

        if (this.selectedDevice === device.mac_address) {
            this.ctx.strokeStyle = '#0d9488';
            this.ctx.lineWidth = 2;
            this.ctx.beginPath();
            this.ctx.roundRect(x - width / 2 - 3, y - height / 2 - 3, width + 6, height + 6, radius + 3);
            this.ctx.stroke();
        }

        const indicatorX = x + width / 2 - 6;
        const indicatorY = y - height / 2 + 6;
        this.ctx.fillStyle = device.online ? '#22c55e' : '#ef4444';
        this.ctx.beginPath();
        this.ctx.arc(indicatorX, indicatorY, 4, 0, 2 * Math.PI);
        this.ctx.fill();
        this.ctx.strokeStyle = '#ffffff';
        this.ctx.lineWidth = 1;
        this.ctx.stroke();

        if (shouldDim) {
            this.ctx.restore();
        }
    }

    renderDeviceDetailed(device, x, y) {
        const isDragged = this.draggedDeviceMac === device.mac_address;
        const { width, height } = this._deviceCardSize(isDragged);
        const radius = 12;
        const zone = device.zone || 'trusted';

        const shouldDim = this.highlightedTag &&
            (!device.tags || !device.tags.includes(this.highlightedTag));

        this.ctx.save();
        this.ctx.shadowColor = this.zoneGlowColors[zone] || 'rgba(100, 116, 139, 0.4)';
        this.ctx.shadowBlur = isDragged ? 20 : 12;

        if (isDragged) {
            this.ctx.shadowOffsetX = 4;
            this.ctx.shadowOffsetY = 4;
        }

        if (shouldDim) {
            this.ctx.globalAlpha = 0.3;
        }

        this.ctx.fillStyle = this._zoneFill(zone);
        this.ctx.beginPath();
        this.ctx.roundRect(x - width / 2, y - height / 2, width, height, radius);
        this.ctx.fill();

        this.ctx.restore();

        if (shouldDim) {
            this.ctx.save();
            this.ctx.globalAlpha = 0.3;
        }

        if (isDragged) {
            this.ctx.strokeStyle = '#0d9488';
            this.ctx.lineWidth = 3;
            this.ctx.setLineDash([5, 3]);
            this.ctx.beginPath();
            this.ctx.roundRect(x - width / 2 - 2, y - height / 2 - 2, width + 4, height + 4, radius + 2);
            this.ctx.stroke();
            this.ctx.setLineDash([]);
        }

        const iconImg = this._deviceIconImage(device);
        if (iconImg && iconImg.complete && iconImg.naturalWidth > 0) {
            this.ctx.drawImage(iconImg, x - 12, y - 20, 24, 24);
        } else {
            const fallbackIcon = this.deviceIconFallback[device.device_type] ||
                                 this.deviceIconFallback.unknown;
            this.ctx.fillStyle = '#ffffff';
            this.ctx.font = `bold ${18}px ${this.systemFont}`;
            this.ctx.fillText(fallbackIcon, x, y - 8);
        }

        this.renderDeviceTags(device, x, y, width, height);

        if (this.displayOptions.showLabels) {
            this.ctx.fillStyle = '#ffffff';
            this.ctx.font = `${11}px ${this.systemFont}`;
            const truncatedName = device.name.length > 10 ? device.name.substring(0, 9) + '…' : device.name;
            this.ctx.fillText(truncatedName, x, y + 18);
        }

        if (device.device_type === 'router' && !device.connected_to) {
            this.ctx.fillStyle = '#94a3b8';
            this.ctx.font = `bold ${9 / this.viewport.zoom}px ${this.systemFont}`;
            this.ctx.fillText(t('networkMap.canvas.upstream'), x, y - height / 2 - 8);
        }

        if (this.displayOptions.showIps && device.ip_address) {
            this.ctx.fillStyle = '#64748b';
            this.ctx.font = `${10 / this.viewport.zoom}px ${this.systemFont}`;
            this.ctx.fillText(device.ip_address, x, y + height / 2 + 15);
        }

        if (this.displayOptions.showIps && device.pending_ip_change && device.target_ip) {
            this.ctx.fillStyle = '#f59e0b';
            this.ctx.font = `${9 / this.viewport.zoom}px ${this.systemFont}`;
            this.ctx.fillText(`→ ${device.target_ip}`, x, y + height / 2 + 27);
        }

        if (this.selectedDevice === device.mac_address) {
            this.ctx.strokeStyle = '#0d9488';
            this.ctx.lineWidth = 3;
            this.ctx.beginPath();
            this.ctx.roundRect(x - width / 2 - 4, y - height / 2 - 4, width + 8, height + 8, radius + 4);
            this.ctx.stroke();
        }

        this.renderStatusIndicatorCard(device, x, y, width, height);

        if (shouldDim) {
            this.ctx.restore();
        }
    }

    renderStatusIndicatorCard(device, x, y, width, height) {
        const indicatorSize = 8;
        const indicatorX = x + width / 2 - 8;
        const indicatorY = y - height / 2 + 8;

        this.ctx.fillStyle = device.online ? '#22c55e' : '#ef4444';
        this.ctx.beginPath();
        this.ctx.arc(indicatorX, indicatorY, indicatorSize / 2, 0, 2 * Math.PI);
        this.ctx.fill();

        this.ctx.strokeStyle = '#ffffff';
        this.ctx.lineWidth = 1.5;
        this.ctx.stroke();
    }

    renderDeviceTags(device, x, y, width, height) {
        const tags = device.tags || [];
        if (tags.length === 0) return;

        const zoom = this.viewport.zoom;
        const theme = document.documentElement?.dataset?.theme || 'dark';
        if (this._tagTheme !== theme) {
            const styles = getComputedStyle(document.documentElement);
            this._tagPalette = {
                background: styles.getPropertyValue('--bg-secondary').trim() || '#171717',
                text: styles.getPropertyValue('--text-primary').trim() || '#fafafa',
                border: styles.getPropertyValue('--border-primary').trim() || '#374151'
            };
            this._tagTheme = theme;
        }
        const tag = tags[0], definition = this.availableTags.find(item => item.value === tag);
        const suffix = tags.length > 1 ? ` +${tags.length - 1}` : '';
        const tagWidth = Math.max(width, 72 / zoom), tagHeight = 22 / zoom;
        const tagX = x - tagWidth / 2, tagY = y - height / 2 - tagHeight - 3 / zoom;
        this.ctx.save();
        this.ctx.font = `500 ${12 / zoom}px ${this.systemFont}`;
        let label = String(definition?.label || tag);
        const availableWidth = tagWidth - 24 / zoom - this.ctx.measureText(suffix).width;
        if (this.ctx.measureText(label).width > availableWidth) {
            while (label.length && this.ctx.measureText(label + '…').width > availableWidth) label = label.slice(0, -1);
            label += '…';
        }
        this.ctx.fillStyle = this._tagPalette.background;
        this.ctx.strokeStyle = this._tagPalette.border;
        this.ctx.lineWidth = 1 / zoom;
        this.ctx.beginPath();
        this.ctx.roundRect(tagX, tagY, tagWidth, tagHeight, 5 / zoom);
        this.ctx.fill(); this.ctx.stroke();
        this.ctx.fillStyle = this.getTagColor(tag);
        this.ctx.beginPath();
        this.ctx.arc(tagX + 9 / zoom, tagY + tagHeight / 2, 3 / zoom, 0, Math.PI * 2);
        this.ctx.fill();
        this.ctx.fillStyle = this._tagPalette.text;
        this.ctx.textAlign = 'left'; this.ctx.textBaseline = 'middle';
        this.ctx.fillText(label + suffix, tagX + 17 / zoom, tagY + tagHeight / 2);
        this.ctx.restore();
        const screenPos = this.worldToScreen(tagX, tagY);
        this.tagHitAreas.push({x: screenPos.x, y: screenPos.y, width: tagWidth * zoom,
            height: tagHeight * zoom, tag, deviceMac: device.mac_address});
    }

    getTagColor(tagValue) {
        const tagDef = this.availableTags.find(t => t.value === tagValue);
        if (tagDef && tagDef.color) {
            return tagDef.color;
        }

        return '#94a3b8';
    }

    renderTagTooltip() {
        if (!this.hoveredTag) return;

        const { tag, screenX, screenY } = this.hoveredTag;

        const tagDef = this.availableTags.find(t => t.value === tag);
        const label = tagDef?.label || tag;

        this.ctx.font = `${12}px ${this.systemFont}`;
        const textWidth = this.ctx.measureText(label).width;
        const padding = 8;
        const tooltipWidth = textWidth + padding * 2;
        const tooltipHeight = 24;

        let tooltipX = screenX - tooltipWidth / 2;
        let tooltipY = screenY - tooltipHeight - 8;

        const canvasWidth = this.canvas.width / this.pixelRatio;
        const canvasHeight = this.canvas.height / this.pixelRatio;
        if (tooltipX < 4) tooltipX = 4;
        if (tooltipX + tooltipWidth > canvasWidth - 4) tooltipX = canvasWidth - tooltipWidth - 4;
        if (tooltipY < 4) tooltipY = screenY + 16;

        this.ctx.fillStyle = 'rgba(0, 0, 0, 0.85)';
        this.ctx.beginPath();
        this.ctx.roundRect(tooltipX, tooltipY, tooltipWidth, tooltipHeight, 4);
        this.ctx.fill();

        this.ctx.fillStyle = '#ffffff';
        this.ctx.textAlign = 'center';
        this.ctx.textBaseline = 'middle';
        this.ctx.fillText(label, tooltipX + tooltipWidth / 2, tooltipY + tooltipHeight / 2);

        this.ctx.textAlign = 'center';
        this.ctx.textBaseline = 'middle';
    }

    getTagAtPoint(screenX, screenY) {
        for (const hitArea of this.tagHitAreas) {
            if (screenX >= hitArea.x &&
                screenX <= hitArea.x + hitArea.width &&
                screenY >= hitArea.y &&
                screenY <= hitArea.y + hitArea.height) {
                return hitArea;
            }
        }
        return null;
    }

    setAvailableTags(tags) {
        this.availableTags = tags || [];
    }

    handleTagClick(tagValue) {
        if (this.highlightedTag === tagValue) {
            this.highlightedTag = null;
        } else {
            this.highlightedTag = tagValue;
        }
        this.requestRender();
    }

    clearTagHighlight() {
        this.highlightedTag = null;
        this.requestRender();
    }

    renderUI() {
        this.ctx.save();
        this.ctx.setTransform(this.pixelRatio, 0, 0, this.pixelRatio, 0, 0);

        this.renderZoomIndicator();

        this.renderDeviceCount();

        this.ctx.restore();
    }

    _localeNumberFormatter() {
        if (!this._cachedNumberFormat) {
            const locale = document.documentElement.lang || undefined;
            this._cachedNumberFormat = new Intl.NumberFormat(locale);
            this._cachedPercentFormat = new Intl.NumberFormat(locale, {
                style: 'percent',
                maximumFractionDigits: 0,
            });
        }
        return this._cachedNumberFormat;
    }

    renderZoomIndicator() {
        const x = 20;
        const y = this.canvas.height / this.pixelRatio - 40;

        this.ctx.fillStyle = 'rgba(0, 0, 0, 0.7)';
        this.ctx.fillRect(x - 5, y - 15, 80, 20);

        this.ctx.fillStyle = '#ffffff';
        this.ctx.font = `12px ${this.systemFont}`;
        this.ctx.textAlign = 'left';
        this._localeNumberFormatter();
        const zoomPct = this._cachedPercentFormat.format(this.viewport.zoom);
        this.ctx.fillText(t('networkMap.canvas.zoom', { value: zoomPct }), x, y);
    }

    renderDeviceCount() {
        if (!this.devices) return;

        const x = 20;
        const y = this.canvas.height / this.pixelRatio - 20;

        this.ctx.fillStyle = 'rgba(0, 0, 0, 0.7)';
        this.ctx.fillRect(x - 5, y - 15, 120, 20);

        this.ctx.fillStyle = '#ffffff';
        this.ctx.font = `12px ${this.systemFont}`;
        this.ctx.textAlign = 'left';
        const formatted = this._localeNumberFormatter().format(this.devices.length);
        this.ctx.fillText(t('networkMap.canvas.devices', { count: formatted }), x, y);
    }

    panBy(deltaX, deltaY) {
        this.viewport.x += deltaX;
        this.viewport.y += deltaY;
        this.requestRender();
    }

    zoomTo(zoom, centerX = null, centerY = null) {
        const newZoom = Math.max(this.viewport.minZoom, Math.min(this.viewport.maxZoom, zoom));

        if (centerX !== null && centerY !== null) {
            const factor = newZoom / this.viewport.zoom;
            this.viewport.x = centerX - (centerX - this.viewport.x) * factor;
            this.viewport.y = centerY - (centerY - this.viewport.y) * factor;
        }

        this.viewport.zoom = newZoom;
        this.requestRender();
    }

    zoomBy(factor, centerX = null, centerY = null) {
        this.zoomTo(this.viewport.zoom * factor, centerX, centerY);
    }

    _hubDevice() {
        const routers = (this.devices || []).filter(d => d.device_type === 'router' && d.position);
        const upstream = routers.find(d => !d.connected_to);
        if (upstream) {
            const gadnet = routers.find(d => d.connected_to === upstream.mac_address);
            return gadnet || upstream;
        }
        return null;
    }

    fitToContent() {
        if (!this.devices || this.devices.length === 0) return false;

        const canvasWidth = this.canvas.width / this.pixelRatio;
        const canvasHeight = this.canvas.height / this.pixelRatio;
        if (canvasWidth < 1 || canvasHeight < 1) {
            this._fitPending = true;
            return false;
        }
        this._fitPending = false;

        let minX = Infinity, minY = Infinity;
        let maxX = -Infinity, maxY = -Infinity;
        for (const device of this.devices) {
            if (!device.position) continue;
            minX = Math.min(minX, device.position.x);
            minY = Math.min(minY, device.position.y);
            maxX = Math.max(maxX, device.position.x);
            maxY = Math.max(maxY, device.position.y);
        }
        if (!Number.isFinite(minX)) return false;

        const hub = this._hubDevice();
        const centerX = hub ? hub.position.x : (minX + maxX) / 2;
        const centerY = hub ? hub.position.y : (minY + maxY) / 2;
        const halfWidth = Math.max(centerX - minX, maxX - centerX) + FIT_PADDING;
        const halfHeight = Math.max(centerY - minY, maxY - centerY) + FIT_PADDING;
        const zoom = Math.max(FIT_MIN_ZOOM, Math.min(
            canvasWidth / (2 * halfWidth),
            canvasHeight / (2 * halfHeight),
            FIT_MAX_ZOOM,
            this.viewport.maxZoom
        ));

        this.viewport.zoom = zoom;
        this.viewport.x = canvasWidth / 2 - centerX * zoom;
        this.viewport.y = canvasHeight / 2 - centerY * zoom;

        this.requestRender();
        return true;
    }

    screenToWorld(screenX, screenY) {
        return {
            x: (screenX - this.viewport.x) / this.viewport.zoom,
            y: (screenY - this.viewport.y) / this.viewport.zoom
        };
    }

    worldToScreen(worldX, worldY) {
        return {
            x: worldX * this.viewport.zoom + this.viewport.x,
            y: worldY * this.viewport.zoom + this.viewport.y
        };
    }

    getDeviceAtPoint(screenX, screenY) {
        if (!this.devices) return null;

        const worldPoint = this.screenToWorld(screenX, screenY);
        const zoom = this.viewport.zoom;

        const card = this._deviceCardSize();
        let halfWidth = card.width / 2;
        let halfHeight = card.height / 2;

        const minHalf = MIN_DEVICE_TOUCH_TARGET_PX / 2 / zoom;
        halfWidth = Math.max(halfWidth, minHalf);
        halfHeight = Math.max(halfHeight, minHalf);

        for (let i = this.devices.length - 1; i >= 0; i--) {
            const device = this.devices[i];
            if (!device.position) continue;
            if (Math.abs(device.position.x - worldPoint.x) <= halfWidth &&
                Math.abs(device.position.y - worldPoint.y) <= halfHeight) {
                return device;
            }
        }

        return null;
    }

    updateDevices(devices) {
        if (devices) {
            const needsLayout = devices.filter(
                d => !d.position || (d.position.x === 0 && d.position.y === 0)
            );

            if (needsLayout.length > 0) {
                needsLayout.forEach((device) => {
                    const slot = NetworkMapRenderer._fallbackSlot(device.mac_address);
                    device.position = {
                        x: FALLBACK_ORIGIN_X + (slot % FALLBACK_COLS) * FALLBACK_SPACING,
                        y: FALLBACK_ORIGIN_Y + Math.floor(slot / FALLBACK_COLS) * FALLBACK_SPACING,
                    };
                });
            }

            for (const device of devices) {
                if (!device.position) {
                    device.position = { x: 0, y: 0 };
                }
            }
        }
        this.devices = devices;
        this._rebuildDeviceMap();
        this.requestRender();
    }

    static _fallbackSlot(macAddress) {
        let hash = 0x811c9dc5;
        const mac = String(macAddress || '');
        for (let i = 0; i < mac.length; i++) {
            hash ^= mac.charCodeAt(i);
            hash = Math.imul(hash, 0x01000193) >>> 0;
        }
        return hash % FALLBACK_SLOTS;
    }

    _rebuildDeviceMap() {
        this._deviceMap.clear();
        if (this.devices) {
            for (const device of this.devices) {
                this._deviceMap.set(device.mac_address, device);
            }
        }
    }

    updateConnections(connections) {
        this.connections = connections;
        this.requestRender();
    }

    selectDevice(macAddress) {
        this.selectedDevice = macAddress;
        this.requestRender();
    }

    clearSelection() {
        this.selectedDevice = null;
        this.requestRender();
    }

    setDraggedDevice(macAddress) {
        this.draggedDeviceMac = macAddress;
        this.requestRender();
    }

    clearDraggedDevice() {
        this.draggedDeviceMac = null;
        this.requestRender();
    }
}

class TouchGestureHandler {
    constructor(element, networkMap) {
        this.element = element;
        this.networkMap = networkMap;
        this.touches = new Map();
        this.gestureState = 'none';
        this.lastPinchDistance = 0;
        this.tapTimeout = null;
        this.lastTapTime = 0;
        this.lastTapPosition = { x: 0, y: 0 };

        this.longPressTimeout = null;
        this.draggedDevice = null;
        this.dragOffset = { x: 0, y: 0 };

        this.boundHandlers = {
            touchstart: this.handleTouchStart.bind(this),
            touchmove: this.handleTouchMove.bind(this),
            touchend: this.handleTouchEnd.bind(this),
            touchcancel: this.handleTouchCancel.bind(this)
        };

        this.setupEventListeners();
    }

    setupEventListeners() {
        this.element.style.touchAction = 'none';

        this.element.addEventListener('touchstart', this.boundHandlers.touchstart, { passive: false });
        this.element.addEventListener('touchmove', this.boundHandlers.touchmove, { passive: false });
        this.element.addEventListener('touchend', this.boundHandlers.touchend, { passive: false });
        this.element.addEventListener('touchcancel', this.boundHandlers.touchcancel, { passive: false });
    }

    handleTouchStart(event) {
        event.preventDefault();

        for (const touch of event.changedTouches) {
            this.touches.set(touch.identifier, {
                startX: touch.clientX,
                startY: touch.clientY,
                currentX: touch.clientX,
                currentY: touch.clientY,
                startTime: Date.now()
            });
        }

        if (this.touches.size === 1) {
            this.gestureState = 'potential_tap';

            const touch = this.touches.values().next().value;
            const rect = this.element.getBoundingClientRect();
            const canvasX = touch.startX - rect.left;
            const canvasY = touch.startY - rect.top;

            const device = this.networkMap.renderer.getDeviceAtPoint(canvasX, canvasY);
            if (device) {
                if (this.longPressTimeout) {
                    clearTimeout(this.longPressTimeout);
                }

                this.longPressTimeout = setTimeout(() => {
                    const currentTouch = this.touches.values().next().value;
                    if (currentTouch) {
                        const dx = currentTouch.currentX - currentTouch.startX;
                        const dy = currentTouch.currentY - currentTouch.startY;
                        const distance = Math.sqrt(dx * dx + dy * dy);

                        if (distance < 15) {
                            this.startDeviceDrag(device, canvasX, canvasY);
                        }
                    }
                }, 500);
            }
        } else if (this.touches.size === 2) {
            if (this.longPressTimeout) {
                clearTimeout(this.longPressTimeout);
                this.longPressTimeout = null;
            }
            if (this.gestureState === 'device_drag') {
                this.endDeviceDrag(false);
            }

            this.gestureState = 'potential_pinch';
            this.lastPinchDistance = this.getPinchDistance();
        }
    }

    startDeviceDrag(device, canvasX, canvasY) {
        this.gestureState = 'device_drag';
        this.draggedDevice = device;

        const worldPoint = this.networkMap.renderer.screenToWorld(canvasX, canvasY);
        this.dragOffset = {
            x: device.position.x - worldPoint.x,
            y: device.position.y - worldPoint.y
        };

        this.networkMap.renderer.setDraggedDevice(device.mac_address);

        if (navigator.vibrate) {
            navigator.vibrate(50);
        }
    }

    endDeviceDrag(savePosition = true) {
        if (this.draggedDevice && savePosition) {
            this.networkMap._pinPosition(
                this.draggedDevice.mac_address,
                this.draggedDevice.position
            );
            this.networkMap._saveDevicePosition(
                this.draggedDevice.mac_address,
                this.draggedDevice.position
            );
        }

        this.networkMap.renderer.clearDraggedDevice();

        this.draggedDevice = null;
        this.dragOffset = { x: 0, y: 0 };
    }

    handleTouchMove(event) {
        event.preventDefault();

        for (const touch of event.changedTouches) {
            const touchData = this.touches.get(touch.identifier);
            if (touchData) {
                touchData.currentX = touch.clientX;
                touchData.currentY = touch.clientY;
            }
        }

        if (this.touches.size === 1) {
            this.handleSingleFingerMove();
        } else if (this.touches.size === 2) {
            this.handleTwoFingerMove();
        }
    }

    handleSingleFingerMove() {
        const touch = this.touches.values().next().value;
        const deltaX = touch.currentX - touch.startX;
        const deltaY = touch.currentY - touch.startY;
        const distance = Math.sqrt(deltaX * deltaX + deltaY * deltaY);

        if (this.gestureState === 'device_drag' && this.draggedDevice) {
            const rect = this.element.getBoundingClientRect();
            const canvasX = touch.currentX - rect.left;
            const canvasY = touch.currentY - rect.top;

            const worldPoint = this.networkMap.renderer.screenToWorld(canvasX, canvasY);
            const newX = Math.max(0, worldPoint.x + this.dragOffset.x);
            const newY = Math.max(0, worldPoint.y + this.dragOffset.y);

            this.draggedDevice.position.x = newX;
            this.draggedDevice.position.y = newY;

            this.networkMap.renderer.requestRender();

            touch.lastX = touch.currentX;
            touch.lastY = touch.currentY;
            return;
        }

        if (distance > 10 && this.gestureState === 'potential_tap') {
            if (this.longPressTimeout) {
                clearTimeout(this.longPressTimeout);
                this.longPressTimeout = null;
            }
            this.gestureState = 'pan';
        }

        if (this.gestureState === 'pan') {
            const moveX = touch.currentX - touch.lastX || 0;
            const moveY = touch.currentY - touch.lastY || 0;
            this.networkMap.renderer.panBy(moveX, moveY);
        }

        touch.lastX = touch.currentX;
        touch.lastY = touch.currentY;
    }

    handleTwoFingerMove() {
        if (this.gestureState === 'potential_pinch') {
            this.gestureState = 'pinch';
        }

        if (this.gestureState === 'pinch') {
            const currentDistance = this.getPinchDistance();
            const scaleFactor = currentDistance / this.lastPinchDistance;

            const center = this.getPinchCenter();
            this.networkMap.renderer.zoomBy(scaleFactor, center.x, center.y);

            this.lastPinchDistance = currentDistance;
        }
    }

    handleTouchEnd(event) {
        if (this.longPressTimeout) {
            clearTimeout(this.longPressTimeout);
            this.longPressTimeout = null;
        }

        for (const touch of event.changedTouches) {
            const touchData = this.touches.get(touch.identifier);
            if (touchData) {
                const duration = Date.now() - touchData.startTime;
                const deltaX = touchData.currentX - touchData.startX;
                const deltaY = touchData.currentY - touchData.startY;
                const distance = Math.sqrt(deltaX * deltaX + deltaY * deltaY);

                if (this.gestureState === 'device_drag') {
                    this.endDeviceDrag(true);
                    this.touches.delete(touch.identifier);
                    continue;
                }

                if (duration < 300 && distance < 10) {
                    this.handleTap(touchData.currentX, touchData.currentY);
                }

                if (duration > 800 && distance < 20 && this.gestureState !== 'device_drag') {
                    this.handleLongPress(touchData.currentX, touchData.currentY);
                }

                this.touches.delete(touch.identifier);
            }
        }

        if (this.touches.size === 0) {
            this.gestureState = 'none';
        } else if (this.touches.size === 1) {
            this.gestureState = 'potential_tap';
        }
    }

    handleTouchCancel(event) {
        if (this.longPressTimeout) {
            clearTimeout(this.longPressTimeout);
            this.longPressTimeout = null;
        }

        if (this.gestureState === 'device_drag') {
            this.endDeviceDrag(false);
        }

        for (const touch of event.changedTouches) {
            this.touches.delete(touch.identifier);
        }
        this.gestureState = 'none';
    }

    handleTap(x, y) {
        const now = Date.now();
        const rect = this.element.getBoundingClientRect();
        const canvasX = x - rect.left;
        const canvasY = y - rect.top;

        if (now - this.lastTapTime < 500 &&
            Math.abs(x - this.lastTapPosition.x) < 20 &&
            Math.abs(y - this.lastTapPosition.y) < 20) {
            this.handleDoubleTap(canvasX, canvasY);
            return;
        }

        this.lastTapTime = now;
        this.lastTapPosition = { x, y };

        const device = this.networkMap.renderer.getDeviceAtPoint(canvasX, canvasY);
        if (device) {
            this.networkMap.activateDevice(device, x, y);
        } else {
            this.networkMap.clearSelection();
        }
    }

    handleDoubleTap(canvasX, canvasY) {
        this.networkMap.renderer.zoomBy(2, canvasX, canvasY);
    }

    handleLongPress(x, y) {
        const rect = this.element.getBoundingClientRect();
        const canvasX = x - rect.left;
        const canvasY = y - rect.top;

        const device = this.networkMap.renderer.getDeviceAtPoint(canvasX, canvasY);
        if (device) {
            this.networkMap.showContextMenu(device, x, y);
        }
    }

    getPinchDistance() {
        const touches = Array.from(this.touches.values());
        if (touches.length < 2) return 0;

        const dx = touches[1].currentX - touches[0].currentX;
        const dy = touches[1].currentY - touches[0].currentY;
        return Math.sqrt(dx * dx + dy * dy);
    }

    getPinchCenter() {
        const touches = Array.from(this.touches.values());
        if (touches.length < 2) return { x: 0, y: 0 };

        const rect = this.element.getBoundingClientRect();
        return {
            x: (touches[0].currentX + touches[1].currentX) / 2 - rect.left,
            y: (touches[0].currentY + touches[1].currentY) / 2 - rect.top
        };
    }

    destroy() {
        if (this.element && this.boundHandlers) {
            this.element.removeEventListener('touchstart', this.boundHandlers.touchstart);
            this.element.removeEventListener('touchmove', this.boundHandlers.touchmove);
            this.element.removeEventListener('touchend', this.boundHandlers.touchend);
            this.element.removeEventListener('touchcancel', this.boundHandlers.touchcancel);
        }

        if (this.tapTimeout) {
            clearTimeout(this.tapTimeout);
            this.tapTimeout = null;
        }

        if (this.longPressTimeout) {
            clearTimeout(this.longPressTimeout);
            this.longPressTimeout = null;
        }

        this.draggedDevice = null;

        this.touches.clear();
        this.boundHandlers = null;
        this.element = null;
        this.networkMap = null;
    }
}

const CONNECTION_PHASES = Object.freeze({
    IDLE: 'idle',
    SELECTING_SOURCE: 'selecting-source',
    SELECTING_SOURCES: 'selecting-sources',
    SELECTING_DESTINATION: 'selecting-destination',
    SELECTING_TARGETS: 'selecting-targets',
    ENTERING_RANGE: 'entering-range',
    SELECTING_DEVICE: 'selecting-device'
});

class NetworkMap {
    constructor(containerElement) {
        this.container = containerElement;
        this.canvas = null;
        this.renderer = null;
        this.touchHandler = null;
        this.mouseHandler = null;

        this.devices = [];
        this.connections = [];
        this.topology = null;
        this.selectedDevice = null;
        this.filteredDevices = [];

        this.isLoading = false;
        this.filters = {
            zone: null,
            deviceType: null,
            search: '',
            includeOffline: true
        };

        this.dragState = {
            isDraggingDevice: false,
            draggedDevice: null,
            dragStartPosition: null,
            dragOffset: { x: 0, y: 0 },
            hasMoved: false,
            pendingPositionUpdate: null
        };

        this._recentlyMoved = new Map();

        this.connectionMode = {
            active: false,
            type: null,
            selectedDevices: [],
            sourceDevice: null,
            ipRange: null,
            phase: CONNECTION_PHASES.IDLE
        };

        this._events = new EventEmitter();

        this.autoRefreshIntervalId = null;
        this.keydownHandler = null;

        this._syncManager = null;
        this._syncManagerListeners = [];

        this.init();
    }

    init() {
        this.createCanvas();
        this.setupRenderer();
        this.setupInteraction();
        this.setupEventListeners();
        this._initSyncManager();

        if (window.NetworkMapApp?.registerCleanup) {
            window.NetworkMapApp.registerCleanup(() => this.destroy());
        }
    }

    _initSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        this._syncManager = DataSyncManager.getInstance();

        const onDeviceZoneChange = ({ mac, newZone }) => {
            DebugLogger.log('[NetworkMap] Device zone change detected:', mac, '->', newZone);
            const device = this.devices.find(d => d.mac_address === mac);
            if (device) {
                device.zone = newZone;
                this.renderer?.requestRender();
            }
        };
        this._syncManager.on('devices:zone-changed', onDeviceZoneChange);
        this._syncManagerListeners.push({ event: 'devices:zone-changed', handler: onDeviceZoneChange });

        const onZoneUpdate = () => {
            DebugLogger.log('[NetworkMap] Zone update detected, refreshing...');
            this.loadNetworkMap();
        };
        this._syncManager.on('zones:*', onZoneUpdate);
        this._syncManagerListeners.push({ event: 'zones:*', handler: onZoneUpdate });

        const onDeviceTagsChange = ({ mac, newTags }) => {
            DebugLogger.log('[NetworkMap] Device tags change detected:', mac);
            const device = this.devices.find(d => d.mac_address === mac);
            if (device) {
                device.tags = newTags;
                this.renderer?.requestRender();
            }
        };
        this._syncManager.on('devices:tags-changed', onDeviceTagsChange);
        this._syncManagerListeners.push({ event: 'devices:tags-changed', handler: onDeviceTagsChange });

        DebugLogger.log('[NetworkMap] DataSyncManager initialized');
    }

    _cleanupSyncManager() {
        if (this._syncManager) {
            this._syncManagerListeners.forEach(({ event, handler }) => {
                this._syncManager.off(event, handler);
            });
            this._syncManagerListeners = [];
        }
    }

    createCanvas() {
        this.canvas = document.createElement('canvas');
        this.canvas.id = 'network-map-canvas';
        this.canvas.className = 'network-map-canvas';
        this.canvas.style.width = '100%';
        this.canvas.style.height = '100%';
        this.canvas.style.display = 'block';
        this.canvas.tabIndex = 0;
        this.canvas.setAttribute('role', 'application');
        this.canvas.setAttribute(
            'aria-label',
            NetworkMapI18n._('networkMap.canvas.ariaLabel', 'Interactive network topology map. Use arrow keys to pan, +/- to zoom, 0 to reset, Enter to select a device, Escape to deselect.')
        );
        this.container.appendChild(this.canvas);
    }

    setupRenderer() {
        this.renderer = new NetworkMapRenderer(this.canvas);
    }

    setupInteraction() {
        this.touchHandler = new TouchGestureHandler(this.canvas, this);

        this.setupMouseHandlers();

        this.setupKeyboardHandlers();
    }

    setupMouseHandlers() {
        let isMouseDown = false;
        let lastMouseX = 0;
        let lastMouseY = 0;
        let mouseButton = 0;
        let mouseDownX = 0;
        let mouseDownY = 0;

        let lastHoverUpdate = 0;
        const HOVER_THROTTLE_MS = 16;

        this.canvas.addEventListener('mousedown', (event) => {
            isMouseDown = true;
            lastMouseX = event.clientX;
            lastMouseY = event.clientY;
            mouseDownX = event.clientX;
            mouseDownY = event.clientY;
            mouseButton = event.button;

            if (event.button === 0) {
                const rect = this.canvas.getBoundingClientRect();
                const canvasX = event.clientX - rect.left;
                const canvasY = event.clientY - rect.top;

                const tagHit = this.renderer.getTagAtPoint(canvasX, canvasY);
                if (tagHit) {
                    this.renderer.handleTagClick(tagHit.tag);
                    this.emit('tagClicked', { tag: tagHit.tag, deviceMac: tagHit.deviceMac });
                    return;
                }

                const device = this.renderer.getDeviceAtPoint(canvasX, canvasY);

                if (this.connectionMode.active) {
                    return;
                }

                if (device) {
                    const worldPoint = this.renderer.screenToWorld(canvasX, canvasY);
                    this.dragState.isDraggingDevice = true;
                    this.dragState.draggedDevice = device;
                    this.dragState.dragStartPosition = { ...device.position };
                    this.dragState.dragOffset = {
                        x: device.position.x - worldPoint.x,
                        y: device.position.y - worldPoint.y
                    };
                    this.dragState.hasMoved = false;

                    this.renderer.setDraggedDevice(device.mac_address);
                    this.canvas.style.cursor = 'grabbing';
                }
            }
        });

        this.canvas.addEventListener('mousemove', (event) => {
            const rect = this.canvas.getBoundingClientRect();
            const canvasX = event.clientX - rect.left;
            const canvasY = event.clientY - rect.top;

            if (isMouseDown && mouseButton === 0) {
                if (this.dragState.isDraggingDevice && this.dragState.draggedDevice) {
                    const worldPoint = this.renderer.screenToWorld(canvasX, canvasY);
                    const newX = Math.max(0, worldPoint.x + this.dragState.dragOffset.x);
                    const newY = Math.max(0, worldPoint.y + this.dragState.dragOffset.y);

                    this.dragState.draggedDevice.position.x = newX;
                    this.dragState.draggedDevice.position.y = newY;

                    const dx = event.clientX - mouseDownX;
                    const dy = event.clientY - mouseDownY;
                    if (Math.sqrt(dx * dx + dy * dy) > 5) {
                        this.dragState.hasMoved = true;
                    }

                    this.renderer.requestRender();
                } else {
                    const deltaX = event.clientX - lastMouseX;
                    const deltaY = event.clientY - lastMouseY;
                    this.renderer.panBy(deltaX, deltaY);
                }
            } else {
                const now = performance.now();
                if (now - lastHoverUpdate < HOVER_THROTTLE_MS) {
                    return;
                }
                lastHoverUpdate = now;

                const tagHit = this.renderer.getTagAtPoint(canvasX, canvasY);
                if (tagHit) {
                    this.renderer.hoveredTag = {
                        tag: tagHit.tag,
                        screenX: canvasX,
                        screenY: canvasY
                    };
                    this.canvas.style.cursor = 'pointer';
                    this.renderer.requestRender();
                } else {
                    if (this.renderer.hoveredTag) {
                        this.renderer.hoveredTag = null;
                        this.renderer.requestRender();
                    }

                    const device = this.renderer.getDeviceAtPoint(canvasX, canvasY);
                    if (this.renderer.reach) {
                        const hoverMac = device ? device.mac_address : null;
                        if ((this.renderer.reachHover?.mac || null) !== hoverMac) {
                            this.renderer.reachHover = hoverMac ? { mac: hoverMac } : null;
                            this.renderer.requestRender();
                        }
                    }
                    if (this.connectionMode.active) {
                        this.canvas.style.cursor = device ? 'crosshair' : 'default';
                    } else {
                        this.canvas.style.cursor = device ? 'grab' : 'default';
                    }
                }
            }

            lastMouseX = event.clientX;
            lastMouseY = event.clientY;
        });

        this.canvas.addEventListener('mouseup', (event) => {
            const rect = this.canvas.getBoundingClientRect();
            const canvasX = event.clientX - rect.left;
            const canvasY = event.clientY - rect.top;

            if (this.connectionMode.active && event.button === 0) {
                const device = this.renderer.getDeviceAtPoint(canvasX, canvasY);
                if (device) {
                    const handled = this.handleDeviceClickInConnectionMode(device);
                    if (handled) {
                        isMouseDown = false;
                        return;
                    }
                }
                isMouseDown = false;
                return;
            }

            if (this.dragState.isDraggingDevice) {
                const device = this.dragState.draggedDevice;

                if (this.dragState.hasMoved && device) {
                    this._pinPosition(device.mac_address, device.position);
                    this._saveDevicePosition(device.mac_address, device.position);
                } else if (device) {
                    this.activateDevice(device, event.clientX, event.clientY);
                }

                this.renderer.clearDraggedDevice();
                this.dragState.isDraggingDevice = false;
                this.dragState.draggedDevice = null;
                this.dragState.dragStartPosition = null;
                this.dragState.hasMoved = false;

                const deviceUnderCursor = this.renderer.getDeviceAtPoint(canvasX, canvasY);
                this.canvas.style.cursor = deviceUnderCursor ? 'grab' : 'default';
            }

            isMouseDown = false;
        });

        this.canvas.addEventListener('mouseleave', () => {
            if (this.renderer.reachHover) {
                this.renderer.reachHover = null;
                this.renderer.requestRender();
            }
            if (this.dragState.isDraggingDevice && this.dragState.hasMoved) {
                const device = this.dragState.draggedDevice;
                if (device) {
                    this._pinPosition(device.mac_address, device.position);
                    this._saveDevicePosition(device.mac_address, device.position);
                }

                this.renderer.clearDraggedDevice();
                this.dragState.isDraggingDevice = false;
                this.dragState.draggedDevice = null;
                this.dragState.dragStartPosition = null;
                this.dragState.hasMoved = false;
            }
            isMouseDown = false;
        });

        this.canvas.addEventListener('wheel', (event) => {
            event.preventDefault();

            const rect = this.canvas.getBoundingClientRect();
            const centerX = event.clientX - rect.left;
            const centerY = event.clientY - rect.top;

            const zoomFactor = event.deltaY > 0 ? 0.9 : 1.1;
            this.renderer.zoomBy(zoomFactor, centerX, centerY);
        });

        this.canvas.addEventListener('contextmenu', (event) => {
            event.preventDefault();

            const rect = this.canvas.getBoundingClientRect();
            const canvasX = event.clientX - rect.left;
            const canvasY = event.clientY - rect.top;

            const device = this.renderer.getDeviceAtPoint(canvasX, canvasY);
            if (device) {
                this.showContextMenu(device, event.clientX, event.clientY);
            }
        });
    }

    setupKeyboardHandlers() {
        this.keydownHandler = (event) => {
            if (!this.canvas.matches(':focus-within')) return;

            switch (event.key) {
                case '+':
                case '=':
                    this.renderer.zoomBy(1.2);
                    event.preventDefault();
                    break;
                case '-':
                    this.renderer.zoomBy(0.8);
                    event.preventDefault();
                    break;
                case '0':
                    this.renderer.fitToContent();
                    event.preventDefault();
                    break;
                case 'Escape':
                    if (this.connectionMode.active) {
                        this.exitConnectionMode();
                    } else if (this.renderer.highlightedTag) {
                        this.renderer.clearTagHighlight();
                    } else {
                        this.clearSelection();
                    }
                    break;
            }
        };
        document.addEventListener('keydown', this.keydownHandler);
    }

    setupEventListeners() {
        if (!this._isMockMode()) {
            this.setAutoRefresh(DEFAULT_AUTO_REFRESH_MS);
        } else {
            DebugLogger.log('[NetworkMap] Auto-refresh disabled in mock mode to preserve local changes');
        }
    }

    setAutoRefresh(intervalMs) {
        this.stopAutoRefresh();
        const period = Number(intervalMs);
        if (!Number.isFinite(period) || period <= 0) return;
        if (this._isMockMode()) return;
        this.autoRefreshIntervalMs = period;
        this.autoRefreshIntervalId = setInterval(() => {
            if (!this.isLoading) {
                this.loadNetworkMap({ silent: true });
            }
        }, period);
    }

    stopAutoRefresh() {
        if (this.autoRefreshIntervalId) {
            clearInterval(this.autoRefreshIntervalId);
            this.autoRefreshIntervalId = null;
        }
    }

    setDisplayOptions(options = {}) {
        if (!this.renderer || !options || typeof options !== 'object') return;

        if ('showOffline' in options && typeof options.showOffline === 'boolean') {
            this.setIncludeOffline(options.showOffline);
        }

        const target = this.renderer.displayOptions;
        for (const key of ['showConnections', 'showLabels', 'showIps', 'showZones']) {
            if (typeof options[key] === 'boolean') target[key] = options[key];
        }
        if (Number.isFinite(Number(options.lineThickness))) {
            target.lineThickness = Math.min(8, Math.max(1, Number(options.lineThickness)));
        }
        if (options.iconSize !== undefined) {
            target.iconScale = NetworkMap._iconScaleFor(options.iconSize);
        }

        this.renderer.requestRender();
    }

    static _iconScaleFor(iconSize) {
        const named = { small: 0.75, medium: 1, large: 1.35 };
        if (typeof iconSize === 'string' && iconSize in named) return named[iconSize];
        const numeric = Number(iconSize);
        if (Number.isFinite(numeric) && numeric > 0) {
            return numeric > 4 ? Math.min(2, Math.max(0.5, numeric / 80)) : numeric;
        }
        return 1;
    }

    _isMockMode() {
        return (window.MockDataService && window.MockDataService.useMockData) ||
               GadnetLogger.isDevelopment() ||
               window.USE_MOCK_DATA === true;
    }

    async _apiCall(mockType, endpoint, options = {}) {
        if (window.MockDataService && window.MockDataService.useMockData) {
            return window.MockDataService.fetch(mockType, endpoint, options);
        }
        return window.GadnetAuth.apiCall(endpoint, options);
    }

    _mergeStoredTags() {
        if (!this.devices) return;

        let allStoredTags = {};
        try {
            const stored = localStorage.getItem('gadnet_device_tags_all');
            if (stored) {
                allStoredTags = JSON.parse(stored);
            }
        } catch (e) {
            console.warn('[NetworkMap] Failed to parse consolidated tags store:', e);
        }

        let migratedFromLegacy = false;

        this.devices.forEach(device => {
            const deviceId = device.device_uuid || device.mac_address;
            if (!deviceId) return;

            const apiTags = Array.isArray(device.tags) ? device.tags : [];
            let localTags = allStoredTags[deviceId] || [];

            if (localTags.length === 0) {
                const legacyKey = `gadnet_device_tags_${deviceId}`;
                const legacyStored = localStorage.getItem(legacyKey);
                if (legacyStored) {
                    try {
                        const legacyData = JSON.parse(legacyStored);
                        localTags = legacyData.tags || [];
                        allStoredTags[deviceId] = localTags;
                        localStorage.removeItem(legacyKey);
                        migratedFromLegacy = true;
                    } catch (e) {
                    }
                }
            }

            device.tags = localTags.length > 0
                ? [...new Set([...apiTags, ...localTags])]
                : apiTags;
        });

        if (migratedFromLegacy) {
            localStorage.setItem('gadnet_device_tags_all', JSON.stringify(allStoredTags));
        }

        DebugLogger.log('[NetworkMap] Merged stored tags from localStorage');
    }

    _applyNetworkData(data) {
        const devices = Array.isArray(data.devices) ? data.devices : [];
        const connections = Array.isArray(data.connections) ? data.connections : [];

        const savedPositions = new Map();
        if (this.devices) {
            for (const d of this.devices) {
                if (d.position && (d.position.x !== 0 || d.position.y !== 0)) {
                    savedPositions.set(d.mac_address, { ...d.position });
                }
            }
        }

        this.devices = devices;

        const draggedMac = this.renderer?.draggedDeviceMac
            ?? this.dragState?.draggedDevice?.mac_address;

        for (const device of this.devices) {
            const pinned = this._recentlyMoved?.get(device.mac_address);
            if (pinned) {
                device.position = { ...pinned };
                continue;
            }
            const saved = savedPositions.get(device.mac_address);
            if (!saved) continue;
            const lostPosition = !device.position || (device.position.x === 0 && device.position.y === 0);
            if (lostPosition || (draggedMac && device.mac_address === draggedMac)) {
                device.position = saved;
            }
        }

        if (this.dragState.isDraggingDevice && this.dragState.draggedDevice) {
            const mac = this.dragState.draggedDevice.mac_address;
            const live = this.devices.find(d => d.mac_address === mac);
            if (live) {
                live.position = { ...this.dragState.draggedDevice.position };
                this.dragState.draggedDevice = live;
            } else {
                this.renderer?.clearDraggedDevice();
                this.dragState.isDraggingDevice = false;
                this.dragState.draggedDevice = null;
                this.dragState.hasMoved = false;
            }
        }

        this.connections = connections;
        this.topology = data.topology || {};

        this._mergeStoredTags();

        DebugLogger.log(`[NetworkMap] Loaded ${this.devices.length} devices, ${this.connections.length} connections`);

        this.applyFilters();
        this.updateRenderer();
    }

    async loadNetworkMap(options = {}) {
        if (this.isLoading) return;

        const CACHE_KEY = 'netmap:topology';
        const CACHE_OPTS = {};

        this.isLoading = true;

        let hydrated = false;
        if (!this._isMockMode() && window.InstantCache) {
            hydrated = window.InstantCache.hydrate(CACHE_KEY, (payload, meta) => {
                this._applyNetworkData(payload);
                if (window.PageFreshness) window.PageFreshness.markFrom(meta);
            }, CACHE_OPTS);
        }

        if (!options.silent && !hydrated) {
            this.emit('loading', true);
        }

        DebugLogger.log('[NetworkMap] Starting data load...');
        DebugLogger.log('[NetworkMap] User:', window.GadnetAuth?.user);

        try {
            const params = new URLSearchParams();
            if (this.filters.zone) params.append('zone', this.filters.zone);
            if (this.filters.deviceType) params.append('device_type', this.filters.deviceType);
            params.append('include_offline', this.filters.includeOffline);

            const response = await this._apiCall('network-map', `/network-map?${params.toString()}`);

            if (!response || typeof response !== 'object') {
                const msg = typeof window.t === 'function'
                    ? window.t('networkMap.validation.invalidApiResponse')
                    : 'Invalid API response format';
                throw new Error(msg);
            }

            if (!Array.isArray(response.devices)) {
                console.warn('[NetworkMap] Invalid devices format, using empty array');
                response.devices = [];
            }

            if (!Array.isArray(response.connections)) {
                console.warn('[NetworkMap] Invalid connections format, using empty array');
                response.connections = [];
            }

            this._applyNetworkData(response);

            await this.loadAvailableTags();
            this.updateRenderer();

            this.emit('loaded', {
                devices: this.devices,
                filteredDevices: this.filteredDevices,
                connections: this.connections
            });

            if (!this._isMockMode() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY, response, CACHE_OPTS);
            }

        } catch (error) {
            console.error('[NetworkMap] Failed to load network map:', error);
            if (window.PageFreshness) window.PageFreshness.markFailed();
            this.emit('error', error);
        } finally {
            this.isLoading = false;
            if (!options.silent) {
                this.emit('loading', false);
            }
        }
    }

    async refreshData() {
        await this.loadNetworkMap({ silent: true });
    }

    async loadAvailableTags() {
        try {
            const response = await this._apiCall('config', '/config/device-tags');

            if (response && response.tags && Array.isArray(response.tags)) {
                this.renderer.setAvailableTags(response.tags);
                DebugLogger.log(`[NetworkMap] Loaded ${response.tags.length} available tags`);
            } else if (Array.isArray(response)) {
                this.renderer.setAvailableTags(response);
                DebugLogger.log(`[NetworkMap] Loaded ${response.length} available tags`);
            }
        } catch (error) {
            console.warn('[NetworkMap] Failed to load available tags:', error);
        }
    }

    applyFilters() {
        this.filteredDevices = this.devices.filter(device => {
            if (this.filters.search) {
                const search = this.filters.search.toLowerCase();
                const matchesSearch = (
                    device.name.toLowerCase().includes(search) ||
                    (device.description && device.description.toLowerCase().includes(search)) ||
                    device.mac_address.toLowerCase().includes(search) ||
                    (device.ip_address && device.ip_address.includes(search))
                );
                if (!matchesSearch) return false;
            }

            if (this.filters.zone && device.zone !== this.filters.zone) {
                return false;
            }

            if (this.filters.deviceType && device.device_type !== this.filters.deviceType) {
                return false;
            }

            if (!this.filters.includeOffline && !device.online) {
                return false;
            }

            return true;
        });
    }

    _isIsolationZone(zone) {
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.isIsolationZone) {
            return ConfigOptions.isIsolationZone(zone);
        }
        return ['isolation', 'isolated'].includes(zone);
    }

    updateRenderer() {
        this.renderer.updateDevices(this.filteredDevices);

        const filteredMacs = new Set(this.filteredDevices.map(d => d.mac_address));
        const deviceByMac = new Map(this.devices.map(d => [d.mac_address, d]));

        const filteredConnections = this.connections.filter(conn => {
            if (!filteredMacs.has(conn.from_device) || !filteredMacs.has(conn.to_device)) {
                return false;
            }
            if (conn.rule_type !== 'block_communication' && conn._auto_generated) {
                const fromDev = deviceByMac.get(conn.from_device);
                const toDev = deviceByMac.get(conn.to_device);
                if (this._isIsolationZone(fromDev?.zone) || this._isIsolationZone(toDev?.zone)) {
                    return false;
                }
            }
            return true;
        });

        const explicitlyConnected = new Set();
        for (const conn of filteredConnections) {
            explicitlyConnected.add(`${conn.from_device}-${conn.to_device}`);
            explicitlyConnected.add(`${conn.to_device}-${conn.from_device}`);
        }

        for (const device of this.filteredDevices) {
            if (this._isIsolationZone(device.zone)) continue;
            if (!device.connected_to) continue;
            if (!filteredMacs.has(device.connected_to)) continue;
            const key = `${device.mac_address}-${device.connected_to}`;
            if (explicitlyConnected.has(key)) continue;

            const zoneInfo = this.topology?.zones?.[device.zone];
            if (zoneInfo && zoneInfo.internet_access === false) continue;

            filteredConnections.push({
                rule_id: `auto_${device.mac_address}`,
                from_device: device.mac_address,
                to_device: device.connected_to,
                rule_type: 'allow_communication',
                direction: 'bidirectional',
                _auto_generated: true
            });
        }

        this.renderer.updateConnections(filteredConnections);

        if (!this._initialLoadDone && this.filteredDevices.length > 0) {
            this.renderer.fitToContent();
            this._initialLoadDone = true;
        }
    }

    selectDevice(macAddress, { fromCanvas = false } = {}) {
        this.selectedDevice = macAddress;
        this.selectedFromCanvas = fromCanvas;
        this.renderer.selectDevice(macAddress);

        const device = this.devices.find(d => d.mac_address === macAddress);
        if (device) {
            this.emit('deviceSelected', device);
        }
    }

    activateDevice(device, clientX, clientY) {
        this.selectDevice(device.mac_address, { fromCanvas: true });
        this.showContextMenu(device, clientX, clientY);
    }

    clearSelection() {
        this.selectedDevice = null;
        this.renderer.clearSelection();
        this.emit('deviceDeselected');
    }

    setFilter(filterType, value) {
        this.filters[filterType] = value;
        this.applyFilters();
        this.updateRenderer();
        this.emit('filtersChanged', this.filters);
    }

    setSearch(query) {
        this.setFilter('search', query);
    }

    setZoneFilter(zone) {
        this.setFilter('zone', zone);
    }

    setDeviceTypeFilter(deviceType) {
        this.setFilter('deviceType', deviceType);
    }

    setIncludeOffline(include) {
        this.setFilter('includeOffline', include);
    }

    clearFilters() {
        this.filters = {
            zone: null,
            deviceType: null,
            search: '',
            includeOffline: true
        };
        this.applyFilters();
        this.updateRenderer();
        this.emit('filtersChanged', this.filters);
    }

    getFilteredDevices() {
        return this.filteredDevices;
    }

    async autoLayout() {
        if (this.filteredDevices.length === 0) return;
        if (!this._isMockMode()) {
            const fetchOpts = { method: 'POST', body: '{}' };
            try {
                try {
                    await this._apiCall('network-map', '/network-map/positions/reset', fetchOpts);
                } catch (error) {
                    const isCsrfReject =
                        error && (error.status === 403 || /CSRF/i.test(error.message || ''));
                    if (!isCsrfReject || !window.GadnetAuth ||
                        typeof window.GadnetAuth.getCSRFToken !== 'function') throw error;
                    await window.GadnetAuth.getCSRFToken(true);
                    await this._apiCall('network-map', '/network-map/positions/reset', fetchOpts);
                }
            } catch (error) {
                console.error('[NetworkMap] Failed to reset the layout:', error);
                if (window.Toast) {
                    const msg = typeof window.t === 'function'
                        ? window.t('networkMap.announce.positionsSaveFailed')
                        : 'Failed to save layout. Positions may not persist after refresh.';
                    window.Toast.error(msg);
                }
                return;
            }
            this._recentlyMoved?.clear();
            await this.loadNetworkMap({ silent: true });
        }
        this.renderer.fitToContent();
    }

    _pinPosition(macAddress, position) {
        if (!macAddress || !position) return;
        if (!this._recentlyMoved) this._recentlyMoved = new Map();
        this._recentlyMoved.set(macAddress, { x: position.x, y: position.y });
    }

    _unpinPosition(macAddress) {
        this._recentlyMoved?.delete(macAddress);
    }

    async updateDevicePosition(macAddress, position) {
        const endpoint = `/network-map/device/${macAddress}/position`;
        const fetchOpts = { method: 'POST', body: JSON.stringify(position) };

        const applyLocal = () => {
            const device = this.devices.find(d => d.mac_address === macAddress);
            if (device) {
                device.position = position;
                this.updateRenderer();
            }
            this._unpinPosition(macAddress);
        };

        try {
            await this._apiCall('network-map', endpoint, fetchOpts);
            applyLocal();
            return;
        } catch (error) {
            const isCsrfReject =
                error && (error.status === 403 || /CSRF/i.test(error.message || ''));
            if (isCsrfReject && window.GadnetAuth && typeof window.GadnetAuth.getCSRFToken === 'function') {
                try {
                    await window.GadnetAuth.getCSRFToken(true);
                    await this._apiCall('network-map', endpoint, fetchOpts);
                    applyLocal();
                    return;
                } catch (retryErr) {
                    console.error('Position update failed after CSRF refresh:', retryErr);
                    this._unpinPosition(macAddress);
                    if (window.Toast) {
                        window.Toast.error(t('networkMap.error.positionSaveReload'));
                    }
                    throw retryErr;
                }
            }
            console.error('Failed to update device position:', error);
            this._unpinPosition(macAddress);
            if (window.Toast) {
                window.Toast.error(t('networkMap.error.positionSave'));
            }
            throw error;
        }
    }

    _saveDevicePosition(macAddress, position) {
        if (this.dragState.pendingPositionUpdate) {
            clearTimeout(this.dragState.pendingPositionUpdate);
        }

        this.dragState.pendingPositionUpdate = setTimeout(async () => {
            try {
                await this.updateDevicePosition(macAddress, {
                    x: Math.round(position.x),
                    y: Math.round(position.y)
                });
                DebugLogger.log(`[NetworkMap] Position saved for ${macAddress}: (${Math.round(position.x)}, ${Math.round(position.y)})`);
            } catch (error) {
                console.error('[NetworkMap] Failed to save position:', error);
            }
        }, 300);
    }

    showContextMenu(device, x, y) {
        this.emit('contextMenu', { device, x, y });
    }

    async updateDevice(macAddress, updateData) {
        try {
            const existingDevice = this.devices.find(d => d.mac_address === macAddress);
            const oldTags = existingDevice?.tags ? [...existingDevice.tags] : [];

            const { zone: _rejectedZone, ...safeUpdate } = updateData || {};
            if (_rejectedZone !== undefined) {
                console.warn(
                    '[NetworkMap] updateDevice ignored `zone`: use the zone picker '
                    + '(POST /devices/{id}/assign-zone), which actually enforces the move.'
                );
            }

            const response = await this._apiCall('network-map', `/network-map/device/${macAddress}`, {
                method: 'PUT',
                body: JSON.stringify(safeUpdate)
            });

            const deviceIndex = this.devices.findIndex(d => d.mac_address === macAddress);
            if (deviceIndex >= 0) {
                this.devices[deviceIndex] = response;
                this.applyFilters();
                this.updateRenderer();
            }

            if (this._syncManager) {
                if (safeUpdate.tags && JSON.stringify(safeUpdate.tags) !== JSON.stringify(oldTags)) {
                    this._syncManager.notifyDeviceTagsChanged(macAddress, oldTags, safeUpdate.tags);
                }
            }

            this.emit('deviceUpdated', response);
            return response;

        } catch (error) {
            console.error('Failed to update device:', error);
            throw error;
        }
    }

    async deleteConnectionRule(ruleId) {
        try {
            await this._apiCall('network-map', `/network-map/connection-rules/${ruleId}`, {
                method: 'DELETE'
            });

            const index = this.connections.findIndex(c => c.rule_id === ruleId);
            if (index >= 0) {
                this.connections.splice(index, 1);
                this.updateRenderer();
            }

            this.emit('connectionRuleDeleted', ruleId);

        } catch (error) {
            console.error('Failed to delete connection rule:', error);
            throw error;
        }
    }

    getStats() {
        const stats = {
            totalDevices: this.devices.length,
            filteredDevices: this.filteredDevices.length,
            connections: this.connections.length,
            devicesByZone: {},
            devicesByType: {}
        };

        this.devices.forEach(device => {
            stats.devicesByZone[device.zone] = (stats.devicesByZone[device.zone] || 0) + 1;
            stats.devicesByType[device.device_type] = (stats.devicesByType[device.device_type] || 0) + 1;
        });

        return stats;
    }

    on(event, callback) { this._events.on(event, callback); }
    off(event, callback) { this._events.off(event, callback); }
    emit(event, data) { this._events.emit(event, data); }

    enterConnectionMode(type) {
        this.connectionMode = {
            active: true,
            type: type,
            selectedDevices: [],
            sourceDevice: null,
            ipRange: null,
            phase: this.getInitialPhase(type)
        };

        this.canvas.classList.add('connection-mode');

        this.emit('connectionModeEntered', {
            type: type,
            phase: this.connectionMode.phase,
            instruction: this.getConnectionModeInstruction()
        });

        DebugLogger.log(`[NetworkMap] Entered connection mode: ${type}`);
    }

    getInitialPhase(type) {
        switch (type) {
            case 'one-to-one':
                return CONNECTION_PHASES.SELECTING_SOURCE;
            case 'one-to-many':
                return CONNECTION_PHASES.SELECTING_SOURCE;
            case 'many-to-one':
                return CONNECTION_PHASES.SELECTING_SOURCES;
            case 'ip-range':
                return CONNECTION_PHASES.ENTERING_RANGE;
            default:
                return CONNECTION_PHASES.IDLE;
        }
    }

    getConnectionModeInstruction() {
        const { type, phase, selectedDevices, sourceDevice } = this.connectionMode;
        const tx = (key, params) => (typeof window.t === 'function'
            ? window.t(key, params)
            : key);

        switch (type) {
            case 'one-to-one':
                if (phase === CONNECTION_PHASES.SELECTING_SOURCE) {
                    return tx('networkMap.connectionMode.clickSourceDevice');
                } else if (phase === CONNECTION_PHASES.SELECTING_DESTINATION) {
                    return tx('networkMap.connectionMode.clickDestinationDevice');
                }
                break;

            case 'one-to-many':
                if (phase === CONNECTION_PHASES.SELECTING_SOURCE) {
                    return tx('networkMap.connectionMode.clickSourceDevice');
                } else if (phase === CONNECTION_PHASES.SELECTING_TARGETS) {
                    return tx('networkMap.connectionMode.clickDestinationsCount', {
                        count: selectedDevices.length,
                    });
                }
                break;

            case 'many-to-one':
                if (phase === CONNECTION_PHASES.SELECTING_SOURCES) {
                    return tx('networkMap.connectionMode.clickSourcesCount', {
                        count: selectedDevices.length,
                    });
                } else if (phase === CONNECTION_PHASES.SELECTING_DESTINATION) {
                    return tx('networkMap.connectionMode.clickDestinationDevice');
                }
                break;

            case 'ip-range':
                if (phase === CONNECTION_PHASES.ENTERING_RANGE) {
                    return tx('networkMap.connectionMode.enterIpRange');
                } else if (phase === CONNECTION_PHASES.SELECTING_DEVICE) {
                    return tx('networkMap.connectionMode.clickDeviceForIpRange');
                }
                break;
        }

        return tx('networkMap.connectionMode.startPrompt');
    }

    exitConnectionMode() {
        const wasActive = this.connectionMode.active;

        this.connectionMode = {
            active: false,
            type: null,
            selectedDevices: [],
            sourceDevice: null,
            ipRange: null,
            phase: CONNECTION_PHASES.IDLE
        };

        this.canvas.classList.remove('connection-mode', 'connection-mode-selecting');

        this.renderer.requestRender();

        if (wasActive) {
            this.emit('connectionModeExited');
            DebugLogger.log('[NetworkMap] Exited connection mode');
        }
    }

    handleDeviceClickInConnectionMode(device) {
        if (!this.connectionMode.active) return false;

        const { type, phase } = this.connectionMode;

        switch (type) {
            case 'one-to-one':
                return this.handleOneToOneClick(device);

            case 'one-to-many':
                return this.handleOneToManyClick(device);

            case 'many-to-one':
                return this.handleManyToOneClick(device);

            case 'ip-range':
                return this.handleIPRangeClick(device);

            default:
                return false;
        }
    }

    handleOneToOneClick(device) {
        const { phase } = this.connectionMode;

        if (phase === CONNECTION_PHASES.SELECTING_SOURCE) {
            this.connectionMode.sourceDevice = device;
            this.connectionMode.phase = CONNECTION_PHASES.SELECTING_DESTINATION;

            this.emit('connectionModeUpdated', {
                type: this.connectionMode.type,
                phase: this.connectionMode.phase,
                sourceDevice: device,
                instruction: this.getConnectionModeInstruction()
            });

            this.renderer.requestRender();
            return true;

        } else if (phase === CONNECTION_PHASES.SELECTING_DESTINATION) {
            if (device.mac_address === this.connectionMode.sourceDevice.mac_address) {
                this.emit('connectionModeError', {
                    message: NetworkMapI18n._('networkMap.connectionError.selfConnection', 'Cannot connect device to itself')
                });
                return true;
            }

            this.createConnectionFromSelection(
                this.connectionMode.sourceDevice,
                device
            );
            return true;
        }

        return false;
    }

    handleOneToManyClick(device) {
        const { phase, selectedDevices, sourceDevice } = this.connectionMode;

        if (phase === CONNECTION_PHASES.SELECTING_SOURCE) {
            this.connectionMode.sourceDevice = device;
            this.connectionMode.phase = CONNECTION_PHASES.SELECTING_TARGETS;

            this.emit('connectionModeUpdated', {
                type: this.connectionMode.type,
                phase: this.connectionMode.phase,
                sourceDevice: device,
                selectedDevices: [],
                instruction: this.getConnectionModeInstruction()
            });

            this.renderer.requestRender();
            return true;

        } else if (phase === CONNECTION_PHASES.SELECTING_TARGETS) {
            if (device.mac_address === sourceDevice.mac_address) {
                this.emit('connectionModeError', {
                    message: NetworkMapI18n._('networkMap.connectionError.sourceAsDestination', 'Cannot add source device as destination')
                });
                return true;
            }

            const existingIndex = selectedDevices.findIndex(
                d => d.mac_address === device.mac_address
            );

            if (existingIndex >= 0) {
                selectedDevices.splice(existingIndex, 1);
            } else {
                selectedDevices.push(device);
            }

            this.emit('connectionModeUpdated', {
                type: this.connectionMode.type,
                phase: this.connectionMode.phase,
                sourceDevice: sourceDevice,
                selectedDevices: [...selectedDevices],
                instruction: this.getConnectionModeInstruction()
            });

            this.renderer.requestRender();
            return true;
        }

        return false;
    }

    handleManyToOneClick(device) {
        const { phase, selectedDevices } = this.connectionMode;

        if (phase === CONNECTION_PHASES.SELECTING_SOURCES) {
            const existingIndex = selectedDevices.findIndex(
                d => d.mac_address === device.mac_address
            );

            if (existingIndex >= 0) {
                selectedDevices.splice(existingIndex, 1);
            } else {
                selectedDevices.push(device);
            }

            this.emit('connectionModeUpdated', {
                type: this.connectionMode.type,
                phase: this.connectionMode.phase,
                selectedDevices: [...selectedDevices],
                instruction: this.getConnectionModeInstruction()
            });

            this.renderer.requestRender();
            return true;

        } else if (phase === CONNECTION_PHASES.SELECTING_DESTINATION) {
            const isSourceDevice = selectedDevices.some(
                d => d.mac_address === device.mac_address
            );

            if (isSourceDevice) {
                this.emit('connectionModeError', {
                    message: NetworkMapI18n._('networkMap.connectionError.sourceAsDestinationUse', 'Cannot use a source device as destination')
                });
                return true;
            }

            this.createManyToOneConnections(selectedDevices, device);
            return true;
        }

        return false;
    }

    handleIPRangeClick(device) {
        const { phase, ipRange } = this.connectionMode;

        if (phase === CONNECTION_PHASES.SELECTING_DEVICE && ipRange) {
            this.createIPRangeConnection(device, ipRange);
            return true;
        }

        return false;
    }

    completeMultiSelect() {
        const { type, phase, selectedDevices } = this.connectionMode;

        if (type === 'one-to-many' && phase === CONNECTION_PHASES.SELECTING_TARGETS) {
            if (selectedDevices.length === 0) {
                this.emit('connectionModeError', {
                    message: NetworkMapI18n._('networkMap.connectionError.needDestination', 'Please select at least one destination device')
                });
                return;
            }

            this.createOneToManyConnections(
                this.connectionMode.sourceDevice,
                selectedDevices
            );

        } else if (type === 'many-to-one' && phase === CONNECTION_PHASES.SELECTING_SOURCES) {
            if (selectedDevices.length === 0) {
                this.emit('connectionModeError', {
                    message: NetworkMapI18n._('networkMap.connectionError.needSource', 'Please select at least one source device')
                });
                return;
            }

            this.connectionMode.phase = CONNECTION_PHASES.SELECTING_DESTINATION;

            this.emit('connectionModeUpdated', {
                type: this.connectionMode.type,
                phase: this.connectionMode.phase,
                selectedDevices: [...selectedDevices],
                instruction: this.getConnectionModeInstruction()
            });
        }
    }

    showIPRangeDialog() {
        this.emit('showIPRangeDialog');
    }

    setIPRange(ipRange) {
        const cidrPattern = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;
        if (!cidrPattern.test(ipRange)) {
            this.emit('connectionModeError', {
                message: NetworkMapI18n._('networkMap.connectionError.invalidCidr', 'Invalid CIDR format. Use format like 192.168.1.0/24')
            });
            return false;
        }

        this.connectionMode.ipRange = ipRange;
        this.connectionMode.phase = CONNECTION_PHASES.SELECTING_DEVICE;

        this.emit('connectionModeUpdated', {
            type: this.connectionMode.type,
            phase: this.connectionMode.phase,
            ipRange: ipRange,
            instruction: this.getConnectionModeInstruction()
        });

        return true;
    }

    createConnectionFromSelection(sourceDevice, targetDevice) {
        this.emit('openConnectionBuilder', {
            fromDevice: sourceDevice,
            toDevice: targetDevice,
            mode: 'one-to-one'
        });

        this.exitConnectionMode();
    }

    createOneToManyConnections(sourceDevice, targetDevices) {
        this.emit('openConnectionBuilder', {
            fromDevice: sourceDevice,
            toDevices: targetDevices,
            mode: 'one-to-many'
        });

        this.exitConnectionMode();
    }

    createManyToOneConnections(sourceDevices, targetDevice) {
        this.emit('openConnectionBuilder', {
            fromDevices: sourceDevices,
            toDevice: targetDevice,
            mode: 'many-to-one'
        });

        this.exitConnectionMode();
    }

    createIPRangeConnection(device, ipRange) {
        this.emit('openConnectionBuilder', {
            device: device,
            ipRange: ipRange,
            mode: 'ip-range'
        });

        this.exitConnectionMode();
    }

    changeConnectionModeType(newType) {
        if (!this.connectionMode.active) {
            this.enterConnectionMode(newType);
            return;
        }

        this.connectionMode.type = newType;
        this.connectionMode.selectedDevices = [];
        this.connectionMode.sourceDevice = null;
        this.connectionMode.ipRange = null;
        this.connectionMode.phase = this.getInitialPhase(newType);

        this.emit('connectionModeUpdated', {
            type: newType,
            phase: this.connectionMode.phase,
            selectedDevices: [],
            instruction: this.getConnectionModeInstruction()
        });

        if (newType === 'ip-range') {
            this.showIPRangeDialog();
        }

        this.renderer.requestRender();
    }

    destroy() {
        this._cleanupSyncManager();

        if (this.autoRefreshIntervalId) {
            clearInterval(this.autoRefreshIntervalId);
            this.autoRefreshIntervalId = null;
        }

        if (this._recentlyMoved) {
            this._recentlyMoved.clear();
        }
        if (this.dragState && this.dragState.pendingPositionUpdate) {
            clearTimeout(this.dragState.pendingPositionUpdate);
            this.dragState.pendingPositionUpdate = null;
        }

        if (this.renderer && this.renderer.renderRequestId) {
            cancelAnimationFrame(this.renderer.renderRequestId);
            this.renderer.renderRequestId = null;
        }

        if (this.keydownHandler) {
            document.removeEventListener('keydown', this.keydownHandler);
            this.keydownHandler = null;
        }

        if (this.touchHandler) {
            this.touchHandler.destroy();
            this.touchHandler = null;
        }

        if (this.renderer) {
            if (typeof this.renderer.destroy === 'function') {
                this.renderer.destroy();
            }
            this.renderer = null;
        }

        if (this.canvas) {
            this.canvas.remove();
            this.canvas = null;
        }

        this._events.removeAllListeners();
    }
}

window.NetworkMap = NetworkMap;
window.NetworkMapRenderer = NetworkMapRenderer;
window.TouchGestureHandler = TouchGestureHandler;

