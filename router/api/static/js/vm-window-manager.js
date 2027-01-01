'use strict';

class VMWindowManager {
    constructor() {
        this.windows = new Map();
        this.baseZIndex = 10000;
        this._topZIndex = this.baseZIndex;
    }

    register(vmId, data) {
        this.windows.set(vmId, data);
        this.bringToFront(vmId);
    }

    unregister(vmId) {
        this.windows.delete(vmId);
    }

    bringToFront(vmId) {
        const win = this.windows.get(vmId);
        if (!win || !win.element) return;

        this._topZIndex += 1;
        win.element.style.zIndex = this._topZIndex;
    }

    get count() {
        return this.windows.size;
    }
}

window.VMWindowManager = window.VMWindowManager || new VMWindowManager();
