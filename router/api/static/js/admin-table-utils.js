'use strict';

function _adminTableT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

function fixedContainingBlock(el) {
    for (let p = el.parentElement; p; p = p.parentElement) {
        const s = getComputedStyle(p);
        if (
            (s.transform && s.transform !== 'none') ||
            (s.perspective && s.perspective !== 'none') ||
            (s.filter && s.filter !== 'none') ||
            (s.backdropFilter && s.backdropFilter !== 'none') ||
            (s.webkitBackdropFilter && s.webkitBackdropFilter !== 'none') ||
            (s.willChange && /transform|filter|perspective/.test(s.willChange)) ||
            (s.contain && /\b(layout|paint|strict|content)\b/.test(s.contain)) ||
            (s.containerType && s.containerType !== 'normal')
        ) {
            return p;
        }
    }
    return null;
}

function closeAllTableDropdowns() {
    document.querySelectorAll('.dropdown-menu:not(.hidden)').forEach((m) => {
        m.classList.add('hidden');
        m.previousElementSibling?.setAttribute('aria-expanded', 'false');
    });
}

function positionTableDropdown(kebabBtn, menu) {
    if (!kebabBtn || !menu) return;

    const margin = 8;
    const gap = 4;

    menu.style.maxHeight = '';
    menu.style.overflowY = '';

    const btn = kebabBtn.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let menuW = menu.offsetWidth;
    let menuH = menu.offsetHeight;

    const maxH = vh - margin * 2;
    if (menuH > maxH) {
        menu.style.maxHeight = `${maxH}px`;
        menu.style.overflowY = 'auto';
        menuH = maxH;
    }

    let left = btn.right - menuW;
    let top = btn.bottom + gap;
    if (top + menuH > vh - margin && btn.top - gap - menuH >= margin) {
        top = btn.top - gap - menuH;
    }

    left = Math.max(margin, Math.min(left, vw - menuW - margin));
    top = Math.max(margin, Math.min(top, vh - menuH - margin));

    const cb = fixedContainingBlock(menu);
    if (cb) {
        const r = cb.getBoundingClientRect();
        const cs = getComputedStyle(cb);
        left -= r.left + parseFloat(cs.borderLeftWidth || 0);
        top -= r.top + parseFloat(cs.borderTopWidth || 0);
    }

    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
}

function closeTableDropdownsIfAnyOpen(event) {
    if (event?.type === 'scroll' && event.target?.closest?.('.dropdown-menu')) return;
    if (!document.querySelector('.dropdown-menu:not(.hidden)')) return;
    closeAllTableDropdowns();
}
window.addEventListener('scroll', closeTableDropdownsIfAnyOpen, true);
window.addEventListener('resize', closeTableDropdownsIfAnyOpen);

class AdminTableManager {
    constructor(config) {
        this.tableId = config.tableId;
        this.cardsId = config.cardsId;
        this.liveRegionId = config.liveRegionId;
        this.filtersContainerId = config.filtersContainerId || 'active-filters';
        this.bulkActionBarId = config.bulkActionBarId || 'bulk-action-bar';
        this.selectionCountId = config.selectionCountId || 'selection-count';
        this.columns = config.columns || [];
        this.presets = config.presets || {};
        this.itemName = config.itemName || 'item';
        this.idField = config.idField || 'id';

        this.sortColumn = config.defaultSort || null;
        this.sortDirection = config.defaultSortDirection || 'asc';
        this.selectedItems = new Set();
        this.currentPreset = 'all';
        this.currentFilters = {};
        this.allData = [];
        this.filteredData = [];

        this.searchDebounceTimer = null;
        this.SEARCH_DEBOUNCE_MS = 300;

        this.onFilter = config.onFilter || null;
        this.onBulkAction = config.onBulkAction || null;
        this.renderRow = config.renderRow || null;
        this.renderCard = config.renderCard || null;
    }

    init() {
        this.attachPresetListeners();
        this.attachClearFiltersListener();
        this.attachSelectAllListener();
        this.attachEscapeListener();
        this.attachDragScroll();
    }

    attachDragScroll() {
        const tableContainer = document.getElementById(this.tableId)?.closest('.table-responsive');
        if (!tableContainer) return;

        let isDown = false;
        let startX;
        let scrollLeft;

        tableContainer.style.cursor = 'grab';

        tableContainer.addEventListener('mousedown', (e) => {
            if (e.target.closest('button, a, input, select, label, .kebab-menu, .sortable')) return;
            
            isDown = true;
            tableContainer.style.cursor = 'grabbing';
            startX = e.pageX - tableContainer.offsetLeft;
            scrollLeft = tableContainer.scrollLeft;
        });

        tableContainer.addEventListener('mouseleave', () => {
            isDown = false;
            tableContainer.style.cursor = 'grab';
        });

        tableContainer.addEventListener('mouseup', () => {
            isDown = false;
            tableContainer.style.cursor = 'grab';
        });

        tableContainer.addEventListener('mousemove', (e) => {
            if (!isDown) return;
            e.preventDefault();
            const x = e.pageX - tableContainer.offsetLeft;
            const walk = (x - startX) * 2;
            tableContainer.scrollLeft = scrollLeft - walk;
        });
    }

    handleSort(column) {
        if (this.sortColumn === column) {
            this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
        } else {
            this.sortColumn = column;
            this.sortDirection = 'asc';
        }
        this.announceToScreenReader(this.sortDirection === 'asc'
            ? _adminTableT('table.sortedAsc', `Sorted by ${column} ascending`, { column })
            : _adminTableT('table.sortedDesc', `Sorted by ${column} descending`, { column }));
        if (this.onFilter) {
            this.onFilter();
        }
    }

    getSortIndicator(column) {
        if (this.sortColumn !== column) {
            return '<span class="sort-indicator" aria-hidden="true"></span>';
        }
        return this.sortDirection === 'asc'
            ? '<span class="sort-indicator active" aria-hidden="true">↑</span>'
            : '<span class="sort-indicator active" aria-hidden="true">↓</span>';
    }

    getAriaSort(column) {
        if (this.sortColumn !== column) return 'none';
        return this.sortDirection === 'asc' ? 'ascending' : 'descending';
    }

    sortData(data, getValueFn) {
        if (!this.sortColumn || !getValueFn) return data;

        return [...data].sort((a, b) => {
            const aVal = getValueFn(a, this.sortColumn);
            const bVal = getValueFn(b, this.sortColumn);

            let comparison;
            if (typeof aVal === 'number' && typeof bVal === 'number') {
                comparison = aVal - bVal;
            } else {
                comparison = String(aVal || '').localeCompare(String(bVal || ''));
            }

            return this.sortDirection === 'asc' ? comparison : -comparison;
        });
    }

    toggleSelection(id) {
        if (this.selectedItems.has(id)) {
            this.selectedItems.delete(id);
        } else {
            this.selectedItems.add(id);
        }
        this.updateBulkActionBar();
        this.updateCheckboxStates();
    }

    toggleAllSelection(selectAll, visibleItems = []) {
        if (selectAll) {
            visibleItems.forEach(item => {
                const id = item[this.idField];
                if (id) this.selectedItems.add(id);
            });
        } else {
            this.selectedItems.clear();
        }
        this.updateBulkActionBar();
        this.updateCheckboxStates();
    }

    clearStaleSelections(currentItems) {
        const currentIds = new Set(currentItems.map(item => item[this.idField]));
        for (const id of this.selectedItems) {
            if (!currentIds.has(id)) {
                this.selectedItems.delete(id);
            }
        }
        this.updateBulkActionBar();
    }

    updateBulkActionBar() {
        const countEl = document.getElementById(this.selectionCountId);
        const bulkBar = document.getElementById(this.bulkActionBarId);
        const count = this.selectedItems.size;
        const previousCount = this._previousSelectionCount ?? 0;

        if (countEl) {
            countEl.textContent = _adminTableT('table.selectedCount', `${count} selected`, { count });
        }

        if (bulkBar) {
            if (count > 0) {
                bulkBar.classList.remove('hidden');
            } else {
                bulkBar.classList.add('hidden');
            }
        }

        if (count !== previousCount) {
            const noun = `${this.itemName}${count === 1 ? '' : 's'}`;
            this.announceToScreenReader(
                count === 0
                    ? _adminTableT('table.selectionCleared', 'Selection cleared')
                    : _adminTableT('table.itemsSelected', `${count} ${noun} selected`, { count })
            );
        }
        this._previousSelectionCount = count;
    }

    updateCheckboxStates() {
        const container = document.getElementById(this.tableId);
        if (!container) return;

        const checkboxes = container.querySelectorAll('.item-select, .session-select');
        const selectAll = container.querySelector('#select-all');

        checkboxes.forEach(cb => {
            const id = cb.dataset.id;
            cb.checked = this.selectedItems.has(id);
        });

        if (selectAll) {
            const allChecked = checkboxes.length > 0 &&
                Array.from(checkboxes).every(cb => cb.checked);
            const someChecked = Array.from(checkboxes).some(cb => cb.checked);
            selectAll.checked = allChecked;
            selectAll.indeterminate = someChecked && !allChecked;
        }
    }

    updateFilterChips(filters) {
        const chipsContainer = document.getElementById(this.filtersContainerId);
        if (!chipsContainer) return;

        this.currentFilters = filters;

        while (chipsContainer.firstChild) {
            chipsContainer.removeChild(chipsContainer.firstChild);
        }

        const createChip = (filterKey, label, clearKey) => {
            const chip = document.createElement('span');
            chip.className = 'filter-chip';
            chip.dataset.filter = filterKey;
            chip.textContent = label;

            const removeBtn = document.createElement('button');
            removeBtn.className = 'chip-remove';
            removeBtn.dataset.clear = clearKey;
            removeBtn.setAttribute('aria-label', _adminTableT('table.removeFilter', `Remove ${filterKey} filter`, { name: filterKey }));
            removeBtn.textContent = '\u00d7';
            removeBtn.addEventListener('click', () => {
                if (clearKey === 'preset') {
                    this.setPreset('all');
                } else {
                    this.onChipRemove?.(clearKey);
                }
            });

            chip.appendChild(removeBtn);
            chipsContainer.appendChild(chip);
        };

        for (const [key, filter] of Object.entries(filters)) {
            if (filter.value) {
                const displayValue = filter.displayValue || filter.value;
                createChip(key, `${filter.label}: ${displayValue}`, key);
            }
        }

        if (this.currentPreset !== 'all') {
            const presetLabel = this.presets[this.currentPreset]?.label || this.currentPreset;
            createChip('preset', _adminTableT('table.statusChip', `Status: ${presetLabel}`, { status: presetLabel }), 'preset');
        }
    }

    setPreset(preset) {
        this.currentPreset = preset;

        document.querySelectorAll('.preset-btn').forEach(btn => {
            const isActive = btn.dataset.preset === preset;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-pressed', isActive.toString());
        });

        if (this.onFilter) {
            this.onFilter();
        }
    }

    clearAllFilters() {
        this.currentFilters = {};
        this.setPreset('all');
        this.announceToScreenReader(_adminTableT('table.filtersCleared', 'All filters cleared'));
        if (this.onClearFilters) {
            this.onClearFilters();
        }
    }

    announceToScreenReader(message) {
        const liveRegion = document.getElementById(this.liveRegionId);
        if (liveRegion) {
            liveRegion.textContent = message;
        }
    }

    attachPresetListeners() {
        document.querySelectorAll('.preset-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                this.setPreset(btn.dataset.preset);
            });
        });
    }

    attachClearFiltersListener() {
        const clearBtn = document.getElementById('clear-filters');
        if (clearBtn) {
            clearBtn.addEventListener('click', () => this.clearAllFilters());
        }
    }

    attachSelectAllListener() {
        const container = document.getElementById(this.tableId);
        if (!container) return;

        container.addEventListener('change', (e) => {
            if (e.target.id === 'select-all') {
                this.toggleAllSelection(e.target.checked, this.filteredData);
            } else if (e.target.classList.contains('item-select') || e.target.classList.contains('session-select')) {
                this.toggleSelection(e.target.dataset.id);
            }
        });
    }

    attachEscapeListener() {
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                const container = document.getElementById(this.tableId);
                if (container) {
                    container.querySelectorAll('.dropdown-menu').forEach(m => {
                        m.classList.add('hidden');
                        m.previousElementSibling?.setAttribute('aria-expanded', 'false');
                    });
                }
            }
        });
    }

    attachSortListeners(container) {
        container.querySelectorAll('.sortable').forEach(header => {
            header.style.cursor = 'pointer';
            header.addEventListener('click', () => {
                const column = header.dataset.sortColumn;
                this.handleSort(column);
            });
            header.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    const column = header.dataset.sortColumn;
                    this.handleSort(column);
                }
            });
        });
    }

    setOnChipRemove(callback) {
        this.onChipRemove = callback;
    }

    setOnClearFilters(callback) {
        this.onClearFilters = callback;
    }

    getSelectedIds() {
        return Array.from(this.selectedItems);
    }

    clearSelection() {
        this.selectedItems.clear();
        this.updateBulkActionBar();
        this.updateCheckboxStates();
    }

    isSelected(id) {
        return this.selectedItems.has(id);
    }
}

function ipToNumber(ip) {
    if (!ip) return 0;
    const parts = ip.split('.');
    if (parts.length !== 4) return 0;
    return parts.reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
}

function formatFullDate(timestamp) {
    if (!timestamp) return '-';
    return new Date(timestamp).toLocaleString();
}

function debounce(func, wait = 300) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

async function copyToClipboard(text) {
    try {
        await navigator.clipboard.writeText(text);
        if (window.Toast) {
            window.Toast.success(_adminTableT('common.copiedToClipboard', 'Copied to clipboard'));
        }
    } catch (err) {
        console.error('Failed to copy:', err);
        if (window.Toast) {
            window.Toast.error(_adminTableT('table.copyFailed', 'Failed to copy to clipboard'));
        }
    }
}

function generateKebabMenuHTML(itemId, itemLabel, actions) {
    const escapedId = HTMLSecurity.escapeHtml(itemId);
    const escapedLabel = HTMLSecurity.escapeHtml(itemLabel);

    const menuItems = actions.map(action => {
        const dangerClass = action.danger ? ' text-danger' : '';
        const iconHtml = action.icon
            ? `<img src="/static/images/icons/18/${action.icon}.png" alt="" class="icon-png icon-sm">`
            : '';
        return `<button class="dropdown-item${dangerClass}" role="menuitem" data-action="${HTMLSecurity.escapeHtml(action.action)}" data-id="${escapedId}">
            ${iconHtml} ${HTMLSecurity.escapeHtml(action.label)}
        </button>`;
    }).join('');

    return `
        <button class="btn-icon kebab-menu" aria-haspopup="menu" aria-expanded="false" aria-label="${HTMLSecurity.escapeHtml(_adminTableT('table.actionsFor', `Actions for ${itemLabel}`, { label: itemLabel }))}">
            <img src="/static/images/icons/18/more-vertical.png" alt="" class="icon-png icon-sm">
        </button>
        <div class="dropdown-menu hidden" role="menu">
            ${menuItems}
        </div>
    `;
}

if (typeof window !== 'undefined') {
    window.AdminTableManager = AdminTableManager;
    window.AdminTableUtils = {
        ipToNumber,
        formatRelativeTime: window.formatRelativeTime,
        formatFullDate,
        debounce,
        copyToClipboard,
        generateKebabMenuHTML
    };
}
