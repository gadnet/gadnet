(function () {
"use strict";

const APIClient = window.APIClient;

const PRINTING_PAGE_ID = "printing";

const CACHE_KEY_STATUS = "printing:status";
const CACHE_KEY_DEVICES = "printing:devices";
const CACHE_KEY_CONFIG = "printing:config";
const CACHE_KEY_JOBS = "printing:jobs";
const CACHE_OPTS = {};

function _(key, fallback) {
    if (typeof window.t === "function") {
        const translated = window.t(key);
        if (translated && translated !== key) return translated;
    }
    return fallback === undefined ? key : fallback;
}

function showError(message) {
    const box = document.getElementById("printing-error");
    const detail = document.getElementById("printing-error-detail");
    if (detail) detail.textContent = message;
    if (box) box.classList.remove("hidden");
}

function clearError() {
    const box = document.getElementById("printing-error");
    if (box) box.classList.add("hidden");
}

const ESC_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (v) =>
    window.HTMLSecurity
        ? window.HTMLSecurity.escapeHtml(String(v ?? ""))
        : String(v ?? "").replace(/[&<>"']/g, (c) => ESC_MAP[c]);

let _initialPayload = null;
let _currentMode = "disabled";
let _statusLoaded = false;
let _configLoaded = false;

function feedback(message) {
    setText("printing-feedback", message);
}

function readInitialPayload() {
    try {
        const node = document.getElementById("printing-initial-payload");
        if (!node) return null;
        const raw = node.textContent.trim();
        if (!raw || raw === "null") return null;
        return JSON.parse(raw);
    } catch (e) {
        console.warn("[printing] initial payload parse failed", e);
        return null;
    }
}

function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value == null ? "-" : String(value);
}

function setModeStat(mode, source) {
    const headline = document.getElementById("printing-mode-headline");
    const dot = document.getElementById("printing-mode-dot");
    const src = document.getElementById("printing-mode-source");
    const map = {
        disabled: { label: _("printing.mode.disabled", "Disabled"), color: "var(--gadnet-warning, #d29922)" },
        privacy: { label: _("printing.mode.privacy", "Privacy"), color: "var(--gadnet-success, #1dd1a1)" },
        audit: { label: _("printing.mode.audit", "Audit"), color: "var(--gadnet-info, #54a0ff)" },
    };
    const entry = map[mode] || { label: _("printing.unknown", "Unknown"), color: "var(--text-secondary)" };
    const card = document.getElementById("printing-mode-card");
    if (card) card.dataset.state = map[mode] ? "ready" : "unknown";
    if (headline) headline.textContent = entry.label;
    if (dot) dot.style.background = entry.color;
    if (src) src.textContent = `${_("printing.source", "Source")}: ${source || "-"}`;
}

function selectModeRadio(mode) {
    document
        .querySelectorAll('input[name="print_mode"]')
        .forEach((r) => (r.checked = r.value === mode));
    document
        .querySelectorAll(".mode-radio-card")
        .forEach((c) => c.classList.toggle("selected", c.dataset.mode === mode));
    _currentMode = mode;
    const applyBtn = document.getElementById("printing-mode-apply");
    if (applyBtn) applyBtn.disabled = true;
}

function renderDevices(devices) {
    const body = document.getElementById("printing-devices-body");
    if (!body) return;
    if (!devices || devices.length === 0) {
        // eslint-disable-next-line no-restricted-syntax
        body.innerHTML = `<tr><td colspan="7">${_("printing.devices.empty", "No devices with a MAC are assigned to a zone yet.")}</td></tr>`;
        return;
    }
    // eslint-disable-next-line no-restricted-syntax
    body.innerHTML = devices
        .map(
            (d) => `
        <tr data-mac="${esc(d.device_mac)}">
            <td><code>${esc(d.device_mac)}</code></td>
            <td>${d.device_name ? esc(d.device_name) : "-"}</td>
            <td>${esc(d.zone_id)}</td>
            <td>${d.current_ip ? esc(d.current_ip) : "-"}</td>
            <td>${d.is_active ? "✓" : "-"}</td>
            <td>
                <input type="checkbox" data-flag="printer_target"
                       ${d.printer_target ? "checked" : ""}
                       aria-label="${_("printing.devices.targetLabel", "Mark as printer target")}">
            </td>
            <td>
                <input type="checkbox" data-flag="printer_consumer"
                       ${d.printer_consumer ? "checked" : ""}
                       aria-label="${_("printing.devices.consumerLabel", "Mark as printer consumer")}">
            </td>
        </tr>
    `,
        )
        .join("");
    body.querySelectorAll("input[type=checkbox]").forEach((cb) => {
        cb.addEventListener("change", onCapabilityChange);
    });
}

function renderConfig(cfg) {
    if (!cfg) return;
    const map = {
        "cfg-retention": cfg.retention_hours,
        "cfg-pages": cfg.daily_page_quota,
        "cfg-bytes": cfg.daily_bytes_quota,
        "cfg-drain": cfg.drain_timeout_sec,
        "cfg-airprint-name": cfg.airprint_advertised_name,
    };
    for (const [id, value] of Object.entries(map)) {
        const el = document.getElementById(id);
        if (el != null && value != null) el.value = value;
    }
}

async function onCapabilityChange(ev) {
    const row = ev.target.closest("tr");
    if (!row) return;
    const mac = row.dataset.mac;
    const target = row.querySelector('[data-flag="printer_target"]').checked;
    const consumer = row.querySelector('[data-flag="printer_consumer"]').checked;
    row.querySelectorAll("input").forEach((input) => { input.disabled = true; });
    try {
        await APIClient.put(
            `/printing/devices/${encodeURIComponent(mac)}/capability`,
            { printer_target: target, printer_consumer: consumer },
        );
        invalidatePrintingCaches([
            CACHE_KEY_DEVICES,
            CACHE_KEY_DEVICES + ":resp",
            CACHE_KEY_STATUS,
        ]);
    } catch (e) {
        console.error("[printing] capability update failed", e);
        showError(_("printing.devices.saveFailed", "Could not save the printer flag. The checkbox may not match the device."));
        await refreshDevices(true);
        return;
    }
    clearError();
    await Promise.all([refreshStatus(true), refreshDevices(true)]);
}

function applyStatus(status, meta) {
    if (!status) return;
    setModeStat(status.mode, status.mode_source);
    setText("printing-target-count", status.target_count);
    setText("printing-consumer-count", status.consumer_count);
    setText("printing-in-flight", status.in_flight_jobs);
    selectModeRadio(status.mode);
    const jobsCard = document.getElementById("printing-jobs-card");
    if (jobsCard) jobsCard.hidden = status.mode !== "audit";
    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
}

function invalidatePrintingCaches(keys) {
    if (!window.InstantCache || !window.InstantCache.invalidate) return;
    keys.forEach((k) => window.InstantCache.invalidate(k));
}

async function refreshStatus(force = false) {
    if (!mockEnabled() && window.InstantCache) {
        window.InstantCache.hydrate(CACHE_KEY_STATUS, applyStatus, CACHE_OPTS);
    }
    try {
        const status = await APIClient.get(
            "/printing/status",
            mockEnabled() ? {} : { swrKey: CACHE_KEY_STATUS, swrForce: force },
        );
        if (!status || status.success === false) throw new Error("Status unavailable");
        _statusLoaded = true;
        applyStatus(status);
        if (!mockEnabled() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY_STATUS, status, CACHE_OPTS);
        }
        return true;
    } catch (e) {
        _statusLoaded = false;
        setModeStat(null, null);
        ["printing-target-count", "printing-consumer-count", "printing-in-flight"].forEach((id) => setText(id, "-"));
        const applyBtn = document.getElementById("printing-mode-apply");
        if (applyBtn) applyBtn.disabled = true;
        showError(_("printing.status.failed", "Could not verify the current print configuration. Refresh to retry."));
        console.error("[printing] status fetch failed", e);
        return false;
    }
}

async function refreshDevices(force = false) {
    if (!mockEnabled() && window.InstantCache) {
        window.InstantCache.hydrate(CACHE_KEY_DEVICES, renderDevices, CACHE_OPTS);
    }
    try {
        const resp = await APIClient.get(
            "/printing/devices?candidates=true",
            mockEnabled()
                ? {}
                : { swrKey: CACHE_KEY_DEVICES + ":resp", swrForce: force },
        );
        if (!resp || resp.success === false || !Array.isArray(resp.devices)) throw new Error("Devices unavailable");
        const devices = resp.devices;
        renderDevices(devices);
        if (!mockEnabled() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY_DEVICES, devices, CACHE_OPTS);
        }
        return true;
    } catch (e) {
        const body = document.getElementById("printing-devices-body");
        if (body) body.innerHTML = `<tr><td colspan="7">${esc(_("printing.devices.failed", "Device list unavailable. Refresh to retry."))}</td></tr>`;
        showError(_("printing.devices.failed", "Device list unavailable. Refresh to retry."));
        console.error("[printing] device list failed", e);
        return false;
    }
}

async function refreshConfig(force = false) {
    if (!mockEnabled() && window.InstantCache) {
        window.InstantCache.hydrate(CACHE_KEY_CONFIG, renderConfig, CACHE_OPTS);
    }
    try {
        const resp = await APIClient.get(
            "/printing/config",
            mockEnabled() ? {} : { swrKey: CACHE_KEY_CONFIG, swrForce: force },
        );
        if (!resp || resp.success === false) throw new Error("Configuration unavailable");
        renderConfig(resp);
        _configLoaded = true;
        const saveBtn = document.getElementById("printing-config-apply");
        if (saveBtn) saveBtn.disabled = false;
        if (!mockEnabled() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY_CONFIG, resp, CACHE_OPTS);
        }
        return true;
    } catch (e) {
        _configLoaded = false;
        const saveBtn = document.getElementById("printing-config-apply");
        if (saveBtn) saveBtn.disabled = true;
        showError(_("printing.config.failed", "Configuration unavailable. Saving is disabled until a successful refresh."));
        console.error("[printing] config fetch failed", e);
        return false;
    }
}

async function refreshJobs(force = false) {
    if (!mockEnabled() && window.InstantCache) {
        window.InstantCache.hydrate(CACHE_KEY_JOBS, renderJobs, CACHE_OPTS);
    }
    try {
        const resp = await APIClient.get(
            "/printing/jobs",
            mockEnabled()
                ? {}
                : { swrKey: CACHE_KEY_JOBS + ":resp", swrForce: force },
        );
        if (!resp || resp.success === false || !Array.isArray(resp.jobs)) throw new Error("Jobs unavailable");
        const jobs = resp.jobs;
        renderJobs(jobs);
        if (!mockEnabled() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY_JOBS, jobs, CACHE_OPTS);
        }
        return true;
    } catch (e) {
        const body = document.getElementById("printing-jobs-body");
        if (body) body.innerHTML = `<tr><td colspan="8">${esc(_("printing.jobs.failed", "Job list unavailable. Refresh to retry."))}</td></tr>`;
        showError(_("printing.jobs.failed", "Job list unavailable. Refresh to retry."));
        console.error("[printing] jobs fetch failed", e);
        return false;
    }
}

function renderJobs(jobs) {
    const body = document.getElementById("printing-jobs-body");
    if (!body) return;
    if (!jobs || jobs.length === 0) {
        // eslint-disable-next-line no-restricted-syntax
        body.innerHTML = `<tr><td colspan="8">${_("printing.jobs.empty", "No jobs.")}</td></tr>`;
        return;
    }
    // eslint-disable-next-line no-restricted-syntax
    body.innerHTML = jobs
        .map(
            (j) => `
        <tr data-job-id="${esc(j.job_id)}">
            <td><code>${esc(j.job_id)}</code></td>
            <td><code>${j.owner_mac ? esc(j.owner_mac) : "-"}</code></td>
            <td><code>${j.printer_mac ? esc(j.printer_mac) : "-"}</code></td>
            <td>${Number(j.bytes) || 0}</td>
            <td>${j.page_count == null ? "-" : esc(j.page_count)}</td>
            <td>${j.state ? esc(j.state) : "-"}</td>
            <td>${j.created_at ? esc(j.created_at) : "-"}</td>
            <td>
                <button class="btn btn-sm btn-cancel" data-job-id="${esc(j.job_id)}">
                    ${_("printing.jobs.cancel", "Cancel")}
                </button>
            </td>
        </tr>
    `,
        )
        .join("");
    body.querySelectorAll(".btn-cancel").forEach((b) =>
        b.addEventListener("click", () => cancelJob(b.dataset.jobId)),
    );
}

async function cancelJob(jobId) {
    try {
        await APIClient.post(
            `/printing/jobs/${encodeURIComponent(jobId)}/cancel`,
            {},
        );
        invalidatePrintingCaches([
            CACHE_KEY_JOBS,
            CACHE_KEY_JOBS + ":resp",
            CACHE_KEY_STATUS,
        ]);
        await refreshJobs(true);
    } catch (e) {
        console.error("[printing] cancel failed", e);
        showError(_("printing.jobs.cancelFailed", "Could not cancel the job. Refresh to verify its state."));
    }
}

function bindModeRadio() {
    document.querySelectorAll('input[name="print_mode"]').forEach((r) => {
        r.addEventListener("change", () => {
            document
                .querySelectorAll(".mode-radio-card")
                .forEach((c) =>
                    c.classList.toggle("selected", c.dataset.mode === r.value),
                );
            const applyBtn = document.getElementById("printing-mode-apply");
            if (applyBtn) applyBtn.disabled = !_statusLoaded || r.value === _currentMode;
        });
    });
    const applyBtn = document.getElementById("printing-mode-apply");
    if (applyBtn) {
        applyBtn.addEventListener("click", async () => {
            const checked = document.querySelector(
                'input[name="print_mode"]:checked',
            );
            if (!checked || !_statusLoaded) return;
            applyBtn.disabled = true;
            clearError();
            feedback("");
            try {
                await APIClient.post("/printing/mode", {
                    mode: checked.value,
                    reason: "admin UI change",
                });
                invalidatePrintingCaches([
                    CACHE_KEY_STATUS,
                    CACHE_KEY_JOBS,
                    CACHE_KEY_JOBS + ":resp",
                ]);
                await refreshStatus(true);
                if (checked.value === "audit") await refreshJobs(true);
                if (_statusLoaded) feedback(_("printing.mode.saved", "Print mode updated."));
            } catch (e) {
                console.error("[printing] mode change failed", e);
                showError(_("printing.mode.saveFailed", "Could not apply the print mode. Refresh to verify the current configuration."));
                applyBtn.disabled = false;
            }
        });
    }
    const cfgApply = document.getElementById("printing-config-apply");
    if (cfgApply) {
        cfgApply.addEventListener("click", async () => {
            if (!_configLoaded || cfgApply.disabled) return;
            const fields = document.querySelectorAll("#printing-config-card input");
            if (Array.from(fields).some((input) => !input.reportValidity())) return;
            if (Array.from(fields).some((input) => input.value.trim() === "")) {
                showError(_("printing.config.required", "Complete all configuration fields before saving."));
                return;
            }
            cfgApply.disabled = true;
            clearError();
            feedback("");
            const body = {
                retention_hours: Number(
                    document.getElementById("cfg-retention").value,
                ),
                daily_page_quota: Number(
                    document.getElementById("cfg-pages").value,
                ),
                daily_bytes_quota: Number(
                    document.getElementById("cfg-bytes").value,
                ),
                drain_timeout_sec: Number(
                    document.getElementById("cfg-drain").value,
                ),
                airprint_advertised_name:
                    document.getElementById("cfg-airprint-name").value || null,
            };
            try {
                await APIClient.post("/printing/config", body);
                invalidatePrintingCaches([CACHE_KEY_CONFIG]);
                if (await refreshConfig(true)) feedback(_("printing.config.saved", "Quotas and retention saved."));
            } catch (e) {
                console.error("[printing] config save failed", e);
                showError(_("printing.config.saveFailed", "Could not save quotas and retention. Your changes have not been confirmed."));
            } finally {
                cfgApply.disabled = !_configLoaded;
            }
        });
    }
}

async function refreshPage(force = false) {
    const button = document.getElementById("printing-refresh");
    if (button) button.disabled = true;
    clearError();
    feedback("");
    try {
        const results = await Promise.all([refreshStatus(force), refreshConfig(force), refreshDevices(force)]);
        if (_statusLoaded && _currentMode === "audit") results.push(await refreshJobs(force));
        if (window.PageFreshness) {
            if (results.every(Boolean)) window.PageFreshness.mark();
            else window.PageFreshness.markFailed();
        }
    } finally {
        if (button) button.disabled = false;
    }
}

function mockEnabled() {
    return !!(window.MockDataService && window.MockDataService.useMockData);
}

async function bootstrapMock() {
    const data = await window.MockDataService.fetch(
        "printing",
        "/admin/api/printing/status",
    );
    if (!data) return;
    const s = data.status || {};
    setModeStat(s.mode, s.mode_source);
    setText("printing-target-count", s.target_count);
    setText("printing-consumer-count", s.consumer_count);
    setText("printing-in-flight", s.in_flight_jobs);
    selectModeRadio(s.mode);
    _statusLoaded = true;
    _configLoaded = true;
    const saveBtn = document.getElementById("printing-config-apply");
    if (saveBtn) saveBtn.disabled = false;
    renderConfig(data.config || null);
    renderDevices(data.devices || []);
    bindModeRadio();
    const jobsCard = document.getElementById("printing-jobs-card");
    if (jobsCard) jobsCard.hidden = s.mode !== "audit";
    renderJobs(data.jobs || []);
    if (window.PageFreshness) window.PageFreshness.mark();
}

async function bootstrap() {
    _statusLoaded = false;
    _configLoaded = false;
    if (mockEnabled()) {
        await bootstrapMock();
        return;
    }
    _initialPayload = readInitialPayload();
    if (_initialPayload) {
        setModeStat(_initialPayload.mode, _initialPayload.mode_source);
        setText("printing-target-count", _initialPayload.target_count);
        setText("printing-consumer-count", _initialPayload.consumer_count);
        renderDevices(_initialPayload.devices || []);
        renderConfig(_initialPayload.config || null);
        selectModeRadio(_initialPayload.mode);
        const jobsCard = document.getElementById("printing-jobs-card");
        if (jobsCard) jobsCard.hidden = _initialPayload.mode !== "audit";
    }
    bindModeRadio();
    const refreshButton = document.getElementById("printing-refresh");
    if (refreshButton) refreshButton.addEventListener("click", () => refreshPage(true));
    await refreshPage(false);
}

if (window.registerPageBootstrap) {
    window.registerPageBootstrap(PRINTING_PAGE_ID, bootstrap);
} else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap);
} else {
    bootstrap();
}
})();
