(function () {
"use strict";

const APIClient = window.APIClient;
const PAGE_ID = "push-protection";

const CACHE_KEY_RULES = "pushprot:rules";
const CACHE_KEY_SUBS = "pushprot:subs";
const CACHE_KEY_RECIPIENTS = "pushprot:recipients";
const RECIPIENTS_CACHE_OPTS = { storage: "session" };
const CACHE_OPTS = {};

function _(key, fallback, params) {
    if (typeof window.t === "function") return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

function escapeHTML(str) {
    return window.HTMLSecurity.escapeHtml(str == null ? "" : String(str));
}

function toastError(msg) {
    if (window.Toast && typeof window.Toast.error === "function") {
        window.Toast.error(msg);
    } else {
        console.error("[push-protection]", msg);
    }
}

function toastSuccess(msg) {
    if (window.Toast && typeof window.Toast.success === "function") {
        window.Toast.success(msg);
    }
}

async function loadRules() {
    const tbody = document.querySelector("#rules-table tbody");
    const empty = document.getElementById("rules-empty");
    if (!tbody) return;
    if (window.InstantCache) {
        window.InstantCache.hydrate(
            CACHE_KEY_RULES,
            (rules, meta) => {
                renderRules(rules || [], tbody, empty);
                if (window.PageFreshness) window.PageFreshness.markFrom(meta);
            },
            CACHE_OPTS,
        );
    }
    try {
        const rules = await APIClient.get("/push-protection/rules");
        renderRules(rules || [], tbody, empty);
        if (window.PageFreshness) window.PageFreshness.mark();
        if (window.InstantCache) {
            window.InstantCache.store(CACHE_KEY_RULES, rules || [], CACHE_OPTS);
        }
    } catch (e) {
        console.error(e);
        toastError(_("pushProtection.loadRulesFailed", "Failed to load rules"));
    }
}

async function loadSubscriptions() {
    const tbody = document.querySelector("#subs-table tbody");
    const empty = document.getElementById("subs-empty");
    if (!tbody) return;
    if (window.InstantCache) {
        window.InstantCache.hydrate(
            CACHE_KEY_SUBS,
            (subs) => renderSubscriptions(subs || [], tbody, empty),
            CACHE_OPTS,
        );
    }
    try {
        const subs = await APIClient.get("/push-protection/subscriptions");
        renderSubscriptions(subs || [], tbody, empty);
        if (window.InstantCache) {
            window.InstantCache.store(CACHE_KEY_SUBS, subs || [], CACHE_OPTS);
        }
    } catch (e) {
        console.error(e);
        toastError(_("pushProtection.loadSubsFailed", "Failed to load subscriptions"));
    }
}

async function loadVapidKey() {
    const el = document.getElementById("vapid-key");
    if (!el) return;
    try {
        const v = await APIClient.get("/api/v1/push/vapid-public-key", { absolute: true });
        el.textContent = v && v.public_key ? v.public_key : "-";
    } catch (e) {
        console.error(e);
        el.textContent = "-";
    }
}

function correlationLabel(type) {
    switch (type) {
        case "person_call":
            return _("pushProtection.correlation.personCall", "Phone call of the person");
        case "udp_voice":
            return _("pushProtection.correlation.udpVoice", "UDP voice traffic");
        case "tcp_chat":
            return _("pushProtection.correlation.tcpChat", "TCP chat traffic");
        case "none":
            return _("pushProtection.correlation.none", "Domain only");
        default:
            return type || "-";
    }
}

function renderRules(rules, tbody, empty) {
    tbody.innerHTML = "";
    if (!rules.length) {
        if (empty) empty.classList.remove("hidden");
        return;
    }
    if (empty) empty.classList.add("hidden");

    rules.forEach((rule) => {
        let blockedText = _("pushProtection.none", "None");
        if (rule.blocked_domains && rule.blocked_domains.length > 0) {
            blockedText = `<span title="${escapeHTML(rule.blocked_domains.join(", "))}">${escapeHTML(_("pushProtection.appsCount", "{n} app(s)", { n: rule.blocked_domains.length }))}</span>`;
        }
        const rdBadge = rule.block_remote_desktop_ports
            ? ` <span class="status-badge status-active" title="${escapeHTML(
                  _("pushProtection.rdpHint", "Also cuts RDP/VNC/AnyDesk/TeamViewer ports"),
              )}">RDP/VNC</span>`
            : "";
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td>${escapeHTML(rule.name)}</td>
            <td><code class="domain-pill">${escapeHTML(rule.trigger_domain)}</code></td>
            <td>${escapeHTML(correlationLabel(rule.correlation_type))}</td>
            <td>${blockedText}${rdBadge} (${escapeHTML(rule.block_duration_minutes)}m)</td>
            <td><span class="status-badge status-active">${_("pushProtection.active", "Active")}</span></td>
            <td>
                <button class="btn btn-sm btn-danger btn-delete-rule" data-id="${escapeHTML(rule.rule_id)}">${_("pushProtection.delete", "Delete")}</button>
            </td>
        `;
        tbody.appendChild(tr);
    });

    tbody.querySelectorAll(".btn-delete-rule").forEach((btn) => {
        btn.addEventListener("click", (e) => {
            const id = e.target.getAttribute("data-id");
            if (window.confirm(_("pushProtection.confirmDeleteRule", "Delete this rule?"))) {
                deleteRule(id);
            }
        });
    });
}

function deliveryBadge(sub) {
    const outcome = sub.last_delivery_outcome || "";
    const status = sub.last_delivery_status;
    const when = sub.last_delivery_at ? ` (${escapeHTML(sub.last_delivery_at)})` : "";
    if (outcome === "displayed") {
        return `<span class="status-badge status-active" title="${escapeHTML(_("pushProtection.displayedHint", "The device confirmed the notification was shown"))}">${_("pushProtection.displayed", "Displayed")}</span>`;
    }
    if (outcome === "accepted") {
        return `<span class="status-badge status-warning" title="${escapeHTML(_("pushProtection.acceptedHint", "The push service took the message but the device never confirmed it"))}">${_("pushProtection.accepted", "Accepted, unconfirmed")}${when}</span>`;
    }
    if (outcome === "expired") {
        return `<span class="status-badge status-error">${_("pushProtection.endpointGone", "Endpoint gone")}</span>`;
    }
    if (outcome === "failed") {
        const code = typeof status === "number" ? ` ${status}` : "";
        return `<span class="status-badge status-error">${_("pushProtection.failed", "Failed")}${escapeHTML(code)}</span>`;
    }
    return `<span class="status-badge" title="${escapeHTML(_("pushProtection.notTestedHint", "No push has been sent to this device recently"))}">${_("pushProtection.notTested", "Not tested")}</span>`;
}

function renderSubscriptions(subs, tbody, empty) {
    tbody.innerHTML = "";
    if (!subs.length) {
        if (empty) empty.classList.remove("hidden");
        return;
    }
    if (empty) empty.classList.add("hidden");

    subs.forEach((sub) => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td>${escapeHTML(sub.user_uuid || _("pushProtection.anonymousGuest", "Anonymous Guest"))}</td>
            <td>${escapeHTML(sub.client_ip)}</td>
            <td><code>${escapeHTML(sub.endpoint_hash)}</code></td>
            <td>${deliveryBadge(sub)}</td>
            <td>
                <button class="btn btn-sm btn-secondary btn-unsub" data-sub-id="${escapeHTML(sub.sub_id)}">${_("pushProtection.unsubscribe", "Unsubscribe")}</button>
            </td>
        `;
        tbody.appendChild(tr);
    });

    tbody.querySelectorAll(".btn-unsub").forEach((btn) => {
        btn.addEventListener("click", (e) => {
            const id = e.currentTarget.getAttribute("data-sub-id");
            if (id && window.confirm(_("pushProtection.confirmRemoveSub", "Remove this subscription?"))) {
                unsubscribe(id);
            }
        });
    });
}

async function deleteRule(id) {
    try {
        await APIClient.delete(`/push-protection/rules/${encodeURIComponent(id)}`);
        await loadRules();
    } catch (e) {
        console.error(e);
        toastError(_("pushProtection.deleteRuleFailed", "Failed to delete rule"));
    }
}

async function unsubscribe(subId) {
    try {
        await APIClient.delete(`/push-protection/subscriptions/${encodeURIComponent(subId)}`);
        await loadSubscriptions();
    } catch (e) {
        console.error(e);
        toastError(_("pushProtection.removeSubFailed", "Failed to remove subscription"));
    }
}

async function submitRule(form, modal) {
    const blockedDomains = [];
    let blockRemoteDesktopPorts = false;
    document.querySelectorAll('input[name="blocked_domains"]:checked').forEach((cb) => {
        cb.value.split(",").forEach((domain) => {
            if (domain) blockedDomains.push(domain);
        });
        if (cb.dataset.portBlock === "true") blockRemoteDesktopPorts = true;
    });

    const payload = {
        name: document.getElementById("rule-name").value,
        description: document.getElementById("rule-description").value,
        trigger_domain: document.getElementById("rule-domain").value,
        correlation_type: document.getElementById("rule-correlation").value,
        action: "push_alert",
        blocked_domains: blockedDomains,
        block_remote_desktop_ports: blockRemoteDesktopPorts,
        block_duration_minutes:
            parseInt(document.getElementById("rule-duration").value, 10) || 15,
        enabled: true,
        help_topic: document.getElementById("rule-help-topic").value || null,
        custom_help_message:
            document.getElementById("rule-help-message").value.trim() || null,
    };

    try {
        await APIClient.post("/push-protection/rules", payload);
        form.reset();
        if (modal && typeof modal.close === "function") modal.close();
        await loadRules();
    } catch (err) {
        console.error(err);
        toastError(_("pushProtection.saveRuleFailed", "Failed to save rule"));
    }
}

const TEST_POLL_INTERVAL_MS = 1500;
const TEST_POLL_ATTEMPTS = 10;

async function pollTestNotification(jobId, enqueued) {
    let last = null;
    for (let i = 0; i < TEST_POLL_ATTEMPTS; i++) {
        await new Promise((r) => setTimeout(r, TEST_POLL_INTERVAL_MS));
        let s;
        try {
            s = await APIClient.get(
                `/push-protection/test-notification/${encodeURIComponent(jobId)}`,
            );
        } catch (e) {
            console.error(e);
            return;
        }
        if (!s) continue;
        last = s;

        if (s.displayed > 0) {
            toastSuccess(
                _("pushProtection.deliveredOn", "Delivered and displayed on {shown}/{total} device(s)", { shown: s.displayed, total: enqueued }),
            );
            await loadSubscriptions();
            return;
        }
        if (s.expired > 0) {
            toastError(
                _("pushProtection.expiredRemoved", "The push service rejected {n} dead subscription(s); they have been removed", { n: s.expired }),
            );
            await loadSubscriptions();
            return;
        }
        if (s.failed > 0) {
            toastError(_("pushProtection.deliveryFailed", "Delivery failed for {n} device(s)", { n: s.failed }));
            await loadSubscriptions();
            return;
        }
    }
    if (!last || last.pending > 0 || last.accepted === 0) {
        toastError(
            _(
                "pushProtection.neverSent",
                "The router never reported sending this notification, so nothing reached the push service. Check the gadnet-worker log.",
            ),
        );
    } else {
        toastError(
            _(
                "pushProtection.unconfirmed",
                "The push service accepted the message but no device confirmed it. Check that notifications are allowed for this site and that the browser is running.",
            ),
        );
    }
    await loadSubscriptions();
}

async function sendTestNotification() {
    try {
        const r = await APIClient.post("/push-protection/test-notification", {});
        const n = r && typeof r.enqueued === "number" ? r.enqueued : 0;
        if (!n) {
            toastError(
                (r && r.message) ||
                    _(
                        "pushProtection.noAccountSubs",
                        "No push subscriptions for your account. Use \"Enable on this device\" on this page.",
                    ),
            );
            return;
        }
        toastSuccess(_("pushProtection.testQueued", "Test notification queued for {n} device(s)", { n }));
        if (r && r.job_id) await pollTestNotification(r.job_id, r.web_enqueued || n);
    } catch (e) {
        console.error(e);
        toastError(_("pushProtection.testFailed", "Failed to send test notification"));
    }
}

function copyElementText(elementId) {
    const el = document.getElementById(elementId);
    if (!el || !navigator.clipboard) return;
    navigator.clipboard
        .writeText((el.textContent || "").trim())
        .then(() => toastSuccess(_("pushProtection.copied", "Copied to clipboard")))
        .catch(() => {});
}

function copyVapidKey() {
    copyElementText("vapid-key");
}

const RECEIVER_ACTIVE_MS = 15 * 60 * 1000;

function formatWhen(iso) {
    if (!iso) return "—";
    const at = new Date(iso);
    if (Number.isNaN(at.getTime())) return "—";
    return at.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function receiverCell(text, extraClass) {
    const td = document.createElement("td");
    if (extraClass) td.className = extraClass;
    td.textContent = text;
    return td;
}

async function loadNativeDevices() {
    const tbody = document.getElementById("native-notification-devices");
    const empty = document.getElementById("native-devices-empty");
    const count = document.getElementById("native-devices-count");
    const off = document.getElementById("native-devices-off");
    if (!tbody) return;
    try {
        const result = await APIClient.get("/push-protection/native-devices");
        const devices = result.devices || [];
        tbody.replaceChildren();
        for (const device of devices) {
            const row = document.createElement("tr");
            const seen = device.last_seen_at ? new Date(device.last_seen_at).getTime() : 0;
            const active = seen && Date.now() - seen < RECEIVER_ACTIVE_MS;
            const status = document.createElement("td");
            const badge = document.createElement("span");
            badge.className = "badge";
            badge.dataset.state = active ? "ok" : "warn";
            badge.textContent = active
                ? _("pushProtection.receiverActive", "Active")
                : _("pushProtection.receiverSilent", "Not checking in");
            status.appendChild(badge);
            const shown = receiverCell(String(device.displayed || 0));
            if (device.last_displayed_at) {
                const meta = document.createElement("span");
                meta.className = "pp-device-meta";
                meta.textContent = _("pushProtection.lastShown", "last {at}", { at: formatWhen(device.last_displayed_at) });
                shown.appendChild(meta);
            }
            row.append(
                receiverCell(device.username || "—"),
                receiverCell(device.label || _("pushProtection.unnamedBrowser", "GADNET Browser")),
                status,
                receiverCell(String(device.pending || 0)),
                shown,
                receiverCell(formatWhen(device.last_seen_at)),
            );
            tbody.appendChild(row);
        }
        if (empty) empty.classList.toggle("hidden", devices.length > 0);
        if (count) {
            count.hidden = devices.length === 0;
            count.textContent = String(devices.length);
        }
        if (off) off.hidden = result.enabled !== false;
    } catch (error) {
        tbody.replaceChildren();
        if (empty) {
            empty.classList.remove("hidden");
            empty.textContent = _("pushProtection.nativeDevicesFailed", "Could not load GADNET message receivers.");
        }
    }
}

const SETTINGS_URL = "/admin/api/settings/notifications";

function readCsrfCookie() {
    const m = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
        || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
    if (m) return decodeURIComponent(m[1]);
    const hidden = document.getElementById("csrf-token");
    return hidden ? hidden.value : "";
}

async function freshCsrfToken() {
    const auth = window.SharedAuthService && window.SharedAuthService.getInstance
        ? window.SharedAuthService.getInstance() : null;
    if (auth && typeof auth.getCSRFToken === "function") {
        try {
            const fresh = await auth.getCSRFToken(true);
            if (fresh) return fresh;
        } catch (e) { }
    }
    return readCsrfCookie();
}

async function putNotificationSettings(values, url = SETTINGS_URL, expected_values = null) {
    const send = (token) => fetch(url, {
        method: "PUT",
        credentials: "same-origin",
        headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            ...(token ? { "X-CSRF-Token": token } : {}),
        },
        body: JSON.stringify({ values, ...(expected_values ? { expected_values } : {}) }),
    });
    let resp = await send(readCsrfCookie());
    if (resp.status === 403) resp = await send(await freshCsrfToken());
    let body = null;
    try { body = await resp.json(); } catch (e) { body = null; }
    if (!resp.ok) {
        const err = new Error(`HTTP ${resp.status}`);
        err.status = resp.status;
        err.body = body;
        throw err;
    }
    return body;
}

function settingsStatus(text, isError) {
    const status = document.getElementById("notification-settings-status");
    if (!status) return;
    status.textContent = text || "";
    status.dataset.state = isError ? "error" : "";
}

function lockSettingsForm(form) {
    const controls = Array.from(form.querySelectorAll('input, select, textarea, button'));
    const previous = controls.map(control => control.disabled);
    controls.forEach(control => { control.disabled = true; });
    return () => controls.forEach((control, index) => { control.disabled = previous[index]; });
}

async function loadNotificationSettings() {
    const host = document.getElementById("notification-settings-fields");
    const Fields = window.GadnetSettingsFields;
    if (!host || !Fields) return;
    host.setAttribute("aria-busy", "true");
    try {
        const resp = await fetch(SETTINGS_URL, {
            credentials: "same-origin",
            headers: { Accept: "application/json" },
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const section = await resp.json();
        const description = document.getElementById("notification-settings-description");
        if (description) description.textContent = section.description || "";
        host.replaceChildren();
        Fields.render(section, host, "ns", { tr: _ });
        host.querySelectorAll("[data-field-key]").forEach((el) => {
            el.dataset.initial = JSON.stringify(Fields.readValue(el));
        });
    } catch (error) {
        host.replaceChildren();
        settingsStatus(_("pushProtection.settingsLoadFailed", "Could not load notification settings."), true);
    } finally {
        host.removeAttribute("aria-busy");
    }
}

async function saveNotificationSettings(form) {
    const Fields = window.GadnetSettingsFields;
    const restart = document.getElementById("notification-settings-restart");
    const button = form.querySelector('button[type="submit"]');
    if (button.disabled) return;
    const values = {};
    const expected = {};
    form.querySelectorAll("[data-field-key]").forEach((el) => {
        const value = Fields.readValue(el);
        if (JSON.stringify(value) !== el.dataset.initial) {
            values[el.dataset.fieldKey] = value;
            expected[el.dataset.fieldKey] = JSON.parse(el.dataset.initial);
        }
        const err = document.getElementById(`ns-${el.dataset.fieldKey}-err`);
        if (err) err.textContent = "";
    });
    if (!Object.keys(values).length) {
        settingsStatus(_("pushProtection.settingsUnchanged", "Nothing to save."));
        return;
    }
    const unlock = lockSettingsForm(form);
    button.disabled = true;
    try {
        const result = await putNotificationSettings(values, SETTINGS_URL, expected);
        settingsStatus(_("pushProtection.settingsSaved", "Settings saved. The GADNET Browser apps pick them up within a minute."));
        if (restart) restart.classList.toggle("hidden", !(result && result.restart_required));
        await loadNotificationSettings();
        loadNativeDevices();
    } catch (error) {
        if (error.status === 409) {
            settingsStatus(_("settings.conflict", "These settings changed in another page. Reload the current values, then apply your edit again."), true);
            return;
        }
        const detail = error.body && error.body.detail;
        const fieldErrors = detail && typeof detail === "object" ? detail.field_errors || {} : {};
        let first = null;
        for (const [key, message] of Object.entries(fieldErrors)) {
            const err = document.getElementById(`ns-${key}-err`);
            if (err) err.textContent = message;
            first = first || document.getElementById(`ns-${key}`);
        }
        if (first) first.focus();
        settingsStatus((detail && detail.message) || (typeof detail === "string" ? detail : "")
            || _("pushProtection.settingsSaveFailed", "Could not save the settings."), true);
    } finally {
        unlock();
        button.disabled = false;
    }
}

// Admin alerts: one row per catalogue alert (GET /admin/api/settings/alerts),
const ALERTS_URL = "/admin/api/settings/alerts";
const ALERT_LEVELS = ["off", "info", "alert"];

function alertLevelLabel(level) {
    if (level === "off") return _("pushProtection.alertLevelOff", "Off");
    if (level === "alert") return _("pushProtection.alertLevelAlert", "Alert");
    return _("pushProtection.alertLevelInfo", "Information");
}

function alertsStatus(text, isError) {
    const status = document.getElementById("alert-settings-status");
    if (!status) return;
    status.textContent = text || "";
    status.dataset.state = isError ? "error" : "";
}

function buildAlertRow(field) {
    const row = document.createElement("fieldset");
    row.className = "pp-alert-row";
    row.dataset.fieldKey = field.key;
    row.dataset.initial = String(field.current_value);
    row.dataset.default = String(field.default_value);

    const legend = document.createElement("legend");
    legend.className = "pp-alert-name";
    legend.textContent = field.label;
    row.appendChild(legend);

    const hint = document.createElement("p");
    hint.className = "form-hint pp-alert-description";
    hint.id = "al-" + field.key + "-hint";
    hint.textContent = field.description;
    row.appendChild(hint);

    const choices = document.createElement("div");
    choices.className = "pp-alert-levels";
    choices.setAttribute("role", "radiogroup");
    choices.setAttribute("aria-describedby", hint.id);
    for (const level of ALERT_LEVELS) {
        const option = document.createElement("label");
        option.className = "pp-alert-level";
        const input = document.createElement("input");
        input.type = "radio";
        input.name = "al-" + field.key;
        input.value = level;
        input.checked = String(field.current_value) === level;
        const badge = document.createElement("span");
        badge.className = "badge";
        if (level === "alert") badge.dataset.state = "danger";
        badge.textContent = alertLevelLabel(level);
        option.append(input, badge);
        if (String(field.default_value) === level) {
            const mark = document.createElement("span");
            mark.className = "pp-alert-default";
            mark.textContent = _("pushProtection.alertDefault", "default");
            option.appendChild(mark);
        }
        choices.appendChild(option);
    }
    row.appendChild(choices);

    const err = document.createElement("p");
    err.className = "form-error";
    err.id = "al-" + field.key + "-err";
    err.setAttribute("role", "alert");
    row.appendChild(err);
    return row;
}

function alertRowValue(row) {
    const checked = row.querySelector('input[type="radio"]:checked');
    return checked ? checked.value : row.dataset.initial;
}

async function loadAlertSettings() {
    const host = document.getElementById("alert-settings-fields");
    if (!host) return;
    host.setAttribute("aria-busy", "true");
    try {
        const resp = await fetch(ALERTS_URL, {
            credentials: "same-origin",
            headers: { Accept: "application/json" },
        });
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        const section = await resp.json();
        const description = document.getElementById("alert-settings-description");
        if (description) description.textContent = section.description || "";
        host.replaceChildren();
        let group = null;
        let list = null;
        for (const field of section.fields || []) {
            if (field.group !== group || !list) {
                group = field.group;
                const block = document.createElement("section");
                block.className = "pp-alert-group";
                const heading = document.createElement("h3");
                heading.className = "pp-alert-group-title";
                heading.textContent = group || "";
                list = document.createElement("div");
                list.className = "pp-alert-list";
                block.append(heading, list);
                host.appendChild(block);
            }
            list.appendChild(buildAlertRow(field));
        }
    } catch (error) {
        host.replaceChildren();
        alertsStatus(_("pushProtection.alertsLoadFailed", "Could not load the alert settings."), true);
    } finally {
        host.removeAttribute("aria-busy");
    }
}

function setAlertRows(pick) {
    document.querySelectorAll("#alert-settings-fields .pp-alert-row").forEach((row) => {
        const value = pick(row);
        row.querySelectorAll('input[type="radio"]').forEach((input) => {
            input.checked = input.value === value;
        });
    });
}

async function saveAlertSettings(form) {
    const button = form.querySelector('button[type="submit"]');
    if (button.disabled) return;
    const values = {};
    const expected = {};
    form.querySelectorAll(".pp-alert-row").forEach((row) => {
        const value = alertRowValue(row);
        if (value !== row.dataset.initial) {
            values[row.dataset.fieldKey] = value;
            expected[row.dataset.fieldKey] = row.dataset.initial;
        }
        const err = document.getElementById("al-" + row.dataset.fieldKey + "-err");
        if (err) err.textContent = "";
    });
    if (!Object.keys(values).length) {
        alertsStatus(_("pushProtection.settingsUnchanged", "Nothing to save."));
        return;
    }
    const unlock = lockSettingsForm(form);
    button.disabled = true;
    try {
        await putNotificationSettings(values, ALERTS_URL, expected);
        alertsStatus(_("pushProtection.alertsSaved", "Saved. Every part of the router follows it within 15 seconds."));
        await loadAlertSettings();
    } catch (error) {
        if (error.status === 409) {
            alertsStatus(_("settings.conflict", "These settings changed in another page. Reload the current values, then apply your edit again."), true);
            return;
        }
        const detail = error.body && error.body.detail;
        const fieldErrors = detail && typeof detail === "object" ? detail.field_errors || {} : {};
        for (const [key, message] of Object.entries(fieldErrors)) {
            const err = document.getElementById("al-" + key + "-err");
            if (err) err.textContent = message;
        }
        alertsStatus((detail && detail.message) || (typeof detail === "string" ? detail : "")
            || _("pushProtection.settingsSaveFailed", "Could not save the settings."), true);
    } finally {
        unlock();
        button.disabled = false;
    }
}

// Remaining-characters line under the title and message fields.
function updateCount(field) {
    const out = document.getElementById(`${field.id}-count`);
    if (!out) return;
    const max = Number(out.dataset.max) || field.maxLength;
    const left = max - field.value.length;
    out.textContent = _("pushProtection.charsLeft", "{left} of {max} characters left", { left, max });
    out.dataset.nearLimit = String(left <= Math.max(10, Math.round(max * 0.05)));
}

const TAB_NAMES = ["message", "receivers", "rules", "alerts", "settings"];

function tabButtons() {
    return Array.from(document.querySelectorAll(".pp-tab-nav [data-pp-tab]"));
}

function switchTab(name, { focus = false, updateHash = true } = {}) {
    if (!TAB_NAMES.includes(name)) return;
    for (const btn of tabButtons()) {
        const on = btn.dataset.ppTab === name;
        btn.classList.toggle("active", on);
        btn.setAttribute("aria-selected", on ? "true" : "false");
        btn.tabIndex = on ? 0 : -1;
        if (on && focus) btn.focus();
    }
    for (const panel of document.querySelectorAll(".pp-tab-panel")) {
        const on = panel.id === `pp-tab-${name}`;
        panel.classList.toggle("active", on);
        panel.hidden = !on;
    }
    loadTab(name);
    if (!updateHash) return;
    try {
        const url = new URL(window.location.href);
        url.hash = name === TAB_NAMES[0] ? "" : name;
        const state = history.state && history.state.url
            ? { ...history.state, url: url.toString() }
            : history.state;
        history.replaceState(state, "", url.toString());
    } catch (e) { }
}

function wireTabs(ctx) {
    const buttons = tabButtons();
    buttons.forEach((btn, idx) => {
        btn.addEventListener("click", () => switchTab(btn.dataset.ppTab));
        btn.addEventListener("keydown", (e) => {
            let target = null;
            if (e.key === "ArrowRight") target = buttons[(idx + 1) % buttons.length];
            else if (e.key === "ArrowLeft") target = buttons[(idx - 1 + buttons.length) % buttons.length];
            else if (e.key === "Home") target = buttons[0];
            else if (e.key === "End") target = buttons[buttons.length - 1];
            if (!target) return;
            e.preventDefault();
            switchTab(target.dataset.ppTab, { focus: true });
        });
    });
    const fromHash = () => {
        const hashTab = window.location.hash.slice(1).replace(/^pp-tab-/, "");
        switchTab(TAB_NAMES.includes(hashTab) ? hashTab : TAB_NAMES[0], { updateHash: false });
    };
    if (ctx?.addEventListener) ctx.addEventListener(window, "hashchange", fromHash);
    else window.addEventListener("hashchange", fromHash);
    fromHash();
}

function wireControls(ctx) {
    wireTabs(ctx);
    const settingsForm = document.getElementById("notification-settings-form");
    if (settingsForm) settingsForm.addEventListener("submit", (e) => {
        e.preventDefault();
        saveNotificationSettings(settingsForm);
    });
    const alertsForm = document.getElementById("alert-settings-form");
    if (alertsForm) alertsForm.addEventListener("submit", (e) => {
        e.preventDefault();
        saveAlertSettings(alertsForm);
    });
    const alertsDiscard = document.getElementById("alert-settings-discard");
    if (alertsDiscard) alertsDiscard.addEventListener("click", () => {
        alertsStatus("");
        setAlertRows((row) => row.dataset.initial);
    });
    const alertsDefaults = document.getElementById("alert-settings-defaults");
    if (alertsDefaults) alertsDefaults.addEventListener("click", () => {
        setAlertRows((row) => row.dataset.default);
        alertsStatus(_("pushProtection.alertsDefaultsPending", "Defaults selected. Save to apply them."));
    });
    const discard = document.getElementById("notification-settings-discard");
    if (discard) discard.addEventListener("click", () => {
        settingsStatus("");
        loadNotificationSettings();
    });
    ["notification-title", "notification-body"].forEach((id) => {
        const field = document.getElementById(id);
        if (!field) return;
        updateCount(field);
        field.addEventListener("input", () => updateCount(field));
    });
    const messageForm = document.getElementById("notification-message-form");
    let messageSending = false;
    const updateMessageValidity = () => {
        if (!messageForm) return false;
        ["notification-title", "notification-body"].forEach((id) => {
            const field = document.getElementById(id);
            field.setCustomValidity(field.value && !field.value.trim()
                ? _("pushProtection.requiredText", "Enter text, not only spaces.") : "");
        });
        const valid = messageForm.checkValidity();
        messageForm.querySelector('button[type="submit"]').disabled = messageSending || !valid;
        return valid;
    };
    if (messageForm) {
        messageForm.addEventListener("input", updateMessageValidity);
        messageForm.addEventListener("change", updateMessageValidity);
        messageForm.addEventListener("reset", () => queueMicrotask(updateMessageValidity));
        updateMessageValidity();
    }
    if (messageForm) messageForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (messageSending || !updateMessageValidity()) {
            messageForm.reportValidity();
            return;
        }
        const button = messageForm.querySelector('button[type="submit"]');
        const status = document.getElementById("notification-message-status");
        messageSending = true;
        button.disabled = true;
        try {
            const recipient = document.getElementById("notification-recipient").value;
            const result = await APIClient.post("/push-protection/messages", {
                audience: recipient.startsWith("user:") ? "user" : recipient,
                user_uuid: recipient.startsWith("user:") ? recipient.slice(5) : "",
                level: (messageForm.querySelector('input[name="notification-level"]:checked') || {}).value || "info",
                title: document.getElementById("notification-title").value.trim(),
                body: document.getElementById("notification-body").value.trim(),
            });
            status.textContent = _("pushProtection.messageQueued", "Queued for {n} device(s). Offline devices receive it after reconnecting.", {n: result.enqueued || 0});
            status.dataset.state = "";
            messageForm.reset();
            ["notification-title", "notification-body"].forEach((id) => updateCount(document.getElementById(id)));
        } catch (error) {
            status.textContent = _("pushProtection.messageFailed", "Could not queue the message.");
            status.dataset.state = "error";
        } finally {
            messageSending = false;
            updateMessageValidity();
        }
    });
    const modal = document.getElementById("add-rule-modal");
    const btnAddRule = document.getElementById("btn-add-rule");
    const btnCloseModal = document.getElementById("btn-close-modal");
    const btnCancelModal = document.getElementById("btn-cancel-modal");
    const addRuleForm = document.getElementById("add-rule-form");
    const btnRefresh = document.getElementById("btn-refresh");
    const btnTest = document.getElementById("btn-test-push");
    const btnCopyKey = document.getElementById("btn-copy-vapid");

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
        btn.addEventListener("click", () => copyElementText(btn.dataset.copyTarget));
    });

    if (btnAddRule && modal) btnAddRule.addEventListener("click", () => modal.showModal());
    if (btnCloseModal && modal) btnCloseModal.addEventListener("click", () => modal.close());
    if (btnCancelModal && modal) btnCancelModal.addEventListener("click", () => modal.close());

    if (addRuleForm) {
        addRuleForm.addEventListener("submit", (e) => {
            e.preventDefault();
            submitRule(addRuleForm, modal);
        });
    }

    if (btnRefresh) {
        btnRefresh.addEventListener("click", () => loadTab(
            tabButtons().find(btn => btn.getAttribute("aria-selected") === "true")?.dataset.ppTab,
            true,
        ));
    }

    if (btnTest) btnTest.addEventListener("click", sendTestNotification);
    if (btnCopyKey) btnCopyKey.addEventListener("click", copyVapidKey);
}

function loadTab(name, force = false) {
    const panel = document.getElementById(`pp-tab-${name}`);
    if (!panel || (!force && panel.dataset.loaded)) return;
    panel.dataset.loaded = "1";
    switch (name) {
        case "message": loadRecipients(); break;
        case "receivers": loadNativeDevices(); loadSubscriptions(); break;
        case "rules": loadRules(); break;
        case "alerts": loadAlertSettings(); break;
        case "settings": loadNotificationSettings(); loadVapidKey(); break;
    }
}

function bootstrap(ctx) {
    const rulesTable = document.getElementById("rules-table");
    if (!rulesTable) return;
    if (!rulesTable.dataset.ppWired) {
        rulesTable.dataset.ppWired = "1";
        wireControls(ctx);
    }
}

async function loadRecipients() {
    const people = document.getElementById("notification-recipient-people");
    const select = document.getElementById("notification-recipient");
    if (!people) return;
    function render(recipients) {
        const selected = select.value;
        const users = (recipients.users || []).slice().sort((a, b) => String(a.username).localeCompare(String(b.username)));
        people.replaceChildren();
        for (const user of users) {
            const option = document.createElement("option");
            option.value = "user:" + user.uuid;
            option.textContent = user.admin
                ? _("pushProtection.recipientAdmin", "{name} (administrator)", { name: user.username })
                : user.username;
            people.appendChild(option);
        }
        people.hidden = users.length === 0;
        select.value = Array.from(select.options).some(option => option.value === selected) ? selected : "";
        select.dispatchEvent(new Event("change"));
    }
    window.InstantCache?.hydrate(CACHE_KEY_RECIPIENTS, render, RECIPIENTS_CACHE_OPTS);
    try {
        const recipients = await APIClient.get("/push-protection/recipients", { cache: "no-store" });
        if (!people.isConnected) return;
        render(recipients);
        window.InstantCache?.store(CACHE_KEY_RECIPIENTS, recipients, RECIPIENTS_CACHE_OPTS);
    } catch (error) { toastError(_("pushProtection.recipientsFailed", "Could not load recipients")); }
}

if (window.registerPageBootstrap) {
    window.registerPageBootstrap(PAGE_ID, bootstrap);
} else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap);
} else {
    bootstrap();
}
})();
