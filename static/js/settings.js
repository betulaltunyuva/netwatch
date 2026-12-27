/*
 * Ayarlar sayfası: tespit eşiklerini ve otomatik
 * temizlik süresini gösterir, doğrular ve kaydeder.
 */

const SOURCE_LABELS = {
    saved: "Saved on this page",
    environment: "From environment variable",
    default: "Default value"
};


/*
 * Tek bir ayar alanı oluşturur.
 */
function createSettingField(setting) {

    const field = document.createElement("div");
    field.className = "setting-field form-group";

    const inputId = "setting-" + setting.name;

    const label = document.createElement("label");
    label.htmlFor = inputId;
    label.textContent = setting.label;

    const row = document.createElement("div");
    row.className = "setting-input-row";

    const input = document.createElement("input");
    input.type = "number";
    input.id = inputId;
    input.name = setting.name;
    input.min = setting.minimum;
    input.max = setting.maximum;
    input.step = 1;
    input.required = true;
    input.value = setting.value;
    input.dataset.savedValue = String(setting.value);

    const unit = document.createElement("span");
    unit.className = "setting-unit";
    unit.textContent = setting.unit;

    row.append(input, unit);

    const meta = document.createElement("div");
    meta.className = "setting-meta";

    const source = document.createElement("span");
    source.className = "setting-source-" + setting.source;
    source.textContent = SOURCE_LABELS[setting.source] || setting.source;

    const details = [];

    if (setting.source !== "default") {
        details.push("default " + formatNumber(setting.default));
    }

    details.push(
        "allowed " + formatNumber(setting.minimum) +
        "–" + formatNumber(setting.maximum)
    );

    meta.append(source, " · " + details.join(" · "));

    const error = document.createElement("div");
    error.className = "setting-error";
    error.id = inputId + "-error";
    error.hidden = true;

    input.setAttribute("aria-describedby", error.id);

    field.append(label, row, meta, error);

    return field;
}


/*
 * Sunucudan gelen ayarları formda gösterir.
 */
function renderSettings(data) {

    const detectorContainer = document.getElementById("detector-settings");
    const retentionContainer = document.getElementById("retention-settings");

    detectorContainer.replaceChildren(
        ...data.detector.map(createSettingField)
    );

    retentionContainer.replaceChildren(
        createSettingField(data.retention)
    );

    const trustedInput = document.getElementById("setting-TRUSTED_IPS");
    const trustedText = data.trusted_ips.value.join("\n");

    trustedInput.value = trustedText;
    trustedInput.dataset.savedValue = normalizeAddressList(trustedText);
}


/*
 * Adres listesini karşılaştırma için tek biçime getirir:
 * virgül, boşluk ve satır sonları aynı sayılır.
 */
function normalizeAddressList(text) {

    return text.split(/[\s,]+/).filter(Boolean).join(",");
}


function showMessage(text, kind) {

    const message = document.getElementById("settings-message");

    message.textContent = text;
    message.className = "settings-message" + (kind ? " is-" + kind : "");
}


function clearErrors() {

    document.querySelectorAll(".setting-error").forEach(function (error) {
        error.hidden = true;
        error.textContent = "";
    });

    document.querySelectorAll(".setting-field input, .setting-field textarea").forEach(function (input) {
        input.classList.remove("has-error");
        input.removeAttribute("aria-invalid");
    });
}


function showErrors(errors) {

    let firstInput = null;

    Object.entries(errors).forEach(function ([name, text]) {

        const input = document.getElementById("setting-" + name);
        const error = document.getElementById("setting-" + name + "-error");

        if (!input || !error) {
            return;
        }

        input.classList.add("has-error");
        input.setAttribute("aria-invalid", "true");

        error.textContent = text;
        error.hidden = false;

        firstInput = firstInput || input;
    });

    if (firstInput) {
        firstInput.focus();
    }
}


/*
 * Yalnızca değiştirilen alanları gönderir; böylece
 * ortam değişkeninden gelen değerler gereksiz yere
 * veritabanına yazılmaz.
 */
function collectChangedValues() {

    const values = {};

    document.querySelectorAll(".setting-field input").forEach(function (input) {
        if (input.value.trim() !== input.dataset.savedValue) {
            values[input.name] = input.value.trim();
        }
    });

    const trustedInput = document.getElementById("setting-TRUSTED_IPS");

    if (normalizeAddressList(trustedInput.value) !== trustedInput.dataset.savedValue) {
        values[trustedInput.name] = trustedInput.value;
    }

    return values;
}


async function sendSettingsRequest(url, body) {

    const response = await fetch(url, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(body)
    });

    let data = {};

    try {
        data = await response.json();
    } catch (error) {
        data = {};
    }

    if (!response.ok && !data.errors) {
        throw new Error("Request failed: " + response.status);
    }

    return data;
}


async function saveSettings(event) {

    event.preventDefault();
    clearErrors();

    const values = collectChangedValues();

    if (Object.keys(values).length === 0) {
        showMessage("No changes to save.");
        return;
    }

    const button = document.getElementById("save-settings-button");
    button.disabled = true;
    showMessage("Saving...");

    try {
        const data = await sendSettingsRequest("/api/settings", values);

        if (!data.saved) {
            showErrors(data.errors || {});
            showMessage("Please fix the highlighted values.", "error");
            return;
        }

        renderSettings(data.settings);
        showMessage("Settings saved and applied.", "success");

    } catch (error) {
        showMessage("Settings could not be saved.", "error");

    } finally {
        button.disabled = false;
    }
}


async function resetSettings() {

    const confirmed = window.confirm(
        "Reset all detection thresholds, the trusted devices and the retention period to their defaults?"
    );

    if (!confirmed) {
        return;
    }

    clearErrors();

    const button = document.getElementById("reset-settings-button");
    button.disabled = true;

    try {
        const data = await sendSettingsRequest("/api/settings/reset", {});

        renderSettings(data.settings);
        showMessage("Settings were reset to defaults.", "success");

    } catch (error) {
        showMessage("Settings could not be reset.", "error");

    } finally {
        button.disabled = false;
    }
}


async function loadSettings() {

    try {
        renderSettings(await fetchJson("/api/settings"));

    } catch (error) {
        showMessage("Settings could not be loaded.", "error");
    }
}


document
    .getElementById("settings-form")
    .addEventListener("submit", saveSettings);

document
    .getElementById("reset-settings-button")
    .addEventListener("click", resetSettings);

loadSettings();


/*
 * Bildirim durumunu okunabilir satırlara çevirir.
 */
function describeNotifications(data) {

    const lines = [
        "Alerts reported: " + (data.minimum_severity || "none") +
        (data.minimum_severity && data.minimum_severity !== "CRITICAL" ? " and above" : "")
    ];

    if (data.email_enabled && data.email) {
        lines.push("Email: on, to " + data.email.recipients.join(", "));
        lines.push(
            "Server: " + data.email.server + " (" + data.email.security +
            (data.email.signs_in ? ", with sign-in" : ", without sign-in") + ")"
        );
    } else if (data.email_problem) {
        lines.push("Email: off. " + data.email_problem);
    } else {
        lines.push("Email: off (no server or recipient set).");
    }

    if (data.push_enabled && data.push) {
        lines.push("Phone: on, via " + data.push.service + " (" + data.push.host + ")");
    } else if (data.push_problem) {
        lines.push("Phone: off. " + data.push_problem);
    } else {
        lines.push("Phone: off (no notification address set).");
    }

    if (data.summary_enabled) {
        const channels = (data.summary_channels || []).join(" and ");

        lines.push("Daily summary: at " + data.summary_time + " by " + channels);
    } else if (data.summary_problem) {
        lines.push("Daily summary: off. " + data.summary_problem);
    } else {
        lines.push("Daily summary: off (no time set).");
    }

    return lines;
}


const NOTIFICATION_FIELDS = [
    "minimum_severity",
    "summary_time",
    "email_host",
    "email_port",
    "email_security",
    "email_username",
    "email_sender",
    "email_recipients"
];


/*
 * Parolanın nereden geldiğini ve hangi sunucuya gönderildiğini
 * açıklar. Parolanın kendisi sayfaya hiç gelmez.
 */
function describePassword(data) {

    if (data.password_problem) {
        return data.password_problem;
    }

    if (data.password_set) {
        return "The email password is read from NETWATCH_SMTP_PASSWORD and sent only to " +
            (data.password_host || "the server in NETWATCH_SMTP_HOST") + ".";
    }

    return "No email password is set. If the server needs sign-in, set " +
        "NETWATCH_SMTP_HOST and NETWATCH_SMTP_PASSWORD and restart NetWatch.";
}


function fillNotificationForm(data) {

    NOTIFICATION_FIELDS.forEach(function (name) {
        const value = data.form[name];

        document.getElementById("notify-" + name).value =
            Array.isArray(value) ? value.join("\n") : String(value ?? "");
    });

    document.getElementById("notification-source").textContent =
        data.source === "saved"
            ? "Saved on this page."
            : "From environment variables. Saving here takes their place.";

    document.getElementById("notification-password").textContent = describePassword(data);
}


function collectNotificationValues() {

    const values = {};

    NOTIFICATION_FIELDS.forEach(function (name) {
        values[name] = document.getElementById("notify-" + name).value.trim();
    });

    values.email_recipients = values.email_recipients
        .split(/[\s,]+/)
        .filter(Boolean);

    return values;
}


function clearNotificationErrors() {

    NOTIFICATION_FIELDS.forEach(function (name) {
        const input = document.getElementById("notify-" + name);
        const error = document.getElementById("notify-" + name + "-error");

        input.classList.remove("has-error");
        input.removeAttribute("aria-invalid");
        error.hidden = true;
        error.textContent = "";
    });
}


function showNotificationErrors(errors) {

    let firstInput = null;

    Object.entries(errors).forEach(function ([name, text]) {
        if (!NOTIFICATION_FIELDS.includes(name)) {
            return;
        }

        const input = document.getElementById("notify-" + name);
        const error = document.getElementById("notify-" + name + "-error");

        input.classList.add("has-error");
        input.setAttribute("aria-invalid", "true");
        error.textContent = text;
        error.hidden = false;

        firstInput = firstInput || input;
    });

    if (firstInput) {
        firstInput.focus();
    }
}


async function saveNotifications(event) {

    event.preventDefault();

    const button = document.getElementById("save-notifications-button");

    button.disabled = true;
    clearNotificationErrors();
    showStatus("notification-message", "Saving...", "");

    try {
        const data = await sendSettingsRequest("/api/notifications", collectNotificationValues());

        if (data.saved) {
            renderNotifications(data);
            showStatus("notification-message", "Notification settings saved.", "success");
        } else {
            showNotificationErrors(data.errors || {});
            showStatus(
                "notification-message",
                (data.errors && data.errors.form) || "Check the highlighted fields.",
                "error"
            );
        }

    } catch (error) {
        showStatus("notification-message", "Notification settings could not be saved.", "error");
        console.error(error);

    } finally {
        button.disabled = false;
    }
}


async function resetNotifications() {

    clearNotificationErrors();

    try {
        const data = await sendSettingsRequest("/api/notifications/reset", {});

        if (data.reset) {
            renderNotifications(data);
            showStatus("notification-message", "Environment variables are used again.", "success");
        } else {
            showStatus("notification-message", "Notifications are off.", "error");
        }

    } catch (error) {
        showStatus("notification-message", "Notification settings could not be reset.", "error");
        console.error(error);
    }
}


document
    .getElementById("notification-form")
    .addEventListener("submit", saveNotifications);

document
    .getElementById("reset-notifications-button")
    .addEventListener("click", resetNotifications);


function showTestEmailMessage(text, kind) {

    showStatus("test-email-message", text, kind);
}


function showStatus(id, text, kind) {

    const message = document.getElementById(id);

    message.textContent = text;
    message.className = "settings-message" + (kind ? " is-" + kind : "");
}


/*
 * Bildirim durumunu, formu ve test düğmelerini günceller.
 */
function renderNotifications(data) {

    const list = document.getElementById("notification-settings");

    list.replaceChildren(...describeNotifications(data).map((text) => {
        const item = document.createElement("li");
        item.textContent = text;
        return item;
    }));

    if (data.form) {
        fillNotificationForm(data);
    }

    document.getElementById("test-email-button").disabled = !data.email_enabled;
    document.getElementById("test-push-button").disabled = !data.push_enabled;
    document.getElementById("test-summary-button").disabled = !data.summary_enabled;
}


async function loadNotifications() {

    try {
        renderNotifications(await fetchJson("/api/notifications"));

    } catch (error) {
        document.getElementById("notification-settings").replaceChildren();
        showTestEmailMessage("Notification settings could not be loaded.", "error");
        console.error(error);
    }
}


async function sendTestEmail() {

    const button = document.getElementById("test-email-button");

    button.disabled = true;
    showTestEmailMessage("Sending test email...", "");

    try {
        const response = await fetch("/api/notifications/test-email", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}"
        });

        const result = await response.json();

        if (result.sent) {
            showTestEmailMessage(
                "Test email sent to " + result.recipients.join(", ") +
                ". Check the inbox and the spam folder.",
                "success"
            );
        } else {
            showTestEmailMessage(result.error || "The test email failed.", "error");
        }

    } catch (error) {
        showTestEmailMessage("The test email could not be sent.", "error");
        console.error(error);

    } finally {
        button.disabled = false;
    }
}


async function sendTestPush() {

    const button = document.getElementById("test-push-button");

    button.disabled = true;
    showStatus("test-push-message", "Sending test notification...", "");

    try {
        const response = await fetch("/api/notifications/test-push", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}"
        });

        const result = await response.json();

        if (result.sent) {
            showStatus(
                "test-push-message",
                "Test notification sent via " + result.service + ". Check your phone.",
                "success"
            );
        } else {
            showStatus("test-push-message", result.error || "The test notification failed.", "error");
        }

    } catch (error) {
        showStatus("test-push-message", "The test notification could not be sent.", "error");
        console.error(error);

    } finally {
        button.disabled = false;
    }
}


document
    .getElementById("test-email-button")
    .addEventListener("click", sendTestEmail);

async function sendTestSummary() {

    const button = document.getElementById("test-summary-button");

    button.disabled = true;
    showStatus("test-summary-message", "Sending the summary...", "");

    try {
        const response = await fetch("/api/notifications/test-summary", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}"
        });

        const result = await response.json();

        if (result.sent) {
            showStatus(
                "test-summary-message",
                "Summary of the last 24 hours sent by " +
                result.channels.join(" and ").replace("phone", "phone notification") + ".",
                "success"
            );
        } else {
            showStatus("test-summary-message", result.error || "The summary could not be sent.", "error");
        }

    } catch (error) {
        showStatus("test-summary-message", "The summary could not be sent.", "error");
        console.error(error);

    } finally {
        button.disabled = false;
    }
}


document
    .getElementById("test-push-button")
    .addEventListener("click", sendTestPush);

document
    .getElementById("test-summary-button")
    .addEventListener("click", sendTestSummary);

loadNotifications();
