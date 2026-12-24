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

    return lines;
}


function showTestEmailMessage(text, kind) {

    const message = document.getElementById("test-email-message");

    message.textContent = text;
    message.className = "settings-message" + (kind ? " is-" + kind : "");
}


async function loadNotifications() {

    const list = document.getElementById("notification-settings");
    const button = document.getElementById("test-email-button");

    try {
        const data = await fetchJson("/api/notifications");

        list.replaceChildren(...describeNotifications(data).map((text) => {
            const item = document.createElement("li");
            item.textContent = text;
            return item;
        }));

        button.disabled = !data.email_enabled;

    } catch (error) {
        list.replaceChildren();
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


document
    .getElementById("test-email-button")
    .addEventListener("click", sendTestEmail);

loadNotifications();
