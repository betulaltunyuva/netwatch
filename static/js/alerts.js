/*
 * Güvenlik uyarıları sayfası.
 */

let selectedMinutes = 1440;

// Tablo yenilenirken kullanıcının seçtiği tür korunur.
let selectedType = "";

// Susturma penceresinin açıldığı uyarı.
let snoozeTarget = null;


/*
 * Özet kartlarını günceller.
 */
function updateAlertSummary(summary) {

    document.getElementById("total-alerts").textContent =
        formatNumber(summary.total_alerts);

    document.getElementById("new-alerts").textContent =
        formatNumber(summary.new_alerts);

    document.getElementById("high-alerts").textContent =
        formatNumber(summary.high_alerts);

    document.getElementById("alert-sources").textContent =
        formatNumber(summary.sources);
}


/*
 * Uyarı türü seçeneklerini veritabanındaki türlerle doldurur.
 */
function updateTypeOptions(alertTypes) {

    const select = document.getElementById("type-filter");
    const allOption = select.options[0];

    select.replaceChildren(allOption);

    const types = new Set(alertTypes || []);

    if (selectedType) {
        types.add(selectedType);
    }

    Array.from(types).sort().forEach((alertType) => {

        const option = document.createElement("option");

        option.value = alertType;
        option.textContent = alertType.replaceAll("_", " ");

        select.appendChild(option);
    });

    select.value = selectedType;
}


/*
 * Uyarının durumunu, "görüldü" ve "sustur" düğmelerini oluşturur.
 */
function createStatusCell(alert) {

    const cell = document.createElement("td");
    const actions = document.createElement("div");

    actions.className = "alert-actions";
    actions.appendChild(createSeenControl(alert));

    const snoozeButton = document.createElement("button");

    snoozeButton.type = "button";
    snoozeButton.className = "table-button";
    snoozeButton.textContent = "Snooze";
    snoozeButton.addEventListener("click", () => openSnoozeDialog(alert));

    actions.appendChild(snoozeButton);
    cell.appendChild(actions);

    return cell;
}


function createSeenControl(alert) {

    if (alert.acknowledged) {

        const label = document.createElement("span");

        label.className = "alert-status alert-status-seen";
        label.textContent = "Seen";

        return label;
    }

    const button = document.createElement("button");

    button.type = "button";
    button.className = "table-button";
    button.textContent = "Mark as Seen";

    button.addEventListener("click", async () => {

        button.disabled = true;

        try {
            const result = await postJson(
                "/api/alerts/acknowledge",
                { ids: [alert.id] }
            );

            updateNavigationAlertCount(result.new_alerts);
            loadAlerts();

        } catch (error) {

            button.disabled = false;
            console.error(error);
        }
    });

    return button;
}


function formatAlertType(alertType) {

    return alertType.replaceAll("_", " ");
}


/*
 * Susturmanın neyi kapsadığını okunabilir metne çevirir.
 */
function describeSnooze(snooze) {

    if (snooze.source_ip && snooze.alert_type) {
        return formatAlertType(snooze.alert_type) + " alerts from " + snooze.source_ip;
    }

    if (snooze.source_ip) {
        return "Every alert from " + snooze.source_ip;
    }

    return formatAlertType(snooze.alert_type) + " alerts from every device";
}


/*
 * Seçilen kapsama göre gönderilecek susturma isteği.
 */
function buildSnoozeRequest(alert, scope, minutes) {

    return {
        source_ip: scope === "type" ? null : alert.source_ip,
        alert_type: scope === "device" ? null : alert.alert_type,
        minutes: Number(minutes)
    };
}


function openSnoozeDialog(alert) {

    snoozeTarget = alert;

    const type = formatAlertType(alert.alert_type);
    const device = alert.source_ip;

    document.getElementById("snooze-scope-both").textContent =
        type + " alerts from " + device;
    document.getElementById("snooze-scope-device").textContent =
        "Every alert from " + device;
    document.getElementById("snooze-scope-type").textContent =
        type + " alerts from every device";

    // Kaynak IP'si olmayan uyarılar yalnızca türüne göre susturulabilir.
    document.querySelectorAll(".snooze-scope label").forEach((label) => {
        const input = label.querySelector("input");
        const unavailable = !device && input.value !== "type";

        label.classList.toggle("is-unavailable", unavailable);
        input.disabled = unavailable;
        input.checked = device ? input.value === "both" : input.value === "type";
    });

    document.getElementById("snooze-error").textContent = "";
    document.getElementById("snooze-dialog").showModal();
}


async function submitSnooze(event) {

    event.preventDefault();

    const form = event.currentTarget;
    const error = document.getElementById("snooze-error");
    const scope = form.querySelector("input[name='scope']:checked");

    if (!snoozeTarget || !scope) {
        return;
    }

    try {
        const response = await fetch("/api/alerts/snoozes", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(buildSnoozeRequest(
                snoozeTarget,
                scope.value,
                document.getElementById("snooze-minutes").value
            ))
        });

        const result = await response.json();

        if (!response.ok) {
            error.textContent = result.error || "The alerts could not be snoozed.";
            return;
        }

        document.getElementById("snooze-dialog").close();
        updateNavigationAlertCount(result.new_alerts);
        loadSnoozes();
        loadAlerts();

    } catch (requestError) {
        error.textContent = "The alerts could not be snoozed.";
        console.error(requestError);
    }
}


/*
 * Etkin susturmaları listeler.
 */
async function loadSnoozes() {

    const list = document.getElementById("snooze-list");

    try {
        const data = await fetchJson("/api/alerts/snoozes");

        if (data.snoozes.length === 0) {
            const empty = document.createElement("li");
            empty.textContent = "No alerts are snoozed.";
            list.replaceChildren(empty);
            return;
        }

        list.replaceChildren(...data.snoozes.map((snooze) => {

            const item = document.createElement("li");
            const text = document.createElement("span");
            const until = document.createElement("span");
            const button = document.createElement("button");

            text.textContent = describeSnooze(snooze) + " ";
            until.className = "snooze-until";
            until.textContent = "until " + snooze.until;
            text.appendChild(until);

            button.type = "button";
            button.className = "table-button";
            button.textContent = "End Snooze";
            button.addEventListener("click", async () => {
                button.disabled = true;

                try {
                    await postJson("/api/alerts/snoozes/end", { id: snooze.id });
                } catch (error) {
                    console.error(error);
                }

                loadSnoozes();
            });

            item.appendChild(text);
            item.appendChild(button);

            return item;
        }));

    } catch (error) {
        list.replaceChildren();
        console.error(error);
    }
}


/*
 * Uyarı tablosunu günceller.
 */
function updateAlertTable(data) {

    const tableBody = document.getElementById("alerts-body");
    const alerts = data.alerts || [];

    tableBody.replaceChildren();

    const description = document.getElementById(
        "alert-list-description"
    );

    description.textContent =
        alerts.length < data.matching_count
            ? "Showing the latest " +
              formatNumber(alerts.length) +
              " of " +
              formatNumber(data.matching_count) +
              " matching alerts."
            : formatNumber(data.matching_count) +
              " matching alerts, most recent first.";

    if (alerts.length === 0) {

        showEmptyRow(
            tableBody,
            "No alerts match these filters.",
            6
        );

        return;
    }

    alerts.forEach((alert) => {

        const row = document.createElement("tr");

        if (!alert.acknowledged) {
            row.classList.add("is-new-alert");
        }

        const timeCell = createCell(alert.created_at);
        timeCell.classList.add("nowrap-cell");

        const severityCell = createSeverityCell(alert.severity);
        severityCell.classList.add("nowrap-cell");

        const ipCell = createCell(alert.source_ip || "-");
        ipCell.classList.add("nowrap-cell");

        const statusCell = createStatusCell(alert);
        statusCell.classList.add("nowrap-cell");

        const messageCell = createCell(alert.message);
        messageCell.classList.add("alert-message-cell");

        row.appendChild(timeCell);
        row.appendChild(severityCell);
        const typeCell = createCell(formatAlertType(alert.alert_type));
        typeCell.classList.add("word-cell");

        row.appendChild(typeCell);
        row.appendChild(ipCell);
        row.appendChild(messageCell);
        row.appendChild(statusCell);

        tableBody.appendChild(row);
    });
}


/*
 * Seçili filtrelerle uyarıları getirir.
 */
async function loadAlerts() {

    const status = document.getElementById("alerts-status");

    selectedType = document.getElementById("type-filter").value;

    const parameters = new URLSearchParams({
        minutes: selectedMinutes,
        severity: document.getElementById("severity-filter").value,
        alert_type: selectedType,
        status: document.getElementById("status-filter").value,
        search: document.getElementById("alert-search").value.trim()
    });

    try {
        const data = await fetchJson(
            "/api/alerts?" + parameters.toString()
        );

        updateAlertSummary(data.summary);
        updateTypeOptions(data.alert_types);
        updateAlertTable(data);

        document.getElementById("acknowledge-all").disabled =
            data.summary.new_alerts === 0;

        status.textContent = "Updated: " + data.updated_at.slice(11);

    } catch (error) {

        status.textContent = "Alerts could not be loaded.";
        console.error(error);
    }
}


setupTimeRangeButtons((minutes) => {

    selectedMinutes = minutes;
    loadAlerts();
});


document.getElementById(
    "alert-filter-form"
).addEventListener("submit", (event) => {

    event.preventDefault();
    loadAlerts();
});


["severity-filter", "type-filter", "status-filter"].forEach((id) => {

    document.getElementById(id).addEventListener("change", () => {
        loadAlerts();
    });
});


document.getElementById(
    "clear-filters"
).addEventListener("click", () => {

    document.getElementById("severity-filter").value = "";
    document.getElementById("type-filter").value = "";
    document.getElementById("status-filter").value = "all";
    document.getElementById("alert-search").value = "";

    loadAlerts();
});


document.getElementById(
    "acknowledge-all"
).addEventListener("click", async (event) => {

    const button = event.currentTarget;

    button.disabled = true;

    try {
        const result = await postJson(
            "/api/alerts/acknowledge",
            { all: true }
        );

        updateNavigationAlertCount(result.new_alerts);

    } catch (error) {
        console.error(error);
    }

    loadAlerts();
});


document
    .getElementById("snooze-form")
    .addEventListener("submit", submitSnooze);

document
    .getElementById("snooze-cancel")
    .addEventListener("click", () => document.getElementById("snooze-dialog").close());


loadAlerts();
loadSnoozes();


/*
 * Listeyi her 10 saniyede yeniler; biten susturmalar listeden düşer.
 */
setInterval(() => {

    loadAlerts();
    loadSnoozes();

}, 10000);
