/*
 * Güvenlik uyarıları sayfası.
 */

let selectedMinutes = 1440;

// Tablo yenilenirken kullanıcının seçtiği tür korunur.
let selectedType = "";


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
 * Uyarının durumunu ve "görüldü" düğmesini oluşturur.
 */
function createStatusCell(alert) {

    const cell = document.createElement("td");

    if (alert.acknowledged) {

        const label = document.createElement("span");

        label.className = "alert-status alert-status-seen";
        label.textContent = "Seen";

        cell.appendChild(label);

        return cell;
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

    cell.appendChild(button);

    return cell;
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
        const typeCell = createCell(alert.alert_type.replaceAll("_", " "));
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


loadAlerts();


/*
 * Listeyi her 10 saniyede yeniler.
 */
setInterval(() => {

    loadAlerts();

}, 10000);
