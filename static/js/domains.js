/*
 * domains.html sayfasının kodu.
 * Ortak fonksiyonlar static/js/common.js içindedir.
 */


/*
 * Seçili zaman aralığı (dakika).
 */
let selectedMinutes = 1440;


/*
 * DNS / TLS / HTTP kaynak etiketlerini oluşturur.
 */
function createSourcesCell(sources) {

    const cell = document.createElement("td");

    (sources || []).forEach((source) => {

        const badge = document.createElement("span");

        badge.className =
            "source-badge source-badge-" +
            source.toLowerCase();

        badge.textContent = source;

        cell.appendChild(badge);
    });

    return cell;
}


/*
 * Özet kartlarını günceller.
 */
function updateSummary(summary) {

    document.getElementById(
        "unique-domains"
    ).textContent = formatNumber(
        summary.unique_domains
    );

    document.getElementById(
        "active-devices"
    ).textContent = formatNumber(
        summary.active_devices
    );

    document.getElementById(
        "total-hits"
    ).textContent = formatNumber(
        summary.total_hits
    );
}


/*
 * Cihaz filtresi seçeneklerini günceller.
 * Kullanıcının seçimi korunur.
 */
function updateDeviceOptions(devices, selectedDevice) {

    const select = document.getElementById(
        "device-filter"
    );

    const allOption = select.options[0];

    select.replaceChildren(allOption);

    const knownDevices = new Set();

    (devices || []).forEach((device) => {

        const option = document.createElement("option");

        option.value = device.device_ip;

        option.textContent =
            device.device_name === device.device_ip
                ? device.device_ip
                : device.device_name +
                  " - " +
                  device.device_ip;

        select.appendChild(option);
        knownDevices.add(device.device_ip);
    });

    // Seçili cihaz bu aralıkta yoksa da listede kalır.
    if (selectedDevice && !knownDevices.has(selectedDevice)) {

        const option = document.createElement("option");

        option.value = selectedDevice;
        option.textContent = selectedDevice;

        select.appendChild(option);
    }

    select.value = selectedDevice || "";
}


/*
 * En çok ziyaret edilen alan adları tablosunu günceller.
 */
function updateTopDomains(domains) {

    const tableBody = document.getElementById(
        "top-domains-body"
    );

    tableBody.replaceChildren();

    if (!domains || domains.length === 0) {

        showEmptyRow(
            tableBody,
            "No domains detected in this period.",
            5
        );

        return;
    }

    domains.forEach((item) => {

        const row = document.createElement("tr");

        row.appendChild(createCell(item.domain));
        row.appendChild(createCell(formatNumber(item.hits)));
        row.appendChild(createCell(item.devices));
        row.appendChild(createSourcesCell(item.sources));
        row.appendChild(createCell(item.last_seen));

        tableBody.appendChild(row);
    });
}


/*
 * Cihaz bazlı etkinlik tablosunu günceller.
 */
function updateDeviceActivity(activity) {

    const tableBody = document.getElementById(
        "device-activity-body"
    );

    tableBody.replaceChildren();

    if (!activity || activity.length === 0) {

        showEmptyRow(
            tableBody,
            "No device activity in this period.",
            5
        );

        return;
    }

    activity.forEach((item) => {

        const row = document.createElement("tr");

        // Cihaz adı ve IP adresi.
        const deviceCell = document.createElement("td");

        const deviceName = document.createElement("span");
        deviceName.className = "device-name";
        deviceName.textContent = item.device_name;

        deviceCell.appendChild(deviceName);

        if (item.device_name !== item.device_ip) {

            const deviceIp = document.createElement("span");
            deviceIp.className = "device-meta";
            deviceIp.textContent = item.device_ip;

            deviceCell.appendChild(deviceIp);
        }

        row.appendChild(deviceCell);
        row.appendChild(createCell(item.domain));
        row.appendChild(createCell(formatNumber(item.hits)));
        row.appendChild(createSourcesCell(item.sources));
        row.appendChild(createCell(item.last_seen));

        tableBody.appendChild(row);
    });
}


/*
 * Seçili filtrelerle alan adlarını getirir.
 */
async function loadDomains() {

    const status = document.getElementById(
        "domains-status"
    );

    const selectedDevice = document.getElementById(
        "device-filter"
    ).value;

    const parameters = new URLSearchParams({
        minutes: selectedMinutes,
        device_ip: selectedDevice,
        search: document.getElementById(
            "domain-search"
        ).value.trim()
    });

    try {
        const response = await fetch(
            "/api/domains?" + parameters.toString()
        );

        if (!response.ok) {
            throw new Error(
                "Domain request failed."
            );
        }

        const data = await response.json();

        updateSummary(data.summary);

        updateDeviceOptions(
            data.devices,
            data.filters.device_ip
        );

        updateTopDomains(data.domains);
        updateDeviceActivity(data.activity);

        status.textContent =
            "Updated: " +
            data.updated_at.slice(11);

    } catch (error) {

        status.textContent =
            "Domains could not be loaded.";

        console.error(error);
    }
}


/*
 * Zaman aralığı düğmeleri.
 */
document.querySelectorAll(
    ".time-range-button"
).forEach((button) => {

    button.addEventListener("click", () => {

        document.querySelectorAll(
            ".time-range-button"
        ).forEach((item) => {
            item.classList.remove("is-active");
        });

        button.classList.add("is-active");

        selectedMinutes = Number(
            button.dataset.minutes
        );

        loadDomains();
    });
});


/*
 * Filtre formu.
 */
document.getElementById(
    "domain-filter-form"
).addEventListener("submit", (event) => {

    event.preventDefault();
    loadDomains();
});

document.getElementById(
    "device-filter"
).addEventListener("change", () => {

    loadDomains();
});

document.getElementById(
    "clear-filters"
).addEventListener("click", () => {

    document.getElementById("device-filter").value = "";
    document.getElementById("domain-search").value = "";

    history.replaceState(null, "", "/domains");

    loadDomains();
});


/*
 * Cihazlar sayfasından ?device=IP ile gelinirse
 * o cihaz seçili olarak açılır.
 */
const initialDevice = new URLSearchParams(
    window.location.search
).get("device");

if (initialDevice) {
    updateDeviceOptions([], initialDevice);
}

loadDomains();


/*
 * Listeyi her 10 saniyede yeniler.
 */
setInterval(() => {

    loadDomains();

}, 10000);
