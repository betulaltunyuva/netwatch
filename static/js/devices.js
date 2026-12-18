/*
 * devices.html sayfasının kodu.
 * Ortak fonksiyonlar static/js/common.js içindedir.
 */


/*
 * Cihaz adını ve altında üretici ile
 * adın nereden öğrenildiğini gösterir.
 */
function createDeviceCell(device) {

    const cell = document.createElement("td");

    const name = document.createElement("span");
    name.className = "device-name";
    name.textContent = device.name;

    cell.appendChild(name);

    const details = [];

    if (device.vendor && !device.name.startsWith(device.vendor)) {
        details.push(device.vendor);
    }

    if (device.hostname && device.hostname_source) {
        details.push("name via " + device.hostname_source);
    }

    if (details.length > 0) {

        const meta = document.createElement("span");
        meta.className = "device-meta";
        meta.textContent = details.join(" · ");

        cell.appendChild(meta);
    }

    return cell;
}


/*
 * Cihazın en çok bağlandığı alan adlarını ve
 * Domains sayfasına bağlantı gösterir.
 */
function createTopDomainsCell(device) {

    const cell = document.createElement("td");

    if (!device.top_domains || device.top_domains.length === 0) {
        cell.textContent = "-";
        return cell;
    }

    const list = document.createElement("span");
    list.className = "domain-list";
    list.textContent = device.top_domains.join(", ");

    const link = document.createElement("a");
    link.className = "table-link device-meta";
    link.href =
        "/domains?device=" +
        encodeURIComponent(device.ip_address);
    link.textContent = "View all domains";

    cell.appendChild(list);
    cell.appendChild(link);

    return cell;
}


/*
 * Cihaz özet kartlarını günceller.
 */
function updateDeviceSummary(summary) {

    document.getElementById(
        "total-devices"
    ).textContent =
        summary.total_devices || 0;

    document.getElementById(
        "online-devices"
    ).textContent =
        summary.online_devices || 0;

    document.getElementById(
        "offline-devices"
    ).textContent =
        summary.offline_devices || 0;
}


/*
 * Cihaz tablosunu günceller.
 */
function updateDevicesTable(devices) {

    const tableBody = document.getElementById(
        "devices-table-body"
    );

    tableBody.replaceChildren();

    if (!devices || devices.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No local network devices detected yet."
        );

        cell.colSpan = 8;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    devices.forEach((device) => {

        const row = document.createElement("tr");

        row.appendChild(
            createDeviceCell(device)
        );

        // IP adresi.
        const ipCell = createCell(device.ip_address);
        ipCell.classList.add("nowrap-cell");
        row.appendChild(ipCell);

        // MAC adresi.
        const macCell = createCell(
            device.mac_address ||
            "Unavailable"
        );
        macCell.classList.add("nowrap-cell");
        row.appendChild(macCell);

        // Cihaz durumu.
        const statusCell = createCell(
            device.status
        );

        statusCell.classList.add(
            "device-status",
            "device-status-" +
            device.status.toLowerCase()
        );

        row.appendChild(statusCell);

        // İlk görülme zamanı.
        row.appendChild(
            createCell(device.first_seen)
        );

        // Son görülme zamanı.
        row.appendChild(
            createCell(device.last_seen)
        );

        // Toplam paket sayısı.
        row.appendChild(
            createCell(device.packet_count)
        );

        row.appendChild(
            createTopDomainsCell(device)
        );

        tableBody.appendChild(row);
    });
}


/*
 * API üzerinden cihaz listesini getirir.
 */
async function loadDevices() {

    const updatedAt = document.getElementById(
        "devices-updated-at"
    );

    try {
        const response = await fetch(
            "/api/devices"
        );

        if (!response.ok) {
            throw new Error(
                "Device request failed."
            );
        }

        const data = await response.json();

        updateDeviceSummary(
            data.summary
        );

        updateDevicesTable(
            data.devices
        );

        updatedAt.textContent =
            "Updated: " +
            data.updated_at;

    } catch (error) {

        updatedAt.textContent =
            "Devices could not be loaded.";

        console.error(error);
    }
}


/*
 * Sayfa açıldığında cihazları getirir.
 */
loadDevices();


/*
 * Cihaz listesini her 5 saniyede yeniler.
 */
setInterval(() => {

    loadDevices();

}, 5000);
