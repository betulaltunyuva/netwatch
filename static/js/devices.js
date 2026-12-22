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

    // Cihaz adı yalnızca boşluklardan bölünür.
    cell.classList.add("word-cell");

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
 * Cihazın öğrenilmiş normal trafiğini yazıya çevirir:
 * öğrenme bittiyse "~12 packets/min", sürüyorsa ilerleme.
 */
function describeUsualTraffic(device, learningMinutes) {

    const learned = Number(device.learned_minutes) || 0;

    if (!learned || device.usual_packets_per_minute == null) {
        return "Not learned yet";
    }

    if (learningMinutes && learned < learningMinutes) {
        return "Learning (" + learned + " / " + learningMinutes + " min)";
    }

    const usual = Number(device.usual_packets_per_minute);

    return "~" + formatNumber(Math.round(usual)) + " packets/min";
}


/*
 * IP adresi hücresi. IPv4 adresi bölünmez; aynı cihazın
 * IPv6 adresleri altında küçük yazılır ve uzun oldukları
 * için gerekirse bölünebilir.
 */
function createAddressCell(device) {

    const cell = document.createElement("td");
    const isIpv6 = String(device.ip_address).includes(":");

    const address = document.createElement("span");
    address.className = isIpv6 ? "ipv6-address" : "ipv4-address";
    address.textContent = device.ip_address;
    cell.appendChild(address);

    (device.ipv6_addresses || []).forEach(value => {
        const extra = document.createElement("span");
        extra.className = "device-meta ipv6-address";
        extra.textContent = value;
        cell.appendChild(extra);
    });

    return cell;
}


/*
 * Cihaz tablosunu günceller.
 */
function updateDevicesTable(devices, learningMinutes) {

    const tableBody = document.getElementById(
        "devices-table-body"
    );

    tableBody.replaceChildren();

    if (!devices || devices.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No local network devices detected yet."
        );

        cell.colSpan = 9;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    devices.forEach((device) => {

        const row = document.createElement("tr");

        row.appendChild(
            createDeviceCell(device)
        );

        row.appendChild(
            createAddressCell(device)
        );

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
            "nowrap-cell",
            "device-status",
            "device-status-" +
            device.status.toLowerCase()
        );

        row.appendChild(statusCell);

        // İlk ve son görülme zamanı: tarih üstte, saat altta.
        // Tarayıcı tarihi kısa çizgiden bölmesin diye satırlar
        // kendi içinde bölünmez.
        [device.first_seen, device.last_seen].forEach(value => {
            const cell = createCell(
                String(value || "-").replace(" ", "\n")
            );
            cell.classList.add("date-cell");
            row.appendChild(cell);
        });

        // Paket sayısı ve olağan trafik yalnızca boşluklardan bölünür.
        [
            device.packet_count,
            describeUsualTraffic(device, learningMinutes)
        ].forEach(value => {
            const cell = createCell(value);
            cell.classList.add("word-cell");
            row.appendChild(cell);
        });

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
            data.devices,
            data.learning_minutes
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
