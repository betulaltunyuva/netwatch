/*
 * index.html sayfasının kodu.
 * Ortak fonksiyonlar static/js/common.js içindedir.
 */


// Flask-SocketIO sunucusuna bağlanır.
const socket = io();

// Seçili paket filtresini tutar.
let activeFilter = "ALL";


/*
 * Paket sayaçlarını günceller.
 */
function updateCounters(data) {

    document.getElementById(
        "total-packets"
    ).textContent = data.total_packets;

    document.getElementById(
        "tcp-packets"
    ).textContent = data.tcp_packets;

    document.getElementById(
        "udp-packets"
    ).textContent = data.udp_packets;

    document.getElementById(
        "icmp-packets"
    ).textContent = data.icmp_packets;
}


/*
 * Son güncelleme zamanını değiştirir.
 */
function updateLastUpdated(data) {

    document.getElementById(
        "last-updated"
    ).textContent =
        "Last Updated: " + data.last_updated;
}


/*
 * Live Data durumunu günceller.
 */
function updateDataMode(data) {

    const badge = document.getElementById(
        "data-mode"
    );

    badge.className =
        "data-mode-badge data-mode-" +
        data.data_mode;

    if (data.data_mode === "live") {

        badge.textContent = "Live Data";

    } else if (data.data_mode === "sample") {

        badge.textContent = "Sample Data";

    } else {

        badge.textContent = "Unavailable";
    }
}


/*
 * Uyarılar bölümünü günceller.
 */
function updateAlerts(alerts) {

    const container = document.getElementById(
        "alerts-container"
    );

    container.replaceChildren();

    if (!alerts || alerts.length === 0) {

        const message = document.createElement("p");

        message.textContent =
            "No suspicious activity detected.";

        container.appendChild(message);

        return;
    }

    const list = document.createElement("ul");

    alerts.forEach((alert) => {

        const item = document.createElement("li");

        item.textContent = alert;

        list.appendChild(item);
    });

    container.appendChild(list);
}


/*
 * En aktif kaynak IP tablosunu günceller.
 */
function updateTopSources(sources) {

    const tableBody = document.getElementById(
        "top-sources-body"
    );

    tableBody.replaceChildren();

    if (!sources || sources.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No source IP data available."
        );

        cell.colSpan = 2;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    sources.forEach((source) => {

        const row = document.createElement("tr");

        row.appendChild(
            createCell(source.ip)
        );

        row.appendChild(
            createCell(source.packets)
        );

        tableBody.appendChild(row);
    });
}


/*
 * Son bağlanılan alan adları tablosunu günceller.
 */
function updateRecentDomains(domains) {

    const tableBody = document.getElementById(
        "recent-domains-body"
    );

    tableBody.replaceChildren();

    if (!domains || domains.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No domains detected yet."
        );

        cell.colSpan = 4;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    domains.forEach((item) => {

        const row = document.createElement("tr");

        row.appendChild(createCell(item.time));
        row.appendChild(createCell(item.device));
        row.appendChild(createCell(item.domain));

        const sourceCell = document.createElement("td");
        const badge = document.createElement("span");

        badge.className =
            "source-badge source-badge-" +
            item.source.toLowerCase();

        badge.textContent = item.source;

        sourceCell.appendChild(badge);
        row.appendChild(sourceCell);

        tableBody.appendChild(row);
    });
}


/*
 * En çok kullanılan hedef portları günceller.
 */
function updateTopPorts(ports) {

    const tableBody = document.getElementById(
        "top-ports-body"
    );

    tableBody.replaceChildren();

    if (!ports || ports.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No destination port data available."
        );

        cell.colSpan = 2;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    ports.forEach((portItem) => {

        const row = document.createElement("tr");

        row.appendChild(
            createCell(portItem.port)
        );

        row.appendChild(
            createCell(portItem.packets)
        );

        tableBody.appendChild(row);
    });
}


/*
 * Son paketler tablosunu günceller.
 */
function updateRecentPackets(packets) {

    const tableBody = document.getElementById(
        "recent-packets-body"
    );

    tableBody.replaceChildren();

    if (!packets || packets.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No recent packet data available."
        );

        cell.colSpan = 5;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    packets.forEach((packet) => {

        const row = document.createElement("tr");

        row.dataset.protocol = packet.protocol;

        row.appendChild(
            createCell(packet.time)
        );

        row.appendChild(
            createCell(packet.source)
        );

        row.appendChild(
            createCell(packet.destination)
        );

        row.appendChild(
            createCell(packet.protocol)
        );

        row.appendChild(
            createCell(packet.length)
        );

        tableBody.appendChild(row);
    });

    applyPacketFilter(activeFilter);
}


/*
 * Protokol dağılım grafiğini günceller.
 */
function updateProtocolChart(data) {

    const tcp = Number(data.tcp_packets) || 0;
    const udp = Number(data.udp_packets) || 0;
    const icmp = Number(data.icmp_packets) || 0;

    const maximumValue = Math.max(
        tcp,
        udp,
        icmp,
        1
    );

    document.getElementById(
        "tcp-bar"
    ).style.width =
        (tcp / maximumValue) * 100 + "%";

    document.getElementById(
        "udp-bar"
    ).style.width =
        (udp / maximumValue) * 100 + "%";

    document.getElementById(
        "icmp-bar"
    ).style.width =
        (icmp / maximumValue) * 100 + "%";

    document.getElementById(
        "tcp-value"
    ).textContent = tcp;

    document.getElementById(
        "udp-value"
    ).textContent = udp;

    document.getElementById(
        "icmp-value"
    ).textContent = icmp;
}


/*
 * Son paketleri protokole göre filtreler.
 */
function applyPacketFilter(filterValue) {

    activeFilter = filterValue;

    const rows = document.querySelectorAll(
        "#recent-packets-body tr[data-protocol]"
    );

    rows.forEach((row) => {

        const protocol = (
            row.dataset.protocol || ""
        ).toUpperCase();

        const shouldShow =
            filterValue === "ALL" ||
            protocol === filterValue;

        row.style.display =
            shouldShow ? "" : "none";
    });

    const buttons = document.querySelectorAll(
        ".packet-filter-btn"
    );

    buttons.forEach((button) => {

        const isActive =
            button.dataset.filter === filterValue;

        button.classList.toggle(
            "is-active",
            isActive
        );
    });
}


/*
 * Filtre düğmelerini çalıştırır.
 */
document.getElementById(
    "packet-filters"
).addEventListener("click", (event) => {

    const button = event.target.closest(
        ".packet-filter-btn"
    );

    if (!button) {
        return;
    }

    applyPacketFilter(
        button.dataset.filter
    );
});


/*
 * Masaüstü bildirimleri. Önemli yeni uyarılar (varsayılan:
 * CRITICAL) sunucudan "alert_notification" olayıyla gelir;
 * tarayıcı izin verdiyse işletim sisteminin bildirimi olarak
 * gösterilir. Panel sekmesi arka planda da olabilir.
 */
function describeNotificationState(permission) {

    if (permission === "unsupported") {
        return { button: false, text: "This browser cannot show desktop notifications." };
    }

    if (permission === "granted") {
        return { button: false, text: "Desktop notifications are on." };
    }

    if (permission === "denied") {
        return {
            button: false,
            text: "Desktop notifications are blocked in the browser settings."
        };
    }

    return { button: true, text: "" };
}


function getNotificationPermission() {
    return typeof Notification === "undefined"
        ? "unsupported"
        : Notification.permission;
}


function updateNotificationControl() {

    const button = document.getElementById("notification-button");
    const status = document.getElementById("notification-status");

    const state = describeNotificationState(getNotificationPermission());

    button.hidden = !state.button;
    status.textContent = state.text;
}


function buildNotification(alert) {

    return {
        title: "NetWatch " + alert.severity + ": " + alert.alert_type,
        options: {
            body: alert.message,
            // Aynı uyarı iki kez gösterilmez.
            tag: "netwatch-alert-" + alert.id
        }
    };
}


function showAlertNotifications(alerts) {

    if (getNotificationPermission() !== "granted") {
        return 0;
    }

    // Saldırı sırasında ekran bildirimlerle dolmasın.
    const shown = (alerts || []).slice(0, 3);

    shown.forEach((alert) => {
        const notification = buildNotification(alert);
        new Notification(notification.title, notification.options);
    });

    return shown.length;
}


document.getElementById("notification-button").addEventListener("click", async () => {

    if (getNotificationPermission() === "unsupported") {
        return;
    }

    await Notification.requestPermission();

    updateNotificationControl();
});


updateNotificationControl();


socket.on("alert_notification", (data) => {
    showAlertNotifications(data.alerts);
});


/*
 * Sunucudan her yeni veri geldiğinde
 * dashboard'un tamamını günceller.
 */
socket.on("network_update", (data) => {

    updateCounters(data);
    updateLastUpdated(data);
    updateDataMode(data);
    updateAlerts(data.alerts);
    updateTopSources(data.top_sources);
    updateTopPorts(data.top_ports);
    updateRecentDomains(data.recent_domains);
    updateRecentPackets(data.recent_packets);
    updateProtocolChart(data);
});


/*
 * Sayfa ilk açıldığında mevcut grafiği oluşturur.
 */
const initialTcpPackets = Number(
    document.getElementById("tcp-packets").textContent
) || 0;

const initialUdpPackets = Number(
    document.getElementById("udp-packets").textContent
) || 0;

const initialIcmpPackets = Number(
    document.getElementById("icmp-packets").textContent
) || 0;

updateProtocolChart({
    tcp_packets: initialTcpPackets,
    udp_packets: initialUdpPackets,
    icmp_packets: initialIcmpPackets
});
