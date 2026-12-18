/*
 * history.html sayfasının kodu.
 * Ortak fonksiyonlar static/js/common.js içindedir.
 */


// Seçili zaman aralığı.
let activeMinutes = 60;

// Chart.js grafik nesnesi.
let trafficChart = null;


/*
 * Grafik üzerindeki tarih etiketini düzenler.
 */
function formatTimeLabel(timeLabel) {

    if (!timeLabel) {
        return "";
    }

    const parts = timeLabel.split(" ");

    if (parts.length < 2) {
        return timeLabel;
    }

    const datePart = parts[0];
    const timePart = parts[1];

    if (activeMinutes >= 1440) {

        return (
            datePart.slice(5) +
            " " +
            timePart
        );
    }

    return timePart;
}


/*
 * Özet kartlarını günceller.
 */
function updateHistorySummary(summary) {

    document.getElementById(
        "history-total"
    ).textContent = summary.total_packets || 0;

    document.getElementById(
        "history-tcp"
    ).textContent = summary.tcp_packets || 0;

    document.getElementById(
        "history-udp"
    ).textContent = summary.udp_packets || 0;

    document.getElementById(
        "history-icmp"
    ).textContent = summary.icmp_packets || 0;

    document.getElementById(
        "history-bytes"
    ).textContent = formatBytes(
        summary.total_bytes
    );
}


/*
 * Trafik geçmişi grafiğini oluşturur veya günceller.
 */
function updateTrafficChart(timeline) {

    const labels = timeline.map((item) => {
        return formatTimeLabel(
            item.time_label
        );
    });

    const totalValues = timeline.map((item) => {
        return item.total_packets || 0;
    });

    const tcpValues = timeline.map((item) => {
        return item.tcp_packets || 0;
    });

    const udpValues = timeline.map((item) => {
        return item.udp_packets || 0;
    });

    const icmpValues = timeline.map((item) => {
        return item.icmp_packets || 0;
    });

    if (trafficChart !== null) {

        trafficChart.data.labels = labels;

        trafficChart.data.datasets[0].data =
            totalValues;

        trafficChart.data.datasets[1].data =
            tcpValues;

        trafficChart.data.datasets[2].data =
            udpValues;

        trafficChart.data.datasets[3].data =
            icmpValues;

        trafficChart.update();

        return;
    }

    const canvas = document.getElementById(
        "traffic-history-chart"
    );

    trafficChart = new Chart(
        canvas,
        {
            type: "line",

            data: {
                labels: labels,

                datasets: [
                    {
                        label: "Total",
                        data: totalValues,
                        borderColor: "#a78bfa",
                        backgroundColor:
                            "rgba(167, 139, 250, 0.15)",
                        borderWidth: 2,
                        tension: 0.3,
                        pointRadius: 2
                    },
                    {
                        label: "TCP",
                        data: tcpValues,
                        borderColor: "#38bdf8",
                        backgroundColor:
                            "rgba(56, 189, 248, 0.15)",
                        borderWidth: 2,
                        tension: 0.3,
                        pointRadius: 2
                    },
                    {
                        label: "UDP",
                        data: udpValues,
                        borderColor: "#34d399",
                        backgroundColor:
                            "rgba(52, 211, 153, 0.15)",
                        borderWidth: 2,
                        tension: 0.3,
                        pointRadius: 2
                    },
                    {
                        label: "ICMP",
                        data: icmpValues,
                        borderColor: "#fb923c",
                        backgroundColor:
                            "rgba(251, 146, 60, 0.15)",
                        borderWidth: 2,
                        tension: 0.3,
                        pointRadius: 2
                    }
                ]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,

                interaction: {
                    mode: "index",
                    intersect: false
                },

                plugins: {
                    legend: {
                        labels: {
                            color: "#f8fafc"
                        }
                    }
                },

                scales: {
                    x: {
                        ticks: {
                            color: "#cbd5e1",
                            maxRotation: 45,
                            minRotation: 0
                        },

                        grid: {
                            color:
                                "rgba(51, 65, 85, 0.5)"
                        }
                    },

                    y: {
                        beginAtZero: true,

                        ticks: {
                            color: "#cbd5e1",
                            precision: 0
                        },

                        grid: {
                            color:
                                "rgba(51, 65, 85, 0.5)"
                        }
                    }
                }
            }
        }
    );
}


/*
 * Güvenlik uyarıları tablosunu günceller.
 */
function updateAlertHistory(alerts) {

    const tableBody = document.getElementById(
        "history-alerts-body"
    );

    tableBody.replaceChildren();

    if (!alerts || alerts.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No security alerts in this time range."
        );

        cell.colSpan = 5;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    alerts.forEach((alert) => {

        const row = document.createElement("tr");

        row.appendChild(
            createCell(alert.created_at)
        );

        const severityCell = createCell(
            alert.severity
        );

        severityCell.classList.add(
            "severity-cell",
            "severity-" +
            alert.severity.toLowerCase()
        );

        row.appendChild(severityCell);

        row.appendChild(
            createCell(alert.alert_type)
        );

        row.appendChild(
            createCell(alert.source_ip || "-")
        );

        row.appendChild(
            createCell(alert.message)
        );

        tableBody.appendChild(row);
    });
}


/*
 * Geçmiş paketler tablosunu günceller.
 */
function updatePacketHistory(packets) {

    const tableBody = document.getElementById(
        "history-packets-body"
    );

    tableBody.replaceChildren();

    if (!packets || packets.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No saved packets in this time range."
        );

        cell.colSpan = 7;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    packets.forEach((packet) => {

        const row = document.createElement("tr");

        row.appendChild(
            createCell(packet.captured_at)
        );

        row.appendChild(
            createCell(packet.source_ip)
        );

        row.appendChild(
            createCell(
                packet.source_port ?? "-"
            )
        );

        row.appendChild(
            createCell(packet.destination_ip)
        );

        row.appendChild(
            createCell(
                packet.destination_port ?? "-"
            )
        );

        row.appendChild(
            createCell(packet.protocol)
        );

        row.appendChild(
            createCell(packet.packet_length)
        );

        tableBody.appendChild(row);
    });
}


/*
 * Seçili zaman düğmesini işaretler.
 */
function setActiveTimeButton(minutes) {

    const buttons = document.querySelectorAll(
        ".time-range-button"
    );

    buttons.forEach((button) => {

        const buttonMinutes = Number(
            button.dataset.minutes
        );

        button.classList.toggle(
            "is-active",
            buttonMinutes === minutes
        );
    });
}


/*
 * API'den trafik geçmişini getirir.
 */
async function loadHistory(
    minutes,
    showLoading = true
) {

    activeMinutes = Number(minutes) || 60;

    setActiveTimeButton(activeMinutes);

    const status = document.getElementById(
        "history-status"
    );

    if (showLoading) {
        status.textContent = "Loading history...";
    }

    try {
        const response = await fetch(
            "/api/history?minutes=" +
            activeMinutes
        );

        if (!response.ok) {
            throw new Error(
                "History request failed."
            );
        }

        const data = await response.json();

        updateHistorySummary(data.summary);
        updateTrafficChart(data.timeline);
        updateAlertHistory(data.alerts);
        updatePacketHistory(data.packets);

        const now = new Date();

        status.textContent =
            "Updated: " +
            now.toLocaleTimeString();

    } catch (error) {

        status.textContent =
            "History could not be loaded.";

        console.error(error);
    }
}


/*
 * Zaman aralığı düğmelerini çalıştırır.
 */
document.querySelector(
    ".time-range-buttons"
).addEventListener("click", (event) => {

    const button = event.target.closest(
        ".time-range-button"
    );

    if (!button) {
        return;
    }

    loadHistory(
        Number(button.dataset.minutes)
    );
});


/*
 * Sayfa açıldığında son bir saatlik
 * geçmişi getirir.
 */
loadHistory(60);


/*
 * Geçmiş verilerini her 10 saniyede
 * otomatik olarak yeniler.
 */
setInterval(() => {

    loadHistory(
        activeMinutes,
        false
    );

}, 10000);
