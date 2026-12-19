/*
 * exports.html sayfasının kodu.
 * Ortak fonksiyonlar static/js/common.js içindedir.
 */


/*
 * Dışa aktarma bilgilerini API'den getirir.
 */
async function loadExportInformation() {

    const updatedAt = document.getElementById(
        "export-updated-at"
    );

    try {
        const response = await fetch(
            "/api/exports/info"
        );

        if (!response.ok) {
            throw new Error(
                "Export information request failed."
            );
        }

        const data = await response.json();

        document.getElementById(
            "export-saved-packets"
        ).textContent = formatNumber(
            data.saved_packets
        );

        document.getElementById(
            "export-saved-alerts"
        ).textContent = formatNumber(
            data.saved_alerts
        );

        document.getElementById(
            "export-pcap-packets"
        ).textContent = formatNumber(
            data.pcap_packets
        );

        document.getElementById(
            "export-database-size"
        ).textContent = formatBytes(
            data.database_size
        );

        updatePcapAvailability(
            data.pcap_packets
        );

        const now = new Date();

        updatedAt.textContent =
            "Updated: " +
            now.toLocaleTimeString();

    } catch (error) {

        updatedAt.textContent =
            "Export information could not be loaded.";

        console.error(error);
    }
}


/*
 * PCAP indirme düğmesinin durumunu günceller.
 */
function updatePcapAvailability(packetCount) {

    const message = document.getElementById(
        "pcap-availability"
    );

    const button = document.getElementById(
        "pcap-download-button"
    );

    const count = Number(packetCount) || 0;

    if (count > 0) {

        message.textContent =
            formatNumber(count) +
            " packets are ready for PCAP export.";

        button.classList.remove(
            "is-disabled"
        );

        button.removeAttribute(
            "aria-disabled"
        );

    } else {

        message.textContent =
            "No raw packets are available yet.";

        button.classList.add(
            "is-disabled"
        );

        button.setAttribute(
            "aria-disabled",
            "true"
        );
    }
}


/*
 * Paket yoksa PCAP bağlantısını engeller.
 */
document.getElementById(
    "pcap-download-button"
).addEventListener("click", (event) => {

    if (
        event.currentTarget.classList.contains(
            "is-disabled"
        )
    ) {
        event.preventDefault();
    }
});

        document.getElementById(
    "cleanup-button"
).addEventListener("click", async () => {

    const select = document.getElementById(
        "retention-days"
    );

    const status = document.getElementById(
        "cleanup-status"
    );

    const button = document.getElementById(
        "cleanup-button"
    );

    const retentionDays =
        Number(select.value) || 30;

    const confirmed = window.confirm(
        "Delete packet, alert and inactive device records older than " +
        retentionDays +
        " days?"
    );

    if (!confirmed) {
        return;
    }

    button.disabled = true;
    status.textContent =
        "Cleaning old records...";

    try {
        const response = await fetch(
            "/api/data/cleanup",
            {
                method: "POST",
                headers: {
                    "Content-Type":
                        "application/json"
                },
                body: JSON.stringify({
                    retention_days:
                        retentionDays
                })
            }
        );

        if (!response.ok) {
            throw new Error(
                "Cleanup request failed."
            );
        }

        const data = await response.json();

        status.textContent =
            formatNumber(
                data.deleted_packets
            ) +
            " packets and " +
            formatNumber(
                data.deleted_alerts
            ) +
            " alerts and " +
            formatNumber(
                data.deleted_devices
            ) +
            " inactive devices deleted. Database size: " +
            formatBytes(
                data.database_size_before
            ) +
            " → " +
            formatBytes(
                data.database_size
            ) +
            ".";

        await loadExportInformation();

    } catch (error) {
        status.textContent =
            "Old records could not be deleted.";

        console.error(error);

    } finally {
        button.disabled = false;
    }
});

/*
 * Sayfa açıldığında bilgileri getirir.
 */
loadExportInformation();


/*
 * Bilgileri her 5 saniyede yeniler.
 */
setInterval(() => {

    loadExportInformation();

}, 5000);
