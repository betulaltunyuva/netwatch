/*
 * search.html sayfasının kodu.
 * Ortak fonksiyonlar static/js/common.js içindedir.
 */


/*
 * Arama özet kartlarını günceller.
 */
function updateSearchSummary(summary) {

    document.getElementById(
        "search-total"
    ).textContent = summary.total_packets || 0;

    document.getElementById(
        "search-tcp"
    ).textContent = summary.tcp_packets || 0;

    document.getElementById(
        "search-udp"
    ).textContent = summary.udp_packets || 0;

    document.getElementById(
        "search-icmp"
    ).textContent = summary.icmp_packets || 0;

    document.getElementById(
        "search-bytes"
    ).textContent = formatBytes(
        summary.total_bytes
    );
}


/*
 * Arama sonuçları tablosunu günceller.
 */
function updateSearchResults(packets) {

    const tableBody = document.getElementById(
        "search-results-body"
    );

    tableBody.replaceChildren();

    if (!packets || packets.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No packets matched the selected filters."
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
 * Formdaki değerleri API parametrelerine dönüştürür.
 */
function createSearchParameters() {

    const form = document.getElementById(
        "packet-search-form"
    );

    const formData = new FormData(form);
    const parameters = new URLSearchParams();

    for (
        const [key, value]
        of formData.entries()
    ) {
        const cleanValue = String(value).trim();

        if (cleanValue !== "") {
            parameters.append(
                key,
                cleanValue
            );
        }
    }

    return parameters;
}


/*
 * API'den filtrelenmiş paketleri getirir.
 */
async function loadSearchResults() {

    const status = document.getElementById(
        "search-result-status"
    );

    status.textContent =
        "Searching saved packets...";

    const parameters = createSearchParameters();

    try {
        const response = await fetch(
            "/api/packets/search?" +
            parameters.toString()
        );

        if (!response.ok) {
            throw new Error(
                "Packet search request failed."
            );
        }

        const data = await response.json();

        updateSearchSummary(
            data.summary
        );

        updateSearchResults(
            data.packets
        );

        status.textContent =
            data.summary.total_packets +
            " matching packets found. " +
            data.packets.length +
            " packets displayed.";

    } catch (error) {

        status.textContent =
            "Packet search could not be completed.";

        console.error(error);
    }
}


/*
 * Arama formu gönderildiğinde çalışır.
 */
document.getElementById(
    "packet-search-form"
).addEventListener("submit", (event) => {

    event.preventDefault();

    loadSearchResults();
});


/*
 * Filtreleri temizler.
 */
document.getElementById(
    "clear-search"
).addEventListener("click", () => {

    document.getElementById(
        "packet-search-form"
    ).reset();

    loadSearchResults();
});


/*
 * Sayfa ilk açıldığında son paketleri getirir.
 */
loadSearchResults();
