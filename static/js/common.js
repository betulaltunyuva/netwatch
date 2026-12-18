/*
 * NetWatch sayfalarının ortak yardımcı fonksiyonları.
 *
 * Sayfa kodları static/js altındaki kendi dosyalarındadır;
 * böylece İçerik Güvenliği Politikası (CSP) satır içi
 * script çalıştırılmasına izin vermek zorunda kalmaz.
 */


/*
 * Yeni tablo hücresi oluşturur. Değer textContent ile
 * yazıldığı için HTML olarak yorumlanmaz.
 */
function createCell(value) {

    const cell = document.createElement("td");

    cell.textContent = value;

    return cell;
}


/*
 * Tabloya tek satırlık bilgi mesajı yazar.
 */
function showEmptyRow(tableBody, message, columnCount) {

    const row = document.createElement("tr");
    const cell = createCell(message);

    cell.colSpan = columnCount;

    row.appendChild(cell);
    tableBody.appendChild(row);
}


/*
 * Uyarı önem seviyesini renkli hücre olarak oluşturur.
 */
function createSeverityCell(severity) {

    const cell = createCell(severity);

    cell.classList.add(
        "severity-cell",
        "severity-" + String(severity || "").toLowerCase()
    );

    return cell;
}


/*
 * Sayıyı binlik ayraçla biçimlendirir.
 */
function formatNumber(value) {

    return new Intl.NumberFormat().format(
        Number(value) || 0
    );
}


/*
 * Byte değerini okunabilir hâle getirir.
 */
function formatBytes(byteValue) {

    const bytes = Number(byteValue) || 0;

    if (bytes < 1024) {
        return bytes + " B";
    }

    if (bytes < 1024 * 1024) {
        return (bytes / 1024).toFixed(2) + " KB";
    }

    if (bytes < 1024 * 1024 * 1024) {
        return (bytes / (1024 * 1024)).toFixed(2) + " MB";
    }

    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}


/*
 * Zaman aralığı düğmelerini bağlar. Seçim değişince
 * onChange fonksiyonu dakika değeriyle çağrılır.
 */
function setupTimeRangeButtons(onChange) {

    const buttons = document.querySelectorAll(
        ".time-range-button"
    );

    buttons.forEach((button) => {

        button.addEventListener("click", () => {

            buttons.forEach((item) => {
                item.classList.remove("is-active");
            });

            button.classList.add("is-active");

            onChange(Number(button.dataset.minutes));
        });
    });
}


/*
 * JSON verisi alan bir GET isteği gönderir.
 */
async function fetchJson(url) {

    const response = await fetch(url);

    if (!response.ok) {
        throw new Error("Request failed: " + response.status);
    }

    return response.json();
}


/*
 * Veriyi değiştiren istekleri JSON olarak gönderir.
 * Sunucu bu tür istekleri yalnızca JSON biçiminde kabul eder.
 */
async function postJson(url, body) {

    const response = await fetch(url, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(body || {})
    });

    if (!response.ok) {
        throw new Error("Request failed: " + response.status);
    }

    return response.json();
}


/*
 * Menüdeki görülmemiş uyarı sayısını günceller.
 */
function updateNavigationAlertCount(count) {

    const link = document.querySelector(
        ".navigation-link[href='/alerts']"
    );

    if (!link) {
        return;
    }

    let badge = link.querySelector(".navigation-count");

    if (!count) {

        if (badge) {
            badge.remove();
        }

        return;
    }

    if (!badge) {

        badge = document.createElement("span");
        badge.className = "navigation-count";
        badge.title = "Alerts not marked as seen";

        link.appendChild(badge);
    }

    badge.textContent = count < 100 ? String(count) : "99+";
}
