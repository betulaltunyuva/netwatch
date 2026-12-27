"use strict";

const fs = require("node:fs");
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const { FakeElement, loadScripts, STATIC_JS } = require("./fake_dom");


test("every page script loads without errors", () => {
    const pages = fs.readdirSync(STATIC_JS).filter(
        (file) => file.endsWith(".js") && file !== "common.js"
    );

    assert.ok(pages.length >= 8);

    for (const file of pages) {
        assert.doesNotThrow(() => loadScripts(file), file);
    }
});


test("settings: address lists are compared in one format", () => {
    const page = loadScripts("settings.js");

    assert.equal(page.normalizeAddressList("192.168.1.5\n 10.0.0.2,,"), "192.168.1.5,10.0.0.2");
    assert.equal(page.normalizeAddressList("   "), "");
});


test("settings: only changed values are sent", () => {
    const page = loadScripts("settings.js");

    const unchanged = new FakeElement("input");
    unchanged.name = "PORT_SCAN_WINDOW";
    unchanged.value = "10";
    unchanged.dataset.savedValue = "10";

    const changed = new FakeElement("input");
    changed.name = "SWEEP_HOST_LIMIT";
    changed.value = " 25 ";
    changed.dataset.savedValue = "20";

    page.document.selectors.set(".setting-field input", [unchanged, changed]);

    const trusted = page.document.getElementById("setting-TRUSTED_IPS");
    trusted.name = "TRUSTED_IPS";
    trusted.value = "192.168.1.5\n192.168.1.6";
    trusted.dataset.savedValue = "192.168.1.5,192.168.1.6";

    // Yalnızca satır sonu yerine virgül: değişiklik sayılmaz.
    assert.deepEqual({ ...page.collectChangedValues() }, { SWEEP_HOST_LIMIT: "25" });

    trusted.value = "192.168.1.5";

    assert.deepEqual(
        { ...page.collectChangedValues() },
        { SWEEP_HOST_LIMIT: "25", TRUSTED_IPS: "192.168.1.5" }
    );
});


test("devices: learned traffic is shown with the learning progress", () => {
    const page = loadScripts("devices.js");

    assert.equal(page.describeUsualTraffic({ learned_minutes: 0 }, 60), "Not learned yet");
    assert.equal(
        page.describeUsualTraffic({ learned_minutes: 35, usual_packets_per_minute: 12 }, 60),
        "Learning (35 / 60 min)"
    );
    assert.equal(
        page.describeUsualTraffic({ learned_minutes: 600, usual_packets_per_minute: 1234.4 }, 60),
        "~" + new Intl.NumberFormat().format(1234) + " packets/min"
    );
});


test("devices: table cells break only between words", () => {
    const page = loadScripts("devices.js");

    page.updateDevicesTable(
        [
            {
                name: "Living-Room-TV",
                ip_address: "192.168.1.23",
                mac_address: "8C:79:F5:33:9E:12",
                status: "Online",
                first_seen: "2026-12-18 10:56:45",
                last_seen: "2026-12-22 10:56:45",
                packet_count: 2490,
                learned_minutes: 126,
                usual_packets_per_minute: 91,
                top_domains: []
            }
        ],
        60
    );

    const cells = page.document.getElementById("devices-table-body").children[0].children;
    const classes = cells.map((cell) => cell.className);

    assert.equal(cells.length, 9);
    // Ad, sayı ve olağan trafik yalnızca boşluklardan bölünür; IP, MAC
    // ve durum hiç bölünmez; tarih ve saat iki ayrı satırdadır. Alan
    // adları gerekirse bölünebilir.
    [0, 6, 7].forEach((index) => assert.ok(classes[index].includes("word-cell"), String(index)));
    [4, 5].forEach((index) => assert.ok(classes[index].includes("date-cell"), String(index)));
    assert.equal(cells[4].textContent, "2026-12-18\n10:56:45");
    [2, 3].forEach((index) => assert.ok(classes[index].includes("nowrap-cell"), String(index)));
    assert.equal(cells[1].children[0].className, "ipv4-address");
    assert.ok(!classes[8].includes("word-cell"));
});


test("devices: IPv6 addresses of a device are listed under its IPv4 address", () => {
    const page = loadScripts("devices.js");

    const both = page.createAddressCell({
        ip_address: "192.168.1.21",
        ipv6_addresses: ["fe80::1c2a:4bff:fe11:2233", "fd00::21"]
    });

    assert.deepEqual(
        both.children.map((child) => [child.className, child.textContent]),
        [
            ["ipv4-address", "192.168.1.21"],
            ["device-meta ipv6-address", "fe80::1c2a:4bff:fe11:2233"],
            ["device-meta ipv6-address", "fd00::21"]
        ]
    );

    const onlyIpv6 = page.createAddressCell({ ip_address: "fe80::5" });

    assert.equal(onlyIpv6.children.length, 1);
    assert.equal(onlyIpv6.children[0].className, "ipv6-address");
});


test("dashboard: important alerts become desktop notifications once allowed", () => {
    const page = loadScripts("dashboard.js");
    const alert = {
        id: 7,
        severity: "CRITICAL",
        alert_type: "SYN_FLOOD",
        message: "Possible SYN flood against 192.168.1.10:80."
    };

    // Bildirim desteği olmayan tarayıcıda hiçbir şey gösterilmez.
    assert.equal(page.showAlertNotifications([alert]), 0);
    assert.equal(page.describeNotificationState("default").button, true);
    assert.equal(page.describeNotificationState("denied").button, false);

    const shown = [];
    page.Notification = class {
        constructor(title, options) { shown.push({ title, options }); }
    };

    page.Notification.permission = "default";
    assert.equal(page.showAlertNotifications([alert]), 0);

    page.Notification.permission = "granted";
    page.updateNotificationControl();
    assert.equal(page.document.getElementById("notification-button").hidden, true);

    // En fazla üç bildirim; aynı uyarı aynı etiketle.
    assert.equal(page.showAlertNotifications([alert, alert, alert, alert, alert]), 3);
    assert.equal(shown[0].title, "NetWatch CRITICAL: SYN_FLOOD");
    assert.equal(shown[0].options.body, alert.message);
    assert.equal(shown[0].options.tag, "netwatch-alert-7");
});


test("settings: notification status is shown without secrets", () => {
    const page = loadScripts("settings.js");

    assert.deepEqual(
        [...page.describeNotifications({ minimum_severity: "CRITICAL", email_enabled: false })],
        [
            "Alerts reported: CRITICAL",
            "Email: off (no server or recipient set).",
            "Phone: off (no notification address set).",
            "Daily summary: off (no time set)."
        ]
    );

    assert.equal(
        page.describeNotifications({
            minimum_severity: "CRITICAL",
            summary_enabled: true,
            summary_time: "08:00",
            summary_channels: ["email", "phone"]
        })[3],
        "Daily summary: at 08:00 by email and phone"
    );

    // Telefon: adresin gizli yolu değil, yalnızca servis ve sunucu gösterilir.
    const phone = page.describeNotifications({
        minimum_severity: "CRITICAL",
        email_enabled: false,
        push_enabled: true,
        push: { service: "ntfy", host: "ntfy.sh" }
    });

    assert.equal(phone[2], "Phone: on, via ntfy (ntfy.sh)");

    assert.equal(
        page.describeNotifications({
            minimum_severity: "CRITICAL",
            push_enabled: false,
            push_problem: "NETWATCH_PUSH_URL must use https://."
        })[2],
        "Phone: off. NETWATCH_PUSH_URL must use https://."
    );

    const lines = page.describeNotifications({
        minimum_severity: "HIGH",
        email_enabled: true,
        email: {
            server: "smtp.example.com:587",
            security: "starttls",
            recipients: ["me@example.com"],
            signs_in: true
        }
    });

    assert.equal(lines[0], "Alerts reported: HIGH and above");
    assert.equal(lines[1], "Email: on, to me@example.com");
    assert.equal(lines[2], "Server: smtp.example.com:587 (starttls, with sign-in)");

    assert.equal(
        page.describeNotifications({
            minimum_severity: "CRITICAL",
            email_enabled: false,
            email_problem: "A password is never sent over an unencrypted connection."
        })[1],
        "Email: off. A password is never sent over an unencrypted connection."
    );
});


test("settings: the notification form is filled and read without secrets", () => {
    const page = loadScripts("settings.js");

    const data = {
        minimum_severity: "HIGH",
        email_enabled: true,
        email: {
            server: "smtp.example.com:587",
            security: "starttls",
            recipients: ["me@example.com", "family@example.com"],
            signs_in: true
        },
        form: {
            minimum_severity: "HIGH",
            summary_time: "08:00",
            email_host: "smtp.example.com",
            email_port: 587,
            email_security: "starttls",
            email_username: "me@example.com",
            email_sender: "",
            email_recipients: ["me@example.com", "family@example.com"]
        },
        source: "environment",
        password_set: true,
        password_host: "smtp.example.com"
    };

    page.fillNotificationForm(data);

    const field = (name) => page.document.getElementById("notify-" + name);

    assert.equal(field("email_port").value, "587");
    assert.equal(field("email_recipients").value, "me@example.com\nfamily@example.com");
    assert.match(page.document.getElementById("notification-source").textContent, /environment/);
    assert.equal(
        page.document.getElementById("notification-password").textContent,
        "The email password is read from NETWATCH_SMTP_PASSWORD and sent only to smtp.example.com."
    );

    field("email_recipients").value = " me@example.com,\n\nnew@example.com ";
    field("email_host").value = " smtp2.example.com ";

    const values = page.collectNotificationValues();

    assert.deepEqual([...values.email_recipients], ["me@example.com", "new@example.com"]);
    assert.equal(values.email_host, "smtp2.example.com");
    assert.equal(values.summary_time, "08:00");
    assert.ok(!("password" in values));

    assert.equal(
        page.describePassword({ password_set: true, password_problem: "Only sent to smtp.example.com." }),
        "Only sent to smtp.example.com."
    );
    assert.match(page.describePassword({ password_set: false }), /No email password is set/);
});


test("settings: notification errors are shown next to their fields", () => {
    const page = loadScripts("settings.js");

    page.showNotificationErrors({
        email_port: "Enter a port from 1 to 65535.",
        unknown_field: "ignored"
    });

    const port = page.document.getElementById("notify-email_port");
    const error = page.document.getElementById("notify-email_port-error");

    assert.ok(port.classList.contains("has-error"));
    assert.equal(port.attributes["aria-invalid"], "true");
    assert.equal(error.textContent, "Enter a port from 1 to 65535.");
    assert.equal(error.hidden, false);
    assert.equal(page.document.elements.has("notify-unknown_field"), false);

    page.clearNotificationErrors();

    assert.equal(port.classList.contains("has-error"), false);
    assert.equal(error.hidden, true);
});


test("history: chart labels show the date only for long ranges", () => {
    const page = loadScripts("history.js");

    assert.equal(page.formatTimeLabel("2026-12-21 14:05"), "14:05");

    vm.runInContext("activeMinutes = 1440", page);

    assert.equal(page.formatTimeLabel("2026-12-21 14:05"), "12-21 14:05");
    assert.equal(page.formatTimeLabel(""), "");
    assert.equal(page.formatTimeLabel("14:05"), "14:05");
});


test("search: empty form fields are not sent", () => {
    const page = loadScripts("search.js");

    page.document.getElementById("packet-search-form").fields = {
        source_ip: " 192.168.1.10 ",
        destination_ip: "",
        protocol: "TCP",
        port: "   ",
    };

    assert.equal(page.createSearchParameters().toString(), "source_ip=192.168.1.10&protocol=TCP");
});


test("alerts: seen alerts show a label, others a button", () => {
    const page = loadScripts("alerts.js");

    const seen = page.createStatusCell({ id: 1, acknowledged: true }).children[0];

    assert.equal(seen.children[0].textContent, "Seen");
    // Görülmüş uyarı da susturulabilir.
    assert.equal(seen.children[1].textContent, "Snooze");

    const unseen = page.createStatusCell({ id: 2, acknowledged: false }).children[0];
    const button = unseen.children[0];

    assert.equal(button.tagName, "BUTTON");
    assert.equal(button.textContent, "Mark as Seen");

    button.listeners.click[0]();

    const request = page.requests.at(-1);

    assert.equal(request.url, "/api/alerts/acknowledge");
    assert.equal(request.options.body, '{"ids":[2]}');
    assert.equal(button.disabled, true);
});


test("alerts: snoozes are described and requested by scope", () => {
    const page = loadScripts("alerts.js");
    const alert = { alert_type: "HIGH_TRAFFIC", source_ip: "192.168.1.40" };

    assert.deepEqual(
        { ...page.buildSnoozeRequest(alert, "both", "480") },
        { source_ip: "192.168.1.40", alert_type: "HIGH_TRAFFIC", minutes: 480 }
    );
    assert.deepEqual(
        { ...page.buildSnoozeRequest(alert, "device", "60") },
        { source_ip: "192.168.1.40", alert_type: null, minutes: 60 }
    );
    assert.deepEqual(
        { ...page.buildSnoozeRequest(alert, "type", "60") },
        { source_ip: null, alert_type: "HIGH_TRAFFIC", minutes: 60 }
    );

    assert.equal(
        page.describeSnooze({ source_ip: "192.168.1.40", alert_type: "HIGH_TRAFFIC" }),
        "HIGH TRAFFIC alerts from 192.168.1.40"
    );
    assert.equal(
        page.describeSnooze({ source_ip: "192.168.1.40", alert_type: null }),
        "Every alert from 192.168.1.40"
    );
    assert.equal(
        page.describeSnooze({ source_ip: null, alert_type: "NEW_DEVICE" }),
        "NEW DEVICE alerts from every device"
    );
});
