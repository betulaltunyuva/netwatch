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

    const seen = page.createStatusCell({ id: 1, acknowledged: true });

    assert.equal(seen.children[0].textContent, "Seen");

    const unseen = page.createStatusCell({ id: 2, acknowledged: false });
    const button = unseen.children[0];

    assert.equal(button.tagName, "BUTTON");
    assert.equal(button.textContent, "Mark as Seen");

    button.listeners.click[0]();

    const request = page.requests.at(-1);

    assert.equal(request.url, "/api/alerts/acknowledge");
    assert.equal(request.options.body, '{"ids":[2]}');
    assert.equal(button.disabled, true);
});
