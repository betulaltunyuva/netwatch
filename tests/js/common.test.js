"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const { FakeElement, loadScripts } = require("./fake_dom");


test("formatBytes picks a readable unit", () => {
    const page = loadScripts();

    assert.equal(page.formatBytes(0), "0 B");
    assert.equal(page.formatBytes(1023), "1023 B");
    assert.equal(page.formatBytes(1536), "1.50 KB");
    assert.equal(page.formatBytes(5 * 1024 * 1024), "5.00 MB");
    assert.equal(page.formatBytes(3 * 1024 ** 3), "3.00 GB");
    assert.equal(page.formatBytes("not a number"), "0 B");
});


test("formatNumber uses thousand separators and treats bad input as 0", () => {
    const page = loadScripts();

    assert.equal(page.formatNumber(12345), new Intl.NumberFormat().format(12345));
    assert.equal(page.formatNumber(undefined), "0");
    assert.equal(page.formatNumber("abc"), "0");
});


test("table cells show values as text, never as HTML", () => {
    const page = loadScripts();

    const cell = page.createCell("<img src=x onerror=alert(1)>");

    assert.equal(cell.tagName, "TD");
    assert.equal(cell.textContent, "<img src=x onerror=alert(1)>");
    assert.equal(cell.children.length, 0);
});


test("severity cells get a class for their color", () => {
    const page = loadScripts();

    const cell = page.createSeverityCell("HIGH");

    assert.ok(cell.classList.contains("severity-cell"));
    assert.ok(cell.classList.contains("severity-high"));
    assert.ok(page.createSeverityCell(null).classList.contains("severity-"));
});


test("an empty table shows one row across all columns", () => {
    const page = loadScripts();
    const body = new FakeElement("tbody");

    page.showEmptyRow(body, "No data", 7);

    assert.equal(body.children.length, 1);
    assert.equal(body.children[0].children[0].colSpan, 7);
    assert.equal(body.children[0].children[0].textContent, "No data");
});


test("the menu alert badge is added, capped at 99+ and removed", () => {
    const page = loadScripts();
    const link = new FakeElement("a");

    page.document.selectors.set(".navigation-link[href='/alerts']", [link]);

    page.updateNavigationAlertCount(3);
    assert.equal(link.querySelector(".navigation-count").textContent, "3");

    page.updateNavigationAlertCount(150);
    assert.equal(link.children.length, 1);
    assert.equal(link.querySelector(".navigation-count").textContent, "99+");

    page.updateNavigationAlertCount(0);
    assert.equal(link.querySelector(".navigation-count"), null);
});


test("data-changing requests are sent as JSON", () => {
    const page = loadScripts();

    page.postJson("/api/alerts/acknowledge", { ids: [1, 2] });

    const request = page.requests.at(-1);

    assert.equal(request.url, "/api/alerts/acknowledge");
    assert.equal(request.options.method, "POST");
    assert.equal(request.options.headers["Content-Type"], "application/json");
    assert.equal(request.options.body, '{"ids":[1,2]}');
});
