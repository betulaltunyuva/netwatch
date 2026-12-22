/*
 * JavaScript testleri için küçük bir sahte DOM.
 *
 * Sayfa kodları (static/js) tarayıcı olmadan, Node'un kendi
 * araçlarıyla (node:vm, node:test) çalıştırılır; npm paketi
 * gerekmez. Yalnızca sayfa kodlarının kullandığı DOM özellikleri
 * taklit edilir.
 */

"use strict";

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const STATIC_JS = path.join(__dirname, "..", "..", "static", "js");


class FakeClassList {

    constructor() {
        this.names = new Set();
    }

    add(...names) {
        names.forEach((name) => this.names.add(name));
    }

    remove(...names) {
        names.forEach((name) => this.names.delete(name));
    }

    contains(name) {
        return this.names.has(name);
    }
}


class FakeElement {

    constructor(tagName, id) {
        this.tagName = String(tagName).toUpperCase();
        this.id = id || "";
        this.children = [];
        this.parent = null;
        this.classList = new FakeClassList();
        this.dataset = {};
        this.attributes = {};
        this.listeners = {};
        this.style = {};
        this.textContent = "";
        this.value = "";
        this.name = "";
        this.hidden = false;
    }

    get className() {
        return [...this.classList.names].join(" ");
    }

    set className(value) {
        this.classList = new FakeClassList();
        this.classList.add(...String(value).split(/\s+/).filter(Boolean));
    }

    appendChild(child) {
        child.parent = this;
        this.children.push(child);
        return child;
    }

    replaceChildren(...children) {
        this.children = [];
        children.forEach((child) => this.appendChild(child));
    }

    remove() {
        if (this.parent) {
            this.parent.children = this.parent.children.filter((child) => child !== this);
            this.parent = null;
        }
    }

    // Yalnızca ".sınıf" seçicisi desteklenir.
    querySelector(selector) {
        return this.querySelectorAll(selector)[0] || null;
    }

    querySelectorAll(selector) {
        const className = selector.startsWith(".") ? selector.slice(1) : null;
        const found = [];

        const visit = (element) => {
            element.children.forEach((child) => {
                if (className && child.classList.contains(className)) {
                    found.push(child);
                }
                visit(child);
            });
        };

        visit(this);
        return found;
    }

    setAttribute(name, value) {
        this.attributes[name] = String(value);
    }

    removeAttribute(name) {
        delete this.attributes[name];
    }

    addEventListener(type, listener) {
        (this.listeners[type] = this.listeners[type] || []).push(listener);
    }

    focus() {}
}


class FakeDocument {

    constructor() {
        this.elements = new Map();
        // Testlerin belirlediği seçici -> öğe listesi.
        this.selectors = new Map();
    }

    createElement(tagName) {
        return new FakeElement(tagName);
    }

    // Sayfada olmayan bir kimlik istenirse boş bir öğe
    // oluşturulur; böylece sayfa kodunun açılışı çalışır.
    getElementById(id) {
        if (!this.elements.has(id)) {
            this.elements.set(id, new FakeElement("div", id));
        }
        return this.elements.get(id);
    }

    // Testin belirlemediği seçiciler için de getElementById
    // gibi boş bir öğe döner.
    querySelector(selector) {
        if (!this.selectors.has(selector)) {
            this.selectors.set(selector, [new FakeElement("div")]);
        }
        return this.selectors.get(selector)[0];
    }

    querySelectorAll(selector) {
        return this.selectors.get(selector) || [];
    }
}


/*
 * common.js ve verilen sayfa dosyalarını yeni bir sahte
 * tarayıcıda çalıştırır. Dönen bağlamda sayfa fonksiyonları
 * (ör. context.formatBytes) ve document bulunur.
 */
function loadScripts(...files) {

    const document = new FakeDocument();
    const requests = [];

    const context = vm.createContext({
        document,
        console,
        Intl,
        URLSearchParams,
        // Ağ istekleri kaydedilir ve hiç tamamlanmaz.
        fetch: (url, options) => {
            requests.push({ url, options });
            return new Promise(() => {});
        },
        // Canlı panel (Socket.IO) ve grafik (Chart.js) taklitleri.
        io: () => ({ on() {}, emit() {}, connected: false }),
        Chart: class { constructor() {} update() {} destroy() {} },
        FormData: class {
            constructor(form) { this.form = form; }
            entries() { return Object.entries(this.form.fields || {}); }
        },
        setInterval: () => 0,
        setTimeout: () => 0,
        clearTimeout: () => {},
        window: {},
        location: { search: "" },
    });

    context.window = context;

    for (const file of ["common.js", ...files]) {
        const source = fs.readFileSync(path.join(STATIC_JS, file), "utf8");
        vm.runInContext(source, context, { filename: file });
    }

    context.requests = requests;
    return context;
}


module.exports = { FakeElement, loadScripts, STATIC_JS };
