// Connects the pieces: routing, live updates, the top bar and user actions.

import { LiveUpdates, readToken, request } from "./api.js";
import { assistant } from "./assistant.js";
import { h, icon, setText } from "./dom.js";
import * as views from "./views.js";

const PAGES = {
  overview: ["Overview", views.overview],
  alerts: ["Alerts", views.alerts],
  devices: ["Devices", views.devices],
  connections: ["Connections", views.connections],
  dns: ["DNS", views.dns],
  assistant: ["Assistant", assistant],
  history: ["History", views.history],
};
const NEEDS_SESSION = new Set(["overview", "alerts", "devices", "connections", "dns", "assistant"]);
const REFRESH_EVERY = 5000;

const $ = (id) => document.getElementById(id);
const main = $("main");
const dialog = $("dialog");

class App {
  state = null;
  window = 900;
  privacy = localStorage.getItem("netscope-privacy") === "on";
  focusAlert = null;
  #view = null;
  #shown = "";
  #lost = h("p", { class: "notice", hidden: true }, "Connection to NetScope lost. Trying again…");
  #problem = h("p", { class: "notice", hidden: true });

  run() {
    this.#buildFrame();
    if (!readToken()) {
      this.lock();
      return;
    }
    window.addEventListener("hashchange", () => this.redraw());
    this.#acceptDroppedFiles();
    this.live = new LiveUpdates({
      options: this.#options,
      onState: (state) => {
        this.state = state;
        this.#lost.hidden = true;
        this.redraw();
      },
      onLost: () => { this.#lost.hidden = false; },
      onLocked: () => this.lock(),
    });
    setInterval(() => {
      if (!document.hidden && this.state?.status === "running") this.#view?.refresh?.();
    }, REFRESH_EVERY);
  }

  get #options() {
    return { window: this.window, privacy: this.privacy };
  }

  get tableOptions() {
    return { privacy: () => this.privacy, onError: this.fail };
  }

  lock() {
    this.#view = views.locked();
    main.replaceChildren(this.#view.element);
    $("tools").replaceChildren(this.themeButton);
    $("nav").hidden = true;
  }

  // -- drawing ------------------------------------------------------------------

  redraw() {
    if (!this.state) return;
    const [, page = "overview", id] = location.hash.split("/");
    const name = page in PAGES ? page : "overview";
    const idle = this.state.mode === "idle";
    // A new view is only built when the page itself changes.
    const wanted = idle && NEEDS_SESSION.has(name) ? "welcome" : `${name}/${id ?? ""}/${this.privacy}`;
    if (wanted !== this.#shown) {
      this.#shown = wanted;
      this.#view = wanted === "welcome" ? views.welcome(this)
        : name === "history" && /^\d+$/.test(id ?? "") ? views.storedSession(this, Number(id))
          : PAGES[name][1](this);
      main.replaceChildren(this.#lost, this.#problem, this.#view.element);
      window.scrollTo(0, 0);
      document.title = wanted === "welcome" ? "NetScope" : `${PAGES[name][0]} · NetScope`;
    }
    if (!idle) this.#view.update(this.state);
    this.#updateFrame(name);
  }

  #buildFrame() {
    this.themeButton = h("button", { class: "button icon", type: "button", onclick: () => this.#switchTheme() });
    this.#showTheme();
    this.stopButton = h("button", { class: "button collapses", type: "button", hidden: true, title: "Stop", onclick: () => this.#act("POST", "/sessions/current/stop") }, icon("stop"), h("span", {}, "Stop"));
    this.maskButton = h("button", {
      class: "button collapses", type: "button", "aria-pressed": this.privacy,
      title: "Hide addresses and names, for screenshots and recordings", onclick: () => this.#switchPrivacy(),
    }, icon("mask"), h("span", {}, "Privacy mask"));
    $("tools").append(this.stopButton,
      h("button", { class: "button primary collapses", type: "button", title: "New session", onclick: () => this.#newSession() }, icon("plus"), h("span", {}, "New session")),
      this.maskButton, this.themeButton);
    $("nav").append(...Object.entries(PAGES).map(([name, [label]]) =>
      h("a", { href: `#/${name}`, "data-page": name }, icon(name), h("span", {}, label), name === "alerts" && h("b", { hidden: true }))));
  }

  #updateFrame(page) {
    const { mode, status, source, alerts = [], error, storage_failed: storageFailed } = this.state;
    for (const link of $("nav").children) {
      if (link.dataset.page === page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    const open = alerts.filter((a) => !a.reviewed && a.severity !== "info").length;
    const badge = $("nav").querySelector("b");
    badge.hidden = open === 0;
    setText(badge, open);
    badge.setAttribute("aria-label", `${open} to review`);

    const running = status === "running";
    this.stopButton.hidden = !running;
    const label = mode === "idle" ? "" : `${views.MODES[mode]} · ${status}`;
    if ($("source").dataset.label !== label + source) {
      $("source").dataset.label = label + source;
      $("source").replaceChildren(...(label ? [h("span", { class: `pill ${running ? "on" : status === "error" ? "bad" : ""}` }, h("i"), label), h("span", { class: "muted" }, source)] : []));
    }
    const problem = error || (storageFailed ? "Results could not be saved to the database. Is the disk full?" : "");
    this.#problem.hidden = !problem;
    setText(this.#problem, problem);
  }

  #showTheme() {
    const dark = document.documentElement.dataset.theme === "dark";
    this.themeButton.replaceChildren(icon(dark ? "sun" : "moon"));
    this.themeButton.title = dark ? "Use light colours" : "Use dark colours";
    this.themeButton.setAttribute("aria-label", this.themeButton.title);
  }

  #switchTheme() {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem("netscope-theme", theme);
    document.documentElement.dataset.theme = theme;
    this.#showTheme();
  }

  #switchPrivacy() {
    this.privacy = !this.privacy;
    localStorage.setItem("netscope-privacy", this.privacy ? "on" : "off");
    this.maskButton.setAttribute("aria-pressed", this.privacy);
    main.replaceChildren(); // nothing unmasked stays visible while waiting
    this.#shown = "";
    this.state = null;
    this.live.setOptions(this.#options);
  }

  setWindow(seconds) {
    this.window = seconds;
    this.live.setOptions(this.#options);
  }

  // -- actions ------------------------------------------------------------------

  fail = (error) => {
    if (error.status === 401) this.lock();
    else this.toast(error.message);
  };

  toast(message) {
    clearTimeout(this.toastTimer);
    setText($("toast"), message);
    $("toast").hidden = false;
    this.toastTimer = setTimeout(() => { $("toast").hidden = true; }, 6000);
  }

  async #act(method, path, options) {
    try {
      return (await request(method, path, options)) ?? true;
    } catch (error) {
      this.fail(error);
      return null;
    }
  }

  #showDialog(title, ...content) {
    dialog.replaceChildren(
      h("header", {}, h("h2", { id: "dialog-title" }, title),
        h("button", { class: "button icon", type: "button", "aria-label": "Close", onclick: () => dialog.close() }, icon("close"))),
      ...content);
    if (!dialog.open) dialog.showModal();
  }

  /** Asks before something that cannot be undone or that reaches the network. */
  #confirm(title, text, label) {
    return new Promise((resolve) => {
      let answer = false;
      this.#showDialog(title, h("p", {}, text), h("div", { class: "row" },
        h("button", { class: "button primary", type: "button", onclick: () => { answer = true; dialog.close(); } }, label),
        h("button", { class: "button", type: "button", onclick: () => dialog.close() }, "Cancel")));
      dialog.addEventListener("close", () => resolve(answer), { once: true });
    });
  }

  #newSession() {
    this.#showDialog("Start a new session", views.startOptions(this));
  }

  async start(body) {
    if (await this.#act("POST", "/sessions", { json: body })) this.#showResult();
  }

  async openFile(file) {
    if (!file) return;
    this.toast(`Opening ${file.name}…`);
    if (await this.#act("POST", "/sessions/pcap", { query: { name: file.name }, body: file })) {
      $("toast").hidden = true;
      this.#showResult();
    }
  }

  async scan() {
    const target = await this.#act("GET", "/discovery");
    if (!target) return;
    const range = this.privacy ? "your local network" : target.network;
    if (!(await this.#confirm("Scan the local network?", `NetScope will ping every address in ${range} once. Only do this on a network you own or have permission to test.`, "Scan network"))) return;
    this.toast("Looking for devices. This takes a few seconds…");
    const result = await this.#act("POST", "/discovery");
    if (!result) return;
    this.toast(`Found ${result.found} device${result.found === 1 ? "" : "s"}.`);
    this.#showResult("#/devices");
  }

  #showResult(hash = "#/overview") {
    if (dialog.open) dialog.close();
    this.#shown = "";
    if (location.hash === hash) this.redraw();
    else location.hash = hash;
  }

  openAlert(number) {
    this.focusAlert = number;
    if (location.hash === "#/alerts") this.redraw();
    else location.hash = "#/alerts";
  }

  async review(sessionId, number, reviewed) {
    const done = await this.#act("PUT", `/sessions/${sessionId}/alerts/${number}`, { json: { reviewed } });
    const alert = sessionId === this.state?.session_id && this.state.alerts?.find((a) => a.number === number);
    if (done && alert) {
      alert.reviewed = reviewed;
      this.redraw();
    }
    return done;
  }

  rename(device) {
    const input = h("input", { id: "device-label", maxlength: 60, value: device.label, placeholder: device.hostname || "For example: Kitchen speaker" });
    const save = async (event) => {
      event.preventDefault();
      if (await this.#act("PUT", `/devices/${device.mac}`, { json: { label: input.value } })) dialog.close();
    };
    this.#showDialog("Name this device", h("form", { onsubmit: save },
      h("label", { for: "device-label" }, `${views.deviceName(device)}, ${device.mac}`),
      h("div", { class: "row" }, input, h("button", { class: "button primary", type: "submit" }, "Save name"))));
    input.focus();
  }

  async deleteSession(id, done) {
    if (!(await this.#confirm("Delete this session?", "Its connections, DNS records, devices and alerts are removed from the database. This cannot be undone.", "Delete session"))) return;
    if (await this.#act("DELETE", `/sessions/${id}`)) done();
  }

  async forgetDevices() {
    if (!(await this.#confirm("Forget all known devices?", "The names you gave are deleted, and the next capture learns the network from scratch.", "Forget devices"))) return;
    const result = await this.#act("DELETE", "/devices");
    if (result) this.toast(`Forgot ${result.forgotten} device${result.forgotten === 1 ? "" : "s"}.`);
  }

  #acceptDroppedFiles() {
    const hasFile = (event) => event.dataTransfer?.types.includes("Files");
    window.addEventListener("dragover", (event) => {
      if (!hasFile(event)) return;
      event.preventDefault();
      document.body.classList.add("dropping");
    });
    window.addEventListener("dragleave", (event) => {
      if (!event.relatedTarget) document.body.classList.remove("dropping");
    });
    window.addEventListener("drop", (event) => {
      if (!hasFile(event)) return;
      event.preventDefault();
      document.body.classList.remove("dropping");
      this.openFile(event.dataTransfer.files[0]);
    });
  }
}

new App().run();
