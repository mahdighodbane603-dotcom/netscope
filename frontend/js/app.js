// Connects the pieces: routing, live updates, the frame and user actions.

import { LiveUpdates, readToken, request } from "./api.js";
import { sparkline } from "./charts.js";
import { MODES, deviceName, namesByAddress, rank } from "./components.js";
import { h, icon, s, setText } from "./dom.js";
import * as format from "./format.js";
import { assistant } from "./pages/assistant.js";
import { compare } from "./pages/compare.js";
import { device } from "./pages/device.js";
import { encryption } from "./pages/encryption.js";
import { history as sessions, storedSession } from "./pages/history.js";
import { alerts, connections, devices, dns } from "./pages/live.js";
import { map } from "./pages/map.js";
import { overview } from "./pages/overview.js";
import { packets } from "./pages/packets.js";
import { rules } from "./pages/rules.js";
import { settings } from "./pages/settings.js";
import { locked, start } from "./pages/start.js";
import { openPalette } from "./palette.js";

/** name: [label, view(app, id, extra)], for addresses like #/packets/7/dns. */
const PAGES = {
  overview: ["Overview", overview],
  alerts: ["Alerts", alerts],
  devices: ["Devices", devices],
  connections: ["Connections", connections],
  dns: ["DNS", dns],
  map: ["World map", map],
  encryption: ["Encryption", encryption],
  device: ["Device", device],
  rules: ["Alert rules", rules],
  compare: ["Compare sessions", compare],
  packets: ["Packets", packets],
  assistant: ["Assistant", assistant],
  history: ["History", (app, id) => (/^\d+$/.test(id) ? storedSession(app, Number(id)) : sessions(app))],
  settings: ["Settings", settings],
  start: ["New session", start],
};
const MENU = {
  Monitor: ["overview", "alerts", "devices", "connections", "map", "dns", "encryption"],
  Investigate: ["packets", "assistant", "history"],
  "Set up": ["rules", "settings"],
};
const PARENTS = { device: "devices", compare: "history" }; // pages without a menu entry
const REFRESH_EVERY = 5000;

const $ = (id) => document.getElementById(id);
const main = $("main");
const dialog = $("dialog");

/** Addresses can be typed by hand, so a stray % must not break the page. */
function decode(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return "";
  }
}

class App {
  state = null;
  window = 900;
  privacy = localStorage.getItem("netscope-privacy") === "on";
  focusAlert = null;
  notifyLevel = localStorage.getItem("netscope-notify") ?? "off";
  #told = { session: 0, number: 0 };
  #named = null;
  #names = new Map();
  #view = null;
  #shown = "";
  #lost = h("p", { class: "notice", hidden: true, role: "status" }, "Connection to NetScope lost. Trying again. If this stays, check that it is still running in the terminal.");
  #problem = h("p", { class: "notice", hidden: true, role: "status" });

  run() {
    this.#buildFrame();
    if (!readToken()) {
      this.lock();
      return;
    }
    window.addEventListener("hashchange", () => {
      this.#openMenu(false);
      this.redraw();
    });
    this.#acceptDroppedFiles();
    this.live = new LiveUpdates({
      options: this.#options,
      onState: (state) => {
        this.state = state;
        this.#lost.hidden = true;
        this.#announceAlerts();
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
    return { privacy: () => this.privacy, onError: this.fail, nameOf: this.nameOf };
  }

  /** The name of a local address in the current session, or nothing. */
  nameOf = (session, ip) => {
    if (session !== this.state?.session_id) return "";
    if (this.#named !== this.state.devices) {
      this.#named = this.state.devices;
      this.#names = namesByAddress(this.state.devices);
    }
    return this.#names.get(ip) ?? "";
  };

  lock() {
    this.#view = locked();
    main.replaceChildren(this.#view.element);
    $("tools").replaceChildren();
    $("nav").hidden = this.maskButton.hidden = this.menuButton.hidden = this.findButton.hidden = true;
  }

  // -- drawing ------------------------------------------------------------------

  #place() {
    const [, page = "overview", id = "", extra = ""] = location.hash.split("/");
    let name = page in PAGES ? page : "overview";
    // Without a session there is nothing to summarise, so the guide takes its place.
    if (name === "overview" && this.state.mode === "idle") name = "start";
    return { name, id, extra, wanted: `${name}/${id}/${extra}/${this.privacy}` };
  }

  /** Changes the address, but stays on the page that is already showing it. */
  keepAddress(link) {
    history.replaceState(null, "", link);
    this.#shown = this.#place().wanted;
  }

  redraw() {
    if (!this.state) return;
    const { name, id, extra, wanted } = this.#place();
    if (wanted !== this.#shown) {
      const first = !this.#shown;
      this.#shown = wanted;
      const [label, view] = PAGES[name];
      this.#view = view(this, decode(id), decode(extra));
      main.replaceChildren(this.#lost, this.#problem, this.#view.element);
      window.scrollTo(0, 0);
      document.title = `${label} | NetScope`;
      if (!first && !dialog.open) {
        // Keyboard and screen reader users continue at the top of the new page.
        main.focus({ preventScroll: true });
        setText($("announcer"), label);
      }
    }
    this.#view.update(this.state);
    this.#updateFrame(name);
  }

  #buildFrame() {
    this.themeButton = h("button", { type: "button", onclick: () => this.setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark") });
    this.maskButton = h("button", {
      type: "button", "aria-pressed": this.privacy, title: "Hide addresses and names, for screenshots and recordings", onclick: () => this.switchPrivacy(),
    }, icon("mask"), h("span", {}, "Privacy mask"));
    $("rail-tools").append(this.maskButton, this.themeButton);
    this.#showTheme();
    this.stopButton = h("button", { class: "button collapses", type: "button", hidden: true, title: "Stop", onclick: () => this.act("POST", "/sessions/current/stop") }, icon("stop"), h("span", {}, "Stop"));
    this.menuButton = h("button", { class: "button icon menu-button", type: "button", "aria-label": "Menu", "aria-expanded": "false", "aria-controls": "rail", onclick: () => this.#openMenu(true) }, icon("menu"));
    document.querySelector(".top").prepend(this.menuButton);
    $("tools").append(this.stopButton, h("a", { class: "button primary collapses", href: "#/start", title: "New session" }, icon("plus"), h("span", {}, "New session")));
    for (const [group, names] of Object.entries(MENU)) {
      $("nav").append(h("h2", {}, group), ...names.map((name) =>
        h("a", { href: `#/${name}`, "data-page": name, title: PAGES[name][0] }, icon(name), h("span", {}, PAGES[name][0]), name === "alerts" && h("b", { hidden: true }))));
    }
    this.findButton = h("button", { class: "find", type: "button", "aria-keyshortcuts": "Control+K", title: "Search (Ctrl K)", onclick: () => this.search() }, icon("search"), h("span", {}, "Search"), h("kbd", { "aria-hidden": "true" }, "Ctrl K"));
    $("source").after(this.findButton);
    window.addEventListener("keydown", (event) => {
      const typing = event.target.closest?.("input, textarea, select");
      if ((event.key.toLowerCase() === "k" && (event.ctrlKey || event.metaKey)) || (event.key === "/" && !typing)) {
        event.preventDefault();
        this.search();
      }
    });
    this.pulsePath = s("path");
    this.pulseRate = h("strong");
    $("pulse").append(s("svg", { viewBox: "0 0 132 30", preserveAspectRatio: "none", "aria-hidden": "true" }, this.pulsePath), this.pulseRate);
    $("pulse").hidden = true;
    $("rail").addEventListener("keydown", (event) => { if (event.key === "Escape") this.#openMenu(false); });
  }

  /** Opens the quick search, unless a question is already on the screen. */
  search() {
    if (!this.state || dialog.open) return;
    openPalette(this, Object.values(MENU).flat().map((name) => [name, PAGES[name][0]]));
  }

  #openMenu(open) {
    const rail = $("rail");
    if (rail.classList.contains("open") === open) return;
    rail.classList.toggle("open", open);
    this.menuButton.setAttribute("aria-expanded", open);
    this.shade?.remove();
    if (open) {
      this.shade = h("div", { class: "shade", onclick: () => this.#openMenu(false) });
      document.body.append(this.shade);
      $("nav").querySelector("a").focus();
    } else if (rail.contains(document.activeElement)) this.menuButton.focus();
  }

  #updateFrame(page) {
    const { mode, status, source = "", alerts: found = [], error, storage_failed: storageFailed, series, rate, packets } = this.state;
    for (const link of $("nav").querySelectorAll("a")) {
      if (link.dataset.page === (PARENTS[page] ?? page)) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    const open = found.filter((a) => !a.reviewed && !a.muted && a.severity !== "info").length;
    const badge = $("nav").querySelector("b");
    badge.hidden = open === 0;
    setText(badge, open);
    badge.setAttribute("aria-label", `${open} to review`);

    const running = status === "running";
    this.stopButton.hidden = !running;
    const label = mode === "idle" ? "No session" : `${MODES[mode]}, ${status}`;
    if ($("source").dataset.label !== label + source) {
      $("source").dataset.label = label + source;
      $("source").replaceChildren(h("span", { class: `pill ${running ? "on" : status === "error" ? "bad" : ""}` }, h("i"), label), h("span", { class: "name" }, source));
    }
    const live = running && mode !== "pcap" && Boolean(series);
    $("pulse").hidden = !live;
    if (live) {
      const points = series.download.map((v, i) => v + series.upload[i] + series.local[i]).slice(-60);
      sparkline(this.pulsePath, points, 132, 30);
      setText(this.pulseRate, format.rate(rate));
    }
    const problem = error || (storageFailed ? "Results could not be saved to the database. Is the disk full?" : "");
    this.#problem.hidden = !problem;
    setText(this.#problem, problem);
  }

  #showTheme() {
    const dark = document.documentElement.dataset.theme === "dark";
    this.themeButton.replaceChildren(icon(dark ? "sun" : "moon"), h("span", {}, dark ? "Light colours" : "Dark colours"));
  }

  setTheme(theme) {
    if (theme === "system") localStorage.removeItem("netscope-theme");
    else localStorage.setItem("netscope-theme", theme);
    const system = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    document.documentElement.dataset.theme = theme === "system" ? system : theme;
    this.#showTheme();
  }

  switchPrivacy() {
    this.privacy = !this.privacy;
    // These addresses contain the address of a device, or what was searched for.
    const [, page] = location.hash.match(/^#\/(device|connections|dns)\//) ?? [];
    if (page) history.replaceState(null, "", `#/${page === "device" ? "devices" : page}`);
    localStorage.setItem("netscope-privacy", this.privacy ? "on" : "off");
    this.maskButton.setAttribute("aria-pressed", this.privacy);
    main.replaceChildren(); // nothing unmasked stays visible while waiting
    $("source").replaceChildren();
    $("source").dataset.label = "";
    this.#shown = "";
    this.state = null;
    this.live.setOptions(this.#options);
  }

  /** What this computer offers: Wireshark, live capture. Asked once. */
  system(refresh = false) {
    if (refresh || !this.systemInfo) {
      this.systemInfo = request("GET", "/system", { query: { refresh } });
      this.systemInfo.catch(() => { this.systemInfo = null; });
    }
    return this.systemInfo;
  }

  /** Builds the current page again. */
  reload() {
    this.#shown = "";
    this.redraw();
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

  /** Sends a request and shows a problem. Returns the answer, or null after a problem. */
  async act(method, path, options) {
    try {
      return (await request(method, path, options)) ?? true;
    } catch (error) {
      this.fail(error);
      return null;
    }
  }

  showDialog(title, ...content) {
    dialog.classList.remove("wide");
    dialog.replaceChildren(
      h("header", {}, h("h2", { id: "dialog-title" }, title),
        h("button", { class: "button icon", type: "button", "aria-label": "Close", onclick: () => dialog.close() }, icon("close"))),
      ...content);
    if (!dialog.open) dialog.showModal();
    return () => dialog.close();
  }

  /** Asks before something that cannot be undone or that reaches the network. */
  confirm(title, text, label) {
    return new Promise((resolve) => {
      let answer = false;
      this.showDialog(title, h("p", {}, text), h("div", { class: "row" },
        h("button", { class: "button primary", type: "button", onclick: () => { answer = true; dialog.close(); } }, label),
        h("button", { class: "button", type: "button", onclick: () => dialog.close() }, "Cancel")));
      dialog.addEventListener("close", () => resolve(answer), { once: true });
    });
  }

  /** A running capture is never ended by accident. */
  async #mayReplace() {
    if (this.state?.mode !== "live" || this.state.status !== "running") return true;
    return this.confirm("End the running capture?", "Only one session can run at a time. The current one stops, and its results stay in the history.", "End it and continue");
  }

  async start(body) {
    if ((await this.#mayReplace()) && (await this.act("POST", "/sessions", { json: body }))) this.#showResult();
  }

  async openFile(file, keepPackets = false) {
    if (!file || !(await this.#mayReplace())) return;
    this.toast(`Opening ${file.name}…`);
    if (await this.act("POST", "/sessions/pcap", { query: { name: file.name, keep_packets: keepPackets }, body: file })) {
      $("toast").hidden = true;
      this.#showResult();
    }
  }

  async scan(adapter = "") {
    const target = await this.act("GET", "/discovery", { query: { interface: adapter } });
    if (!target) return;
    const range = this.privacy ? "your local network" : target.network;
    if (!(await this.confirm("Look for devices?", `NetScope will ping every address in ${range} once. Only do this on a network you own or have permission to test.`, "Start looking"))) return;
    this.toast("Looking for devices. This takes about 10 seconds…");
    const result = await this.act("POST", "/discovery", { json: { interface: adapter } });
    if (!result) return;
    this.toast(`Found ${format.plural(result.found, "device")}.`);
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

  /** `changes`: { reviewed } or { false_alarm }. */
  async judge(sessionId, number, changes) {
    const done = await this.act("PUT", `/sessions/${sessionId}/alerts/${number}`, { json: changes });
    const alert = sessionId === this.state?.session_id && this.state.alerts?.find((a) => a.number === number);
    if (done && alert) {
      // Shown at once; the next update from the server confirms it.
      if ("false_alarm" in changes) {
        alert.verdict = changes.false_alarm ? "false_alarm" : "";
        alert.reviewed = alert.muted = changes.false_alarm;
      } else alert.reviewed = changes.reviewed;
      this.redraw();
    }
    if (done && changes.false_alarm) this.toast("Marked as a false alarm. The same activity stays quiet from now on.");
    return done;
  }

  mute(sessionId, alert) {
    return new Promise((resolve) => {
      let done = null;
      const option = (name, value, label, checked) => h("label", { class: "option" }, h("input", { type: "radio", name, value, checked }), label);
      const form = h("form", { class: "stack", onsubmit: async (event) => {
        event.preventDefault();
        const chosen = new FormData(form);
        done = await this.act("POST", `/sessions/${sessionId}/alerts/${alert.number}/mute`, { json: { scope: chosen.get("scope"), hours: Number(chosen.get("hours")) || null } });
        if (done) dialog.close();
      } },
      h("fieldset", {}, h("legend", {}, "What should stay quiet?"), option("scope", "this", "Only this activity", true), option("scope", "kind", "Every alert of this kind")),
      h("fieldset", {}, h("legend", {}, "For how long?"), option("hours", 1, "1 hour"), option("hours", 24, "1 day", true), option("hours", 168, "1 week"), option("hours", 0, "No end")),
      h("p", { class: "muted small" }, "Muted alerts are still recorded, but not counted or announced. You can undo this on the Alert rules page."),
      h("div", { class: "row" }, h("button", { class: "button primary", type: "submit" }, "Mute"), h("button", { class: "button", type: "button", onclick: () => dialog.close() }, "Cancel")));
      this.showDialog(`Mute “${alert.title}”`, form);
      dialog.addEventListener("close", () => resolve(done), { once: true });
    });
  }

  async trust(device, trusted) {
    const done = await this.act("PUT", `/devices/${device.mac}`, { json: { trusted } });
    const shown = done && this.state?.devices?.find((d) => d.mac === device.mac);
    if (shown) {
      shown.trusted = trusted;
      this.redraw();
    }
    return done;
  }

  // -- notifications ----------------------------------------------------------------

  setNotifyLevel(level) {
    this.notifyLevel = level;
    localStorage.setItem("netscope-notify", level);
  }

  /** Through the browser, so nothing leaves the computer. */
  notify(title, body, onclick) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    const note = new Notification(title, { body, icon: "icon.svg", tag: title });
    note.onclick = () => {
      window.focus();
      note.close();
      onclick?.();
    };
  }

  #announceAlerts() {
    const { session_id: session, alerts: found = [] } = this.state;
    const newest = Math.max(0, ...found.map((a) => a.number));
    const known = this.#told.session === session ? this.#told.number : 0;
    this.#told = { session, number: newest };
    if (this.notifyLevel === "off") return;
    const fresh = found.filter((a) => a.number > known && !a.muted && !a.reviewed && rank(a.severity) >= rank(this.notifyLevel)
      && Date.now() / 1000 - a.first_seen < 60); // old news from a file or an earlier hour is no news
    if (fresh.length > 3) this.notify(`${fresh.length} new alerts`, fresh.map((a) => a.title).join(", "), () => { location.hash = "#/alerts"; });
    else for (const a of fresh) this.notify(a.title, a.summary, () => this.openAlert(a.number));
  }

  // -- export -------------------------------------------------------------------------

  exportSession(id) {
    const choice = (path, label, text) => h("button", { class: "export", type: "button", onclick: () => this.#download(id, path) }, h("strong", {}, label), h("small", {}, text));
    this.showDialog("Export this session",
      h("p", {}, this.privacy ? "The privacy mask is on, so addresses and names are replaced with stand-ins." : "Files contain the real addresses and names of your network. Turn on the privacy mask first if you want to share one."),
      h("div", { class: "exports" },
        choice("report.pdf", "PDF report", "Health score, alerts, traffic, devices and encryption, ready to print"),
        choice("export.json", "JSON, everything", "The whole session for scripts and other tools"),
        choice("export/connections.csv", "CSV, connections", "Who talked to whom"),
        choice("export/devices.csv", "CSV, devices", "Names, addresses and traffic"),
        choice("export/alerts.csv", "CSV, alerts", "With your verdicts"),
        choice("export/dns.csv", "CSV, DNS", "Names looked up"),
        choice("export/tls.csv", "CSV, encrypted connections", "Server names and TLS versions")));
  }

  async #download(id, path) {
    const file = await this.act("GET", `/sessions/${id}/${path}`, { query: { privacy: this.privacy }, file: true });
    if (!file) return;
    const link = h("a", { href: URL.createObjectURL(file), download: `netscope-${id}-${path.split("/").at(-1)}` });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
  }

  rename(device, after = () => {}) {
    const input = h("input", { id: "device-label", maxlength: 60, value: device.label, placeholder: device.hostname || "For example: Kitchen speaker" });
    const save = async (event) => {
      event.preventDefault();
      if (await this.act("PUT", `/devices/${device.mac}`, { json: { label: input.value } })) {
        dialog.close();
        after();
      }
    };
    this.showDialog("Name this device", h("form", { class: "stack tight", onsubmit: save },
      h("label", { for: "device-label" }, `${deviceName(device)}, ${device.mac}`),
      h("div", { class: "row" }, input, h("button", { class: "button primary", type: "submit" }, "Save name"))));
    input.focus();
  }

  async deleteSession(id, done) {
    if (!(await this.confirm("Delete this session?", "Its connections, DNS records, devices and alerts are removed from the database. This cannot be undone.", "Delete session"))) return;
    if (await this.act("DELETE", `/sessions/${id}`)) done();
  }

  async forgetDevices() {
    if (!(await this.confirm("Forget all known devices?", "The names you gave are deleted, and the next capture learns the network from scratch.", "Forget devices"))) return;
    const result = await this.act("DELETE", "/devices");
    if (result) this.toast(`Forgot ${format.plural(result.forgotten, "device")}.`);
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
