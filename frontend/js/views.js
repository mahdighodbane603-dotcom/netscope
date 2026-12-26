// One function per page. Each returns { element, update(state), refresh?() }.
//   update   runs for every state pushed over the WebSocket
//   refresh  runs every few seconds for tables read from the database

import { request } from "./api.js";
import { BandwidthChart, updateBars } from "./charts.js";
import {
  connectionTable, deviceName, deviceTable, dnsTable, head, panel, rank, severityBadge, updateAlerts, updateDevices,
} from "./components.js";
import { h, icon, reconcile, setText } from "./dom.js";
import * as format from "./format.js";

const MODES = { demo: "Demo", live: "Live", pcap: "PCAP file", discovery: "Network scan" };
const WINDOWS = { 300: "5 min", 900: "15 min", 3600: "1 hour" };

/** What deserves attention, in one sentence. */
function headline(state) {
  const open = state.alerts.filter((a) => !a.reviewed);
  const worst = open.reduce((max, a) => Math.max(max, rank(a.severity)), -1);
  if (state.mode === "pcap" && state.status === "running") return "Reading the capture…";
  if (worst < 0) return "Nothing needs your attention";
  if (worst === 0) return format.plural(open.length, "notice") + " to look at";
  const word = { 3: "critical", 2: "high-priority", 1: "medium" }[worst];
  const number = open.filter((a) => rank(a.severity) === worst).length;
  return `${format.plural(number, `${word} alert`)} to review`;
}

export function overview(app) {
  const title = h("h1");
  const subtitle = h("p");
  const figure = (label) => {
    const value = h("span");
    const note = h("small");
    return { value, note, element: h("div", {}, h("dt", {}, label), h("dd", {}, value, note)) };
  };
  const figures = [figure("Traffic now"), figure("Devices"), figure("DNS lookups"), figure("Data seen")];
  const chart = new BandwidthChart({ onAlert: (alert) => app.openAlert(alert.number) });
  const choice = h("select", { id: "window", "aria-label": "Time shown", onchange: (e) => app.setWindow(Number(e.target.value)) },
    Object.entries(WINDOWS).map(([value, label]) => h("option", { value, selected: Number(value) === app.window }, `Last ${label}`)));
  const protocols = h("div", { class: "bars" });
  const talkers = h("div", { class: "bars" });
  const domains = h("div", { class: "bars" });
  const recent = h("div", { class: "mini" });
  const none = h("p", { class: "empty" }, "No alerts so far.");

  const element = h("div", { class: "stack" },
    h("div", {}, title, subtitle),
    h("dl", { class: "figures" }, figures.map((f) => f.element)),
    panel("Bandwidth", chart.element, h("div", { class: "row" }, chart.legend, choice)),
    h("div", { class: "columns" },
      panel("Latest alerts", h("div", {}, recent, none), h("a", { href: "#/alerts" }, "All alerts")),
      panel("Protocols", protocols, h("span", { class: "muted" }, "Share of data"))),
    h("div", { class: "columns" },
      panel("Top talkers", talkers, h("span", { class: "muted" }, "Data sent and received")),
      panel("Most looked-up names", domains, h("a", { href: "#/dns" }, "All DNS"))));

  return {
    element,
    update(state) {
      setText(title, headline(state));
      const period = state.packets ? ` · ${format.date(state.first_ts)} to ${format.clock(state.last_ts)}` : "";
      setText(subtitle, state.mode === "demo" ? "This is synthetic traffic from an invented home network." : `${MODES[state.mode]}${period}`);
      subtitle.className = "muted";
      const pcap = state.mode === "pcap";
      const [now, devices, dns, data] = figures;
      setText(now.element.firstElementChild, pcap ? "Average traffic" : "Traffic now");
      setText(now.value, format.rate(state.rate));
      setText(now.note, pcap ? "over the whole file" : "last 5 seconds");
      setText(devices.value, format.count(state.devices.length));
      setText(devices.note, "on the local network");
      setText(dns.value, format.count(state.dns.queries));
      setText(dns.note, `${format.count(state.dns.failures)} not found`);
      setText(data.value, format.bytes(state.bytes));
      setText(data.note, format.plural(state.packets, "packet"));

      choice.hidden = pcap;
      if (state.series) chart.update(state.series, state.alerts);

      reconcile(recent, state.alerts.slice(0, 6), (a) => a.number,
        (a) => h("a", { href: "#/alerts", onclick: (e) => { e.preventDefault(); app.openAlert(a.number); } },
          severityBadge(a.severity), h("span"), h("time", { class: "muted" })),
        (row, a) => {
          setText(row.children[1], a.title);
          setText(row.children[2], pcap ? format.clock(a.first_seen) : format.ago(a.first_seen));
        });
      none.hidden = state.alerts.length > 0;

      const share = (n) => {
        const percent = (n / Math.max(state.bytes, 1)) * 100;
        return percent >= 1 ? `${Math.round(percent)}%` : percent > 0 ? "<1%" : "0%";
      };
      updateBars(protocols, state.protocols.slice(0, 7).map((p) => ({
        key: p.protocol, name: p.protocol, value: p.bytes, text: share(p.bytes), detail: format.bytes(p.bytes),
      })));
      updateBars(talkers, state.talkers.slice(0, 7).map((t) => ({
        key: t.ip, name: t.hostname ? `${t.hostname} (${t.ip})` : t.ip + (t.local ? "" : " · internet"),
        value: t.bytes, text: format.bytes(t.bytes), detail: `Sent ${format.bytes(t.sent)}, received ${format.bytes(t.received)}`,
      })));
      updateBars(domains, state.dns.domains.slice(0, 7).map((d) => ({
        key: d.name, name: d.name || "(root)", value: d.count, text: format.count(d.count), detail: format.plural(d.count, "lookup"),
      })));
    },
  };
}

export function alerts(app) {
  const list = h("div", { class: "alerts" });
  const none = h("p", { class: "empty" }, "No alerts so far. NetScope checks every packet as it arrives.");
  const filter = h("select", { id: "alert-filter", "aria-label": "Show", onchange: () => app.redraw() },
    h("option", { value: "all" }, "All alerts"), h("option", { value: "open" }, "Not reviewed yet"));
  return {
    element: h("div", {}, head("Alerts", "Open an alert to see what was measured, why it matters and what could explain it.", filter), list, none),
    update(state) {
      const shown = state.alerts.filter((a) => filter.value === "all" || !a.reviewed);
      updateAlerts(list, shown, (number, reviewed) => app.review(state.session_id, number, reviewed));
      none.hidden = shown.length > 0;
      if (app.focusAlert) {
        const target = list.querySelector(`#alert-${app.focusAlert}`);
        app.focusAlert = null;
        if (target) {
          target.open = true;
          target.scrollIntoView({ block: "center" });
          target.querySelector("summary").focus({ preventScroll: true });
        }
      }
    },
  };
}

export function devices(app) {
  const table = deviceTable();
  const scan = h("button", { class: "button", type: "button", onclick: () => app.scan() }, icon("radar"), "Scan network");
  return {
    element: h("div", {}, head("Devices", "Everything seen on the local network. Name the devices you know, so strangers stand out.", scan),
      h("section", { class: "panel" }, table.element)),
    update(state) {
      updateDevices(table.body, state.devices, {
        lastSeen: state.mode === "pcap" ? format.clock : format.ago,
        onRename: app.privacy ? null : (d) => app.rename(d),
      });
    },
  };
}

/** A page around one database table that follows the current session. */
function recordPage(app, title, text, createTable, extra) {
  const holder = h("section", { class: "panel" });
  let session = null;
  let table = null;
  return {
    element: h("div", { class: "stack" }, head(title, text), extra?.element, holder),
    update(state) {
      extra?.update(state);
      if (state.session_id === session) return;
      session = state.session_id;
      table = createTable(session, app.tableOptions);
      holder.replaceChildren(table.element);
    },
    refresh: () => table?.load(),
  };
}

export const connections = (app) =>
  recordPage(app, "Connections", "Who talked to whom. Repeated connections to the same service are added together.", connectionTable);

export function dns(app) {
  const clients = h("div", { class: "bars" });
  const recent = h("tbody");
  const extra = {
    element: h("div", { class: "columns" },
      panel("Latest lookups", h("div", { class: "table" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, ["Time", "Name", "Result"].map((t) => h("th", {}, t)))), recent))),
      panel("Who asks most", clients)),
    update(state) {
      recent.replaceChildren(...state.dns.recent.slice(0, 8).map((r) =>
        h("tr", {}, h("td", {}, format.clock(r.ts)), h("td", {}, r.name || "(root)"), h("td", {}, r.status))));
      updateBars(clients, state.dns.clients.map((c) => ({
        key: c.ip, name: c.hostname ? `${c.hostname} (${c.ip})` : c.ip, value: c.count, text: format.count(c.count), detail: format.plural(c.count, "lookup"),
      })));
    },
  };
  return recordPage(app, "DNS", "Every name a device looks up says something about what it is doing.", dnsTable, extra);
}

export function history(app) {
  const body = h("tbody");
  const more = h("p", { class: "muted" });
  const days = h("input", { type: "number", id: "retention", min: 0, max: 3650, required: true, "aria-describedby": "retention-help" });
  const columns = ["Session", "Recorded", "Traffic", "Devices", "Alerts", ""];

  async function load() {
    try {
      const page = await request("GET", "/sessions", { query: { limit: 100, privacy: app.privacy } });
      reconcile(body, page.items, (x) => x.id,
        (x) => h("tr", {}, columns.map((c, i) => h("td", { "data-label": c, class: i === 3 || i === 4 ? "number" : null }))),
        (row, x) => {
          const [name, when, traffic, devicesCell, alertsCell, action] = row.children;
          name.replaceChildren(h("div", {}, h("a", { href: `#/history/${x.id}` }, x.source), h("small", {}, `${MODES[x.mode]} · ${x.status}`)));
          setText(when, format.date(x.started_at));
          setText(traffic, `${format.bytes(x.bytes)} in ${format.plural(x.packets, "packet")}`);
          setText(devicesCell, x.devices);
          setText(alertsCell, x.alerts);
          action.replaceChildren(h("button", { class: "link", type: "button", "aria-label": `Delete session ${x.id}`, onclick: () => app.deleteSession(x.id, load) }, "Delete"));
        });
      setText(more, page.total > 100 ? `Showing the newest 100 of ${page.total} sessions.` : page.total ? "" : "No sessions yet.");
    } catch (error) {
      app.fail(error);
    }
  }
  request("GET", "/settings").then((x) => { days.value = x.retention_days; }, app.fail);
  load();

  async function save(event) {
    event.preventDefault();
    try {
      await request("PUT", "/settings", { json: { retention_days: Number(days.value) } });
      app.toast(Number(days.value) ? `Sessions older than ${format.plural(Number(days.value), "day")} are now deleted automatically.` : "Sessions are now kept until you delete them.");
      load();
    } catch (error) {
      app.fail(error);
    }
  }
  return {
    element: h("div", { class: "stack" },
      head("History", "Earlier sessions, stored on this computer only. Packet contents are never saved."),
      h("section", { class: "panel" }, h("div", { class: "table" }, h("table", { class: "data cards" },
        h("thead", {}, h("tr", {}, columns.map((c, i) => h("th", { class: i === 3 || i === 4 ? "number" : null }, c)))), body)), more),
      panel("Stored data", h("div", { class: "stack" },
        h("form", { onsubmit: save }, h("label", { for: "retention" }, "Delete sessions after this many days"),
          h("div", { class: "row" }, days, h("button", { class: "button", type: "submit" }, "Save")),
          h("p", { class: "muted", id: "retention-help" }, "Use 0 to keep everything. Lowering the number deletes older sessions at once.")),
        h("div", { class: "row" }, h("button", { class: "button danger", type: "button", onclick: () => app.forgetDevices() }, "Forget known devices"),
          h("span", { class: "muted" }, "Useful after moving to another network."))))),
    update() {},
    refresh: load,
  };
}

export function storedSession(app, id) {
  const element = h("div", { class: "stack" }, h("p", { class: "muted" }, "Loading…"));
  async function load() {
    const query = { privacy: app.privacy };
    const base = `/sessions/${id}`;
    const [session, alertList, deviceList] = await Promise.all([
      request("GET", base, { query }), request("GET", `${base}/alerts`, { query }), request("GET", `${base}/devices`, { query }),
    ]);
    const list = h("div", { class: "alerts" });
    const showAlerts = () => updateAlerts(list, alertList, async (number, reviewed) => {
      if (!(await app.review(id, number, reviewed))) return;
      alertList.find((a) => a.number === number).reviewed = reviewed;
      showAlerts();
    });
    showAlerts();
    const table = deviceTable();
    updateDevices(table.body, deviceList, { lastSeen: format.date });
    const span = session.packets ? `${format.date(session.first_packet_at)}, ${format.duration(session.last_packet_at - session.first_packet_at)} of traffic. ` : "";
    element.replaceChildren(
      head(session.source, `${MODES[session.mode]} · ${session.status}. ${span}${format.bytes(session.bytes)} in ${format.plural(session.packets, "packet")}.${session.error ? ` ${session.error}` : ""}`,
        h("a", { class: "button", href: "#/history" }, "Back to history"),
        h("button", { class: "button danger", type: "button", onclick: () => app.deleteSession(id, () => { location.hash = "#/history"; }) }, "Delete")),
      h("h2", {}, format.plural(session.alerts, "alert")), list,
      panel(format.plural(session.devices, "device"), table.element),
      panel("Connections", connectionTable(id, app.tableOptions).element),
      panel("DNS", dnsTable(id, app.tableOptions).element));
  }
  load().catch((error) => element.replaceChildren(head("Session not available", error.message, h("a", { class: "button", href: "#/history" }, "Back to history"))));
  return { element, update() {}, standalone: true };
}

/** The ways to begin; used on the first screen and in the dialog. */
export function startOptions(app) {
  const file = h("input", { type: "file", id: "pcap-file", accept: ".pcap,.pcapng,.cap", class: "visually-hidden", tabindex: -1, "aria-label": "Capture file", onchange: () => app.openFile(file.files[0]) });
  const cards = h("select", { id: "interface", "aria-label": "Network interface" });
  const listen = h("button", { class: "button", type: "button", disabled: true, onclick: () => app.start({ mode: "live", interface: cards.value }) }, "Start listening");
  const note = h("p", {}, "Shows this computer's own traffic and network broadcasts.");
  cards.hidden = true;
  request("GET", "/interfaces").then((found) => {
    if (!found.length) {
      setText(note, "No usable network interface found. On Windows, live capture needs Npcap from npcap.com.");
      return;
    }
    cards.replaceChildren(...found.map((i) => h("option", { value: i.id }, i.name)));
    cards.hidden = listen.disabled = false;
    listen.disabled = false;
  }, app.fail);
  const option = (symbol, title, text, action) => h("section", { class: "option" }, icon(symbol), h("div", {}, h("h2", {}, title), text), action);
  return h("div", { class: "start" },
    option("play", "Try the demo", h("p", {}, "An invented home network, with a story that triggers every type of alert."),
      h("button", { class: "button primary", type: "button", onclick: () => app.start({ mode: "demo" }) }, "Start demo")),
    option("file", "Open a capture file", h("div", {}, h("p", {}, "PCAP or PCAPNG, up to 500 MB. You can also drop it anywhere on this page."), file),
      h("button", { class: "button", type: "button", onclick: () => file.click() }, "Choose file")),
    option("antenna", "Listen to this network", h("div", {}, note, cards), listen),
    option("radar", "Find devices", h("p", {}, "Pings your local network once and lists what answers. No capture needed."),
      h("button", { class: "button", type: "button", onclick: () => app.scan() }, "Scan network")));
}

export function welcome(app) {
  return {
    element: h("div", { class: "welcome" }, h("h1", {}, "See what your network is doing"),
      h("p", {}, "NetScope reads network traffic, shows who talks to whom and explains anything unusual in plain language. Everything stays on this computer."),
      startOptions(app)),
    update() {},
  };
}

export function locked() {
  return {
    element: h("div", { class: "welcome" }, h("h1", {}, "Open NetScope with its start link"),
      h("p", {}, "For your privacy, the dashboard only opens with the link that NetScope prints in the terminal. It changes each time NetScope starts, so an old bookmark or tab stops working.")),
    update() {},
  };
}

export { MODES, deviceName };
