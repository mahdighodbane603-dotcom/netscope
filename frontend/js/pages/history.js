// Stored sessions, and one stored session in full.

import { request } from "../api.js";
import {
  MODES, alertActions, connectionTable, crumbs, deviceTable, dnsTable, empty, head, healthPanel, loading, namesByAddress, packetsLink, panel, setEmpty, updateAlerts, updateDevices,
} from "../components.js";
import { h, icon, reconcile, setText } from "../dom.js";
import * as format from "../format.js";
import { protocolPanels } from "./packets.js";

const COLUMNS = ["Session", "Recorded", "Traffic", "Devices", "Alerts", "Actions"];
const numeric = (index) => (index === 3 || index === 4 ? "number" : index === 5 ? "actions" : null);

export function history(app) {
  const body = h("tbody");
  const more = h("p", { class: "muted small" });
  const none = h("div");
  const waiting = loading();
  const table = h("div", { class: "table", hidden: true }, h("table", { class: "data cards" },
    h("thead", {}, h("tr", {}, COLUMNS.map((c, i) => h("th", { class: numeric(i) }, c)))), body));

  async function load() {
    let page;
    try {
      page = await request("GET", "/sessions", { query: { limit: 100, privacy: app.privacy } });
    } catch (error) {
      if (error.status === 401 || !table.hidden) app.fail(error);
      else setEmpty(none, { title: "The sessions could not be loaded", text: error.message, actions: [["Try again", load]], failed: true });
      waiting.hidden = true;
      return;
    }
    waiting.hidden = true;
    table.hidden = !page.total;
    setEmpty(none, page.total ? null : {
      title: "No sessions yet",
      text: "Every capture, scan, file and demo run is kept here until it is deleted, so you can come back to it.",
      actions: [["Start a session", "#/start", "primary"]],
    });
    reconcile(body, page.items, (x) => x.id,
      () => h("tr", {}, COLUMNS.map((c, i) => h("td", { "data-label": c, class: numeric(i) }))),
      (row, x) => {
        const version = JSON.stringify(x);
        if (row.dataset.version === version) return; // keeps focus on links and buttons
        row.dataset.version = version;
        const [name, when, traffic, devices, alerts, actions] = row.children;
        name.replaceChildren(h("div", {}, h("a", { href: `#/history/${x.id}` }, x.source), h("small", {}, `${MODES[x.mode]}, ${x.status}`)));
        setText(when, format.date(x.started_at));
        setText(traffic, x.packets ? `${format.bytes(x.bytes)} in ${format.plural(x.packets, "packet")}` : "none recorded");
        setText(devices, x.devices);
        setText(alerts, x.alerts);
        actions.replaceChildren(h("button", { class: "link", type: "button", "aria-label": `Delete session ${x.id}`, onclick: () => app.deleteSession(x.id, load) }, "Delete"));
      });
    setText(more, page.total > 100 ? `Showing the newest 100 of ${page.total} sessions.` : "");
  }
  load();

  return {
    element: h("div", { class: "stack" },
      head("History", "Earlier sessions, stored on this computer only.", h("a", { class: "button", href: "#/compare" }, icon("compare"), "Compare two sessions"), h("a", { class: "button", href: "#/settings" }, "How long data is kept")),
      h("section", { class: "panel" }, waiting, none, table, more)),
    update() {},
    refresh: load,
  };
}

export function storedSession(app, id) {
  const element = h("div", { class: "stack" }, h("section", { class: "panel" }, loading()));
  const back = crumbs("History", "#/history");
  async function load() {
    const query = { privacy: app.privacy };
    const base = `/sessions/${id}`;
    const [session, alertList, deviceList, health, file] = await Promise.all([
      request("GET", base, { query }), request("GET", `${base}/alerts`, { query }), request("GET", `${base}/devices`, { query }), request("GET", `${base}/health`, { query }), request("GET", `${base}/packet-file`),
    ]);
    const list = h("div", { class: "alerts" });
    const score = healthPanel();
    const refresh = async () => {
      const [latest, judged] = await Promise.all([request("GET", `${base}/alerts`, { query }), request("GET", `${base}/health`, { query })]);
      updateAlerts(list, latest, alertActions(app, id, refresh));
      score.update(judged);
    };
    updateAlerts(list, alertList, alertActions(app, id, refresh));
    score.update(health);
    const table = deviceTable();
    const names = namesByAddress(deviceList);
    const options = { ...app.tableOptions, nameOf: (_, ip) => names.get(ip) };
    updateDevices(table.body, deviceList, { lastSeen: format.date, link: (d) => `#/device/${id}/${d.mac}` });
    const traffic = session.packets
      ? `${format.date(session.first_packet_at)}, ${format.duration(session.last_packet_at - session.first_packet_at)} of traffic. ${format.bytes(session.bytes)} in ${format.plural(session.packets, "packet")}.`
      : "No traffic was recorded.";
    element.replaceChildren(
      head(session.source, `${MODES[session.mode]}, ${session.status}. ${traffic}${session.error ? ` ${session.error}` : ""}`,
        back, file.kept && h("a", { class: "button", href: packetsLink(id) }, "Inspect packets"),
        session.packets > 0 && h("a", { class: "button", href: `#/map/${id}` }, "World map"), session.packets > 0 && h("a", { class: "button", href: `#/encryption/${id}` }, "Encryption"),
        h("a", { class: "button", href: `#/assistant/${id}` }, "Ask the assistant"),
        h("button", { class: "button", type: "button", onclick: () => app.exportSession(id) }, icon("download"), "Export"), h("button", { class: "button danger", type: "button", onclick: () => app.deleteSession(id, () => { location.hash = "#/history"; }) }, "Delete")),
      score.element,
      h("h2", {}, format.plural(session.alerts, "alert")),
      session.alerts ? list : h("section", { class: "panel" }, empty({ title: "Nothing unusual was found", text: session.packets ? "None of the rules matched this traffic." : "A scan checks for new devices only." })),
      panel(format.plural(session.devices, "device"), session.devices ? table.element : empty({ title: "No local devices", text: "The traffic contained no addresses of a private network." })),
      session.packets > 0 && panel("Connections", connectionTable(id, { ...options, packets: file.kept }).element),
      session.packets > 0 && panel("DNS", dnsTable(id, options).element),
      protocolPanels(app, id).element);
  }
  load().catch((error) => element.replaceChildren(head("Session not available", error.message, back)));
  return { element, update() {} };
}
