// Alerts, devices, connections and DNS of the current session.

import {
  alertActions, barPanel, connectionTable, deviceName, deviceTable, dnsTable, head, panel, setEmpty, updateAlerts, updateDevices, whyEmpty,
} from "../components.js";
import { h, icon, reconcile, setText } from "../dom.js";
import * as format from "../format.js";

const CHECKS = [
  ["Port scan", "one device tries many ports, or the same port on many devices"],
  ["ARP spoofing", "a second device claims an address that is in use, such as your router's"],
  ["Suspicious DNS", "long random-looking names, or many names that do not exist"],
  ["Traffic spike", "far more traffic than in the last minutes"],
  ["New device", "a device that was never seen before"],
  ["Unusual behaviour", "a device does something it never did in earlier captures"],
  ["Your own rules", "whatever you add on the Alert rules page"],
];

const SEVERITIES = [["", "All"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["info", "Info"]];

export function alerts(app) {
  const list = h("div", { class: "alerts" });
  const none = h("section", { class: "panel" });
  const filter = h("select", { id: "alert-filter", "aria-label": "Show", onchange: () => app.redraw() },
    h("option", { value: "all" }, "All alerts"), h("option", { value: "open" }, "Not reviewed yet"), h("option", { value: "muted" }, "Muted"));
  const levels = h("div", { class: "chips", role: "group", "aria-label": "Severity" });
  let level = "";
  const matches = { all: () => true, open: (a) => !a.reviewed && !a.muted, muted: (a) => a.muted };
  const checks = h("details", { class: "fold panel" }, h("summary", {}, "What NetScope checks"),
    h("table", { class: "data" }, h("tbody", {}, CHECKS.map(([name, text]) => h("tr", {}, h("th", { scope: "row" }, name), h("td", {}, text))))));
  return {
    element: h("div", { class: "stack" }, head("Alerts", "Open an alert to see what was measured, why it matters and what could explain it.", filter, h("a", { class: "button", href: "#/rules" }, "Alert rules")), levels, none, list, checks),
    update(state) {
      const all = state.alerts ?? [];
      const wanted = all.filter(matches[filter.value]);
      const counts = SEVERITIES.map(([key, label]) => ({ key, label, n: key ? wanted.filter((a) => a.severity === key).length : wanted.length })).filter((x) => x.n || !x.key);
      if (app.focusAlert || !counts.some((x) => x.key === level)) level = "";
      levels.hidden = !wanted.length;
      reconcile(levels, counts, (x) => x.key || "all", (x) => h("button", { type: "button", onclick: () => { level = x.key; app.redraw(); } }, h("span", {}, x.label), " ", h("b")),
        (chip, x) => { chip.setAttribute("aria-pressed", x.key === level); setText(chip.lastChild, x.n); });
      const shown = level ? wanted.filter((a) => a.severity === level) : wanted;
      filter.hidden = !all.length;
      updateAlerts(list, shown, alertActions(app, state.session_id));
      setEmpty(none, shown.length ? null : all.length
        ? { title: filter.value === "open" ? "Everything is reviewed" : "Nothing is muted", text: `${format.plural(all.length, "alert")} in this session, none of them ${filter.value}.`, actions: [["Show all alerts", () => { filter.value = "all"; app.redraw(); }]] }
        : whyEmpty(state, { title: "No alerts so far", text: "Every packet was checked against the rules below, and none matched." }));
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
  const none = h("div");
  const scan = h("button", { class: "button", type: "button", onclick: () => app.scan() }, icon("radar"), "Find devices");
  const search = h("input", { type: "search", id: "device-search", "aria-label": "Search devices", placeholder: "Search name, address or maker", maxlength: 100, oninput: () => app.redraw() });
  const filters = h("div", { class: "row filters" }, search);
  const fits = (d) => `${deviceName(d)} ${d.hostname} ${d.vendor} ${d.mac} ${d.ips.join(" ")}`.toLowerCase().includes(search.value.trim().toLowerCase());
  return {
    element: h("div", {}, head("Devices", "Everything seen on the local network. Name or trust the devices you know, so strangers stand out.", scan),
      h("section", { class: "panel" }, filters, none, table.element)),
    update(state) {
      const all = state.devices ?? [];
      const found = all.filter(fits);
      table.element.hidden = !found.length;
      filters.hidden = !all.length;
      const scanNow = ["Find devices", () => app.scan(), "primary"];
      setEmpty(none, found.length ? null : all.length
        ? { title: `Nothing matches “${search.value}”`, text: "Check the spelling, or search for a part of it.", actions: [["Clear the search", () => { search.value = ""; search.focus(); app.redraw(); }]] }
        : state.mode === "discovery"
        ? { title: "No device answered", text: "Check that this computer is connected. Some networks, such as guest Wi-Fi, keep devices apart.", actions: [scanNow] }
        : state.mode === "idle"
          ? { title: "No devices yet", text: "A scan asks every address of your local network once and lists what answers. It takes about 10 seconds.", actions: [scanNow, ["Earlier sessions", "#/history"]] }
          : whyEmpty(state, { title: "No local devices in this traffic", text: "The recording contains no addresses of a private network.", actions: [["Open another file", "#/start"]] }));
      updateDevices(table.body, found, {
        lastSeen: state.mode === "pcap" ? format.clock : format.ago,
        onRename: app.privacy ? null : (d) => app.rename(d),
        onTrust: (d) => app.trust(d, !d.trusted),
        link: (d) => `#/device/${state.session_id}/${d.mac}`,
      });
    },
  };
}

/** A page around one database table that follows the current session. */
function recordPage(app, title, text, createTable, extra) {
  const holder = h("div");
  const none = h("div");
  let session = null;
  let table = null;
  return {
    element: h("div", { class: "stack" }, head(title, text), extra?.element, h("section", { class: "panel" }, none, holder)),
    update(state) {
      // The table explains itself; this covers sessions that cannot have any rows.
      const reason = state.packets ? null : whyEmpty(state);
      setEmpty(none, reason);
      holder.hidden = Boolean(reason);
      if (extra) {
        extra.element.hidden = Boolean(reason);
        if (!reason) extra.update(state);
      }
      if (reason || state.session_id === session) return;
      session = state.session_id;
      table = createTable(session, app.tableOptions, state);
      holder.replaceChildren(table.element);
    },
    refresh: () => table?.load(),
  };
}

/** `search` comes from the address, for example from the quick search. */
export const connections = (app, _, search) =>
  recordPage(app, "Connections", "Who talked to whom. Repeated connections to the same service are added together.",
    (session, options, state) => connectionTable(session, { ...options, packets: state.packets_kept, first: search }));

export function dns(app, _, search) {
  const clients = barPanel("Who asks most", h("span", { class: "muted" }, "Lookups per device"));
  const recent = h("tbody");
  const recentTable = h("div", { class: "table" }, h("table", { class: "data" },
    h("thead", {}, h("tr", {}, ["Time", "Name", "Result"].map((t) => h("th", {}, t)))), recent));
  const none = h("div");
  const nothing = { title: "No DNS lookups yet", text: "Open a website to cause one. If this stays empty, encrypted DNS may be in use, which NetScope cannot read." };
  const extra = {
    element: h("div", { class: "tiles" }, panel("Latest lookups", h("div", {}, recentTable, none)), clients.element),
    update(state) {
      const latest = state.dns.recent.slice(0, 8);
      recentTable.hidden = !latest.length;
      setEmpty(none, latest.length ? null : whyEmpty(state, nothing));
      recent.replaceChildren(...latest.map((r) =>
        h("tr", {}, h("td", { class: "nowrap" }, format.clock(r.ts)), h("td", {}, r.name || "(root)"), h("td", {}, r.status))));
      clients.update(state.dns.clients.map((c) => ({
        key: c.ip, name: c.hostname ? `${c.hostname} (${c.ip})` : c.ip, value: c.count, text: format.count(c.count), detail: format.plural(c.count, "lookup"),
      })), whyEmpty(state, nothing));
    },
  };
  return recordPage(app, "DNS", "Every name a device looks up says something about what it is doing.", (session, options) => dnsTable(session, { ...options, first: search }), extra);
}
