// Two stored sessions side by side: what is new, what is gone.

import { request } from "../api.js";
import { MODES, deviceName, empty, head, loading, panel, simpleTable } from "../components.js";
import { h } from "../dom.js";
import * as format from "../format.js";

const TOTALS = {
  seconds: ["Duration", format.duration], bytes: ["Data", format.bytes], packets: ["Packets", format.count], devices: ["Devices", format.count],
  connections: ["Connections", format.count], dns_records: ["Names looked up", format.count], alerts: ["Alerts", format.count],
};

function change(before, after) {
  if (before === after) return "same";
  if (!before) return "new";
  if (!after) return "gone";
  const ratio = after / before;
  return ratio >= 2 ? `${Number(ratio.toFixed(1))} times as much` : `${ratio > 1 ? "+" : "−"}${Math.round(Math.abs(ratio - 1) * 100)}%`;
}

export function compare(app, before, after) {
  const choices = [h("select", { id: "before" }), h("select", { id: "after" })];
  const result = h("div", { class: "stack" }, loading());
  const element = h("div", { class: "stack" },
    head("Compare sessions", "What is new on your network since last time? Pick an earlier and a later session.", h("a", { class: "button", href: "#/history" }, "Back to history")),
    h("section", { class: "panel" }, h("div", { class: "row pick" },
      h("label", { for: "before" }, "Earlier"), choices[0], h("label", { for: "after" }, "Later"), choices[1])),
    result);
  const failed = (error) => result.replaceChildren(h("section", { class: "panel" }, empty({ title: "The comparison could not be made", text: error.message, failed: true })));

  async function prepare() {
    const { items } = await request("GET", "/sessions", { query: { limit: 200, privacy: app.privacy } });
    if (items.length < 2) {
      element.children[1].hidden = true;
      result.replaceChildren(h("section", { class: "panel" }, empty({ title: "This needs two sessions", text: "Record another session, then come back to see what changed.", actions: [["Start a session", "#/start", "primary"]] })));
      return;
    }
    const wanted = [before || String(items[1].id), after || String(items[0].id)];
    choices.forEach((choice, i) => {
      choice.append(...items.map((x) => h("option", { value: x.id, selected: String(x.id) === wanted[i] }, `${x.source}, ${format.date(x.started_at)}, ${MODES[x.mode]}`)));
      choice.addEventListener("change", () => { location.hash = `#/compare/${choices[0].value}/${choices[1].value}`; });
    });
    show(await request("GET", "/comparison", { query: { before: choices[0].value, after: choices[1].value, privacy: app.privacy } }));
  }

  function show(data) {
    const totals = simpleTable(["", "Earlier", "Later", "Change"].map((x) => x || "Measure"), [1, 2, 3]);
    totals.update(data.totals.map((t) => {
      const [name, write] = TOTALS[t.what];
      return [name, write(t.before), write(t.after), change(t.before, t.after)];
    }));
    const services = simpleTable(["Service", "Earlier", "Later", "Change"], [1, 2, 3]);
    services.update(data.services.map((x) => [x.service, format.bytes(x.before), format.bytes(x.after), change(x.before, x.after)]),
      { title: "No traffic in either session" });
    const mixed = (data.before.mode === "demo") !== (data.after.mode === "demo");
    result.replaceChildren(
      mixed ? h("p", { class: "notice calm" }, "One of these sessions is a demo with invented traffic, so the difference says nothing about your network.") : "",
      h("div", { class: "tiles" }, panel("Totals", totals.element), panel("Traffic by service", services.element)),
      ...differences("Devices", data.devices, (d) => [deviceName(d), d.ips.join(", "), d.vendor || "Unknown manufacturer"], ["Device", "IP address", "Maker"]),
      ...differences("Internet addresses", data.destinations, (x) => [x.ip, x.name || "–", format.bytes(x.bytes_sent + x.bytes_received)], ["Address", "Name", "Data"]),
      ...differences("Names", data.names, (x) => [x.name || "(root)", format.count(x.count)], ["Name", "Times seen"]));
  }

  function differences(title, found, row, columns) {
    const part = (label, items, total, none) => {
      const table = simpleTable(columns);
      table.update(items.map(row), { title: none });
      const more = total > items.length ? h("p", { class: "muted small" }, `Showing ${items.length} of ${format.count(total)}.`) : null;
      return panel(`${label}: ${format.count(total)}`, h("div", {}, table.element, more));
    };
    return [h("h2", {}, title, " ", h("span", { class: "muted small" }, `${format.count(found.both)} in both`)),
      h("div", { class: "tiles" }, part("New", found.new, found.new_count, "Nothing new"), part("Gone", found.gone, found.gone_count, "Nothing is gone"))];
  }

  prepare().catch(failed);
  return { element, update() {} };
}
