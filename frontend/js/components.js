// Pieces shared by the live views and stored sessions.

import { request } from "./api.js";
import { h, reconcile, s, setText } from "./dom.js";
import * as format from "./format.js";

const LEVELS = {
  critical: { label: "Critical", rank: 3, path: "M8 1h8l7 7v8l-7 7H8l-7-7V8z", ink: "#fff" },
  high: { label: "High", rank: 2, path: "M12 1.5 23.5 22H.5z", ink: "#191919" },
  medium: { label: "Medium", rank: 1, path: "M12 .5 23.5 12 12 23.5.5 12z", ink: "#191919" },
  info: { label: "Info", rank: 0, path: "M12 1a11 11 0 1 0 0 22 11 11 0 0 0 0-22z", ink: "#fff" },
};

export const rank = (severity) => LEVELS[severity].rank;
export const deviceName = (d) => d.label || d.hostname || d.vendor || "Unnamed device";

/** Shape, colour and word together, so nothing depends on colour alone. */
export function severityBadge(severity) {
  const level = LEVELS[severity];
  const sign = severity === "info" ? "M12 10.5v7M12 6.5v.2" : "M12 7.5v6.5M12 17.5v.2";
  return h("span", { class: "severity" },
    s("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" },
      s("path", { d: level.path, fill: `var(--${severity})` }),
      s("path", { d: sign, stroke: level.ink, "stroke-width": 2.6, "stroke-linecap": "round" })),
    level.label);
}

export const head = (title, text, ...actions) =>
  h("div", { class: "head" }, h("div", {}, h("h1", {}, title), text && h("p", {}, text)), actions.length ? h("div", { class: "row" }, actions) : null);

export const panel = (title, content, ...extra) =>
  h("section", { class: "panel" }, h("header", {}, h("h2", {}, title), extra), content);

/** Expandable alerts with evidence, reasoning and next steps. */
export function updateAlerts(container, alerts, onReview) {
  reconcile(container, alerts, (a) => a.number, (a) => createAlert(a, onReview), (element, a) => {
    element.className = `alert ${a.severity}${a.reviewed ? " reviewed" : ""}`;
    setText(element.querySelector("h3"), a.title);
    setText(element.querySelector("summary p"), a.summary);
    const lasted = a.last_seen - a.first_seen;
    setText(element.querySelector("time"), format.clock(a.first_seen) + (lasted >= 1 ? ` · ${format.duration(lasted)}` : ""));
    reconcile(element.querySelector("tbody"), a.evidence, (e) => e.label,
      (e) => h("tr", {}, h("td", { "data-label": "Observed" }, e.label), h("td", { "data-label": "Value" }), h("td", { "data-label": "Expected" })),
      (row, e) => {
        setText(row.children[1], e.observed);
        setText(row.children[2], e.threshold || "–");
      });
    const button = element.querySelector(".review");
    button.setAttribute("aria-pressed", a.reviewed);
    setText(button, a.reviewed ? "Reviewed" : "Mark as reviewed");
  });
}

function createAlert(alert, onReview) {
  const list = (tag, items) => h(tag, {}, items.map((text) => h("li", {}, text)));
  return h("details", { id: `alert-${alert.number}` },
    h("summary", {}, severityBadge(alert.severity), h("h3"), h("time"), h("p")),
    h("div", { class: "body" },
      h("div", {}, h("h4", {}, "Evidence"),
        h("div", { class: "table" }, h("table", { class: "data" },
          h("thead", {}, h("tr", {}, h("th", {}, "What was measured"), h("th", {}, "Value"), h("th", {}, "Limit or expectation"))),
          h("tbody")))),
      h("div", {}, h("h4", {}, "Why it matters"), h("p", {}, alert.why)),
      h("div", { class: "pair" },
        h("div", {}, h("h4", {}, "Harmless explanations"), list("ul", alert.benign)),
        h("div", {}, h("h4", {}, "What to do"), list("ol", alert.next_steps))),
      h("div", {}, h("button", {
        class: "button review", type: "button",
        onclick: (event) => onReview(alert.number, event.currentTarget.getAttribute("aria-pressed") !== "true"),
      }))));
}

const DEVICE_COLUMNS = ["Device", "IP address", "MAC address", "Traffic", "Last seen"];

export function deviceTable() {
  const body = h("tbody");
  const element = h("div", { class: "table" }, h("table", { class: "data cards" },
    h("thead", {}, h("tr", {}, DEVICE_COLUMNS.map((c) => h("th", { class: c === "Traffic" ? "number" : null }, c)))), body));
  return { element, body };
}

export function updateDevices(body, devices, { lastSeen, onRename }) {
  const order = { gateway: 0, "this device": 1 };
  const sorted = [...devices].sort((a, b) => (order[a.role] ?? 2) - (order[b.role] ?? 2) || b.bytes_sent + b.bytes_received - a.bytes_sent - a.bytes_received);
  reconcile(body, sorted, (d) => d.mac,
    () => h("tr", {},
      h("td", { "data-label": DEVICE_COLUMNS[0] }, h("div", {}, h("strong"), h("small"))),
      h("td", { "data-label": DEVICE_COLUMNS[1] }),
      h("td", { "data-label": DEVICE_COLUMNS[2] }, h("div", {}, h("code"), h("small"))),
      h("td", { "data-label": DEVICE_COLUMNS[3], class: "number" }),
      h("td", { "data-label": DEVICE_COLUMNS[4] })),
    (row, d) => {
      const [name, ip, mac, traffic, seen] = row.children;
      setText(name.querySelector("strong"), deviceName(d));
      const role = d.role && d.role[0].toUpperCase() + d.role.slice(1);
      setText(name.querySelector("small"), [role, d.label && d.hostname].filter(Boolean).join(" · "));
      let button = name.querySelector("button");
      if (onRename && !button) {
        button = h("button", { class: "link", type: "button" }, "Rename");
        name.querySelector("strong").after(button);
      }
      if (button) {
        button.hidden = !onRename;
        button.onclick = () => onRename(d);
        button.setAttribute("aria-label", `Rename ${deviceName(d)}`);
      }
      setText(ip, d.ips.join(", ") || "none yet");
      setText(mac.querySelector("code"), d.mac);
      setText(mac.querySelector("small"), d.vendor || "Unknown manufacturer");
      setText(traffic, format.bytes(d.bytes_sent + d.bytes_received));
      traffic.title = `Sent ${format.bytes(d.bytes_sent)}, received ${format.bytes(d.bytes_received)}`;
      setText(seen, lastSeen(d.last_seen));
    });
}

const PAGE = 50;

/** A searchable, sortable table read page by page from the database. */
export function recordTable({ path, columns, sorts, searchLabel, privacy, onError }) {
  let offset = 0;
  let latest = 0;
  const id = `search${path.replaceAll("/", "-")}`;
  const search = h("input", { type: "search", id, placeholder: searchLabel, "aria-label": searchLabel, maxlength: 100 });
  const sort = h("select", { id: `${id}-sort`, "aria-label": "Sort by" }, Object.entries(sorts).map(([value, label]) => h("option", { value }, label)));
  const body = h("tbody");
  const status = h("span", { role: "status" });
  const back = h("button", { class: "button", type: "button", onclick: () => turn(-PAGE) }, "Previous");
  const next = h("button", { class: "button", type: "button", onclick: () => turn(PAGE) }, "Next");
  const element = h("div", {},
    h("div", { class: "row filters" }, search, sort),
    h("div", { class: "table" }, h("table", { class: "data cards" },
      h("thead", {}, h("tr", {}, columns.map((c) => h("th", { class: c.number ? "number" : null }, c.label)))), body)),
    h("div", { class: "pager" }, back, next, status));

  async function load() {
    const ticket = ++latest;
    let page;
    try {
      page = await request("GET", path, {
        query: { search: search.value.trim(), sort: sort.value, limit: PAGE, offset, privacy: privacy() },
      });
    } catch (error) {
      onError(error);
      return;
    }
    if (ticket !== latest) return; // a newer request is already on its way
    const cells = page.items.map((item) => h("tr", {}, columns.map((c) =>
      h("td", { "data-label": c.label, class: c.number ? "number" : null, title: c.title?.(item) }, c.value(item)))));
    body.replaceChildren(...cells);
    back.disabled = offset === 0;
    next.disabled = offset + PAGE >= page.total;
    const shown = page.items.length;
    setText(status, shown ? `${format.count(offset + 1)}–${format.count(offset + shown)} of ${format.count(page.total)}`
      : search.value ? "Nothing matches your search." : "Nothing recorded yet.");
  }
  function turn(by) {
    offset = Math.max(0, offset + by);
    load();
  }
  let timer;
  search.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(() => { offset = 0; load(); }, 250);
  });
  sort.addEventListener("change", () => { offset = 0; load(); });
  load();
  return { element, load };
}

export const connectionTable = (sessionId, options) => recordTable({
  path: `/sessions/${sessionId}/connections`,
  searchLabel: "Search address, service or port",
  sorts: { bytes: "Most data", packets: "Most packets", recent: "Most recent" },
  columns: [
    { label: "From", value: (c) => c.client_ip },
    { label: "To", value: (c) => c.server_ip },
    { label: "Service", value: (c) => c.service },
    { label: "Port", value: (c) => (c.server_port ? `${c.server_port}/${c.transport}` : c.transport) },
    { label: "Sent", number: true, value: (c) => format.bytes(c.bytes_sent) },
    { label: "Received", number: true, value: (c) => format.bytes(c.bytes_received) },
    { label: "Last active", value: (c) => format.clock(c.last_seen), title: (c) => format.date(c.last_seen) },
  ],
  ...options,
});

export const dnsTable = (sessionId, options) => recordTable({
  path: `/sessions/${sessionId}/dns`,
  searchLabel: "Search name or client",
  sorts: { queries: "Most lookups", failures: "Most failures", recent: "Most recent" },
  columns: [
    { label: "Name", value: (r) => r.name || "(root)" },
    { label: "Type", value: (r) => r.type },
    { label: "Asked by", value: (r) => r.client_ip },
    { label: "Lookups", number: true, value: (r) => format.count(r.queries) },
    { label: "Not found", number: true, value: (r) => (r.failures ? format.count(r.failures) : "–") },
    { label: "Last asked", value: (r) => format.clock(r.last_seen), title: (r) => format.date(r.last_seen) },
  ],
  ...options,
});
