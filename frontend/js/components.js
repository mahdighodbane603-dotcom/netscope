// Pieces shared by the live views and stored sessions.

import { request } from "./api.js";
import { updateBars } from "./charts.js";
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
  h("div", { class: "head" }, h("div", {}, h("h1", { tabindex: -1 }, title), text && h("p", {}, text)), actions.length ? h("div", { class: "row" }, actions) : null);

export const panel = (title, content, ...extra) =>
  h("section", { class: "panel" }, h("header", {}, h("h2", {}, title), extra), content);

export const MODES = { demo: "Demo", live: "Live capture", pcap: "Capture file", discovery: "Network scan" };

/** A button, or a link that looks like one. Actions are [label, target, kind?]. */
export function action([label, target, kind = ""]) {
  return typeof target === "string"
    ? h("a", { class: `button ${kind}`, href: target }, label)
    : h("button", { class: `button ${kind}`, type: "button", onclick: target }, label);
}

/** Says why there is nothing to see and what to do next. */
export const empty = ({ title, text, actions = [], failed = false }) =>
  h("div", { class: `empty${failed ? " failed" : ""}` }, h("strong", {}, title), text && h("p", {}, text),
    actions.length > 0 && h("div", { class: "row" }, actions.map(action)));

export const loading = () => h("div", { class: "loading", role: "status" }, h("span", { class: "visually-hidden" }, "Loading"), h("i"), h("i"), h("i"));

/** Shows `reason` in `holder`, or nothing. Rebuilt only on change, so focus stays put. */
export function setEmpty(holder, reason) {
  holder.hidden = !reason;
  const key = reason ? `${reason.title}|${reason.text}` : "";
  if ((holder.dataset.key ?? "") === key) return;
  holder.dataset.key = key;
  holder.replaceChildren(...(reason ? [empty(reason)] : []));
}

const CAPTURE = ["Capture traffic", "#/start"];

/** Why a view of the current session has no data. `nothing` covers the ordinary case. */
export function whyEmpty(state, nothing = null) {
  if (state.mode === "idle") {
    return { title: "Nothing is recorded yet", text: "Start a session to fill this page, or open an earlier one.", actions: [["Start a session", "#/start", "primary"], ["Earlier sessions", "#/history"]] };
  }
  if (state.mode === "discovery") {
    return { title: "This was a network scan", text: "A scan finds devices, but it does not record traffic. Capture traffic to fill this page.", actions: [CAPTURE, ["See the devices", "#/devices"]] };
  }
  if (state.status === "error") return { title: "The session stopped with an error", text: state.error, actions: [["Start again", "#/start"]] };
  if (!state.packets) {
    if (state.mode === "pcap" && state.status === "running") return { title: "Reading the file", text: "Results appear here as soon as they are found." };
    return state.status === "running"
      ? { title: "Listening, but nothing has arrived yet", text: "Open a website on this computer. If nothing changes, the wrong adapter may be selected.", actions: [["Choose another adapter", "#/start"]] }
      : { title: "This session has no traffic", text: "It ended before a packet arrived.", actions: [CAPTURE] };
  }
  return nothing;
}

/** A panel with horizontal bars that explains itself while it has none. */
export function barPanel(title, ...extra) {
  const bars = h("div", { class: "bars" });
  const none = h("div");
  return {
    element: panel(title, h("div", {}, bars, none), ...extra),
    update(items, reason) {
      updateBars(bars, items);
      setEmpty(none, items.length ? null : reason);
    },
  };
}

/** Expandable alerts with evidence, reasoning and next steps. */
export function updateAlerts(container, alerts, onReview) {
  reconcile(container, alerts, (a) => a.number, (a) => createAlert(a, onReview), (element, a) => {
    element.className = `alert ${a.severity}${a.reviewed ? " reviewed" : ""}`;
    setText(element.querySelector("summary h2"), a.title);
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
    h("summary", {}, severityBadge(alert.severity), h("h2"), h("time"), h("p")),
    h("div", { class: "body" },
      h("div", {}, h("h3", {}, "What was measured"),
        h("div", { class: "table" }, h("table", { class: "data" },
          h("thead", {}, h("tr", {}, h("th", {}, "Observation"), h("th", {}, "Value"), h("th", {}, "Limit or expectation"))),
          h("tbody")))),
      h("div", {}, h("h3", {}, "Why it matters"), h("p", {}, alert.why),
        h("h3", {}, "Harmless explanations"), list("ul", alert.benign)),
      h("div", {}, h("h3", {}, "What to do"), list("ol", alert.next_steps)),
      h("div", { class: "row wide" }, h("button", {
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
        name.querySelector("strong").after(" ", button);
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
export function recordTable({ path, columns, sorts, searchLabel, nothing, privacy, onError }) {
  let offset = 0;
  let latest = 0;
  let loaded = false;
  const id = `search${path.replaceAll("/", "-")}`;
  const search = h("input", { type: "search", id, placeholder: searchLabel, "aria-label": searchLabel, maxlength: 100 });
  const sort = h("select", { id: `${id}-sort`, "aria-label": "Sort by" }, Object.entries(sorts).map(([value, label]) => h("option", { value }, label)));
  const body = h("tbody");
  const status = h("span", { role: "status" });
  const back = h("button", { class: "button", type: "button", onclick: () => turn(-PAGE) }, "Previous");
  const next = h("button", { class: "button", type: "button", onclick: () => turn(PAGE) }, "Next");
  const table = h("div", { class: "table" }, h("table", { class: "data cards" },
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { class: c.number ? "number" : null }, c.label)))), body));
  const pager = h("div", { class: "pager" }, back, next, status);
  const filters = h("div", { class: "row filters" }, search, sort);
  const none = h("div");
  const waiting = loading();
  const element = h("div", {}, filters, waiting, none, table, pager);
  const show = (part) => {
    waiting.hidden = part !== "waiting";
    table.hidden = pager.hidden = part !== "table";
    if (part !== "none") setEmpty(none, null);
  };
  show("waiting");

  async function load() {
    const ticket = ++latest;
    let page;
    try {
      page = await request("GET", path, {
        query: { search: search.value.trim(), sort: sort.value, limit: PAGE, offset, privacy: privacy() },
      });
    } catch (error) {
      if (ticket !== latest) return;
      if (loaded || error.status === 401) onError(error);
      else {
        show("none");
        setEmpty(none, { title: "This table could not be loaded", text: error.message, actions: [["Try again", load]], failed: true });
      }
      return;
    }
    if (ticket !== latest) return; // a newer request is already on its way
    loaded = true;
    const shown = page.items.length;
    filters.hidden = !shown && !search.value;
    if (!shown) {
      show("none");
      setEmpty(none, search.value
        ? { title: `Nothing matches “${search.value}”`, text: "Check the spelling, or search for a part of it.", actions: [["Clear the search", clear]] }
        : nothing);
      return;
    }
    show("table");
    body.replaceChildren(...page.items.map((item) => h("tr", {}, columns.map((c) =>
      h("td", { "data-label": c.label, class: c.number ? "number" : null, title: c.title?.(item) }, c.value(item))))));
    back.disabled = offset === 0;
    next.disabled = offset + PAGE >= page.total;
    setText(status, `${format.count(offset + 1)}–${format.count(offset + shown)} of ${format.count(page.total)}`);
  }
  function turn(by) {
    offset = Math.max(0, offset + by);
    load();
  }
  function clear() {
    search.value = "";
    offset = 0;
    search.focus();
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

/** The display filter for one row of the connections table. */
export function connectionFilter(c) {
  const field = c.server_ip.includes(":") ? "ipv6.addr" : "ip.addr";
  const hosts = `${field} == ${c.client_ip} && ${field} == ${c.server_ip}`;
  return c.server_port ? `${hosts} && ${c.transport}.port == ${c.server_port}` : hosts;
}

export const packetsLink = (sessionId, filter = "") => `#/packets/${sessionId}/${encodeURIComponent(filter)}`;

/** With `packets`, every row leads to its saved packets. */
export const connectionTable = (sessionId, { packets = false, ...options }) => recordTable({
  path: `/sessions/${sessionId}/connections`,
  searchLabel: "Search address, service or port",
  nothing: { title: "No connections were recorded", text: "Only traffic with IP addresses is listed here." },
  sorts: { bytes: "Most data", packets: "Most packets", recent: "Most recent" },
  columns: [
    { label: "From", value: (c) => c.client_ip },
    { label: "To", value: (c) => c.server_ip },
    { label: "Service", value: (c) => c.service },
    { label: "Port", value: (c) => (c.server_port ? `${c.server_port}/${c.transport}` : c.transport) },
    { label: "Sent", number: true, value: (c) => format.bytes(c.bytes_sent) },
    { label: "Received", number: true, value: (c) => format.bytes(c.bytes_received) },
    { label: "Last active", value: (c) => format.clock(c.last_seen), title: (c) => format.date(c.last_seen) },
    ...(packets && !options.privacy() ? [{ label: "Inspect", value: (c) => h("a", { href: packetsLink(sessionId, connectionFilter(c)), "aria-label": `Packets between ${c.client_ip} and ${c.server_ip}` }, "Packets") }] : []),
  ],
  ...options,
});

export const dnsTable = (sessionId, options) => recordTable({
  path: `/sessions/${sessionId}/dns`,
  searchLabel: "Search name or client",
  nothing: { title: "No DNS lookups were recorded", text: "Devices ask rarely while they remember a name, and browsers can use encrypted DNS, which NetScope cannot read." },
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
