// Pieces shared by the live views and stored sessions.

import { request } from "./api.js";
import { updateBars } from "./charts.js";
import { h, icon, reconcile, s, setText } from "./dom.js";
import * as format from "./format.js";

const LEVELS = {
  critical: { label: "Critical", rank: 3, path: "M8 1h8l7 7v8l-7 7H8l-7-7V8z", ink: "#fff" },
  high: { label: "High", rank: 2, path: "M12 1.5 23.5 22H.5z", ink: "#191919" },
  medium: { label: "Medium", rank: 1, path: "M12 .5 23.5 12 12 23.5.5 12z", ink: "#191919" },
  info: { label: "Info", rank: 0, path: "M12 1a11 11 0 1 0 0 22 11 11 0 0 0 0-22z", ink: "#fff" },
};

export const rank = (severity) => LEVELS[severity].rank;
export const deviceName = (d) => d.label || d.hostname || d.vendor || "Unnamed device";

const LOOKS = {
  phone: /phone|pixel|galaxy/, tv: /tv\b|chromecast|roku/, printer: /print/, server: /nas\b|server|backup/, speaker: /speaker|sonos|echo/,
  thermostat: /thermo/, camera: /cam(era)?\b/, chip: /\bpi\b|esp|arduino/, laptop: /laptop|macbook|desktop|\bpc\b/,
};

/** A picture for a device, guessed from its role or its own name. Only decoration. */
export function deviceIcon(d) {
  if (d.role === "gateway") return "router";
  if (d.role === "this device") return "laptop";
  const name = `${d.label} ${d.hostname}`.toLowerCase().replaceAll(/[-_]/g, " ");
  return Object.keys(LOOKS).find((look) => LOOKS[look].test(name)) ?? "devices";
}

/** Names of local addresses. The main address of a device counts more than one it merely claimed. */
export function namesByAddress(devices = []) {
  const names = new Map();
  for (const d of devices) for (const ip of d.ips) if (!names.has(ip)) names.set(ip, deviceName(d));
  for (const d of [...devices].reverse()) if (d.ips.length) names.set(d.ips[0], deviceName(d));
  return names;
}

/** Whether an alert is about this device. Alerts name devices by address, so any of them counts. */
export function mentions(alert, d) {
  const words = new Set(`${alert.title} ${alert.summary} ${alert.evidence.map((e) => e.observed).join(" ")}`.split(/[\s,()]+/).map((w) => w.replace(/\.$/, "")));
  return [d.mac, ...d.ips, d.hostname, d.label].filter(Boolean).some((name) => words.has(name));
}

/** Shape, colour and word together, so nothing depends on colour alone. */
export function severityBadge(severity) {
  const level = LEVELS[severity];
  const sign = severity === "info" ? "M12 10.5v7M12 6.5v.2" : "M12 7.5v6.5M12 17.5v.2";
  return h("span", { class: `severity is-${severity}` },
    s("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" },
      s("path", { d: level.path, fill: `var(--${severity})` }),
      s("path", { d: sign, stroke: level.ink, "stroke-width": 2.6, "stroke-linecap": "round" })),
    level.label);
}

/** The way back to the page that this one belongs to. */
export const crumbs = (label, href) =>
  h("nav", { class: "crumbs", "aria-label": "Breadcrumb" }, h("a", { href }, label), h("span", { "aria-hidden": "true" }, "/"));

/** `text` can be a string or a list of nodes. A breadcrumb among `actions` moves above the title. */
export const head = (title, text, ...actions) =>
  h("div", { class: "head" }, actions.filter((a) => a?.className === "crumbs"), h("div", {}, h("h1", { tabindex: -1 }, title), text && h("p", {}, text)),
    actions.some((a) => a && a.className !== "crumbs") && h("div", { class: "row" }, actions.filter((a) => a?.className !== "crumbs")));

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

/** A plain table that explains itself while it is empty. `numbers` are column positions. */
export function simpleTable(columns, numbers = []) {
  const body = h("tbody");
  const none = h("div");
  const kind = (i) => (numbers.includes(i) ? "number" : columns[i] === "Actions" ? "actions" : null);
  const table = h("div", { class: "table" }, h("table", { class: "data cards" },
    h("thead", {}, h("tr", {}, columns.map((c, i) => h("th", { class: kind(i) }, c)))), body));
  return {
    element: h("div", {}, table, none),
    update(rows, reason) {
      table.hidden = !rows.length;
      setEmpty(none, rows.length ? null : reason);
      if (!body.contains(document.activeElement)) { // never pull a control from under the cursor
        body.replaceChildren(...rows.map((row) => h("tr", {}, row.map((cell, i) => h("td", { "data-label": columns[i], class: kind(i) }, cell)))));
      }
    },
  };
}

/**
 * A page about one session: the one in the address, or the current one. `create`
 * builds the content once, `load` fetches data for it, now and while a session runs.
 */
export function dataPage(app, id, { title, text = "", parent = null, needsPackets = true, load, create }) {
  const heading = h("h1", { tabindex: -1 }, title);
  const line = h("p", {}, text);
  const tools = h("div", { class: "row" });
  const none = h("section", { class: "panel", hidden: true });
  const waiting = h("section", { class: "panel" }, loading());
  const holder = h("div");
  const fixed = /^\d+$/.test(id) ? Number(id) : 0;
  let session = 0;
  let content = null;
  const page = {
    tools,
    title(name, below) {
      setText(heading, name);
      setText(line, below);
      document.title = `${name} | NetScope`;
    },
    reload: () => read(),
  };
  async function read() {
    const wanted = session;
    try {
      const data = await load(wanted);
      if (wanted !== session) return;
      if (!content) {
        content = create(wanted, page);
        holder.replaceChildren(content.element);
      }
      waiting.hidden = true;
      setEmpty(none, null);
      content.update(data);
    } catch (error) {
      if (wanted !== session) return;
      waiting.hidden = true;
      if (content || error.status === 401) app.fail(error);
      else setEmpty(none, { title: "This could not be loaded", text: error.message, actions: [["Try again", read]], failed: true });
    }
  }
  return {
    element: h("div", { class: "stack" }, h("div", { class: "head" }, parent && crumbs(...parent), h("div", {}, heading, line), tools), none, waiting, holder),
    update(state) {
      const reason = fixed || (state.packets || (!needsPackets && state.devices?.length)) ? null : whyEmpty(state);
      holder.hidden = Boolean(reason);
      if (reason) {
        setEmpty(none, reason);
        waiting.hidden = true;
        return;
      }
      if (session === (fixed || state.session_id)) return;
      session = fixed || state.session_id;
      content = null;
      setEmpty(none, null);
      holder.replaceChildren();
      waiting.hidden = false;
      read();
    },
    refresh() {
      if (!content || (fixed && fixed !== app.state?.session_id)) return;
      read();
      content.refresh?.();
    },
  };
}

/** What can be done with an alert of a session. `after` runs once something changed. */
export const alertActions = (app, sessionId, after = () => {}) => ({
  review: async (a) => { if (await app.judge(sessionId, a.number, { reviewed: !a.reviewed })) after(); },
  falseAlarm: async (a) => { if (await app.judge(sessionId, a.number, { false_alarm: !a.verdict })) after(); },
  mute: async (a) => { if (await app.mute(sessionId, a)) after(); },
  devices: (a) => (sessionId === app.state?.session_id ? app.state.devices : []).filter((d) => mentions(a, d))
    .map((d) => ({ name: deviceName(d), symbol: deviceIcon(d), href: `#/device/${sessionId}/${d.mac}` })),
});

const LEVEL_WORDS = { good: "Good", fair: "Fair", attention: "Needs attention", risk: "At risk" };

/** The health score with every reason for it. */
export function healthPanel() {
  const number = h("strong");
  const word = h("span");
  const ring = { cx: 60, cy: 60, r: 53, pathLength: 100 };
  const fill = s("circle", { ...ring, class: "level" });
  const score = h("div", { class: "score" },
    h("div", { class: "ring" }, s("svg", { viewBox: "0 0 120 120", "aria-hidden": "true" }, s("circle", { ...ring, class: "track" }), fill),
      h("div", {}, number, h("span", { class: "muted small" }, "of 100"))), word);
  const reasons = h("ul", { class: "reasons" });
  const element = h("section", { class: "panel health" }, score, h("div", {}, h("h2", {}, "Network health"), reasons));
  return {
    element,
    update(health) {
      element.hidden = !health;
      const key = JSON.stringify(health);
      if (!health || element.dataset.version === key) return;
      element.dataset.version = key;
      element.dataset.level = health.level;
      setText(number, health.score);
      setText(word, LEVEL_WORDS[health.level]);
      fill.setAttribute("stroke-dasharray", `${health.score} 100`);
      reasons.replaceChildren(
        ...health.lost.map((x) => h("li", {}, h("b", {}, `−${x.points}`), h("div", {}, h("a", { href: `#/${x.page}` }, x.title), h("small", {}, x.detail)))),
        ...health.fine.map((x) => h("li", { class: "fine" }, h("b", { "aria-hidden": "true" }, "✓"), h("div", {}, x))));
    },
  };
}

/** Expandable alerts with evidence, reasoning and next steps. `actions` as from `alertActions`. */
export function updateAlerts(container, alerts, actions) {
  reconcile(container, alerts, (a) => a.number, (a) => createAlert(a), (element, a) => {
    element.className = `alert ${a.severity}${a.reviewed || a.muted ? " reviewed" : ""}`;
    setText(element.querySelector("summary h2"), a.title);
    const tag = element.querySelector("summary .tag");
    tag.hidden = !a.muted && !a.verdict;
    setText(tag, a.verdict ? "False alarm" : "Muted");
    setText(element.querySelector("summary p"), a.summary);
    const lasted = a.last_seen - a.first_seen;
    setText(element.querySelector("time"), format.clock(a.first_seen) + (lasted >= 1 ? ` · ${format.duration(lasted)}` : ""));
    reconcile(element.querySelector("tbody"), a.evidence, (e) => e.label,
      (e) => h("tr", {}, h("td", { "data-label": "Observed" }, e.label), h("td", { "data-label": "Value" }), h("td", { "data-label": "Expected" })),
      (row, e) => {
        setText(row.children[1], e.observed);
        setText(row.children[2], e.threshold || "–");
      });
    const [review, falseAlarm, mute] = element.querySelectorAll(".body > .row button");
    review.setAttribute("aria-pressed", a.reviewed);
    setText(review, a.reviewed ? "Reviewed" : "Mark as reviewed");
    falseAlarm.setAttribute("aria-pressed", Boolean(a.verdict));
    mute.hidden = a.muted;
    review.onclick = () => actions.review(a);
    falseAlarm.onclick = () => actions.falseAlarm(a);
    mute.onclick = () => actions.mute(a);
    element.querySelector(".body > .row span").hidden = !a.muted;
    const about = actions.devices?.(a) ?? [];
    const related = element.querySelector(".related");
    related.hidden = !about.length;
    reconcile(related.lastElementChild, about, (d) => d.href, (d) => h("a", { class: "button small", href: d.href }, icon(d.symbol), h("span")), (link, d) => setText(link.lastElementChild, d.name));
  });
}

function createAlert(alert) {
  const list = (tag, items) => h(tag, {}, items.map((text) => h("li", {}, text)));
  return h("details", { id: `alert-${alert.number}` },
    h("summary", {}, severityBadge(alert.severity), h("div", { class: "row" }, h("h2"), h("span", { class: "tag", hidden: true })), h("time"), h("p")),
    h("div", { class: "body" },
      h("div", {}, h("h3", {}, "What was measured"),
        h("div", { class: "table" }, h("table", { class: "data" },
          h("thead", {}, h("tr", {}, h("th", {}, "Observation"), h("th", {}, "Value"), h("th", {}, "Limit or expectation"))),
          h("tbody")))),
      h("div", {}, h("h3", {}, "Why it matters"), h("p", {}, alert.why),
        h("h3", {}, "Harmless explanations"), list("ul", alert.benign)),
      h("div", {}, h("h3", {}, "What to do"), list("ol", alert.next_steps)),
      h("div", { class: "related wide" }, h("h3", {}, "Devices involved"), h("div")),
      h("div", { class: "row wide" }, h("button", { class: "button review", type: "button" }),
        h("button", { class: "button", type: "button", title: "The same activity is not reported again" }, "False alarm"),
        h("button", { class: "button", type: "button" }, "Mute…"),
        h("span", { class: "muted small" }, "Not reported any more. ", h("a", { href: "#/rules" }, "See what is muted")))));
}

const DEVICE_COLUMNS = ["Device", "IP address", "MAC address", "Traffic", "Last seen", "Known"];

export function deviceTable() {
  const body = h("tbody");
  const element = h("div", { class: "table" }, h("table", { class: "data cards" },
    h("thead", {}, h("tr", {}, DEVICE_COLUMNS.map((c) => h("th", { class: c === "Traffic" ? "number" : null }, c)))), body));
  return { element, body };
}

const traffic = (d) => d.bytes_sent + d.bytes_received;

/** `link(device)` is the address of its page. */
export function updateDevices(body, devices, { lastSeen, onRename, onTrust, link }) {
  const order = { gateway: 0, "this device": 1 };
  const sorted = [...devices].sort((a, b) => (order[a.role] ?? 2) - (order[b.role] ?? 2) || traffic(b) - traffic(a));
  const most = Math.max(...devices.map(traffic), 1);
  reconcile(body, sorted, (d) => d.mac,
    (d) => h("tr", {},
      h("td", { "data-label": DEVICE_COLUMNS[0] }, h("div", { class: "device" }, h("span", { class: "symbol" }, icon(deviceIcon(d))),
        h("div", {}, h("strong", {}, h("a")), h("small")), h("button", { class: "quiet", type: "button", title: "Rename" }, icon("pencil")))),
      h("td", { "data-label": DEVICE_COLUMNS[1] }),
      h("td", { "data-label": DEVICE_COLUMNS[2] }, h("div", {}, h("code"), h("small"))),
      h("td", { "data-label": DEVICE_COLUMNS[3], class: "number" }, h("div", {}, h("span"), h("div", { class: "track" }, h("i")))),
      h("td", { "data-label": DEVICE_COLUMNS[4], class: "nowrap" }),
      h("td", { "data-label": DEVICE_COLUMNS[5] }, onTrust ? h("button", { type: "button" }) : h("span"))),
    (row, d) => {
      const [name, ip, mac, moved, seen, known] = row.children;
      setText(name.querySelector("a"), deviceName(d));
      name.querySelector("a").href = link(d);
      const role = d.role && d.role[0].toUpperCase() + d.role.slice(1);
      setText(name.querySelector("small"), [role, d.label && d.hostname].filter(Boolean).join(" · "));
      const rename = name.querySelector("button");
      rename.hidden = !onRename;
      rename.onclick = () => onRename(d);
      rename.setAttribute("aria-label", `Rename ${deviceName(d)}`);
      setText(ip, d.ips.join(", ") || "none yet");
      setText(mac.querySelector("code"), d.mac);
      setText(mac.querySelector("small"), d.vendor || "Unknown manufacturer");
      setText(moved.querySelector("span"), format.bytes(traffic(d)));
      moved.querySelector("i").style.width = `${(traffic(d) / most) * 100}%`;
      moved.title = `Sent ${format.bytes(d.bytes_sent)}, received ${format.bytes(d.bytes_received)}`;
      setText(seen, lastSeen(d.last_seen));
      const trust = known.firstElementChild;
      trust.className = `trust tag${d.trusted ? " good" : ""}`;
      setText(trust, d.trusted ? "Trusted" : onTrust ? "Trust" : "Not marked");
      if (onTrust) {
        trust.setAttribute("aria-pressed", d.trusted);
        trust.setAttribute("aria-label", `Trust ${deviceName(d)}`);
        trust.onclick = () => onTrust(d);
      }
    });
}

const PAGE = 50;

/** A searchable, sortable table read page by page from the database. */
export function recordTable({ path, columns, sorts, searchLabel, nothing, privacy, onError, first = "" }) {
  let offset = 0;
  let latest = 0;
  let loaded = false;
  const id = `search${path.replaceAll("/", "-")}`;
  const search = h("input", { type: "search", id, placeholder: searchLabel, "aria-label": searchLabel, maxlength: 100, value: first });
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

/** An address with the name of its device, if that is known. */
const who = (nameOf, session, ip) => {
  const name = nameOf?.(session, ip);
  return name ? h("div", {}, name, h("small", {}, ip)) : ip;
};

/** With `packets`, every row leads to its saved packets. */
export const connectionTable = (sessionId, { packets = false, nameOf, ...options }) => recordTable({
  path: `/sessions/${sessionId}/connections`,
  searchLabel: "Search address, name, service or port",
  nothing: { title: "No connections were recorded", text: "Only traffic with IP addresses is listed here." },
  sorts: { bytes: "Most data", packets: "Most packets", recent: "Most recent" },
  columns: [
    { label: "From", value: (c) => who(nameOf, sessionId, c.client_ip) },
    { label: "To", value: (c) => (c.server_name ? h("div", {}, c.server_name, h("small", {}, c.server_ip)) : who(nameOf, sessionId, c.server_ip)) },
    { label: "Service", value: (c) => c.service },
    { label: "Port", value: (c) => (c.server_port ? `${c.server_port}/${c.transport}` : c.transport) },
    { label: "Sent", number: true, value: (c) => format.bytes(c.bytes_sent) },
    { label: "Received", number: true, value: (c) => format.bytes(c.bytes_received) },
    { label: "Last active", value: (c) => format.clock(c.last_seen), title: (c) => format.date(c.last_seen) },
    ...(packets && !options.privacy() ? [{ label: "Inspect", value: (c) => h("a", { href: packetsLink(sessionId, connectionFilter(c)), "aria-label": `Packets between ${c.client_ip} and ${c.server_ip}` }, "Packets") }] : []),
  ],
  ...options,
});

export const dnsTable = (sessionId, { nameOf, ...options }) => recordTable({
  path: `/sessions/${sessionId}/dns`,
  searchLabel: "Search name or client",
  nothing: { title: "No DNS lookups were recorded", text: "Devices ask rarely while they remember a name, and browsers can use encrypted DNS, which NetScope cannot read." },
  sorts: { queries: "Most lookups", failures: "Most failures", recent: "Most recent" },
  columns: [
    { label: "Name", value: (r) => r.name || "(root)" },
    { label: "Type", value: (r) => r.type },
    { label: "Asked by", value: (r) => who(nameOf, sessionId, r.client_ip) },
    { label: "Lookups", number: true, value: (r) => format.count(r.queries) },
    { label: "Not found", number: true, value: (r) => (r.failures ? format.count(r.failures) : "–") },
    { label: "Last asked", value: (r) => format.clock(r.last_seen), title: (r) => format.date(r.last_seen) },
  ],
  ...options,
});
