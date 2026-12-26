// The first page: what is going on, and does anything need attention?

import { BandwidthChart } from "../charts.js";
import { MODES, barPanel, healthPanel, panel, rank, setEmpty, severityBadge, whyEmpty } from "../components.js";
import { h, icon, reconcile, setText } from "../dom.js";
import * as format from "../format.js";

const WINDOWS = { 300: "5 min", 900: "15 min", 3600: "1 hour" };

/** What deserves attention, in one sentence. */
function headline(state) {
  if (state.mode === "discovery") return `${format.plural(state.devices.length, "device")} found on your network`;
  const open = state.alerts.filter((a) => !a.reviewed && !a.muted);
  const worst = open.reduce((max, a) => Math.max(max, rank(a.severity)), -1);
  if (state.mode === "pcap" && state.status === "running") return "Reading the capture…";
  if (worst < 0) return "Nothing needs your attention";
  if (worst === 0) return format.plural(open.length, "notice") + " to look at";
  const word = { 3: "critical", 2: "high-priority", 1: "medium" }[worst];
  const number = open.filter((a) => rank(a.severity) === worst).length;
  return `${format.plural(number, `${word} alert`)} to review`;
}

export function overview(app) {
  const title = h("h1", { tabindex: -1 });
  const subtitle = h("p");
  const figure = (label, symbol, page) => {
    const value = h("span");
    const note = h("small");
    const name = h("span", {}, label);
    return { value, note, name, element: h("div", {}, h("dt", {}, icon(symbol), name), h("dd", {}, page ? h("a", { href: `#/${page}` }, value) : value, note)) };
  };
  const figures = [figure("Traffic now", "overview"), figure("Devices", "devices", "devices"), figure("DNS lookups", "dns", "dns"), figure("Data seen", "connections", "connections")];
  const chart = new BandwidthChart({ onAlert: (alert) => app.openAlert(alert.number) });
  const choice = h("select", { id: "window", "aria-label": "Time shown", onchange: (e) => app.setWindow(Number(e.target.value)) },
    Object.entries(WINDOWS).map(([value, label]) => h("option", { value, selected: Number(value) === app.window }, `Last ${label}`)));
  const chartTools = h("div", { class: "row" }, chart.legend, choice);
  const noChart = h("div");
  const recent = h("div", { class: "mini" });
  const noAlerts = h("div");
  const protocols = barPanel("Protocols", h("span", { class: "muted" }, "Share of data"));
  const talkers = barPanel("Top talkers", h("span", { class: "muted" }, "Data sent and received"));
  const health = healthPanel();
  const domains = barPanel("Most looked-up names", h("a", { href: "#/dns" }, "All DNS"));

  const exportButton = h("button", { class: "button", type: "button", onclick: () => app.exportSession(app.state.session_id) }, icon("download"), "Export");

  const element = h("div", { class: "stack" },
    h("div", { class: "head" }, h("div", {}, title, subtitle), exportButton),
    h("div", { class: "board" }, health.element,
      h("div", { class: "side" }, h("dl", { class: "figures" }, figures.map((f) => f.element)),
        panel("Bandwidth", h("div", {}, chart.element, noChart), chartTools))),
    h("div", { class: "split" },
      panel("Latest alerts", h("div", {}, recent, noAlerts), h("a", { href: "#/alerts" }, "All alerts")), protocols.element),
    h("div", { class: "tiles broad" }, talkers.element, domains.element));

  return {
    element,
    update(state) {
      setText(title, headline(state));
      const period = state.packets ? `, ${format.date(state.first_ts)} to ${format.clock(state.last_ts)}` : "";
      setText(subtitle, state.mode === "demo" ? "This is synthetic traffic from an invented home network." : `${MODES[state.mode]}${period}`);
      health.update(state.health);
      const pcap = state.mode === "pcap";
      const [now, devices, dns, data] = figures;
      setText(now.name, pcap ? "Average traffic" : "Traffic now");
      setText(now.value, format.rate(state.rate));
      setText(now.note, pcap ? "over the whole file" : "last 5 seconds");
      setText(devices.value, format.count(state.devices.length));
      const trusted = state.devices.filter((d) => d.trusted).length;
      setText(devices.note, trusted ? `${format.count(trusted)} of them trusted` : "on the local network");
      setText(dns.value, format.count(state.dns.queries));
      setText(dns.note, `${format.count(state.dns.failures)} not found`);
      setText(data.value, format.bytes(state.bytes));
      setText(data.note, format.plural(state.packets, "packet"));

      chart.element.hidden = chartTools.hidden = !state.series;
      choice.hidden = pcap;
      if (state.series) chart.update(state.series, state.alerts);
      setEmpty(noChart, state.series ? null : whyEmpty(state));

      reconcile(recent, state.alerts.slice(0, 8), (a) => a.number,
        (a) => h("a", { href: "#/alerts", onclick: (e) => { e.preventDefault(); app.openAlert(a.number); } },
          severityBadge(a.severity), h("span", {}, h("strong"), h("small")), h("time", { class: "muted small" })),
        (row, a) => {
          setText(row.children[1].firstChild, a.title);
          setText(row.children[1].lastChild, a.summary);
          setText(row.children[2], pcap ? format.clock(a.first_seen) : format.ago(a.first_seen));
        });
      setEmpty(noAlerts, state.alerts.length ? null : whyEmpty(state, {
        title: "No alerts so far",
        text: "NetScope checks every packet for port scans, ARP spoofing, DNS tunnels, traffic spikes, new devices and unusual behaviour.",
        actions: [["See what is checked", "#/alerts"]],
      }));

      protocols.update(state.protocols.slice(0, 7).map((p) => ({
        key: p.protocol, name: p.protocol, value: p.bytes, text: format.share(p.bytes, state.bytes), detail: format.bytes(p.bytes),
      })), whyEmpty(state));
      talkers.update(state.talkers.slice(0, 7).map((t) => ({
        key: t.ip, name: t.hostname ? `${t.hostname} (${t.ip})` : t.ip + (t.local ? "" : ", internet"),
        value: t.bytes, text: format.bytes(t.bytes), detail: `Sent ${format.bytes(t.sent)}, received ${format.bytes(t.received)}`,
      })), whyEmpty(state, { title: "No addresses yet", text: "The traffic so far carries no IP addresses." }));
      domains.update(state.dns.domains.slice(0, 7).map((d) => ({
        key: d.name, name: d.name || "(root)", value: d.count, text: format.count(d.count), detail: format.plural(d.count, "lookup"),
      })), whyEmpty(state, { title: "No DNS lookups yet", text: "Open a website to cause one. If this stays empty, encrypted DNS may be in use, which NetScope cannot read." }));
    },
  };
}
