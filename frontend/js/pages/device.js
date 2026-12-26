// Everything about one device: activity, habits, contacts and alerts.

import { request } from "../api.js";
import { ActivityMap, BandwidthChart } from "../charts.js";
import { alertActions, dataPage, deviceName, panel, setEmpty, simpleTable, updateAlerts } from "../components.js";
import { h, setText } from "../dom.js";
import * as format from "../format.js";

const SERIES = [
  { key: "received", label: "Received", color: "var(--series-1)" },
  { key: "sent", label: "Sent", color: "var(--series-2)" },
];
const STEP = 300;

/** Fills the gaps between five-minute steps with zeros, as rates. */
function toSeries(activity) {
  const known = new Map(activity.map((a) => [a.start, a]));
  const series = { step: STEP, times: [], received: [], sent: [] };
  for (let t = activity[0].start; t <= activity.at(-1).start && series.times.length < 5000; t += STEP) {
    const at = known.get(t);
    series.times.push(t);
    series.received.push((at?.bytes_received ?? 0) / STEP);
    series.sent.push((at?.bytes_sent ?? 0) / STEP);
  }
  return series;
}

function habits(profile) {
  const { baseline, history } = profile;
  if (history === "none") return "A capture file has no past to compare with.";
  if (!baseline) return "This device has not been seen in an earlier capture. NetScope learns what is normal while captures run.";
  const seen = `${format.duration(baseline.steps * STEP)} of activity on ${format.plural(baseline.days, "day")}`;
  if (!baseline.ready) return `Still learning: ${seen} so far. Unusual behaviour is reported after 5 hours on 3 different days.`;
  return `Learned from ${seen}. It usually moves ${format.bytes(baseline.typical)} in five minutes, and ${format.bytes(baseline.busy)} at its busiest.`;
}

export function device(app, id, mac) {
  return dataPage(app, id, {
    title: "Device",
    needsPackets: false,
    load: async (session) => {
      const query = { privacy: app.privacy };
      const [profile, alerts] = await Promise.all([
        request("GET", `/sessions/${session}/devices/${encodeURIComponent(mac)}`, { query }),
        request("GET", `/sessions/${session}/alerts`, { query }),
      ]);
      return { ...profile, alerts };
    },
    create(session, page) {
      const trust = h("button", { class: "button", type: "button" });
      const rename = h("button", { class: "button", type: "button" }, "Rename");
      const facts = h("dl", { class: "facts" });
      const chart = new BandwidthChart({ series: SERIES });
      const noChart = h("div");
      const week = new ActivityMap();
      const noWeek = h("div");
      const weekNote = h("p", { class: "muted small" });
      const normal = h("p");
      const alertList = h("div", { class: "alerts" });
      const noAlerts = h("section", { class: "panel" });
      const services = simpleTable(["Service", "Traffic", "First used", "Last used"], [1]);
      const contacts = simpleTable(["With", "Service", "Sent", "Received"], [2, 3]);
      const lookups = simpleTable(["Name", "Lookups", "Not found"], [1, 2]);
      page.tools.replaceChildren(h("a", { class: "button", href: "#/devices" }, "All devices"), rename, trust);

      return {
        element: h("div", { class: "stack" },
          h("section", { class: "panel" }, facts),
          h("div", { class: "split" },
            panel("Activity in this session", h("div", {}, chart.element, noChart), chart.legend),
            panel("What is normal", h("div", { class: "stack tight" }, normal, h("p", { class: "muted small" }, "NetScope reports far more data than usual, a new service of a device with few tasks, and activity at an hour at which it was never active.")))),
          panel("The last two weeks", h("div", {}, week.element, noWeek), weekNote),
          h("h2", {}, "Alerts about this device"), noAlerts, alertList,
          h("div", { class: "tiles broad" },
            panel("Services it uses", services.element),
            panel("Largest connections", contacts.element),
            panel("Names it looks up", lookups.element))),
        update(profile) {
          const d = profile.device;
          page.title(deviceName(d), [d.vendor || "Unknown manufacturer", d.role].filter(Boolean).join(", "));
          rename.hidden = app.privacy;
          rename.onclick = () => app.rename(d, page.reload);
          setText(trust, d.trusted ? "Trusted" : "Mark as trusted");
          trust.setAttribute("aria-pressed", d.trusted);
          trust.onclick = async () => { if (await app.trust(d, !d.trusted)) page.reload(); };
          facts.replaceChildren(...[
            ["IP address", d.ips.join(", ") || "none yet"], ["MAC address", h("code", {}, d.mac)],
            ["Name it announces", d.hostname || "none"],
            ["Traffic", `${format.bytes(d.bytes_sent)} sent, ${format.bytes(d.bytes_received)} received`],
            ["First seen", format.date(d.first_seen)], ["Last seen", format.date(d.last_seen)],
          ].map(([name, value]) => h("div", {}, h("dt", {}, name), h("dd", {}, value))));

          const enough = profile.activity.length > 2;
          chart.element.hidden = chart.legend.hidden = !enough;
          if (enough) chart.update(toSeries(profile.activity), []);
          setEmpty(noChart, enough ? null : { title: "Too short to draw", text: "There is one point for every five minutes. The chart appears after about 15 minutes." });

          setText(normal, habits(profile));
          week.element.hidden = !profile.hours.length;
          week.update(profile.hours);
          setText(weekNote, profile.history === "invented" ? "Invented for the demo" : "Local time");
          setEmpty(noWeek, profile.hours.length ? null : { title: "No history yet", text: "Live captures add to this picture, hour by hour." });

          // Alerts name devices by address, so any of its addresses counts.
          const own = [d.mac, ...d.ips, d.hostname, d.label].filter(Boolean);
          const about = profile.alerts.filter((a) => {
            const words = new Set(`${a.title} ${a.summary} ${a.evidence.map((e) => e.observed).join(" ")}`.split(/[\s,()]+/).map((w) => w.replace(/\.$/, "")));
            return own.some((name) => words.has(name));
          });
          updateAlerts(alertList, about, alertActions(app, session, page.reload));
          alertList.hidden = !about.length;
          setEmpty(noAlerts, about.length ? null : { title: "No alerts mention this device", text: "Nothing it did in this session matched a rule." });

          const usual = profile.baseline?.ready ? new Set(profile.baseline.services) : null;
          services.update(profile.services.map((x) => [
            h("span", {}, x.service, usual && !usual.has(x.service) && [" ", h("span", { class: "tag warn" }, "New")]),
            format.bytes(x.bytes), format.clock(x.first_seen), format.clock(x.last_seen)]),
          { title: "No services yet", text: d.role === "gateway" ? "The router passes on what others do, so it has none of its own." : "This device has not opened a connection." });
          contacts.update(profile.connections.map((c) => {
            const other = d.ips.includes(c.client_ip) ? c.server_ip : c.client_ip;
            return [h("div", {}, other, c.server_name && other === c.server_ip && h("small", {}, c.server_name)), c.service, format.bytes(c.bytes_sent), format.bytes(c.bytes_received)];
          }), { title: "No connections", text: "Only traffic with IP addresses is listed." });
          lookups.update(profile.lookups.map((x) => [x.name || "(root)", format.count(x.queries), x.failures ? format.count(x.failures) : "–"]),
            { title: "No lookups", text: "It asked for no names, or it uses encrypted DNS." });
        },
      };
    },
  });
}
