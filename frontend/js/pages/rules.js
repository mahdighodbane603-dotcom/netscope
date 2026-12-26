// Own alert rules, muted alerts, false alarms and desktop notifications.

import { request } from "../api.js";
import { deviceName, head, panel, severityBadge, simpleTable } from "../components.js";
import { h } from "../dom.js";
import * as format from "../format.js";

const KINDS = {
  contact: { label: "An address is contacted", field: "Address or network", hint: "For example 203.0.113.5 or 203.0.113.0/24", describe: (v) => `Contact with ${v}` },
  domain: { label: "A name is looked up", field: "Domain", hint: "For example example.com. Names below it count too.", describe: (v) => `Lookup of ${v} or a name below it` },
  port: { label: "A port is contacted", field: "Port", hint: "For example 22 or 53/udp", describe: (v) => `Contact with port ${v}` },
  volume: { label: "A lot of data is moved", field: "Megabytes within an hour", hint: "For example 5000 for 5 GB", describe: (v) => `More than ${format.bytes(Number(v) * 1e6)} within an hour` },
};
const IDEAS = [
  { name: "Telnet is used", kind: "port", value: "23", severity: "high" },
  { name: "Remote desktop is used", kind: "port", value: "3389", severity: "medium" },
  { name: "More than 5 GB in an hour", kind: "volume", value: "5000", severity: "medium" },
];
export const ALERT_KINDS = {
  port_scan: "Port scan", arp_spoof: "ARP spoofing", suspicious_dns: "Suspicious DNS", traffic_spike: "Traffic spike", new_device: "New device", behaviour: "Unusual behaviour", rule: "Own rule",
};

export function rules(app) {
  const own = simpleTable(["Rule", "Looks for", "Device", "Hours", "Level", "On", "Actions"]);
  const muted = simpleTable(["Muted", "Applies to", "Until", "Actions"]);
  const feedback = simpleTable(["Kind of alert", "Alerts", "False alarms"], [1, 2]);

  async function load() {
    try {
      const query = { privacy: app.privacy };
      const [ruleList, muteList, kinds] = await Promise.all([request("GET", "/rules", { query }), request("GET", "/mutes", { query }), request("GET", "/feedback")]);
      const devices = new Map((app.state.devices ?? []).map((d) => [d.mac, deviceName(d)]));
      own.update(ruleList.map((r) => [
        r.name, KINDS[r.kind].describe(r.value), r.device ? devices.get(r.device) ?? r.device : "All devices",
        r.from_hour === null ? "Always" : `${r.from_hour}:00 to ${r.to_hour}:00`, severityBadge(r.severity),
        h("input", { type: "checkbox", "aria-label": `${r.name} is on`, checked: r.enabled, onchange: (e) => save({ ...r, enabled: e.target.checked }) }),
        h("div", { class: "row" }, h("button", { class: "link", type: "button", "aria-label": `Edit ${r.name}`, onclick: () => edit(r) }, "Edit"),
          h("button", { class: "link", type: "button", "aria-label": `Delete ${r.name}`, onclick: () => remove(r) }, "Delete")),
      ]), { title: "No rules of your own yet", text: "NetScope already checks for the usual attacks. Add a rule for what matters to you, such as a device that should never reach the internet at night.", actions: [["Add a rule", () => edit({}), "primary"]] });
      muted.update(muteList.map((m) => [
        m.title, (m.key.startsWith("kind:") ? `Every alert of the kind “${ALERT_KINDS[m.key.slice(5)] ?? m.key.slice(5)}”` : "The same activity") + (m.demo ? ", in the demo" : ""),
        m.until ? format.date(m.until) : "No end",
        h("button", { class: "link", type: "button", "aria-label": `Report again: ${m.title}`, onclick: async () => { if (await app.act("DELETE", `/mutes/${m.id}`)) load(); } }, "Report again"),
      ]), { title: "Nothing is muted", text: "Open an alert and choose “Mute” or “False alarm” to keep the same activity quiet." });
      feedback.update(kinds.map((k) => [ALERT_KINDS[k.kind] ?? k.kind, format.count(k.alerts), k.false_alarms ? `${format.count(k.false_alarms)} (${Math.round((k.false_alarms / k.alerts) * 100)}%)` : "0"]),
        { title: "No alerts from real traffic yet", text: "Here you will see how often each kind of alert was wrong. Demo alerts do not count." });
    } catch (error) {
      app.fail(error);
    }
  }

  async function save(rule) {
    const { id, ...json } = rule;
    const done = await app.act(id ? "PUT" : "POST", id ? `/rules/${id}` : "/rules", { json });
    load();
    return done;
  }

  async function remove(rule) {
    if (await app.confirm("Delete this rule?", `“${rule.name}” no longer raises alerts. Alerts it raised earlier stay.`, "Delete rule") && await app.act("DELETE", `/rules/${rule.id}`)) load();
  }

  function edit(rule) {
    const field = (label, control, hint) => h("div", { class: "stack tight" }, h("label", { class: "field", for: control.id }, label), control, hint);
    const options = (pairs, chosen) => pairs.map(([value, label]) => h("option", { value, selected: String(value) === String(chosen ?? "") }, label));
    const name = h("input", { id: "rule-name", required: true, maxlength: 80, value: rule.name ?? "", placeholder: "For example: Camera talks to the internet" });
    const kind = h("select", { id: "rule-kind" }, options(Object.entries(KINDS).map(([k, x]) => [k, x.label]), rule.kind ?? "contact"));
    const value = h("input", { id: "rule-value", required: true, maxlength: 253, value: rule.value ?? "", "aria-describedby": "rule-hint" });
    const hint = h("p", { class: "muted small", id: "rule-hint" });
    const valueField = field("", value, hint);
    const known = (app.state.devices ?? []).map((d) => [d.mac, deviceName(d)]);
    if (rule.device && !known.some(([mac]) => mac === rule.device)) known.push([rule.device, rule.device]);
    const device = h("select", { id: "rule-device" }, options([["", "All devices"], ...known], rule.device));
    const hours = [["", "Always"], ...Array.from({ length: 24 }, (_, i) => [i, `${i}:00`])];
    const from = h("select", { id: "rule-from" }, options(hours, rule.from_hour));
    const to = h("select", { id: "rule-to" }, options(hours, rule.to_hour));
    const severity = h("select", { id: "rule-severity" }, options([["info", "Info"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]], rule.severity ?? "medium"));
    const problem = h("p", { class: "problem", role: "alert" });
    const explain = () => {
      valueField.firstChild.textContent = KINDS[kind.value].field;
      hint.textContent = KINDS[kind.value].hint;
    };
    kind.addEventListener("change", () => { value.value = ""; explain(); });
    explain();
    const submit = async (event) => {
      event.preventDefault();
      const hour = (select) => (select.value === "" ? null : Number(select.value));
      const { id, enabled = true } = rule;
      const json = { name: name.value, kind: kind.value, value: value.value, device: device.value, from_hour: hour(from), to_hour: hour(to), severity: severity.value, enabled };
      try {
        await request(id ? "PUT" : "POST", id ? `/rules/${id}` : "/rules", { json });
        close();
        load();
      } catch (error) {
        problem.textContent = error.message;
      }
    };
    const close = app.showDialog(rule.id ? "Change rule" : "Add a rule", h("form", { class: "stack", onsubmit: submit },
      !rule.id && h("div", { class: "chips" }, IDEAS.map((idea) => h("button", { type: "button", onclick: () => edit(idea) }, idea.name))),
      field("Name", name), field("Tell me when", kind), valueField, field("Device", device),
      h("div", { class: "row pick" }, h("label", { for: "rule-from" }, "Between"), from, h("label", { for: "rule-to" }, "and"), to),
      field("How important is it?", severity), problem,
      h("div", { class: "row" }, h("button", { class: "button primary", type: "submit" }, "Save rule"))));
    name.focus();
  }

  load();
  return {
    element: h("div", { class: "stack" },
      head("Alert rules", "Your own rules, what you muted, and how you are told. Rules also work in the demo, so you can try them there.", h("button", { class: "button primary", type: "button", onclick: () => edit({}) }, "Add a rule")),
      panel("Your rules", own.element),
      h("div", { class: "tiles" }, panel("Muted", muted.element), notifications(app)),
      panel("How reliable are the alerts?", feedback.element)),
    update() {},
  };
}

function notifications(app) {
  const levels = [["off", "Off"], ["info", "Every alert"], ["medium", "Medium and above"], ["high", "High and critical"], ["critical", "Only critical"]];
  const status = h("p", { class: "muted small", role: "status" });
  const explain = () => {
    status.textContent = !("Notification" in window) ? "This browser has no desktop notifications."
      : Notification.permission === "denied" ? "This browser blocks notifications from NetScope. Allow them in the site settings of the browser."
        : app.notifyLevel === "off" ? "Shown by your browser while this page is open, also in the background. Muted alerts stay quiet."
          : "On. Keep this page open; it can stay in the background.";
  };
  const choice = h("select", { id: "notify", onchange: async () => {
    if (choice.value !== "off" && "Notification" in window && Notification.permission !== "granted") {
      if ((await Notification.requestPermission()) !== "granted") choice.value = "off";
    }
    app.setNotifyLevel(choice.value);
    explain();
  } }, levels.map(([value, label]) => h("option", { value, selected: value === app.notifyLevel }, label)));
  const test = h("button", { class: "button", type: "button", onclick: () => {
    if (app.notifyLevel === "off") app.toast("Choose a level first.");
    else app.notify("Test from NetScope", "Alerts will look like this.");
  } }, "Send a test");
  explain();
  return panel("Desktop notifications", h("div", { class: "stack tight" }, h("label", { class: "field", for: "notify" }, "Tell me about"), h("div", { class: "row" }, choice, test), status));
}
