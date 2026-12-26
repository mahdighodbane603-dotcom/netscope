// Everything the user can set. Sections load and save on their own.

import { request } from "../api.js";
import { head, panel } from "../components.js";
import { h } from "../dom.js";
import * as format from "../format.js";

export function settings(app) {
  return {
    element: h("div", { class: "stack" },
      head("Settings", "Stored on this computer. Changes apply at once."),
      h("div", { class: "settings" }, h("div", { class: "stack" }, storedData(app), knownDevices(app)),
        h("div", { class: "stack" }, wiresharkStatus(app), appearance(app), about(app)))),
    update() {},
  };
}

function storedData(app) {
  const days = h("input", { type: "number", id: "retention", min: 0, max: 3650, required: true, "aria-describedby": "retention-help" });
  const hours = h("input", { type: "number", id: "packet-hours", min: 1, max: 168, required: true, "aria-describedby": "hours-help" });
  request("GET", "/settings").then((x) => { days.value = x.retention_days; hours.value = x.packet_hours; }, app.fail);
  async function save(event) {
    event.preventDefault();
    const wanted = Number(days.value);
    if (await app.act("PUT", "/settings", { json: { retention_days: wanted, packet_hours: Number(hours.value) } })) {
      app.toast(wanted ? `Sessions older than ${format.plural(wanted, "day")} are now deleted automatically.` : "Sessions are now kept until you delete them.");
    }
  }
  return panel("Stored sessions", h("form", { class: "stack tight", onsubmit: save },
    h("label", { class: "field", for: "retention" }, "Delete sessions after this many days"),
    h("div", {}, days),
    h("p", { class: "muted small", id: "retention-help" }, "Use 0 to keep everything. Lowering the number deletes older sessions at once."),
    h("label", { class: "field", for: "packet-hours" }, "Delete saved packet contents after this many hours"),
    h("div", {}, hours),
    h("p", { class: "muted small", id: "hours-help" }, "Only for sessions where you chose to save them. At most 168 hours, one week."),
    h("div", {}, h("button", { class: "button", type: "submit" }, "Save"))));
}

function wiresharkStatus(app) {
  const text = h("p", { role: "status" }, "Looking for Wireshark…");
  async function look(refresh) {
    try {
      const system = await app.system(refresh);
      text.replaceChildren(system.tshark
        ? `TShark ${system.tshark} was found${system.wireshark ? ", and the Wireshark window can be opened from the Packets page." : ", but not the Wireshark window."}`
        : "Not found. NetScope works without it, but cannot look inside packets.");
    } catch (error) {
      app.fail(error);
    }
  }
  look(false);
  return panel("Wireshark", h("div", { class: "stack tight" }, text,
    h("div", { class: "row" }, h("button", { class: "button", type: "button", onclick: () => look(true) }, "Look again"),
      h("a", { href: "https://www.wireshark.org/download.html", target: "_blank", rel: "noreferrer" }, "Get Wireshark"))));
}

function knownDevices(app) {
  return panel("Known devices", h("div", { class: "stack tight" },
    h("p", {}, "NetScope remembers every device it has seen on your network, with the name you gave it. That is how it notices a new one."),
    h("div", {}, h("button", { class: "button danger", type: "button", onclick: () => app.forgetDevices() }, "Forget known devices")),
    h("p", { class: "muted small" }, "Useful after moving to another network.")));
}

function appearance(app) {
  const choice = h("select", { id: "theme", onchange: () => app.setTheme(choice.value) },
    [["system", "Same as the system"], ["light", "Light"], ["dark", "Dark"]].map(([value, label]) =>
      h("option", { value, selected: value === (localStorage.getItem("netscope-theme") ?? "system") }, label)));
  return panel("Appearance", h("div", { class: "stack tight" }, h("label", { class: "field", for: "theme" }, "Colours"), h("div", {}, choice)));
}

function about(app) {
  const version = h("strong", {}, "NetScope");
  app.system().then((system) => { version.textContent = `NetScope ${system.version}`; }, app.fail);
  return panel("About", h("div", { class: "stack tight" }, h("p", {}, version, " runs on this computer only, without an account or tracking."),
    h("p", {}, h("kbd", {}, "Ctrl"), " ", h("kbd", {}, "K"), " or ", h("kbd", {}, "/"), " searches pages, devices, alerts and actions.")));
}
