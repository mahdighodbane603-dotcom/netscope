// Everything the user can set. Sections load and save on their own.

import { request } from "../api.js";
import { head, panel } from "../components.js";
import { h } from "../dom.js";
import * as format from "../format.js";

export function settings(app) {
  return {
    element: h("div", { class: "stack" },
      head("Settings", "Stored on this computer. Changes apply at once."),
      h("div", { class: "settings" }, storedData(app), knownDevices(app), appearance(app))),
    update() {},
  };
}

function storedData(app) {
  const days = h("input", { type: "number", id: "retention", min: 0, max: 3650, required: true, "aria-describedby": "retention-help" });
  request("GET", "/settings").then((x) => { days.value = x.retention_days; }, app.fail);
  async function save(event) {
    event.preventDefault();
    const wanted = Number(days.value);
    if (await app.act("PUT", "/settings", { json: { retention_days: wanted } })) {
      app.toast(wanted ? `Sessions older than ${format.plural(wanted, "day")} are now deleted automatically.` : "Sessions are now kept until you delete them.");
    }
  }
  return panel("Stored sessions", h("form", { class: "stack tight", onsubmit: save },
    h("label", { class: "field", for: "retention" }, "Delete sessions after this many days"),
    h("div", { class: "row" }, days, h("button", { class: "button", type: "submit" }, "Save")),
    h("p", { class: "muted small", id: "retention-help" }, "Use 0 to keep everything. Lowering the number deletes older sessions at once.")));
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
