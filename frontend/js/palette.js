// Quick search: jump to a page, device or alert, or start an action, from the keyboard.

import { deviceIcon, deviceName } from "./components.js";
import { h, icon } from "./dom.js";

const SHOWN = 14;

/** How well `item` fits every word that was typed. 0 means it does not. */
function fit(item, words) {
  const title = item.title.toLowerCase();
  const text = `${title} ${item.hint} ${item.more ?? ""}`.toLowerCase();
  if (!words.every((word) => text.includes(word))) return 0;
  return words.reduce((sum, word) => sum + (title.startsWith(word) ? 3 : title.includes(` ${word}`) ? 2 : 1), 0);
}

const go = (hash) => () => { location.hash = hash; };

/** Everything that can be found right now. `pages` are [name, label]. */
function collect(app, pages) {
  const { mode, status, session_id: session, devices = [], alerts = [] } = app.state;
  const dark = document.documentElement.dataset.theme === "dark";
  return [
    ...pages.map(([name, label]) => ({ symbol: name, title: label, hint: "Page", run: go(`#/${name}`) })),
    { symbol: "plus", title: "New session", hint: "Action", more: "start capture demo file pcap", run: go("#/start") },
    status === "running" && { symbol: "stop", title: "Stop the session", hint: "Action", run: () => app.act("POST", "/sessions/current/stop") },
    mode !== "idle" && { symbol: "download", title: "Export this session", hint: "Action", more: "pdf report json csv", run: () => app.exportSession(session) },
    { symbol: "radar", title: "Find devices on this network", hint: "Action", more: "scan ping", run: () => app.scan() },
    { symbol: "compare", title: "Compare two sessions", hint: "Action", run: go("#/compare") },
    { symbol: "mask", title: app.privacy ? "Turn off the privacy mask" : "Turn on the privacy mask", hint: "Action", more: "hide screenshot", run: () => app.switchPrivacy() },
    { symbol: dark ? "sun" : "moon", title: dark ? "Use light colours" : "Use dark colours", hint: "Action", more: "theme", run: () => app.setTheme(dark ? "light" : "dark") },
    ...devices.map((d) => ({ symbol: deviceIcon(d), title: deviceName(d), hint: d.ips[0] ?? "Device", more: `device ${d.ips.join(" ")} ${d.mac} ${d.vendor} ${d.hostname}`, run: go(`#/device/${session}/${d.mac}`) })),
    ...alerts.map((a) => ({ symbol: "alerts", title: a.title, hint: a.severity, more: `alert ${a.summary}`, run: () => app.openAlert(a.number) })),
  ].filter(Boolean);
}

export function openPalette(app, pages) {
  const dialog = document.getElementById("dialog");
  const items = collect(app, pages);
  let found = [];
  let active = 0;
  const list = h("ul", { id: "found", role: "listbox", "aria-label": "Results" });
  const none = h("p", { class: "muted", role: "status" });
  const input = h("input", {
    id: "find", type: "text", role: "combobox", autocomplete: "off", spellcheck: "false", maxlength: 100, placeholder: "Search pages, devices, alerts and actions",
    "aria-label": "Search", "aria-expanded": "true", "aria-controls": "found", "aria-autocomplete": "list", oninput: () => { active = 0; draw(); }, onkeydown: key,
  });

  function choose(item) {
    dialog.close();
    item.run();
  }

  function mark() {
    [...list.children].forEach((row, i) => row.setAttribute("aria-selected", i === active));
    const row = list.children[active];
    input.setAttribute("aria-activedescendant", row?.id ?? "");
    row?.scrollIntoView({ block: "nearest" });
  }

  function draw() {
    const text = input.value.trim();
    const words = text.toLowerCase().split(/\s+/).filter(Boolean);
    found = words.length
      ? items.map((item) => [fit(item, words), item]).filter(([score]) => score).sort((a, b) => b[0] - a[0]).slice(0, SHOWN).map(([, item]) => item)
      : items.filter((item) => ["Page", "Action"].includes(item.hint));
    if (words.length && app.state.packets) {
      const link = encodeURIComponent(text);
      found.push({ symbol: "connections", title: `Connections with “${text}”`, hint: "Search", run: go(`#/connections//${link}`) },
        { symbol: "dns", title: `DNS lookups with “${text}”`, hint: "Search", run: go(`#/dns//${link}`) });
    }
    list.hidden = !found.length;
    none.textContent = found.length ? "" : "Nothing found.";
    list.replaceChildren(...found.map((item, i) => h("li", { id: `found-${i}`, role: "option", onclick: () => choose(item), onpointermove: () => { if (active !== i) { active = i; mark(); } } },
      icon(item.symbol), h("span", {}, item.title), h("small", {}, item.hint))));
    mark();
  }

  function key(event) {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step && found.length) {
      event.preventDefault();
      active = (active + step + found.length) % found.length;
      mark();
    } else if (event.key === "Enter" && found[active]) {
      event.preventDefault();
      choose(found[active]);
    }
  }

  dialog.classList.remove("wide");
  dialog.classList.add("palette");
  dialog.addEventListener("close", () => dialog.classList.remove("palette"), { once: true });
  dialog.replaceChildren(h("h2", { id: "dialog-title", class: "visually-hidden" }, "Quick search"),
    h("div", { class: "entry" }, icon("search"), input, h("button", { class: "button small", type: "button", onclick: () => dialog.close() }, "Close")),
    none, list,
    h("p", { class: "keys muted small", "aria-hidden": "true" }, h("kbd", {}, "↑"), " ", h("kbd", {}, "↓"), " to move, ", h("kbd", {}, "Enter"), " to open, ", h("kbd", {}, "Esc"), " to close"));
  draw();
  dialog.showModal();
  input.focus();
}
