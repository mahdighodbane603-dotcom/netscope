// The guided start: choose an adapter while watching its traffic, then choose
// between finding devices and capturing traffic.

import { request } from "../api.js";
import { sparkline } from "../charts.js";
import { empty, loading } from "../components.js";
import { h, icon, s, setText } from "../dom.js";
import * as format from "../format.js";

const POLL_EVERY = 1000;
const HISTORY = 40;
const KINDS = { wifi: "Wi-Fi", ethernet: "Cable", virtual: "Virtual adapter", loopback: "This computer only", other: "Other adapter" };

export function start(app) {
  let adapters = new Map(); // id -> { element, radio, history, last }
  let chosen = "";
  let timer = 0;
  let network = "";
  const keepBox = (name) => h("input", { type: "checkbox", id: `keep-${name}`, "aria-describedby": `keep-${name}-help` });
  const keep = { live: keepBox("live"), demo: keepBox("demo"), file: keepBox("file") };
  const keepLine = (name) => h("div", { class: "option" }, keep[name], h("label", { for: `keep-${name}` }, "Save packet contents to look inside them"),
    h("small", { id: `keep-${name}-help` }, "Stays on this computer and is deleted automatically."));
  const list = h("fieldset", { class: "adapters" }, h("legend", { class: "visually-hidden" }, "Network adapter"), loading());
  const range = h("dd", {}, "one ping to each address of your local network, 254 at most");
  const scan = h("button", { class: "button primary", type: "button", disabled: true, onclick: () => app.scan(chosen) }, "Find devices");
  const capture = h("button", { class: "button primary", type: "button", disabled: true, onclick: () => app.start({ mode: "live", interface: chosen, keep_packets: keep.live.checked }) }, "Capture traffic");
  const file = h("input", { type: "file", id: "pcap-file", accept: ".pcap,.pcapng,.cap", class: "visually-hidden", tabindex: -1, "aria-label": "Capture file", onchange: () => app.openFile(file.files[0], keep.file.checked) });

  const facts = (rows) => h("dl", {}, rows.map(([name, value]) => [h("dt", {}, name), value instanceof Node ? value : h("dd", {}, value)]));
  const choice = (symbol, title, text, rows, button, extra) => h("section", { class: "panel choice" }, h("h3", {}, icon(symbol), title), h("p", {}, text), facts(rows), extra, button);

  const element = h("div", { class: "guide" },
    h("div", { class: "intro" }, h("h1", { tabindex: -1 }, "See what your network is doing"),
      h("p", {}, "NetScope shows who is on your network and who talks to whom, and explains anything unusual in plain language. Everything stays on this computer.")),
    h("section", { class: "step" }, h("h2", {}, "1. Choose a network adapter"),
      h("p", {}, "The line shows what each one carries right now. The right one moves when you open a website."), list),
    h("section", { class: "step" }, h("h2", {}, "2. Choose what you want to know"),
      h("p", {}, "You can do one after the other. Both only look; neither changes anything on your network."),
      h("div", { class: "choices" },
        choice("radar", "Find devices", "Who is on my network?", [
          ["Takes", "about 10 seconds"],
          ["Sends", range],
          ["Shows", "every device that answers, with its address and manufacturer"],
          ["Does not show", "what the devices are doing"],
        ], scan),
        choice("antenna", "Capture traffic", "What is happening right now?", [
          ["Takes", "as long as you like, until you press Stop"],
          ["Sends", "nothing, it only listens"],
          ["Shows", "connections, DNS lookups, bandwidth and alerts for this computer, plus what others announce to everyone"],
          ["Does not show", "private traffic between other devices, because it never reaches this computer"],
        ], capture, keepLine("live")))),
    h("section", { class: "step" }, h("h2", {}, "Or start without your own network"),
      h("p", {}, "Useful for a first look, or to examine a recording from somewhere else."),
      h("div", { class: "choices" },
        h("section", { class: "panel choice" }, h("h3", {}, icon("play"), "Try the demo"),
          h("p", {}, "An invented home network with a story that sets off every kind of alert."), keepLine("demo"),
          h("button", { class: "button", type: "button", onclick: () => app.start({ mode: "demo", keep_packets: keep.demo.checked }) }, "Start demo")),
        h("section", { class: "panel choice" }, h("h3", {}, icon("file"), "Open a capture file"),
          h("p", {}, "PCAP or PCAPNG, up to 500 MB, for example from Wireshark. You can also drop it anywhere on this page."), keepLine("file"), file,
          h("button", { class: "button", type: "button", onclick: () => file.click() }, "Choose file")))));

  function choose(id) {
    chosen = id;
    scan.disabled = capture.disabled = false;
    readRange();
  }

  async function readRange() {
    const id = chosen;
    try {
      const target = await request("GET", "/discovery", { query: { interface: id } });
      if (id !== chosen) return;
      network = app.privacy ? "your local network" : target.network;
      setText(range, `one ping to each address in ${network}`);
    } catch (error) {
      if (id !== chosen) return;
      if (error.status === 401) app.fail(error);
      scan.disabled = true;
      setText(range, error.message);
    }
  }

  function createAdapter(adapter) {
    const radio = h("input", { type: "radio", name: "adapter", value: adapter.id, onchange: () => choose(adapter.id) });
    const path = s("path");
    const rate = h("output", { class: "small" }, "measuring");
    const element = h("label", { class: "adapter" }, radio, icon(adapter.kind),
      h("span", {}, h("strong", {}, adapter.name), adapter.recommended && [" ", h("span", { class: "tag good" }, "Recommended")],
        h("small", {}, [KINDS[adapter.kind], adapter.ip, adapter.recommended ? "carries your internet connection" : !adapter.connected && "not connected"].filter(Boolean).join(", "))),
      s("svg", { class: "spark", viewBox: "0 0 150 30", preserveAspectRatio: "none", "aria-hidden": "true" }, path), rate);
    return { element, radio, path, rate, history: [], last: null };
  }

  function draw(found) {
    const usual = found.filter((a) => a.recommended || (a.connected && !["virtual", "loopback"].includes(a.kind)));
    const rest = found.filter((a) => !usual.includes(a));
    adapters = new Map(found.map((a) => [a.id, createAdapter(a)]));
    const elements = (some) => some.map((a) => adapters.get(a.id).element);
    list.replaceChildren(list.firstElementChild, ...elements(usual),
      ...(rest.length ? [h("details", { class: "fold", open: !usual.length }, h("summary", {}, `Show ${rest.length === 1 ? "one more adapter" : `${rest.length} more adapters`}`), h("div", { class: "adapters" }, elements(rest)))] : []));
    const first = found.find((a) => a.id === chosen) ?? found.find((a) => a.recommended) ?? usual[0];
    if (first) {
      adapters.get(first.id).radio.checked = true;
      choose(first.id);
    }
  }

  async function poll(refresh = false) {
    clearTimeout(timer);
    let found;
    try {
      found = await request("GET", "/interfaces", { query: { privacy: app.privacy, refresh } });
    } catch (error) {
      if (error.status === 401) app.fail(error);
      else list.replaceChildren(list.firstElementChild, empty({ title: "The adapters could not be read", text: error.message, actions: [["Try again", () => poll(true)]], failed: true }));
      return;
    }
    if (!found.length) {
      const system = await app.system().catch(() => null);
      list.replaceChildren(list.firstElementChild, empty({
        title: "No network adapter was found",
        text: system?.capture_problem || "Connect to a network and look again. On Windows, capturing traffic also needs Npcap from npcap.com. The demo and capture files work without it.",
        actions: [["Look again", () => poll(true)]],
      }));
      return;
    }
    if (found.some((a) => !adapters.has(a.id)) || found.length !== adapters.size) draw(found);
    const now = performance.now();
    for (const { id, bytes_total: total } of found) {
      const adapter = adapters.get(id);
      if (adapter.last) {
        const speed = Math.max(0, (total - adapter.last.total) / ((now - adapter.last.now) / 1000));
        adapter.history = [...adapter.history, speed].slice(-HISTORY);
        sparkline(adapter.path, adapter.history, 150, 30);
        setText(adapter.rate, speed < 1 ? "quiet" : format.rate(speed));
      }
      adapter.last = { total, now };
    }
    if (element.isConnected) timer = setTimeout(poll, POLL_EVERY);
  }
  setTimeout(() => poll(true)); // after the page is part of the document

  return { element, update() {} };
}

export function locked() {
  return {
    element: h("div", { class: "guide" }, h("div", { class: "intro" }, h("h1", {}, "Open NetScope with its start link"),
      h("p", {}, "For your privacy, the dashboard only opens with the link that NetScope prints in the terminal. It changes each time NetScope starts, so an old bookmark or tab stops working."))),
    update() {},
  };
}
