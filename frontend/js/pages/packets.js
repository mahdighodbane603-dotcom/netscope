// Looks inside saved packets with TShark: list, layers, bytes and conversations.

import { request } from "../api.js";
import { empty, head, loading, packetsLink, panel, setEmpty, whyEmpty } from "../components.js";
import { h, icon, setText } from "../dom.js";
import * as format from "../format.js";

const PAGE = 100;
const MAX_BYTES_SHOWN = 4096;
const DOWNLOAD = "https://www.wireshark.org/download.html";
const PRESETS = {
  "DNS": "dns",
  "Web without encryption": "http",
  "TLS greetings": "tls.handshake.type == 1",
  "New connections": "tcp.flags.syn == 1 && tcp.flags.ack == 0",
  "TCP problems": "tcp.analysis.flags",
  "ARP": "arp",
};
const LEVELS = { error: "Error", warning: "Warning", note: "Note" };

export function packets(app, id, filter = "") {
  const wanted = /^\d+$/.test(id) ? Number(id) : null;
  const element = h("div", { class: "stack" }, head("Packets"), h("section", { class: "panel" }, loading()));
  let shown;
  let inspector = null;

  const explain = (reason, ...more) => element.replaceChildren(
    head("Packets", "Look inside single packets, layer by layer."), h("section", { class: "panel" }, empty(reason)), ...more);

  async function load(session) {
    const [system, file] = await Promise.all([app.system(), request("GET", `/sessions/${session}/packet-file`)]);
    inspector = null;
    if (!system.tshark) {
      explain({
        title: "Packet inspection needs Wireshark",
        text: "NetScope uses TShark, which comes with the free program Wireshark, to explain what is inside a packet. Everything else works without it.",
        actions: [["Get Wireshark", DOWNLOAD], ["I installed it, look again", async () => { await app.system(true); await load(session); }]],
      });
    } else if (!file.kept) {
      const overview = protocolPanels(app, session);
      explain({
        title: "The packets of this session were not saved",
        text: "NetScope forgets packet contents unless you ask for them. Start a session with “Save packet contents” ticked to look inside.",
        actions: [["New session", "#/start", "primary"]],
      }, overview.element);
    } else {
      inspector = createInspector(app, session, filter, file, system);
      element.replaceChildren(...inspector.elements);
    }
  }

  return {
    element,
    update(state) {
      if (app.privacy) {
        if (shown === "privacy") return;
        shown = "privacy";
        explain({
          title: "Hidden by the privacy mask",
          text: "Packet contents can hold names and addresses in any form, so they cannot be masked reliably. Turn the mask off to look inside packets.",
          actions: [["Turn off the privacy mask", () => app.switchPrivacy()]],
        });
        return;
      }
      const session = wanted ?? state.session_id;
      if (!session || (wanted === null && !state.packets)) {
        shown = null;
        explain(whyEmpty(state));
        return;
      }
      if (session === shown) return;
      shown = session;
      load(session).catch((error) => {
        if (error.status === 401) app.fail(error);
        else explain({ title: "The packets could not be opened", text: error.message, actions: [["Try again", () => load(session)], ["All sessions", "#/history"]], failed: true });
      });
    },
  };
}

function createInspector(app, session, firstFilter, file, system) {
  const base = `/sessions/${session}`;
  let offset = 0;
  let latest = 0;
  let selected = null;

  const input = h("input", { type: "text", id: "display-filter", class: "mono", value: firstFilter, maxlength: 500, spellcheck: "false", autocomplete: "off", placeholder: "Wireshark display filter, for example: dns or ip.addr == 192.168.1.1", "aria-describedby": "filter-problem" });
  const problem = h("p", { id: "filter-problem", class: "problem", role: "alert", hidden: true });
  const body = h("tbody");
  const none = h("div");
  const waiting = loading();
  const status = h("span", { role: "status" });
  const back = h("button", { class: "button", type: "button", onclick: () => turn(-PAGE) }, "Previous");
  const next = h("button", { class: "button", type: "button", onclick: () => turn(PAGE) }, "Next");
  const table = h("div", { class: "table list" }, h("table", { class: "data packets" },
    h("thead", {}, h("tr", {}, ["No.", "Time", "From", "To", "Protocol", "Length", "Summary"].map((t) => h("th", { class: t === "Length" ? "number" : null }, t)))), body));
  const pager = h("div", { class: "pager" }, back, next, h("button", { class: "button", type: "button", onclick: () => load() }, "Refresh"), status);
  const detail = h("section", { class: "panel detail", "aria-label": "Selected packet" }, hint());
  const overview = protocolPanels(app, session);

  const apply = (text) => {
    input.value = text;
    offset = 0;
    history.replaceState(null, "", packetsLink(session, text));
    load();
  };

  async function load() {
    const ticket = ++latest;
    waiting.hidden = false;
    let page;
    try {
      page = await request("GET", `${base}/packets`, { query: { filter: input.value, offset, limit: PAGE } });
    } catch (error) {
      if (ticket !== latest) return;
      waiting.hidden = true;
      if (error.status === 422) {
        problem.hidden = false;
        input.setAttribute("aria-invalid", "true");
        setText(problem, error.message);
      } else app.fail(error);
      return;
    }
    if (ticket !== latest) return;
    waiting.hidden = problem.hidden = true;
    input.removeAttribute("aria-invalid");
    const count = page.items.length;
    table.hidden = pager.hidden = !count;
    setEmpty(none, count ? null : {
      title: input.value ? "No packet matches this filter" : "No packets were saved yet",
      text: input.value ? "The filter is valid, but nothing in this session fits it." : "They appear here as soon as traffic arrives.",
      actions: input.value ? [["Show all packets", () => apply("")]] : [["Refresh", load]],
    });
    body.replaceChildren(...page.items.map(createRow));
    back.disabled = offset === 0;
    next.disabled = !page.more;
    setText(status, `${format.count(offset + 1)}–${format.count(offset + count)}${page.more ? ", more follow" : ""}`);
  }

  function turn(by) {
    offset = Math.max(0, offset + by);
    load();
    table.scrollTop = 0;
  }

  function createRow(p) {
    const open = () => select(row, p);
    const row = h("tr", { onclick: open, "aria-current": p.number === selected ? "true" : null },
      h("td", {}, h("button", { class: "link", type: "button", "aria-label": `Packet ${p.number}` }, p.number)),
      h("td", {}, format.preciseClock(p.ts)), h("td", {}, p.source), h("td", {}, p.destination),
      h("td", {}, p.protocol), h("td", { class: "number" }, format.count(p.length)), h("td", { class: "info", title: p.info }, p.info));
    return row;
  }

  async function select(row, p) {
    selected = p.number;
    body.querySelector("[aria-current]")?.removeAttribute("aria-current");
    row.setAttribute("aria-current", "true");
    detail.replaceChildren(loading());
    let packet;
    try {
      packet = await request("GET", `${base}/packets/${p.number}`);
    } catch (error) {
      if (selected === p.number) detail.replaceChildren(empty({ title: "This packet could not be read", text: error.message, actions: [["Try again", () => select(row, p)]], failed: true }));
      return;
    }
    if (selected !== p.number) return;
    const hex = hexDump(packet.bytes);
    detail.replaceChildren(
      h("header", {}, h("h2", {}, `Packet ${p.number}`),
        p.stream !== null && h("div", { class: "row" },
          h("button", { class: "button", type: "button", onclick: () => follow(p) }, "Follow conversation"),
          h("button", { class: "button", type: "button", onclick: () => apply(`${p.transport}.stream == ${p.stream}`) }, "Only this conversation"))),
      h("div", { class: "layers" }, packet.layers.map((layer, i) => createField(layer, hex, i === packet.layers.length - 1))),
      hex.element);
    if (innerWidth < 1500) detail.scrollIntoView({ block: "start" }); // below the list on small screens
  }

  async function follow(p) {
    let talk;
    try {
      talk = await request("GET", `${base}/conversations/${p.transport}/${p.stream}`);
    } catch (error) {
      app.fail(error);
      return;
    }
    const parts = talk.parts.filter((part) => part.text);
    app.showDialog("Conversation",
      h("div", { class: "legend" }, h("span", {}, h("i", { class: "side0" }), `Sent by ${talk.client}`), h("span", {}, h("i", { class: "side1" }), `Sent by ${talk.server}`)),
      parts.length
        ? h("div", { class: "talk", tabindex: 0, role: "region", "aria-label": "Conversation text" }, parts.map((part) => h("pre", { class: `side${part.side}` }, part.text)))
        : empty({ title: "No contents were exchanged", text: "The packets of this conversation carry no data, or only their beginning was saved." }),
      h("p", { class: "muted small" }, `${talk.cut ? "Only the first 200 KB are shown. " : ""}A dot stands for a byte that is not text. Encrypted conversations consist mostly of dots.`));
    document.getElementById("dialog").classList.add("wide");
  }

  const openGui = h("button", { class: "button", type: "button", hidden: !system.wireshark, onclick: async () => {
    if (await app.act("POST", `${base}/wireshark`, { json: { filter: input.value } })) app.toast("Wireshark is opening with these packets.");
  } }, icon("open"), "Open in Wireshark");
  const remove = h("button", { class: "link", type: "button", onclick: async () => {
    if (!(await app.confirm("Delete the saved packets?", "The results of the session stay. Looking inside its packets will no longer be possible.", "Delete packets"))) return;
    if (await app.act("DELETE", `${base}/packet-file`)) app.reload();
  } }, "Delete them now");

  load();
  return {
    elements: [
      head("Packets", ["Saved on this computer, ", format.bytes(file.bytes), ". They are deleted ", h("strong", {}, format.date(file.delete_at)), ". ", remove], openGui),
      h("section", { class: "panel" },
        h("form", { class: "filter", onsubmit: (event) => { event.preventDefault(); apply(input.value.trim()); } },
          h("label", { for: "display-filter" }, "Display filter"), input, h("button", { class: "button primary", type: "submit" }, "Apply")),
        problem,
        h("div", { class: "chips" }, Object.entries(PRESETS).map(([label, text]) => h("button", { type: "button", onclick: () => apply(text) }, label)),
          h("button", { type: "button", onclick: () => apply("") }, "All packets"))),
      h("div", { class: "inspector" }, h("section", { class: "panel", "aria-label": "Packet list" }, waiting, none, table, pager), detail),
      overview.element,
    ],
  };
}

const hint = () => empty({ title: "No packet selected", text: "Choose a packet in the list to see its protocol layers and bytes." });

/** A protocol layer or one of its fields. Choosing it marks its bytes. */
function createField(field, hex, open = false) {
  const mark = () => hex.mark(field.pos, field.size);
  if (!field.fields.length) return h("button", { type: "button", class: "leaf", onclick: mark, onfocus: mark }, field.text);
  return h("details", { open }, h("summary", { onclick: mark, onfocus: mark }, field.text), field.fields.map((child) => createField(child, hex)));
}

function hexDump(digits) {
  const total = digits.length / 2;
  const shown = Math.min(total, MAX_BYTES_SHOWN);
  const hexes = [];
  const texts = [];
  const rows = [];
  for (let start = 0; start < shown; start += 16) {
    const row = { hex: [], text: [] };
    for (let i = start; i < Math.min(start + 16, shown); i += 1) {
      const digit = digits.slice(i * 2, i * 2 + 2);
      const value = parseInt(digit, 16);
      hexes.push(h("span", {}, digit));
      texts.push(h("span", {}, value >= 32 && value < 127 ? String.fromCharCode(value) : "·"));
      row.hex.push(hexes[i], i % 16 === 7 ? "  " : " ");
      row.text.push(texts[i]);
    }
    rows.push(h("div", {}, h("span", { class: "offset" }, start.toString(16).padStart(4, "0")), h("span", { class: "hex" }, row.hex), h("span", {}, row.text)));
  }
  return {
    element: h("div", {}, h("h3", {}, `Bytes (${format.count(total)} captured)`),
      h("div", { class: "bytes", tabindex: 0, role: "region", "aria-label": "Packet bytes" }, rows),
      total > shown && h("p", { class: "muted small" }, `Only the first ${format.count(shown)} bytes are shown.`)),
    mark(pos, size) {
      const inside = (i) => size > 0 && i >= pos && i < pos + size;
      hexes.forEach((span, i) => span.classList.toggle("on", inside(i)));
      texts.forEach((span, i) => span.classList.toggle("on", inside(i)));
      hexes[pos]?.scrollIntoView({ block: "nearest" });
    },
  };
}

function layerCell(row, most) {
  const bar = h("i");
  bar.style.width = `${(row.packets / most) * 100}%`;
  const cell = h("td", {}, h("span", {}, row.protocol), h("div", { class: "track" }, bar));
  cell.style.paddingLeft = `${row.depth * 14}px`;
  return cell;
}

/** TShark's overview of a session: protocols by layer, and what it noticed. */
export function protocolPanels(app, session) {
  const element = h("div", { class: "tiles", hidden: true });
  request("GET", `/sessions/${session}/protocols`, { query: { privacy: app.privacy } }).then((details) => {
    if (!details.available) return;
    const most = Math.max(...details.tree.map((row) => row.packets), 1);
    element.hidden = false;
    element.replaceChildren(
      panel("Protocol layers", h("div", { class: "table" }, h("table", { class: "data layers-table" },
        h("thead", {}, h("tr", {}, h("th", {}, "Protocol"), h("th", { class: "number" }, "Packets"), h("th", { class: "number" }, "Data"))),
        h("tbody", {}, details.tree.map((row) => h("tr", {},
          layerCell(row, most),
          h("td", { class: "number" }, format.count(row.packets)), h("td", { class: "number" }, format.bytes(row.bytes))))))), h("span", { class: "muted" }, "Found by TShark")),
      panel("What TShark noticed", details.notes.length
        ? h("div", { class: "table" }, h("table", { class: "data" },
          h("thead", {}, h("tr", {}, h("th", {}, "Level"), h("th", {}, "Protocol"), h("th", {}, "Remark"), h("th", { class: "number" }, "Times"))),
          h("tbody", {}, details.notes.slice(0, 20).map((note) => h("tr", {},
            h("td", {}, h("span", { class: `tag${note.level === "note" ? "" : " warn"}` }, LEVELS[note.level])), h("td", { class: "nowrap" }, note.protocol),
            h("td", {}, note.message), h("td", { class: "number" }, format.count(note.count)))))))
        : empty({ title: "Nothing unusual", text: "TShark found no errors or remarks in these packets." }),
      h("span", { class: "muted" }, "Often harmless")));
  }, () => {});
  return { element };
}

