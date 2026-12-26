// Where internet traffic goes, on a map that is drawn from local files only.

import { request } from "../api.js";
import { dataPage, panel, setEmpty, simpleTable } from "../components.js";
import { h, reconcile, s, setText } from "../dom.js";
import * as format from "../format.js";

let world = null; // loaded once, but asked for again after a failure

async function loadWorld() {
  const response = await fetch("data/world.json");
  if (!response.ok) throw new Error("The map file is missing.");
  return response.json();
}

const size = (place) => place.bytes_sent + place.bytes_received;

/** Room for a name beside its circle, or null when it would cover another one. */
function spot(name, x, y, r, taken) {
  const width = name.length * 7.4;
  for (const left of [x + r + 4, x - r - 4 - width]) {
    const box = [left, y - 9, left + width, y + 9];
    if (box[0] > 0 && box[2] < 1000 && !taken.some((t) => box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1])) {
      taken.push(box);
      return box;
    }
  }
  return null;
}

export function map(app, id) {
  return dataPage(app, id, {
    title: "World map",
    text: "Internet traffic by the country an address is registered in. Looked up in a file on this computer, so nobody learns what you look at.",
    load: async (session) => {
      world ??= loadWorld().catch((error) => {
        world = null;
        throw error;
      });
      const [shapes, found] = await Promise.all([world, request("GET", `/sessions/${session}/destinations`, { query: { privacy: app.privacy } })]);
      return { shapes, ...found };
    },
    create() {
      const land = s("g", { class: "land" });
      const dots = s("g");
      const picture = s("svg", { "aria-hidden": "true" }, land, dots);
      const tip = h("div", { class: "tip", hidden: true });
      const canvas = h("div", { class: "world", role: "img" }, picture, tip);
      const none = h("div");
      const rows = h("tbody");
      const table = h("div", { class: "table countries-list" }, h("table", { class: "data countries" },
        h("thead", {}, h("tr", {}, h("th", {}, "Country"), h("th", { class: "number" }, "Addresses"), h("th", { class: "number" }, "Data"))), rows));
      const note = h("p", { class: "muted small" });
      const hosts = simpleTable(["Address", "Name", "Services", "Sent", "Received"], [3, 4]);
      const hostTitle = h("h2");
      const detail = h("section", { class: "panel" }, h("header", {}, hostTitle), hosts.element);
      let chosen = "";
      let data;

      const place = (p) => [((p.longitude + 180) / 360) * data.shapes.width, ((90 - p.latitude) / 180) * 500];
      function choose(code) {
        chosen = code;
        draw();
      }
      function draw() {
        const { shapes, places, unknown } = data;
        if (!land.childNodes.length) {
          picture.setAttribute("viewBox", `0 0 ${shapes.width} ${shapes.height}`);
          land.append(...shapes.countries.map((c) => s("path", { d: c.path, "data-code": c.code })));
        }
        if (!places.some((p) => p.code === chosen)) chosen = places[0]?.code ?? "";
        const largest = Math.max(...places.map(size), 1);
        for (const path of land.children) path.classList.toggle("seen", places.some((p) => p.code === path.dataset.code));
        // Large circles first, so small ones stay reachable on top.
        const taken = places.slice(0, 12).map((p) => { const [x, y] = place(p); return [x - 6, y - 6, x + 6, y + 6]; });
        dots.replaceChildren(...places.map((p, i) => {
          const [x, y] = place(p);
          const r = 4 + 22 * Math.sqrt(size(p) / largest);
          const label = i < 6 && spot(p.country, x, y, r, taken);
          return s("g", { class: p.code === chosen ? "dot on" : "dot", onclick: () => choose(p.code), onpointerenter: () => show(p, x, y), onpointerleave: () => { tip.hidden = true; } },
            s("circle", { cx: x, cy: y, r }), label && s("text", { x: label[0], y: y + 4 }, p.country));
        }));
        const total = places.reduce((sum, p) => sum + size(p), 0) + unknown.bytes;
        canvas.setAttribute("aria-label", `World map. ${places.slice(0, 5).map((p) => `${p.country} ${format.bytes(size(p))}`).join(", ")}. The table next to it has every country.`);
        reconcile(rows, places, (p) => p.code,
          (p) => h("tr", {}, h("td", {}, h("button", { class: "link", type: "button", onclick: () => choose(p.code) }, p.country)), h("td", { class: "number" }), h("td", { class: "number" })),
          (row, p) => {
            row.classList.toggle("on", p.code === chosen);
            row.querySelector("button").setAttribute("aria-pressed", p.code === chosen);
            setText(row.children[1], format.count(p.hosts));
            setText(row.children[2], `${format.bytes(size(p))} (${format.share(size(p), total)})`);
          });
        setText(note, [
          data.invented ? "The places are invented, because demo addresses belong to no country." : "A company can run servers in other countries than the one it is registered in, so read this as a hint.",
          unknown.hosts ? `${format.plural(unknown.hosts, "address").replace("addresss", "addresses")} with ${format.bytes(unknown.bytes)} could not be placed.` : "",
        ].filter(Boolean).join(" "));
        const current = places.find((p) => p.code === chosen);
        detail.hidden = !current;
        if (current) {
          setText(hostTitle, `Addresses in ${current.country}`);
          hosts.update(current.top.map((x) => [x.ip, x.name || "–", x.services.replaceAll(",", ", "), format.bytes(x.bytes_sent), format.bytes(x.bytes_received)]));
        }
      }
      function show(p, x, y) {
        const scale = canvas.clientWidth / data.shapes.width;
        tip.replaceChildren(h("strong", {}, p.country), h("div", {}, `${format.bytes(size(p))}, ${format.count(p.hosts)} ${p.hosts === 1 ? "address" : "addresses"}`));
        tip.hidden = false;
        const right = x * scale + 30 + tip.offsetWidth < canvas.clientWidth;
        tip.style.left = `${right ? x * scale + 16 : x * scale - tip.offsetWidth - 16}px`;
        tip.style.top = `${Math.max(0, y * scale - 20)}px`;
      }

      const content = h("div", { class: "stack" },
        h("div", { class: "split with-map" }, h("section", { class: "panel" }, canvas, note), panel("Countries", table), detail));
      return {
        element: h("div", {}, none, content),
        update(found) {
          data = found;
          content.hidden = !found.places.length;
          none.className = found.places.length ? "" : "panel";
          setEmpty(none, found.places.length ? null : {
            title: "No internet traffic to place",
            text: found.unknown.hosts ? "The addresses in this session are not assigned to a country." : "This session only contains traffic inside the local network.",
            actions: [["See the connections", "#/connections"]],
          });
          if (found.places.length) draw();
        },
      };
    },
  });
}
