// The bandwidth chart and the horizontal bars, drawn as SVG and HTML.

import { h, reconcile, s, setText } from "./dom.js";
import * as format from "./format.js";

const SERIES = [
  { key: "download", label: "Download", color: "var(--series-1)" },
  { key: "upload", label: "Upload", color: "var(--series-2)" },
  { key: "local", label: "Local", color: "var(--series-3)" },
];
const MARGIN = { top: 24, right: 8, bottom: 24, left: 72 };

/** A round number of bits at or above `max`, split into four steps. */
function niceScale(max) {
  const target = Math.max(max * 8, 1000) / 4;
  const power = 10 ** Math.floor(Math.log10(target));
  const step = [1, 2, 2.5, 5, 10].map((n) => n * power).find((n) => n >= target);
  return { top: (step * 4) / 8, step: step / 8 };
}

const TIME_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];

/** Round clock times between `start` and `end`, at most `most` of them. */
function timeTicks(start, end, most) {
  const step = TIME_STEPS.find((n) => (end - start) / n <= most) ?? Math.ceil((end - start) / most / 604800) * 604800;
  const zone = new Date(start * 1000).getTimezoneOffset() * 60;
  const ticks = [];
  for (let t = Math.ceil((start - zone) / step) * step + zone; t <= end; t += step) ticks.push(t);
  return ticks.length ? ticks : [start];
}

/** A small line without axes, for a value that is printed next to it. */
export function sparkline(path, values, width, height) {
  const top = Math.max(...values, 1);
  const point = (v, i) => `${((i * width) / (values.length - 1)).toFixed(1)},${(height - 2 - (v / top) * (height - 4)).toFixed(1)}`;
  path.setAttribute("d", values.length > 1 ? `M${values.map(point).join("L")}` : `M0,${height - 2}H${width}`);
}

export class BandwidthChart {
  #data;
  #alerts = [];
  #hover = null;

  constructor({ onAlert }) {
    this.onAlert = onAlert;
    this.plot = h("div", { class: "chart", role: "img", tabindex: "0" });
    this.tip = h("div", { class: "tip", hidden: true });
    this.rows = h("tbody");
    this.details = h("details", { class: "as-table", ontoggle: () => this.#table() },
      h("summary", {}, "Show as table"),
      h("div", { class: "table" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, h("th", {}, "Time"), SERIES.map((x) => h("th", { class: "number" }, x.label)))),
        this.rows)));
    this.legend = h("div", { class: "legend" },
      SERIES.map((x) => {
        const key = h("i");
        key.style.background = x.color;
        return h("span", {}, key, x.label);
      }),
      h("span", {}, h("i", { class: "mark" }), "Alert"));
    this.element = h("div", {}, this.plot, this.details);
    this.plot.addEventListener("pointermove", (event) => {
      this.#hover = event.clientX - this.plot.getBoundingClientRect().left;
      this.#pointer();
    });
    this.plot.addEventListener("pointerleave", () => this.#leave());
    this.plot.addEventListener("blur", () => this.#leave());
    this.plot.addEventListener("keydown", (event) => this.#key(event));
    new ResizeObserver(() => this.#draw()).observe(this.plot);
  }

  update(series, alerts) {
    this.#data = series;
    this.#alerts = alerts;
    this.#draw();
    this.#table();
  }

  #x(time) {
    const { times, step } = this.#data;
    const span = Math.max(times.at(-1) - times[0], step);
    return MARGIN.left + ((time - times[0]) / span) * (this.width - MARGIN.left - MARGIN.right);
  }

  #y(value) {
    return MARGIN.top + (1 - value / this.scale.top) * (this.height - MARGIN.top - MARGIN.bottom);
  }

  #draw() {
    this.width = this.plot.clientWidth;
    this.height = this.plot.clientHeight;
    if (!this.width || !this.#data) return;
    const { times } = this.#data;
    this.scale = niceScale(Math.max(...SERIES.flatMap((x) => this.#data[x.key])));

    const grid = [0, 1, 2, 3, 4].map((i) => {
      const y = this.#y(i * this.scale.step);
      return [
        s("line", { x1: MARGIN.left, x2: this.width - MARGIN.right, y1: y, y2: y, stroke: i ? "var(--grid)" : "var(--axis)" }),
        s("text", { x: MARGIN.left - 10, y: y + 4, "text-anchor": "end" }, format.rate(i * this.scale.step)),
      ];
    });

    const long = times.at(-1) - times[0] > 86400;
    const axis = timeTicks(times[0], times.at(-1), Math.max(2, Math.floor(this.width / (long ? 170 : 120)))).map((time) => {
      const x = this.#x(time);
      const edge = long ? 70 : 30;
      const anchor = x - MARGIN.left < edge ? "start" : this.width - x < edge ? "end" : "middle";
      return s("text", { x, y: this.height - 5, "text-anchor": anchor }, long ? format.date(time) : format.clock(time));
    });

    const lines = SERIES.map((x) => {
      const points = times.map((time, i) => `${this.#x(time).toFixed(1)},${this.#y(this.#data[x.key][i]).toFixed(1)}`);
      const base = this.#y(0);
      return [
        x.key === "download" && s("path", { d: `M${this.#x(times[0])},${base}L${points.join("L")}L${this.#x(times.at(-1))},${base}Z`, fill: x.color, "fill-opacity": 0.1 }),
        s("path", { d: `M${points.join("L")}`, fill: "none", stroke: x.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }),
      ];
    });

    const visible = this.#alerts.filter((a) => a.first_seen >= times[0] && a.first_seen <= times.at(-1) + this.#data.step);
    const markers = visible.map((alert) => {
      const x = Math.min(this.#x(alert.first_seen), this.width - MARGIN.right);
      return s("g", { class: "marker", onclick: () => this.onAlert(alert) },
        s("line", { x1: x, x2: x, y1: 14, y2: this.height - MARGIN.bottom, stroke: `var(--${alert.severity})`, "stroke-width": 1 }),
        s("rect", { x: x - 5, y: 5, width: 10, height: 10, rx: 1.5, transform: `rotate(45 ${x} 10)`, fill: `var(--${alert.severity})`, stroke: "var(--surface)", "stroke-width": 2 }),
        s("rect", { x: x - 12, y: 0, width: 24, height: 24, fill: "transparent" }),
        s("title", {}, alert.title));
    });

    this.cursor = s("g");
    const latest = SERIES.map((x) => `${x.label} ${format.rate(this.#data[x.key].at(-1))}`).join(", ");
    this.plot.setAttribute("aria-label", `Bandwidth over time. Latest: ${latest}. Use the arrow keys to read values.`);
    this.plot.replaceChildren(s("svg", { "aria-hidden": "true" }, grid, axis, lines, markers, this.cursor), this.tip);
    this.#pointer();
  }

  #pointer() {
    if (this.#hover === null || !this.#data) return;
    const { times } = this.#data;
    const share = (this.#hover - MARGIN.left) / (this.width - MARGIN.left - MARGIN.right);
    const index = Math.max(0, Math.min(times.length - 1, Math.round(share * (times.length - 1))));
    const x = this.#x(times[index]);
    this.cursor.replaceChildren(
      s("line", { x1: x, x2: x, y1: MARGIN.top, y2: this.height - MARGIN.bottom, stroke: "var(--axis)" }),
      ...SERIES.map((v) => s("circle", { cx: x, cy: this.#y(this.#data[v.key][index]), r: 4, fill: v.color, stroke: "var(--surface)", "stroke-width": 2 })));
    const nearby = this.#alerts.filter((a) => Math.abs(this.#x(a.first_seen) - x) < 10).slice(0, 3);
    this.tip.replaceChildren(
      h("strong", {}, format.clock(times[index])),
      h("table", {}, h("tbody", {}, SERIES.map((v) => h("tr", {}, h("td", {}, v.label), h("td", {}, format.rate(this.#data[v.key][index])))))),
      ...nearby.map((a) => h("div", {}, `Alert: ${a.title}`)));
    this.tip.hidden = false;
    const room = this.width - x > this.tip.offsetWidth + 20;
    this.tip.style.left = `${room ? x + 12 : x - this.tip.offsetWidth - 12}px`;
  }

  #key(event) {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!step || !this.#data) return;
    event.preventDefault();
    const width = this.width - MARGIN.left - MARGIN.right;
    const from = this.#hover ?? this.width - MARGIN.right;
    this.#hover = Math.max(MARGIN.left, Math.min(this.width - MARGIN.right, from + (step * width) / (this.#data.times.length - 1)));
    this.#pointer();
  }

  #leave() {
    this.#hover = null;
    this.tip.hidden = true;
    this.cursor?.replaceChildren();
  }

  #table() {
    if (!this.details.open || !this.#data) return;
    const { times } = this.#data;
    this.rows.replaceChildren(...times.map((time, i) =>
      h("tr", {}, h("td", {}, format.clock(time)), SERIES.map((x) => h("td", { class: "number" }, format.rate(this.#data[x.key][i]))))).reverse());
  }
}

/** Horizontal bars. Items: { key, name, value, text, detail }. */
export function updateBars(container, items) {
  const largest = Math.max(...items.map((item) => item.value), 1);
  reconcile(container, items, (item) => item.key,
    () => h("div", { class: "bar" }, h("span", { class: "name" }), h("span", { class: "value" }), h("div", { class: "track" }, h("div", { class: "fill" }))),
    (row, item) => {
      setText(row.children[0], item.name);
      setText(row.children[1], item.text);
      row.title = item.detail;
      row.querySelector(".fill").style.width = `${(item.value / largest) * 100}%`;
    });
}
