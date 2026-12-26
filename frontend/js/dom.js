// Tiny helpers for building the page.
//
// Host names and DNS names come from the network, so an attacker can choose
// them. Text only ever enters the page as text nodes; innerHTML is never used.

const SVG = "http://www.w3.org/2000/svg";

function build(element, attributes, children) {
  for (const [name, value] of Object.entries(attributes ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else element.setAttribute(name, value === true ? "" : value);
  }
  element.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
  return element;
}

export const h = (tag, attributes, ...children) => build(document.createElement(tag), attributes, children);
export const s = (tag, attributes, ...children) => build(document.createElementNS(SVG, tag), attributes, children);

/** Changes text only when needed, so selections survive the updates. */
export function setText(element, text) {
  if (element.textContent !== String(text)) element.textContent = text;
}

/**
 * Makes the children of `parent` match `items`, reusing the element of every
 * key. Open details, focus and hover survive the update that arrives each second.
 */
export function reconcile(parent, items, keyOf, create, update) {
  const existing = new Map([...parent.children].map((child) => [child.dataset.key, child]));
  let position = parent.firstElementChild;
  for (const item of items) {
    const key = String(keyOf(item));
    let element = existing.get(key);
    if (element) existing.delete(key);
    else {
      element = create(item);
      element.dataset.key = key;
    }
    update(element, item);
    if (element === position) position = position.nextElementSibling;
    else parent.insertBefore(element, position);
  }
  for (const leftover of existing.values()) leftover.remove();
}

const ICONS = {
  overview: "M3 13h4l3-8 4 14 3-6h4",
  alerts: "M12 3 2.5 20h19zM12 10v4M12 17v.1",
  devices: "M3 5h13v9H3zM7 18h5M18 9h3v10h-5v-3",
  connections: "M7 7h12l-3-3M17 17H5l3 3",
  dns: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5",
  assistant: "M4 5h16v11H11l-5 4v-4H4zM8.5 10.5v.1M12 10.5v.1M15.5 10.5v.1",
  history: "M12 7v5l3 2M4 12a8 8 0 1 0 2.5-5.8L4 8M4 4v4h4",
  map: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3.5 6 3.5 9s-.5 6-3.5 9c-3-3-3.5-6-3.5-9s.5-6 3.5-9z",
  encryption: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2",
  rules: "M12 4a5 5 0 0 0-5 5c0 5-2 6-2 7h14c0-1-2-2-2-7a5 5 0 0 0-5-5zM10 19.5h4",
  download: "M12 4v10M8 10.5l4 4 4-4M5 19h14",
  plus: "M12 5v14M5 12h14",
  stop: "M7 7h10v10H7z",
  moon: "M20 14A8.5 8.5 0 0 1 10 4a8.5 8.5 0 1 0 10 10z",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.4 1.4M17.6 17.6 19 19M19 5l-1.4 1.4M6.4 17.6 5 19",
  mask: "M3 12s3.5-6 9-6 9 6 9 6-3.5 6-9 6-9-6-9-6zM4 20 20 4",
  play: "M7 5v14l11-7z",
  file: "M6 3h8l4 4v14H6zM14 3v4h4M9 13h6M9 17h6",
  antenna: "M12 12v9M8.5 15.5a5 5 0 1 1 7 0M5.5 18.5a9 9 0 1 1 13 0",
  radar: "M12 12 18 6M12 3a9 9 0 1 0 9 9M12 7.5a4.5 4.5 0 1 0 4.5 4.5",
  close: "M6 6l12 12M18 6 6 18",
  packets: "M4 5h16v14H4zM4 10h16M9 10v9M12.5 14h4",
  open: "M10 5H5v14h14v-5M14 4h6v6M20 4l-9 9",
  menu: "M4 7h16M4 12h16M4 17h16",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5",
  wifi: "M3 9.5a13 13 0 0 1 18 0M6.5 13a8 8 0 0 1 11 0M10 16.5a3 3 0 0 1 4 0M12 19.5v.1",
  ethernet: "M5 4h14v11h-3v4H8v-4H5zM9 8v3M12 8v3M15 8v3",
  virtual: "M4 7l8-4 8 4-8 4zM4 12l8 4 8-4M4 17l8 4 8-4",
  loopback: "M7 8h9a4 4 0 0 1 0 8H8M11 13l-3 3 3 3",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5",
  pencil: "M4 20l1-4L16 5l3 3L8 19zM13.5 7.5l3 3",
  chevron: "M9 6l6 6-6 6",
  compare: "M4 8h13l-3-3M20 16H7l3 3",
  router: "M3 13h18v6H3zM7 16v.1M11 16v.1M7 13V6M17 13V6",
  laptop: "M5 5h14v10H5zM2.5 19h19",
  phone: "M8 3h8v18H8zM11 18h2",
  tv: "M3 5h18v11H3zM8 20h8",
  printer: "M7 9V4h10v5M7 17H4V9h16v8h-3M7 14h10v6H7z",
  server: "M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5v.1M7.5 16.5v.1",
  speaker: "M7 3h10v18H7zM12 11.5a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 7v.1",
  thermostat: "M10 5a2 2 0 0 1 4 0v8.5a4.5 4.5 0 1 1-4 0zM12 9v8",
  camera: "M4 6h16v10H4zM12 8.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM12 16v4M8 20h8",
  chip: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  other: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM4 12h16",
};

export const icon = (name) =>
  s("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, s("path", { d: ICONS[name] }));
