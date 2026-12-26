// What was readable on the way and what was not: TLS versions, plain services, DNS.

import { request } from "../api.js";
import { barPanel, dataPage, panel, recordTable, simpleTable } from "../components.js";
import { h, setText } from "../dom.js";
import * as format from "../format.js";

const VERSIONS = { 768: "SSL 3.0", 769: "TLS 1.0", 770: "TLS 1.1", 771: "TLS 1.2", 772: "TLS 1.3" };

const tlsTable = (session, { nameOf, ...options }) => recordTable({
  path: `/sessions/${session}/tls`,
  searchLabel: "Search name or address",
  nothing: { title: "No TLS greeting was seen", text: "NetScope reads the start of encrypted connections. Connections that were already open, and QUIC, do not show one." },
  sorts: { connections: "Most connections", oldest: "Oldest version first", recent: "Most recent" },
  columns: [
    { label: "Server name", value: (r) => r.name || "hidden" },
    { label: "Address", value: (r) => r.server_ip },
    { label: "Port", value: (r) => r.server_port },
    { label: "Asked by", value: (r) => nameOf(session, r.client_ip) || r.client_ip, title: (r) => r.client_ip },
    { label: "Version", value: (r) => (r.version && r.version < 771 ? h("span", { class: "tag warn" }, VERSIONS[r.version]) : VERSIONS[r.version] ?? "not seen") },
    { label: "Connections", number: true, value: (r) => format.count(r.connections) },
    { label: "Last seen", value: (r) => format.clock(r.last_seen), title: (r) => format.date(r.last_seen) },
  ],
  ...options,
});

export function encryption(app, id) {
  return dataPage(app, id, {
    title: "Encryption",
    text: "What others on the way could read, and what they could not. NetScope never decrypts anything: it reads the open greeting before encryption starts.",
    load: (session) => request("GET", `/sessions/${session}/encryption`, { query: { privacy: app.privacy } }),
    create(session) {
      const versions = barPanel("TLS versions", h("span", { class: "muted" }, "Connections"));
      const quic = h("p", { class: "muted small" });
      versions.element.append(quic);
      const readable = simpleTable(["Service", "Data", "Why it matters"], [1]);
      const plain = h("p");
      const encrypted = simpleTable(["Device", "Service", "Run by", "Data"], [3]);
      const names = tlsTable(session, app.tableOptions);
      return {
        element: h("div", { class: "stack" },
          h("div", { class: "tiles" }, versions.element, panel("Readable services", readable.element),
            panel("Who can see your DNS lookups", h("div", { class: "stack tight" }, plain, encrypted.element))),
          panel("Encrypted connections by name", names.element)),
        update(facts) {
          versions.update(facts.tls.versions.map((v) => ({
            key: v.version, name: v.version + (v.outdated ? ", outdated" : ""), value: v.connections, text: format.count(v.connections), detail: format.plural(v.connections, "connection"),
          })), { title: "No TLS greeting yet", text: "Open a website. Only the start of a connection shows its version." });
          setText(quic, facts.quic_bytes ? `Another ${format.bytes(facts.quic_bytes)} used QUIC, which is always encrypted with TLS 1.3 and hides its greeting.` : "");
          readable.update(facts.readable.map((r) => [r.service, format.bytes(r.bytes), r.why]),
            { title: "Nothing readable was seen", text: "No device used HTTP, FTP, Telnet or a similar service without encryption." });
          setText(plain, facts.dns.queries
            ? `${format.plural(facts.dns.clients, "device")} sent ${format.count(facts.dns.queries)} ${facts.dns.queries === 1 ? "lookup" : "lookups"} in readable form. Your network and your provider can see these names.`
            : "No readable lookups were seen.");
          encrypted.update(facts.dns.encrypted.map((r) => [app.nameOf(session, r.client_ip) || r.client_ip, r.service, r.provider || r.server_name || r.server_ip, format.bytes(r.bytes)]),
            { title: "No encrypted DNS was recognised", text: "NetScope knows DNS over TLS and QUIC by their port, and DNS over HTTPS by the addresses and names of well-known providers." });
        },
        refresh: () => names.load(),
      };
    },
  });
}
