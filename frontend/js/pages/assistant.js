// The Assistant page: ask, approve what goes to a cloud model, read the answer
// together with the data it is based on.

import { request } from "../api.js";
import { deviceName, empty, head, loading, setEmpty, severityBadge, whyEmpty } from "../components.js";
import { h, reconcile, setText } from "../dom.js";
import * as format from "../format.js";

const TITLES = { triage: "Ranking of the open alerts", report: "Security report", investigation: "Investigation" };
const STATES = { running: "Working…", waiting: "Needs your approval", done: "Done", failed: "Failed", cancelled: "Cancelled" };
const ACTIVE = new Set(["running", "waiting"]);
const EXAMPLES = ["What used the most bandwidth today?", "Which device looks most suspicious, and why?", "Which names could not be found?"];
const POLL_EVERY = 1000;

/** About the current session, or about the stored one with the number `id`. */
export function assistant(app, id = "") {
  const fixed = /^\d+$/.test(id) ? Number(id) : 0;
  let session = null;
  let ready = false;
  let timer = 0;
  let latest = 0;
  const runs = h("div", { class: "stack" });
  const where = h("p", { class: "where" });
  const setup = h("section", { class: "panel" }, loading()); // looking for a model takes a moment
  const question = h("input", { id: "question", maxlength: 500, required: true, autocomplete: "off", placeholder: "Ask about this traffic", "aria-label": "Question" });
  const device = h("select", { id: "device", "aria-label": "Device to investigate" });
  const button = (label, onclick, kind = "") => h("button", { class: `button ${kind}`, type: "button", onclick }, label);
  const askButton = h("button", { class: "button primary", type: "submit" }, "Ask");
  const buttons = [
    askButton,
    button("Rank the alerts", () => start({ agent: "triage" })),
    button("Write a report", () => start({ agent: "report" })),
    button("Investigate", () => start({ agent: "investigation", device: device.value })),
  ];
  const ask = async (event) => {
    event.preventDefault();
    if (await start({ agent: "chat", question: question.value })) question.value = "";
  };
  const controls = h("section", { class: "panel ask", hidden: true },
    h("form", { onsubmit: ask }, question, askButton),
    h("div", { class: "row" }, EXAMPLES.map((text) => h("button", { class: "link", type: "button", onclick: () => { question.value = text; question.focus(); } }, text))),
    h("div", { class: "row" }, buttons[1], buttons[2], device, buttons[3]),
    where);

  async function readStatus() {
    try {
      const status = await request("GET", "/assistant");
      ready = status.ready;
      controls.hidden = !ready || session === null;
      setup.hidden = ready;
      if (ready) {
        where.className = `where${status.cloud ? " cloud" : ""}`;
        where.replaceChildren(h("i"), status.cloud
          ? `${status.model} runs in Anthropic's cloud. You see and approve every text before it is sent.`
          : `${status.model} runs on this computer. Nothing is sent anywhere.`);
      } else setup.replaceChildren(...setupHelp(status, readStatus));
    } catch (error) {
      setup.hidden = false;
      setup.replaceChildren(empty({ title: "The assistant could not be checked", text: error.message, actions: [["Try again", readStatus]], failed: true }));
    }
  }

  async function start(json) {
    try {
      await request("POST", `/sessions/${session}/agent-runs`, { query: { privacy: app.privacy }, json });
    } catch (error) {
      app.fail(error);
      if (error.status === 409) readStatus();
      return false;
    }
    await load();
    return true;
  }

  const act = async (run, path, json) => {
    try {
      await request("POST", `/agent-runs/${run.id}/${path}`, { json });
    } catch (error) {
      app.fail(error);
    }
    load();
  };

  async function load() {
    clearTimeout(timer);
    const ticket = ++latest;
    let found;
    try {
      found = await request("GET", `/sessions/${session}/agent-runs`, { query: { privacy: app.privacy } });
    } catch (error) {
      if (ticket === latest) app.fail(error);
      return;
    }
    if (ticket !== latest) return;
    reconcile(runs, found, (r) => r.id, createRun, (element, run) => updateRun(element, run, act));
    const busy = found.some((r) => ACTIVE.has(r.status));
    for (const item of buttons) item.disabled = busy;
    if (busy && element.isConnected) timer = setTimeout(load, POLL_EVERY);
  }

  const none = h("section", { class: "panel", hidden: true });
  const about = h("p", { hidden: true });
  const element = h("div", { class: "stack" },
    head("Assistant", "Optional AI that explains what NetScope recorded. It can only read stored data. Answers can be wrong, so check the data below each one.",
      fixed > 0 && h("a", { class: "button", href: `#/history/${fixed}` }, "Back to the session")),
    about, none, setup, controls, runs);
  if (fixed) loadStored();
  else readStatus();

  const show = (devices) => reconcile(device, [...devices].sort((a, b) => deviceName(a).localeCompare(deviceName(b))), (d) => d.mac,
    (d) => h("option", { value: d.mac }),
    (option, d) => setText(option, `${deviceName(d)}${d.ips.length ? ` (${d.ips[0]})` : ""}`));

  async function loadStored() {
    const query = { privacy: app.privacy };
    try {
      const [stored, devices] = await Promise.all([request("GET", `/sessions/${fixed}`, { query }), request("GET", `/sessions/${fixed}/devices`, { query })]);
      setEmpty(none, null);
      session = fixed;
      about.replaceChildren("About an earlier session: ", h("strong", {}, stored.source), `, ${format.date(stored.started_at)}`);
      about.hidden = false;
      show(devices);
      load();
      readStatus();
    } catch (error) {
      setup.hidden = true;
      setEmpty(none, { title: "This session could not be loaded", text: error.message, actions: [["Try again", loadStored], ["See all sessions", "#/history"]], failed: true });
    }
  }

  return {
    element,
    update(state) {
      if (fixed) return;
      const idle = state.mode === "idle";
      setEmpty(none, idle ? whyEmpty(state) : null);
      runs.hidden = idle;
      controls.hidden = idle || !ready;
      if (idle) return;
      show(state.devices);
      if (state.session_id === session) return;
      session = state.session_id;
      runs.replaceChildren();
      load();
    },
  };
}

function setupHelp(status, retry) {
  return [
    h("header", {}, h("h2", {}, status.enabled ? "The assistant is not ready" : "The assistant is off")),
    h("div", { class: "stack" },
      h("p", {}, status.problem || "Everything else in NetScope works without it. To turn it on, copy .env.example to .env in the NetScope folder and choose one:"),
      h("ul", {},
        h("li", {}, h("strong", {}, "Local model. "), "Install Ollama from ollama.com, run ", h("code", {}, "ollama pull qwen3:4b-instruct"), " and set ", h("code", {}, "NETSCOPE_AI=ollama"), ". Nothing leaves this computer."),
        h("li", {}, h("strong", {}, "Claude. "), "Set ", h("code", {}, "NETSCOPE_AI=claude"), " and your own ", h("code", {}, "ANTHROPIC_API_KEY"), ". NetScope shows you every text before it is sent.")),
      h("div", {}, h("button", { class: "button", type: "button", onclick: retry }, "Check again"))),
  ];
}

// -- one run -----------------------------------------------------------------------

function createRun(run) {
  const title = run.agent === "chat" ? run.subject : run.agent === "investigation" ? `${TITLES.investigation} of ${run.subject}` : TITLES[run.agent];
  return h("section", { class: "panel run", id: `run-${run.id}` },
    h("header", {}, h("h2", {}, title), h("span", { class: "muted", role: "status" })),
    h("div", { class: "stack" }));
}

function updateRun(element, run, act) {
  // Finished runs never change, so open details and selections stay as they are.
  const version = `${run.status}/${run.steps.length}`;
  if (element.dataset.version === version) return;
  element.dataset.version = version;
  setText(element.querySelector("header span"), `${STATES[run.status]} · ${format.clock(run.started_at)}`);

  const data = run.steps.filter((s) => s.kind === "lookup" && s.detail.data);
  const parts = [];
  if (run.status === "waiting") parts.push(approval(run, act));
  if (run.status === "running") {
    parts.push(h("div", { class: "row" }, h("span", { class: "muted" }, run.steps.at(-1)?.title ?? "Starting"),
      h("button", { class: "button", type: "button", onclick: () => act(run, "cancel") }, "Cancel")));
  }
  if (run.error) parts.push(h("p", { class: "check-note" }, run.error));
  if (run.status === "done") parts.push(run.agent === "triage" ? ranking(JSON.parse(run.answer)) : answer(run.answer, (n) => showData(element, n)));
  if (run.note) parts.push(h("p", { class: "check-note" }, h("strong", {}, "Check this answer. "), run.note));
  data.forEach((step) => parts.push(dataTable(step, run)));
  if (run.steps.length) parts.push(stepLog(run));
  element.lastElementChild.replaceChildren(...parts);
}

function approval(run, act) {
  const step = run.steps.at(-1);
  return h("div", { class: "approval" },
    h("strong", {}, `Send this to ${run.model}?`),
    h("p", { class: "muted" }, run.steps.some((s) => s.kind === "reply")
      ? "The model asked for more data. This is everything new; what you approved before is sent along again."
      : "This is the complete text. Nothing has been sent yet."),
    h("pre", { class: "preview", tabindex: 0, "aria-label": "Text to be sent" }, step.detail.text),
    h("div", { class: "row" },
      h("button", { class: "button primary", type: "button", onclick: () => act(run, "approval", { step: step.number }) }, "Send to Claude"),
      h("button", { class: "button", type: "button", onclick: () => act(run, "cancel") }, "Do not send")));
}

function ranking(items) {
  if (!items.length) return h("p", {}, "There are no open alerts to rank.");
  return h("ol", { class: "ranking" }, items.map((item) => h("li", {},
    severityBadge(item.severity), h("strong", {}, item.title),
    h("p", {}, item.explanation || "The model gave no explanation for this alert."))));
}

function dataTable(step, run) {
  const { data, columns, rows, note } = step.detail;
  const open = run.agent === "chat" && data === firstCitation(run.answer);
  return h("details", { class: "fold", "data-number": data, open },
    h("summary", {}, `Data [${data}]: ${step.title} (${format.plural(rows.length, "row")})`),
    note && h("p", { class: "muted" }, note),
    rows.length > 0 && h("div", { class: "table", tabindex: 0 }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, columns.map((c) => h("th", {}, c)))),
      h("tbody", {}, rows.map((row) => h("tr", {}, row.map((value) => h("td", {}, value))))))));
}

function stepLog(run) {
  return h("details", { class: "fold" },
    h("summary", {}, `How it worked: ${format.plural(run.steps.length, "step")}`),
    h("ol", { class: "log" }, run.steps.map((step) => h("li", {},
      `${step.kind === "lookup" ? `Read ${step.detail.data ? `data [${step.detail.data}]: ` : ""}` : ""}${step.title}`,
      stepDetail(step)))));
}

function stepDetail({ kind, detail }) {
  if (kind === "lookup") return detail.problem ? h("p", { class: "muted" }, detail.problem) : null;
  const wanted = (detail.lookups ?? []).map((l) => `${l.lookup} ${JSON.stringify(l.arguments)}`);
  const text = [detail.text, ...wanted].filter(Boolean).join("\n");
  return h("details", { class: "fold" }, h("summary", {}, "Show text"), h("pre", { class: "preview", tabindex: 0 }, text));
}

function showData(element, number) {
  const target = element.querySelector(`details[data-number="${number}"]`);
  if (!target) return;
  target.open = true;
  target.scrollIntoView({ block: "nearest" });
  target.querySelector("summary").focus({ preventScroll: true });
}

const firstCitation = (text) => Number(text.match(/\[(\d+)/)?.[1]);

/** Headings, lists, bold and citations. Everything else stays plain text. */
function answer(text, onCite) {
  const blocks = [];
  for (const line of text.split("\n").map((l) => l.trim()).filter(Boolean)) {
    const heading = line.match(/^#{1,4}\s+(.*)/);
    const item = line.match(/^(?:([-*•])|\d+[.)])\s+(.*)/);
    if (heading) blocks.push(h("h3", {}, inline(heading[1], onCite)));
    else if (item) {
      const tag = item[1] ? "ul" : "ol";
      if (blocks.at(-1)?.localName !== tag) blocks.push(h(tag));
      blocks.at(-1).append(h("li", {}, inline(item[2], onCite)));
    } else blocks.push(h("p", {}, inline(line, onCite)));
  }
  return h("div", { class: "answer" }, blocks);
}

function inline(text, onCite) {
  return text.split(/(\*\*[^*]+\*\*|\[\d+(?:\s*,\s*\d+)*\])/).map((part) => {
    if (part.startsWith("**") && part.length > 4) return h("strong", {}, part.slice(2, -2));
    if (/^\[\d/.test(part)) {
      return part.match(/\d+/g).map((n) => h("button", { class: "cite", type: "button", "aria-label": `Show data ${n}`, onclick: () => onCite(Number(n)) }, n));
    }
    return part;
  });
}
