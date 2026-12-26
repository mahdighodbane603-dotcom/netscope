// The only module that talks to the backend.

const TOKEN_KEY = "netscope-token";

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

/** Takes the token from the start link and removes it from the address bar. */
export function readToken() {
  const match = location.hash.match(/^#token=([\w-]+)$/);
  if (match) {
    localStorage.setItem(TOKEN_KEY, match[1]);
    history.replaceState(null, "", "#/overview");
  }
  return localStorage.getItem(TOKEN_KEY);
}

export async function request(method, path, { query, json, body, file = false } = {}) {
  const url = new URL(`/api${path}`, location.origin);
  for (const [key, value] of Object.entries(query ?? {})) url.searchParams.set(key, value);
  const headers = { Authorization: `Bearer ${localStorage.getItem(TOKEN_KEY)}` };
  if (json !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(url, { method, headers, body: json === undefined ? body : JSON.stringify(json) });
  } catch {
    throw new ApiError("NetScope is not responding. Is it still running?", 0);
  }
  if (response.ok) return response.status === 204 ? null : file ? response.blob() : response.json();
  const problem = await response.json().catch(() => null);
  // Checks of the input answer with a list of remarks.
  const detail = Array.isArray(problem?.detail) ? problem.detail.map((x) => x.msg.replace(/^Value error, /, "")).join(" ") : problem?.detail;
  throw new ApiError(typeof detail === "string" ? detail : "That did not work.", response.status);
}

const WRONG_TOKEN = 1008;

/** Keeps a WebSocket open and hands every state to `onState`. */
export class LiveUpdates {
  #socket;
  #options;
  #retry = 500;

  constructor({ options, onState, onLost, onLocked }) {
    this.#options = options;
    this.handlers = { onState, onLost, onLocked };
    this.#connect();
  }

  setOptions(options) {
    this.#options = options;
    if (this.#socket.readyState === WebSocket.OPEN) this.#socket.send(JSON.stringify(options));
  }

  #connect() {
    const socket = new WebSocket(`ws://${location.host}/api/ws`);
    this.#socket = socket;
    socket.onopen = () => {
      socket.send(JSON.stringify({ ...this.#options, token: localStorage.getItem(TOKEN_KEY) }));
    };
    socket.onmessage = (event) => {
      this.#retry = 500;
      this.handlers.onState(JSON.parse(event.data));
    };
    socket.onclose = (event) => {
      if (event.code === WRONG_TOKEN) {
        this.handlers.onLocked();
        return;
      }
      this.handlers.onLost();
      setTimeout(() => this.#connect(), this.#retry);
      this.#retry = Math.min(this.#retry * 2, 8000);
    };
  }
}
