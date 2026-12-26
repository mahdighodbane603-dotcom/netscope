# Decisions

What was chosen, why, and what it costs. Newest topics are at the end.

## Stack

| Part | Choice | Why | Cost |
| --- | --- | --- | --- |
| Language | Python 3.11+ | The best-supported packet tools are in Python, and detection rules stay readable | Slower than C or Rust; about 75,000 to 90,000 packets per second on the development laptop |
| Capture and PCAP reading | Scapy | Mature, works on Windows, Linux and macOS, reads PCAP and PCAPNG | GPL-2.0 licence (see below) |
| Backend | FastAPI with uvicorn | Checks input from type hints and describes the API | – |
| Database | SQLite from the standard library | One file, no server to install, fast enough for one user | One writer at a time |
| Frontend | Plain JavaScript modules, HTML and CSS | No build step, no npm packages to trust or update, one command starts everything | A few helpers had to be written by hand |
| Tests | pytest, Playwright | Playwright drives the Chrome or Edge that is already installed | – |
| Tooling | uv, ruff | Reproducible install from a lock file | The user needs uv |

**Licence.** NetScope's own code is MIT. Scapy is GPL-2.0-only. NetScope does not include Scapy, it is
installed as a dependency. Anyone who ships both together, for example as one installer, has to follow
the GPL for the whole package.

## Packets are decoded by hand, not by Scapy

Scapy's dissector builds many Python objects per packet, which is too slow for a live view. NetScope uses
Scapy to capture and to read files, and a small `struct`-based decoder for the headers it needs. Tests
build packets with Scapy and compare the results, so mistakes would show.

## Detection rules instead of machine learning

A rule can say "40 ports in 30 seconds, the limit is 15". A person can check that and disagree with it. All
limits are in `config.py`, each with its reason. Rules use the time stamps inside the packets, not the
clock, so the same file always gives the same alerts.

## Only metadata is stored

There is no column for packet contents. Repeated connections between the same two devices are added up
in one row. That keeps the database small and private, but exact times of single connections are lost.
Deleted data is overwritten (`secure_delete`), and sessions older than 30 days are removed by default.

## Local only, with a token

Listening on `127.0.0.1` is not enough: other programs, and websites open in a browser, can reach that
address too. So there is a random token per start, a check of the host name (against DNS rebinding) and an
origin check on the WebSocket. The token travels in the part of the link after `#`, which browsers do not
send. There are no user accounts, because one person on one computer uses it.

## No text from the network ever becomes HTML

Host names and DNS names are chosen by whoever is on the network. The frontend has one function that
creates elements, and it only adds text. `innerHTML` is not used, and a strict Content Security Policy is
the second barrier.

## No crafted packets

NetScope is a defensive tool. The network scan runs the system's own `ping` and reads the system's ARP
table, for at most 254 addresses of the own private network. Capture does not use promiscuous mode, so it
sees this computer's traffic and broadcasts. It needs no special mode, and it cannot listen to others.

## Privacy mask on the server

The mask replaces addresses and names before data leaves the backend. No page can forget to use it, and
masked runs of the assistant never contain real names in the first place.

## AI agents

- **They explain, they do not detect.** Everything works without them, and they are off by default.
- **Fixed lookups instead of SQL written by the model.** Six lookups with checked arguments answer the
  useful questions. Generated SQL would be more flexible, but much harder to make safe.
- **Read-only twice.** The agents have no tool that writes, and they use a separate SQLite connection
  opened as read-only. Only NetScope itself writes the step log.
- **Cloud requests are approved one by one.** A chat answer often needs two requests: the question, then
  the data the model asked for. Approving only the first would send data nobody has seen. This costs an
  extra click, on purpose, and there is no "always allow".
- **Local means local.** The Ollama address must be this computer, proxies are ignored, and Ollama's own
  cloud models are refused.
- **Own loop instead of a framework.** The loop has about 30 lines, works with both providers and has the
  approval step and the log built in. Claude is called through Anthropic's official library.
- **Claude Opus 5.6 is the default cloud model.** `CLAUDE_MODEL` in `.env` changes it. Anthropic requires
  30-day data retention for this model. If the model declines a request, Anthropic may answer with
  another Claude model (`fallbacks`); the data stays with the same provider.
- **Answers are checked without AI** where possible: cited tables must exist, and addresses must occur in
  the data. Triage can change the order of alerts, but not their severity or which ones are shown.

## Things that turned out differently

- The first recommended local model, `qwen3:4b`, always thinks out loud and ran into the time limit.
  `qwen3:4b-instruct` answers directly. Answers now also have a length limit.
- A real model showed problems the mock model could not. It named the router as the biggest user, ignored a
  note about it, answered without looking anything up, and repeated an example from its instructions as a
  fact. Where possible the fix is in the code or the data, not in a longer instruction: the router is left
  out of that table, and a local model that skips the lookups is asked once more.
- Scapy keeps a damaged capture file open. On Windows it could then not be deleted, so NetScope now opens
  the file itself.
- The newest step of the bandwidth chart was always incomplete and looked like a drop. It is left out now.
- uvicorn's default event loop printed errors on Windows when a browser tab was closed. NetScope uses the
  selector loop.
