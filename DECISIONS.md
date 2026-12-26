# Decisions

What was chosen, why, and what it costs. Newest topics are at the end.

## Stack

| Part | Choice | Why | Cost |
| --- | --- | --- | --- |
| Language | Python 3.11+ | The best-supported packet tools are in Python, and detection rules stay readable | Slower than C or Rust; about 60,000 packets per second in the analyzer and 37,000 in the whole program on the development laptop |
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

## Docker is for the demo and for files

A container has a network of its own. A sniffer in there would show the traffic of an empty network and look
broken, so NetScope says that it cannot see the real one and offers the demo and capture files instead.

Inside a container the program has to accept connections from outside of it, or Docker could not forward the
port. That is the one exception to `127.0.0.1`. It has its own option, `--in-container`, which is refused
anywhere else, and `compose.yaml` publishes the port on `127.0.0.1` only. Tests check both.

The container runs without administrator rights, without any Linux capability and with a read-only file system.
`.dockerignore` lists what may get in, not what must stay out, so a forgotten capture or `.env` cannot end up in
an image. No finished image is published: it would contain Scapy and TShark, whose GPL-2.0 licence then asks for more
than this recipe does.

## The interface

The overview answers three questions without scrolling: is something wrong, why, and what is the traffic doing.
Colour is kept for severity and for charts, and severity always has a shape and a word as well. Lists of alerts and
devices are quiet until something needs attention. Quick search exists because there are fourteen pages; what
is typed there stays in the browser and is removed from the address when the privacy mask is turned on.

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

- **An empty search is widened.** Small models search too narrowly and then report that nothing happened. If a
  search chosen by the model finds nothing, it gets the whole table and a note that says so. Failed names are
  always added to DNS answers. If the model only promises to look something up, NetScope gives it the overview of
  the session.

## Wireshark is a guest, not a part

TShark knows thousands of protocols; writing that again would be foolish. But it is a large program that parses
untrusted data, so it only runs on files, on request, with a time limit, an output limit and an empty profile.
It is started by its full path and without a shell. Nothing depends on it. The GPL does not reach NetScope's
code, because both only exchange files and text.

Saving packet contents is off by default. It is a choice per session, limited to 500 MB, and the files are
deleted after 24 hours.

## A score that can be checked

The health score starts at 100 and every finding takes away a fixed number of points. There is no hidden
weighting, and the reasons add up to exactly the missing points. Muted and reviewed alerts do not count.

## Normal behaviour without machine learning

For each device NetScope keeps the amount of data per five minutes and the services it used. "Unusual" means
more than four times its busiest five percent and at least 50 MB, a service that a device with few tasks never
used, or activity at an hour at which it was never active. Each can be explained in one sentence. The price:
slow changes are not noticed, and it takes at least three days.

## Countries come from the registries

Most free location databases need an account or forbid passing them on. The NRO statistics are public and
exact about who holds an address, but not about where a server stands. The interface says so. The file ships
with NetScope, because asking a service would tell it every address you talk to.

## PDF with ReportLab

It has a BSD licence and needs no browser or system library. It installs Pillow, which NetScope never uses to
open an image. Pillow 13.0.0 has a known flaw in arithmetic on untrusted images (CVE-2026-137940) without a fixed
version on 26 December 2026. NetScope never runs that code, so it is not affected.

## Limits against floods

Forged addresses cost an attacker nothing, so everything that grows with the number of addresses has an end:
2,000 devices and 200,000 connections per session. Known rows keep counting after that. The live list holds
500 alerts, and the least serious ones leave first, so a flood cannot hide a critical one.

## Slow scans only count silence

Counting all ports over hours would accuse every file server and every phone. Attempts without an answer are
rare in normal traffic: in 25 minutes on a real home network there was not one. The memory for this is limited
to 2,000 pairs, and a scan is reported once per 15 ports, not once per packet.

## Wireshark in another folder

Wireshark's installer lets people choose a folder and writes it into the registry. NetScope reads only the part
of the registry that needs administrator rights, so another program cannot point it to a fake.

## Things that turned out differently

- Saved packets were moved into place after TShark's closer look at the file. For that long, the Packets page
  said that nothing was kept. A pause of 1.5 seconds in a browser test had hidden it. Now a session only counts
  as finished when everything can be read.
- A changed packet filter changed the address, and the next live update took that for a new page and rebuilt it.
  This was found by running the browser tests on an overloaded computer.

- A capture with 20,000 forged senders ran for more than 400 seconds without an end. Each save touched index
  pages all over a file that no longer fitted SQLite's 2 MB cache. A larger cache, sorted rows and a faster check
  for local addresses brought it to 76 seconds.
- The JSON export handed the web server one row at a time: 40 seconds for 200,000 rows. In larger pieces it takes 5.
- `start.sh` was not marked as executable in git, so it would have failed for everyone on Linux and macOS.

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
