# NetScope

**See what your network is doing, and why it matters.** NetScope reads network traffic, shows who talks
to whom, and explains anything unusual in plain language. It runs on your own computer and keeps
everything there.

![NetScope overview in demo mode](docs/screenshots/overview-light.png)

*All pictures show demo mode: invented devices, documentation-only addresses and `.example` names.*

## The problem

Homes and small offices are full of connected devices, but nobody sees what they do. Professional tools
show every packet and expect you to know what is wrong. Simple tools say "threat blocked" without a
reason. NetScope sits in between: every alert shows **what was measured, which limit it crossed, what
could be a harmless cause, and what to do next**.

## Features

- **Live capture or PCAP import.** Listen on a network card, or open a `.pcap` or `.pcapng` file.
- **Dashboard.** Bandwidth, protocols, top talkers, DNS activity and alerts, updated every second.
- **Five explainable detections.** New device, port scan, traffic spike, ARP spoofing, suspicious DNS.
  [How each one works, in simple words](docs/LEARN.md).
- **Device discovery** with manufacturer and your own names.
- **History** in a local database, with automatic deletion after 30 days (adjustable).
- **Optional AI assistant.** Ranks alerts, investigates a device, writes a report and answers questions,
  always with the data behind the answer. Read-only, off by default, works with a local model.
- **Privacy mask** that replaces addresses and names, for screenshots and recordings.
- **Demo mode** with a realistic, invented home network that triggers every alert.
- Dark mode, phone layout, keyboard and screen reader support.

| Every alert explains itself | Ask, and see the data behind the answer |
| --- | --- |
| ![Alert with evidence](docs/screenshots/alert-details-dark.png) | ![Assistant](docs/screenshots/assistant.png) |

| Devices | Privacy mask |
| --- | --- |
| ![Devices](docs/screenshots/devices.png) | ![Privacy mask](docs/screenshots/privacy-mask-dark.png) |

## Start

You need [uv](https://docs.astral.sh/uv/getting-started/installation/). It installs Python and all
packages inside this folder. Download the project, open a terminal in its folder and run:

| Windows | Linux and macOS |
| --- | --- |
| `start.cmd --demo` | `./start.sh --demo` |

This one command starts the backend, the database and the dashboard, and opens your browser. Leave out
`--demo` to choose a source yourself. `--help` lists all options.

**Live capture needs one more thing.** PCAP import and demo mode do not.

- Windows: [Npcap](https://npcap.com).
- Linux: capture rights, for example by running NetScope with `sudo`.
- macOS: read access to `/dev/bpf*`, for example by running NetScope with `sudo`.

Only capture and scan networks that you own or have permission to test.

### Turn on the assistant (optional)

Copy `.env.example` to `.env` and choose one. Everything else works the same without it.

| | Local model | Claude |
| --- | --- | --- |
| Setting | `NETSCOPE_AI=ollama` | `NETSCOPE_AI=claude` |
| You need | [Ollama](https://ollama.com) and `ollama pull qwen3:4b-instruct` | Your own API key; requests cost money |
| Where data goes | Nowhere | To Anthropic, after you have seen and approved each text |
| Quality | Depends on the model; small ones make mistakes | Not tried yet with a real key |

## How it works

```mermaid
flowchart LR
    subgraph Sources
        live[Live capture]
        pcap[PCAP file]
        demo[Demo network]
    end
    subgraph Backend["Backend (Python, 127.0.0.1 only)"]
        decoder[Decoder] --> analyzer[Statistics, devices, connections]
        decoder --> detectors[5 detectors]
        analyzer --> recorder[Recorder]
        detectors --> recorder
        recorder --> db[(SQLite)]
        api[REST API and WebSocket]
        analyzer --> api
        db --> api
        agents[AI agents, optional] -- read-only --> db
        agents <--> api
    end
    live --> decoder
    pcap --> decoder
    demo --> decoder
    api <-- token --> ui[Dashboard in the browser]
    agents <--> model[Ollama on this computer, or Claude after approval]
```

The backend and the frontend are separate and only share the [REST API](docs/API.md) and a WebSocket.
[DECISIONS.md](DECISIONS.md) explains the choice of tools and what each one costs.

```
backend/netscope/   sources, decoder, detectors, database, agents, API
backend/tests/      unit, database, API, agent and browser tests
frontend/           HTML, CSS and JavaScript without a build step
docs/               LEARN.md, API.md, screenshots
```

### Database

NetScope stores metadata about traffic. There is no column for packet contents.

```mermaid
erDiagram
    sessions ||--o{ session_devices : "saw"
    sessions ||--o{ connections : "recorded"
    sessions ||--o{ dns_records : "recorded"
    sessions ||--o{ alerts : "raised"
    sessions ||--o{ agent_runs : "explained by"
    agent_runs ||--o{ agent_steps : "logged"
    sessions {
        int id PK
        text mode "demo, live, pcap, discovery"
        text source
        text status
        real started_at
        int packets
        int bytes
    }
    devices {
        text mac PK "known real devices, kept across sessions"
        text vendor
        text hostname
        text label "your own name for it"
        real last_seen
    }
    session_devices {
        int session_id PK, FK
        text mac PK
        text ips "JSON"
        text role
        int bytes_sent
        int bytes_received
    }
    connections {
        int id PK
        int session_id FK
        text client_ip
        text server_ip
        int server_port
        text service
        int bytes_sent
        int bytes_received
    }
    dns_records {
        int id PK
        int session_id FK
        text client_ip
        text name
        int queries
        int failures
    }
    alerts {
        int id PK
        int session_id FK
        int number
        text kind
        text severity
        text evidence "JSON"
        int reviewed
    }
    agent_runs {
        int id PK
        int session_id FK
        text agent
        text model
        text status
        text answer
    }
    agent_steps {
        int run_id PK, FK
        int number PK
        text kind "lookup, request, reply"
        text detail "JSON"
    }
    settings {
        text key PK
        text value
    }
```

Most columns are shown. The full schema with indexes is in
[`backend/netscope/db/migrations`](backend/netscope/db/migrations); NetScope applies new migrations at start.

## Security and privacy

- The backend listens on `127.0.0.1` only. Every request needs a random token that changes at each start.
- All input is checked. Capture files are checked by their first bytes, limited to 500 MB and deleted
  after reading.
- Names from the network are only ever shown as text, never as HTML.
- NetScope never crafts packets, attacks anything or records passwords. A network scan uses the system's
  own `ping`.
- The agents have six fixed lookups on a read-only database connection. They cannot run commands or
  change the network.
- **Before you publish a screenshot,** turn on the privacy mask. Your database is in `data/`, which git
  ignores.

## Honest limitations

- **You see your own computer's traffic and broadcasts**, not everything on the network. Switches and
  Wi-Fi do not deliver other devices' traffic to you. To see more, record a PCAP on a router or a mirror
  port and open it here.
- Protocols are guessed from port numbers. A service on an unusual port gets the wrong name.
- Encrypted DNS is invisible, and DNS over TCP is not read.
- Slow scans, UDP scans and scans without SYN packets are not noticed. A copied MAC address is not either.
- The limits were tuned on synthetic traffic and a short real capture, not on a large collection of attacks.
- The built-in list of country domains such as `co.uk` is short, so some domains are grouped wrongly.
- Very busy networks (above roughly 75,000 packets per second) are too much for it.
- Data on disk is not encrypted. It is as safe as your user account.
- **AI answers can be wrong.** NetScope checks citations and addresses, not the reasoning. In trials with
  the 4-billion-parameter local model, reports sometimes named the wrong device or called an unknown device
  "known", and one follow-up question got a wrong answer although the data below it was right.
- A local model needs time: 10 seconds to 3 minutes per answer on a laptop with a 4 GB graphics card.
- Claude as the cloud model was only tested against a pretend server, not with a real key.

[TODO.md](TODO.md) lists what has not been tested yet, and [ROADMAP.md](ROADMAP.md) what could come next.

## Development

```
uv run pytest              # unit, database, API and agent tests
uv run pytest -m e2e       # the dashboard in Chrome or Edge
uv run ruff check .
uv run python scripts/api_docs.py      # after changing the API
uv run python scripts/screenshots.py   # demo mode only
```

The tests use invented traffic, a mock model and no internet connection.

## Credits

Built with [Claude Code](https://claude.com/claude-code). NetScope's own code has the
[MIT licence](LICENSE). It uses [Scapy](https://scapy.net), which has the GPL-2.0 licence; see
[DECISIONS.md](DECISIONS.md) if you want to redistribute both together.
