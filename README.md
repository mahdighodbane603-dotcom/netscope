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

**See**
- **Live capture or file.** Listen on a network card, or open a `.pcap` or `.pcapng` file.
- **Network health** from 0 to 100, with every reason and the points it costs.
- **Bandwidth, connections, devices and DNS**, updated every second.
- **Quick search** (`Ctrl K`) for pages, devices, alerts and actions.
- **World map** of destinations, looked up in a file on your computer. Nobody is asked.
- **Encryption check:** TLS versions, services anyone can read, and who sees your DNS lookups.

**Understand**
- **Seven kinds of explainable alerts:** new device, port scan, traffic spike, ARP spoofing, suspicious DNS,
  a device that behaves differently than usual, and your own rules.
  [How each one works, in simple words](docs/LEARN.md).
- **Device profiles** with your own names, a trusted list, a timeline and what is normal for this device.
- **Mute** what you know, mark false alarms, and get **desktop notifications** if you want them.
- **Compare** two sessions, and export a **PDF report, CSV or JSON**.

**Look closer, with [Wireshark](https://www.wireshark.org) installed (optional)**
- Packet list with **Wireshark's display filters**, all protocol layers, and whole conversations.
- **Open in Wireshark** for a session or a single connection.
- Packet contents are only saved if you ask for it. They stay on your computer and are deleted after
  24 hours (adjustable).

**Stay in control**
- **Privacy mask** that replaces addresses and names, for screenshots and recordings.
- **Optional AI assistant**, off by default, for the current and for earlier sessions. It can only read, shows
  its data, and works with a local model.
- **Demo mode** with an invented home network that triggers the alerts.
- Light and dark, phone to 4K screen, usable with the keyboard alone.

| Every alert explains itself | What is normal for a device |
| --- | --- |
| ![Alert with evidence](docs/screenshots/alert-details-dark.png) | ![Device profile](docs/screenshots/device.png) |

| Where the traffic goes | What is encrypted, and what is not |
| --- | --- |
| ![World map](docs/screenshots/map.png) | ![Encryption](docs/screenshots/encryption.png) |

| Find anything with the keyboard | On a phone |
| --- | --- |
| ![Quick search](docs/screenshots/search.png) | <img src="docs/screenshots/mobile.png" alt="Phone layout" width="240"> |

| Inside a packet | Ask, and see the data behind the answer |
| --- | --- |
| ![Packet layers](docs/screenshots/packets.png) | ![Assistant](docs/screenshots/assistant.png) |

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

**For the packet view,** install [Wireshark](https://www.wireshark.org/download.html). NetScope finds it by
itself. Everything else works without it.

Only capture and scan networks that you own or have permission to test.

### With Docker

For a look at the demo or at capture files, without installing uv, Python or Wireshark. Start Docker
Desktop first, wait until it says that the engine is running, then:

```
docker compose up --build
```

Open the link that it prints. Only this computer can connect. Sessions stay in a Docker volume;
`docker compose down --volumes` deletes them.

**A container cannot see your home network.** With Docker Desktop on Windows and macOS there is no way around
that, so use `start.cmd` or `./start.sh` for live capture and for finding devices. On Linux a container can
use the network of the computer:

```
docker run --rm --init --network host --user 0 --cap-drop ALL --cap-add NET_RAW -v netscope-live:/data netscope --port 8737
```

The assistant does not work in the container.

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
        decoder --> detectors[Detectors and own rules]
        analyzer --> recorder[Recorder]
        detectors --> recorder
        recorder --> db[(SQLite)]
        api[REST API and WebSocket]
        files[(Saved packets, optional)]
        tshark[TShark, optional] -- reads --> files
        api <--> tshark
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
backend/netscope/   sources, decoder, detectors, database, TShark, agents, API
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
    sessions ||--o{ tls_records : "recorded"
    sessions ||--o{ device_activity : "recorded"
    sessions ||--o{ device_services : "recorded"
    sessions ||--o| protocol_details : "described by"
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
        int trusted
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
    tls_records {
        int id PK
        int session_id FK
        text client_ip
        text name "server name in the greeting"
        int version
        int connections
    }
    device_activity {
        int session_id PK, FK
        text mac PK
        int start PK "steps of five minutes"
        int bytes_sent
        int bytes_received
    }
    device_services {
        int session_id PK, FK
        text mac PK
        text service PK
        int bytes
    }
    protocol_details {
        int session_id PK, FK
        text tree "JSON, counts only"
        text notes "JSON"
    }
    alerts {
        int id PK
        int session_id FK
        int number
        text kind
        text severity
        text evidence "JSON"
        int reviewed
        int muted
        text verdict "false alarm or empty"
    }
    rules {
        int id PK
        text kind "contact, domain, port, volume"
        text value
        text device "empty for all"
        text severity
    }
    mutes {
        int id PK
        text key "one activity, or a kind of alert"
        real until "empty: no end"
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
  after reading, unless you choose to keep them.
- Names from the network are only ever shown as text, never as HTML.
- NetScope never crafts packets, attacks anything or records passwords. A network scan starts only when you
  click, covers only your own local network, and uses the system's own `ping`.
- TShark is started by its full path, without a shell, with a time and an output limit.
- The assistant has six fixed lookups on a read-only database connection. It cannot run commands or change
  the network. **Before a cloud model gets anything, you see the text and approve it.**
- **Before you publish a screenshot,** turn on the privacy mask. Your data is in `data/`, which git ignores.

[AUDIT.md](AUDIT.md) lists what a review of the first version found, and what happened to each point.

## How it was tested

| What | Result |
| --- | --- |
| Every detection, from a synthetic capture file to the alert, next to a harmless look-alike | All found, no false alarm |
| Real traffic on Windows 11, compared with Windows' own counters for 30 seconds | 2,224 packets against 2,204, 433,567 bytes against 433,707 |
| 25 minutes of real traffic, 129,629 packets | Memory steady at 132 to 133 MB, no false alarm |
| Scan of a real home network, compared with Windows' neighbour table | The same 6 devices |
| A capture with 1,004,052 packets | 27 seconds, 106 MB of memory |
| A capture built to overload it: 1,000,000 packets from 20,000 forged senders | 76 seconds, 226 MB of memory |
| 30 days of synthetic traffic at full speed (7.25 million packets) | Memory grew from 83 to 85 MB |
| 7.2 million damaged packets and 24,000 damaged files | No crash |
| Every page at widths from 320 to 3840 pixels, and with axe-core in light and dark | Nothing cut off, no violations |

Speed was measured on a laptop with 12 processor threads.

## Honest limitations

- **You see your own computer's traffic and broadcasts**, not everything on the network. Switches and
  Wi-Fi do not deliver other devices' traffic to you. To see more, record a PCAP on a router or a mirror
  port and open it here.
- A device's normal behaviour is only learned from live captures, after at least 5 active hours on 3 days. For
  other devices that is limited to what reaches your computer.
- Protocols are guessed from port numbers. A service on an unusual port gets the wrong name.
- Encrypted DNS is recognised by its port or a list of known providers. The names inside stay invisible.
- The map shows where an address is **registered**, which is not always where the server stands.
- Server names in QUIC (HTTP/3) and with Encrypted Client Hello stay hidden.
- Slow scans are only noticed while one session runs, and if the attempts stay unanswered. UDP scans, scans
  without SYN packets and a copied MAC address are not noticed.
- The limits were tuned on synthetic traffic, not on a large collection of real attacks.
- Above roughly 35,000 packets per second it cannot keep up with live traffic.
- Data on disk is not encrypted. It is as safe as your user account.
- **AI answers can be wrong.** NetScope checks citations and addresses, not the reasoning. The small local model
  sometimes names the wrong device, and needs 10 seconds to 3 minutes per answer on a laptop.
- Claude as the cloud model was only tested against a pretend server, not with a real key.
- Not tried yet: a real screen reader, a real desktop notification of the system, and learned behaviour over weeks
  of real use.

[ROADMAP.md](ROADMAP.md) lists what could come next.

## Development

```
uv run pytest -n auto      # unit, database, API and agent tests
uv run pytest -m e2e       # the dashboard in Chrome or Edge
uv run ruff check .
uv run python scripts/api_docs.py      # after changing the API
uv run python scripts/screenshots.py   # demo mode only
uv run python scripts/smoke_test.py ./start.sh   # starts it like a user does
docker compose up --build              # the container
```

The tests use invented traffic, a mock model and no internet connection.

## Credits

Built with [Claude Code](https://claude.com/claude-code). NetScope's own code has the
[MIT licence](LICENSE). It uses [Scapy](https://scapy.net), which has the GPL-2.0 licence; see
[DECISIONS.md](DECISIONS.md) if you want to redistribute both together. Country data comes from the
[NRO statistics](https://www.nro.net/about/rirs/statistics/) of the internet registries, the map from
[Natural Earth](https://www.naturalearthdata.com). Wireshark is a separate program and not included.
