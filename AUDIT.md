# Audit of version 0.1

Reviewed on 26 December 2026 as a product designer, a network engineer and a security reviewer, before any
change was made. Method: every page opened in Chrome with demo data and with an empty database, at widths
from 320 to 3840 pixels, in light and dark; automated accessibility checks (axe-core); a profile of the
analyzer; and a read of all source files.

Each finding ends with its state in version 0.2. **Fixed** means a test or a repeatable check proves it.

## High: gets in the way of using the product

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 1 | **Wide screens are wasted.** Page headings and all content end at 1360 px while the top bar runs on. | At 2560 px, 992 px to the right stay empty; a page's buttons float in the middle of the screen | **Fixed.** Content fills the width; a browser test measures every page from 320 to 3840 px |
| 2 | **Real networks look anonymous.** Device names come only from DHCP requests, which are rarely seen. Answers in mDNS and DNS are thrown away, so most devices are "Unnamed" and all connections are bare numbers. | `decoder.py` reads only the first DNS question | **Fixed.** Names from mDNS and DHCP, addresses from DNS answers and server names from TLS; tested with packets built by Scapy |
| 3 | **Encrypted traffic is a blind spot.** Everything on port 443 is called HTTPS. The server name in the TLS handshake, old TLS versions and encrypted DNS are invisible. | `stats.py` names services by port alone | **Fixed.** Encryption page with TLS versions, readable services and encrypted DNS. Names in QUIC stay hidden |
| 4 | **No way to look closer.** An alert cannot be followed to the packets behind it. | There is no packet view | **Fixed.** Packet view with layers and conversations, using TShark; connections and sessions link to it |
| 5 | **The start screen explains too little.** Adapters are a bare list of names. Nothing shows which one carries traffic, or what "listen" and "find devices" do differently. | Start screen | **Fixed.** Guided start with live activity per adapter, a recommendation and an explained choice |
| 6 | **Empty panels are dead ends.** Most stay blank, or say "No sessions yet." without a next step. After a network scan the overview is almost completely blank. | Overview, DNS, Connections, History | **Fixed.** Every empty panel says why and offers a next step; checked by browser tests on an empty database |
| 7 | **Starting something new ends a running capture without asking.** | `SessionManager._switch` | **Fixed.** NetScope asks first |

## Medium: missing for a professional tool

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 8 | A known, harmless alert returns forever. It can be marked as reviewed, but not muted or called a false alarm. | `AlertBook` | **Fixed.** Mute for an hour, a day, a week or without end, and mark as a false alarm |
| 9 | Every device is treated the same. A thermostat that suddenly sends 2 GB is only noticed if the whole network spikes. | `traffic_spike.py` | **Fixed.** NetScope learns what is normal for each device. Not yet proven over weeks of real use |
| 10 | Limits are fixed in code; users cannot add rules of their own. | `config.py` | **Fixed.** Own rules for addresses, names, ports and amounts |
| 11 | Nothing can leave the tool: no report, no export, no comparison of two sessions. | – | **Fixed.** PDF, CSV and JSON export, and a comparison of two sessions |
| 12 | Nobody knows whether "4 alerts" is bad. There is no overall judgement with reasons. | Overview | **Fixed.** Health score whose reasons add up |
| 13 | Alerts are only visible while the page is in front. | – | **Fixed.** Optional desktop notifications. Tested with a stand-in, not with the system's own pop-up |
| 14 | The top bar shortens the name of the source between 761 and 900 px and hides it on phones, without another way to read it. | Measured: text wider than its box | **Fixed.** Measured by the same test as finding 1 |
| 15 | The look is generic: system font, same grey boxes everywhere, no hierarchy between monitoring and settings. Settings hide at the bottom of History. | All pages | **Fixed.** One design system with its own typeface, colours and icons; settings have a page |
| 16 | Loading and failure look the same as "no data" in the tables. | `recordTable` | **Fixed.** Loading, failure and emptiness look different, with a button to try again |

## Security and privacy

No critical problem was found. The base is sound: loopback only, a token per start, host and origin checks, a
strict Content Security Policy, no `innerHTML`, bound SQL parameters, no shell.

| # | Finding | Risk | State |
| --- | --- | --- | --- |
| 17 | `subprocess` calls trust `PATH` for `ping`, `arp` and `ip`. A program with the same name in the working folder could be started on Windows. | Low, needs local write access | **Fixed.** Only full paths in system folders; tested with a planted program |
| 18 | Several large uploads at once could fill the disk; the 500 MB limit applies to each. | Low, needs the token | **Fixed.** One upload at a time |
| 19 | No `Permissions-Policy` or `Cross-Origin-Resource-Policy` header. | Low | **Fixed.** Both headers are sent |
| 20 | Public addresses ending in `.255` count as broadcast and vanish from the statistics. | Correctness | **Fixed.** Checked against Python's own address library |

## Accessibility

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 21 | Red text on the "Forget known devices" button has too little contrast, in both themes. | axe-core, serious | **Fixed.** axe-core reports nothing in either theme |
| 22 | Alerts jump from heading level 1 to 3; one table column has no heading. | axe-core, moderate and minor | **Fixed.** axe-core reports nothing |
| 23 | After changing the page, keyboard focus stays in the menu, and nothing announces the new page. | Manual check | **Fixed.** Focus moves to the new page, and its name is announced. Not tried with a real screen reader |

## Performance

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 24 | About 85,000 packets per second. Enough for a home network; a file with a million packets takes 12 seconds. | Measured with 175,291 demo packets | **Not faster.** Every packet is now examined more closely: 62,000 per second instead of 70,000 (both measured on the same day). A million packets take 27 seconds in the whole program, with 106 MB of memory |
| 25 | Never measured with a really large file or a long live run. | The project's own notes | **Fixed.** See below; two real problems were found and removed |

## About the "cut-off header"

At no width between 320 and 3840 px did Chrome cut off the top bar itself. What is visible on a wide screen
is finding 1: the page's own header and its buttons stop in the middle. Finding 14 is the only place where
text in the top bar was really shortened. Both are covered by the redesign, and a browser test now measures the
header at every width.

## Second review, before version 0.2

Done after the new features were built, on the same criteria.

| Finding | What happened |
| --- | --- |
| A capture with 20,000 forged senders ran for over 400 seconds without an end | Now 76 seconds and 226 MB; the number of rows per session has a limit. Tested |
| Forged devices could push a critical alert out of the live list of 500 | The least serious alerts leave first. Tested |
| Exporting 200,000 connections as JSON took 40 seconds | Now 5 seconds. Tested |
| After one failed download of the map file, *Try again* could never succeed | It asks again. Tested |
| On Linux and macOS, other users of the computer could read the database | The folder and its files are now private. Tested there by the automatic tests |
| `start.sh` was not executable | Fixed; the automatic tests start it on Linux and macOS |
| Actions in the test workflow were referred to by movable tags | Pinned to exact commits |
| Pillow, installed by the PDF library, has a known flaw without a fix (CVE-2026-137940) | Not reachable: NetScope never opens an image. See DECISIONS.md |

Checked without a finding: 7.2 million damaged packets and 24,000 damaged capture files (no crash, slowest 75 ms),
the other packages against the public vulnerability database (`pip-audit`), all licences, the token, host and origin
checks, spreadsheet formulas in exports, and markup in names inside the PDF.
