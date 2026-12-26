# Audit of version 0.1

Reviewed on 26 December 2026 as a product designer, a network engineer and a security reviewer, before any
change was made. Method: every page opened in Chrome with demo data and with an empty database, at widths
from 320 to 3840 pixels, in light and dark; automated accessibility checks (axe-core); a profile of the
analyzer; and a read of all source files.

Each finding ends with its state. **Fixed** means a test or a repeatable check proves it.

## High: gets in the way of using the product

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 1 | **Wide screens are wasted.** Page headings and all content end at 1360 px while the top bar runs on. | At 2560 px, 992 px to the right stay empty; a page's buttons float in the middle of the screen | Open |
| 2 | **Real networks look anonymous.** Device names come only from DHCP requests, which are rarely seen. Answers in mDNS and DNS are thrown away, so most devices are "Unnamed" and all connections are bare numbers. | `decoder.py` reads only the first DNS question | Open |
| 3 | **Encrypted traffic is a blind spot.** Everything on port 443 is called HTTPS. The server name in the TLS handshake, old TLS versions and encrypted DNS are invisible. | `stats.py` names services by port alone | Open |
| 4 | **No way to look closer.** An alert cannot be followed to the packets behind it. | There is no packet view | Open |
| 5 | **The start screen explains too little.** Adapters are a bare list of names. Nothing shows which one carries traffic, or what "listen" and "find devices" do differently. | Start screen | Open |
| 6 | **Empty panels are dead ends.** Most stay blank, or say "No sessions yet." without a next step. After a network scan the overview is almost completely blank. | Overview, DNS, Connections, History | Open |
| 7 | **Starting something new ends a running capture without asking.** | `SessionManager._switch` | Open |

## Medium: missing for a professional tool

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 8 | A known, harmless alert returns forever. It can be marked as reviewed, but not muted or called a false alarm. | `AlertBook` | Open |
| 9 | Every device is treated the same. A thermostat that suddenly sends 2 GB is only noticed if the whole network spikes. | `traffic_spike.py` | Open |
| 10 | Limits are fixed in code; users cannot add rules of their own. | `config.py` | Open |
| 11 | Nothing can leave the tool: no report, no export, no comparison of two sessions. | – | Open |
| 12 | Nobody knows whether "4 alerts" is bad. There is no overall judgement with reasons. | Overview | Open |
| 13 | Alerts are only visible while the page is in front. | – | Open |
| 14 | The top bar shortens the name of the source between 761 and 900 px and hides it on phones, without another way to read it. | Measured: text wider than its box | Open |
| 15 | The look is generic: system font, same grey boxes everywhere, no hierarchy between monitoring and settings. Settings hide at the bottom of History. | All pages | Open |
| 16 | Loading and failure look the same as "no data" in the tables. | `recordTable` | Open |

## Security and privacy

No critical problem was found. The base is sound: loopback only, a token per start, host and origin checks, a
strict Content Security Policy, no `innerHTML`, bound SQL parameters, no shell.

| # | Finding | Risk | State |
| --- | --- | --- | --- |
| 17 | `subprocess` calls trust `PATH` for `ping`, `arp` and `ip`. A program with the same name in the working folder could be started on Windows. | Low, needs local write access | Open |
| 18 | Several large uploads at once could fill the disk; the 500 MB limit applies to each. | Low, needs the token | Open |
| 19 | No `Permissions-Policy` or `Cross-Origin-Resource-Policy` header. | Low | Open |
| 20 | Public addresses ending in `.255` count as broadcast and vanish from the statistics. | Correctness | Open |

## Accessibility

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 21 | Red text on the "Forget known devices" button has too little contrast, in both themes. | axe-core, serious | Open |
| 22 | Alerts jump from heading level 1 to 3; one table column has no heading. | axe-core, moderate and minor | Open |
| 23 | After changing the page, keyboard focus stays in the menu, and nothing announces the new page. | Manual check | Open |

## Performance

| # | Finding | Evidence | State |
| --- | --- | --- | --- |
| 24 | About 85,000 packets per second. Enough for a home network; a file with a million packets takes 12 seconds. | Measured with 175,291 demo packets | Open |
| 25 | Never measured with a really large file or a long live run. | `TODO.md` | Open |

## About the "cut-off header"

At no width between 320 and 3840 px did Chrome cut off the top bar itself. What is visible on a wide screen
is finding 1: the page's own header and its buttons stop in the middle. Finding 14 is the only place where
text in the top bar was really shortened. Both are covered by the redesign, and a browser test now measures the
header at every width.
