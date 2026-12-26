# Roadmap

## Done

- **Version 0.1:** capture, PCAP import, demo mode, five detections, database, API, dashboard, optional assistant
- **Version 0.2:** new design and guided start, Wireshark tools, health score, device profiles, learned behaviour,
  own rules, muting, notifications, world map, encryption check, comparison, export and PDF report

- **Version 0.3:** slow scans, DNS over TCP, the assistant for earlier sessions, Wireshark in any folder
- **Version 0.4:** clearer interface with quick search and severity filters, Docker

## Next

1. **Measure the detections on public capture files** with known attacks, and publish the hit and miss rates.
2. **Notice UDP scans,** using the "port unreachable" messages that come back.
3. **Remember slow scans across sessions,** using the database.

## Later, if it proves useful

- Regular background capture with a daily summary
- More speed for very busy networks, by reading packets in a second process

## Not planned

- Blocking traffic, attacking or decrypting
- Saving packet contents without being asked
- Access from other computers
- Letting AI change anything
