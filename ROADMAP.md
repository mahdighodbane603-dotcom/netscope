# Roadmap

## Done

- **Version 0.1:** capture, PCAP import, demo mode, five detections, database, API, dashboard, optional assistant
- **Version 0.2:** new design and guided start, Wireshark tools, health score, device profiles, learned behaviour,
  own rules, muting, notifications, world map, encryption check, comparison, export and PDF report

## Next

1. **Measure the detections on public capture files** with known attacks, and publish the hit and miss rates.
2. **Use the assistant on stored sessions.** The API can already do it; the History page has no button yet.
3. **Detect slow scans** over hours, using the database.

## Later, if it proves useful

- DNS over TCP
- Regular background capture with a daily summary
- More speed for very busy networks, by reading packets in a second process

## Not planned

- Blocking traffic, attacking or decrypting
- Saving packet contents without being asked
- Access from other computers
- Letting AI change anything
