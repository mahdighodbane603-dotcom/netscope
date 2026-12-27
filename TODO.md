# To do

What is open, and what was closed with which proof. Ideas for later are in [ROADMAP.md](ROADMAP.md).
Everything ticked was really tested, on 26 December 2026 on Windows 11 unless it says otherwise.

## Open

- [ ] **Live capture from a container on Linux.** The command is in the README. Docker Desktop on Windows cannot test it, so
      the job "Docker image" on GitHub does; it has not run yet.
- [ ] **Claude as the cloud model.** There is no API key in `.env`. The requests run through Anthropic's real
      library against a pretend server; no answer from Claude itself has been seen.
- [ ] **Screen readers (manual).** The automatic checks pass, but nobody has tried it with NVDA, Narrator or
      VoiceOver. Check first: starting a session, opening an alert, the packet list, and whether a new alert is
      announced.
- [ ] **Desktop notifications of the system itself (manual).** Tested with a stand-in in the browser. Turn them
      on under *Settings* and start the demo to see a real one.
- [ ] **Learned behaviour over weeks of real use.** Tested with invented history only. It needs at least three
      days of live capture before it says anything.
- [ ] **Real attacks.** Not done on purpose; see the synthetic files below. How many real attacks are found or
      missed is therefore unknown.

## Done

- [x] **Docker on Windows.** On 27 December 2026 with Docker Desktop 4.103.0: the image was built, `compose.yaml` started
      healthy, and the port was open on `127.0.0.1` only. In a browser: a capture file opened, TShark showed the
      layers of a packet, "Find devices" explained why it cannot work, and the session was still there after a restart.
      No administrator rights, no capabilities, nothing private in the image. Demo mode passed the smoke test.
- [x] **Linux.** [GitHub Actions](https://github.com/mahdighodbane603-dotcom/netscope/actions/runs/52012678825) ran
      all tests on Ubuntu with Python 3.11 and 3.13, the browser tests, and `start.sh` in demo mode and with a real
      capture as root. All passed. WSL could not be used: the development computer has no distribution, and
      virtualization is switched off, which takes administrator rights and a restart to change.
- [x] **macOS.** The same on macOS, in a [second run](https://github.com/mahdighodbane603-dotcom/netscope/actions/runs/52014881912),
      because GitHub had no free Mac the first time. All passed.
- [x] **Tests on GitHub.** Both runs passed on Windows. In the second run one browser test failed on Ubuntu that had
      passed before. On an overloaded computer several tests failed now and then. One reason was a real mistake in
      the app (a changed packet filter rebuilt the page), the others were in the tests. After the fixes, four runs
      in a row with 11 browsers at once passed.
- [x] **Wireshark installed by its own installer, in a folder of the user's choice.** Found, packets listed with a
      filter, and "Open in Wireshark" opened the right file with the right filter.
- [x] **Slow scans.** Capture files over three hours, with a harmless look-alike that uses 40 ports and gets
      answers. In 25 minutes of real traffic there was no unanswered attempt at all.
- [x] **Git identity.** All commits have the author mahdi, also in `LICENSE`. Checked with `git log`.
- [x] **Scanning a real network.** A scan of the own home network found 6 devices in 5 seconds. They were the same 6
      that an earlier scan had stored, and matched Windows' neighbour table (5 reachable devices and this
      computer). Devices that sleep can be missing: a later scan had one device less and one more.
- [x] **Real traffic.** 30 seconds of live capture: 2,224 packets and 433,567 bytes, where Windows counted 2,204 and
      433,707. All packets could be decoded.
- [x] **Detections with synthetic attacks.** `backend/tests/test_detection_pcaps.py` builds capture files with Scapy
      for every detection and a harmless look-alike for six of them, and sends them through the real upload.
- [x] **Long runs.** 25 minutes of live capture on Wi-Fi: 129,629 packets, memory between 132 and 133 MB, no false alarm.
      30 days of synthetic traffic at full speed, 7.25 million packets: 83 to 85 MB.
- [x] **Large files.** 1,004,052 ordinary packets: 27 seconds, 106 MB. 1,000,000 packets from 20,000 forged senders:
      76 seconds, 226 MB. The second one did not finish within 400 seconds before.
- [x] **Local model searches too narrowly.** Fixed in the lookups and covered by tests. With the real
      `qwen3:4b-instruct`, the question that failed before now lists all failed names. Other local models were not tried.
      Also tried with Ollama 0.40.26 from its own installer: questions about traffic, a suspicious device, failed
      names and an earlier session. The last one failed at first and led to two fixes in the lookups.
- [x] **Accessibility, automatic part.** axe-core finds nothing on any page, filled and empty, light and dark, on a
      phone and a desktop size.
