# To do

Things that are open or not tested. Ideas for later are in [ROADMAP.md](ROADMAP.md).

## Before publishing

- [ ] **Set your own Git identity.** The commits use a placeholder, so no private address gets published.
      GitHub offers a private address under *Settings, Emails*. For new commits:

      git config user.name "Your Name"
      git config user.email "your-github-noreply-address"

- [ ] Put your name in `LICENSE` if you want it there.
- [ ] After the first push, check the **Actions** tab. The test workflow has never run on GitHub.

## Not tested yet

- [ ] **Scanning a real network.** Windows had the development network marked as "Public", so no scan was
      started there. The scan is tested with stand-ins for `ping` and the ARP table only.
- [ ] **Claude as the cloud model.** No API key was available. The requests run through Anthropic's real
      library against a pretend server; no answer from Claude itself has been seen.
- [ ] **Other local models.** Only `qwen3:4b-instruct` was tried, on demo data. Known problem: after a question
      about another topic it can search too narrowly and then say that no lookups failed.
- [ ] **Linux and macOS.** Only Windows 11 was used, including for `start.cmd`. `start.sh` has never run.
- [ ] **Real attacks.** All detections were tested with invented traffic. A real live capture was only
      15 seconds of normal traffic, without alerts.
- [ ] **Long captures.** Days of live capture and very large files.
- [ ] **Screen readers.** Labels and keyboard use were built in, but nobody tried it with a screen reader.
