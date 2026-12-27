# LinkedIn material

Everything here was built and tested. What was not tested is under "Honest limitations" in the README; please do not claim it.

## Post

> Do you know what the devices in your home are talking to right now?
>
> I built **NetScope**, a network traffic analyzer that explains itself. Instead of "threat detected",
> every alert shows what was measured, which limit it crossed, what the harmless explanation could be,
> and what to do next.
>
> What it does:
> - gives your network a health score, with every reason behind it
> - detects port scans, ARP spoofing, DNS tunnels, traffic spikes, new devices and devices that suddenly behave
>   differently
> - shows on a map where your traffic goes, and what is not encrypted
> - works with Wireshark if you want to look inside a packet
> - has an optional AI assistant that can only read, and shows the data behind each answer
>
> What I learned: the hard part is not raising an alert. It is raising one that a person can check.
>
> Privacy was a rule from the start: it runs on your own computer, saves packet contents only if you ask, and
> shows you every text before a cloud model gets it.
>
> It is a learning project, not a replacement for professional tools. The README says honestly what it
> cannot see.
>
> Built with Claude Code. The demo mode needs no real network, so you can try it in a minute.
>
> Code: https://github.com/mahdighodbane603-dotcom/netscope
>
> #cybersecurity #networking #python #opensource

**Picture:** `docs/screenshots/overview-dark.png`, or the video below.

## Video script, 60 seconds

Start with `start.cmd --demo` and wait ten seconds. Record only demo mode. Browser at 1366 × 768 or larger.

| Time | On screen | Say |
| --- | --- | --- |
| 0:00 | Overview, bandwidth chart moving | "This is NetScope. It shows what a network is doing, and explains what looks wrong. Everything you see is an invented demo network." |
| 0:08 | Point at the health score and its reasons | "A health score from 0 to 100. Every missing point has a reason you can click." |
| 0:15 | Click the critical alert | "Here is a critical alert. Two devices claim to be the router. That is what ARP spoofing looks like." |
| 0:23 | Scroll through evidence and harmless explanations | "It shows the evidence, the limit, harmless explanations and what to do. You can check it yourself." |
| 0:33 | World map, click a country, then the thermostat's device page | "Where the traffic goes, from a file on this computer. And what is normal for each device." |
| 0:40 | Assistant page with a finished answer | "An optional assistant answers questions. It can only read, and the data is right below the answer." |
| 0:49 | Switch on the privacy mask | "One click hides names and addresses for screenshots." |
| 0:54 | Back to the overview, dark mode | "Python, SQLite and plain JavaScript, built with Claude Code. The link is in the post." |

**Tips**

- The assistant scene needs a local model or an API key. Ask the question before you record; a local model
  can take a minute. Without a model, skip the scene and stay longer on the alert.
- Never record a live capture. If you must, switch on the privacy mask first.
