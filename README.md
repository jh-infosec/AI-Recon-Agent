# AI Recon Agent

<a href="docs/recon.md"><picture><source media="(prefers-reduced-motion: reduce)" srcset="docs/banner-still.webp"><img src="docs/banner.webp" width="100%" alt="AI Recon Agent: Claude picks the tools and explains what they found. It scans a lab box, hunts through the logs left behind, and shows what the defender would have missed. A globe of light turns above a steel dial engraved with port numbers. Four open ports are marked as checked and three, in amber, as not checked"></picture></a>

<sub>The globe has 65,535 dots, one for every port. The seven marked are from a real run on the Kenobi box. The three in amber are ones this tool once skipped without saying so. Now it always says.</sub>

<p align="center">
  <a href="docs/getting-started.md"><img src="docs/btn-start.svg" height="54" alt="Get started"></a>
  <a href="https://jh-infosec.github.io/ai-recon-agent.html"><img src="docs/btn-writeup.svg" height="54" alt="Read the write-up"></a>
  <a href="docs/recon.md"><img src="docs/btn-checks.svg" height="54" alt="What it checks"></a>
</p>

[![CI](https://github.com/jh-infosec/AI-Recon-Agent/actions/workflows/ci.yml/badge.svg)](https://github.com/jh-infosec/AI-Recon-Agent/actions/workflows/ci.yml)

![The menu opens, then a recorded lab run plays: recon scans a web server and follows robots.txt, the hunt searches the logs it left, and purple marks each step as seen or blind](docs/demo.gif)

*A recorded run against my own lab VM: recon, then the hunt, then both sides compared (31 seconds, sped up).*

## Why I built this

Tools like NodeZero and Pentera let software decide which security tool to run
next. I wanted to understand how that works, so I built a small version I could
read from end to end and run against my own lab.

It's a study tool. It finds things, explains them and points at what to learn.
The exploiting is left to me, because that's the part I need to practise.

## What it does

![Thirteen recon steps in a row. Each has log lines under it and a lit dot for seen, except two, which left nothing and are marked blind](docs/flow.webp)

*One run against my lab VM, step by step. Two of the thirteen left nothing in the logs.*

- **Recon.** Claude picks the next tool the way a person would: ports first,
  then whatever is open. It checks every TCP port and has tools for websites,
  DNS, Windows shares, LDAP, FTP, NFS, SNMP, rsync, Redis, databases, mail,
  MQTT, Docker, proxies and VNC. It follows a site's own links, and looks up
  known vulnerabilities for the versions it finds.
- **Active Directory.** What a domain controller gives away without a login:
  users, password policy, account descriptions, SMB signing, shares.
- **Privilege escalation.** Run one read-only script on a box you have a login
  on, and it explains what's weak, why, and how to fix it. Offline and free.
- **Hunt.** Reads a folder of logs and works out what happened: scans, brute
  forces, web attacks, and anyone becoming root or trying to.
- **Purple.** Puts the two side by side. For each thing the attacker did, was it
  in the logs?
- **Says what it didn't check.** Every open port is either examined or listed as
  uncovered. A scan that was cut short is never reported as clean.
- **Points at what to study.** Findings are mapped to MITRE ATT&CK and Hack The
  Box Academy modules.

## What it won't do

It doesn't exploit anything, guess passwords or write to a target. It only
touches boxes you've typed in and said are yours to scan, and refuses
everything else.
Only list boxes you own or are allowed to test.

## How well it works

| TryHackMe box | Score on the latest run | Cost |
| --- | --- | --- |
| Kenobi | 9 of 9 | $0.11 |
| VulnNet Internal | 9 of 10 | $0.06 |
| Attacktive Directory | 11 of 17, before the Active Directory work | $0.10 |

- **Both sides:** in the run above, 11 of 13 recon steps left a trace in the
  logs and 2 were blind spots.
- **Domain controller:** on a practice one (Samba, not Windows) with its default
  settings, it brought back 14 of 15 planted facts.
- **Privilege escalation:** all 28 weaknesses planted on two Ubuntu versions were
  found, one of them only as "an unusual program". Clean installs of both raised
  nothing high or medium.
- **Tests:** over 1,400, run on every push. The lab runs and TryHackMe output are
  saved in the repo, so changes are checked against real data.

The [write-up](https://jh-infosec.github.io/ai-recon-agent.html) covers what
broke along the way.

## Try it

```bash
git clone https://github.com/jh-infosec/AI-Recon-Agent.git
cd AI-Recon-Agent
./start
```

That's the only command to remember. It sets itself up the first time and opens
a menu. **Watch a demo** needs no API key, no lab and no network.

For the real thing you need Linux (Kali has most of the tools already), your own
[Anthropic API key](https://console.anthropic.com) and a box you're allowed to
scan. It asks for the key when it's needed, never saves it, and asks before
anything that costs money.

[Getting started](docs/getting-started.md) has every command and setting.

## A look around

**A scan.** Each tool, the exact command it ran, what it found, and what Claude
makes of it.

![A recon session: robots.txt names a backup folder, gobuster finds an admin folder, and Claude decides to look inside both](docs/screenshots/scan.png)

**The defender's view.** Each step of the attack with the log line that shows
it, or the reason there isn't one.

![The purple report: steps marked seen with their log lines, and steps marked blind with the reason](docs/screenshots/blind-spots.png)

**A login on a Linux box.** What could lead to root, why it matters and how to
fix it. The how is left for you to work out.

![The privilege escalation check listing sudo rules and a SUID program, each with why it matters, a fix and a MITRE ATT&CK technique](docs/screenshots/privesc.png)

## Documentation

| Guide | What's in it |
| --- | --- |
| [Getting started](docs/getting-started.md) | Setup by hand, other Linux systems, running a box again, exit codes, costs |
| [Recon](docs/recon.md) | How a session goes, every tool, what it won't do |
| [Linux privilege escalation](docs/privesc.md) | Running the check and reading the result |
| [Hunting and purple](docs/hunting.md) | Logs, comparing both sides, Sigma rules, sending findings to Shadowfax |
| [Developing and testing](docs/development.md) | Project layout, tests, releasing |
| [Architecture](architecture.md) | How it's built and why |
| [Findings envelope](envelope-emitter.md) | What gets sent to Shadowfax |

## Architecture

Claude runs in a loop: it asks for a tool, the code checks the request, runs it
and hands back a short, parsed result. Four things are decided by code and never
by the model: which hosts may be touched, which arguments are safe, whether the
work is finished, and whether a quoted log line is real.

**Stack:** Python, the Anthropic API, nmap, gobuster, ffuf, WhatWeb, smbclient,
ldapsearch.

## Philosophy

The model reasons. It doesn't decide what is true.

It can have the right evidence in front of it and still miss it, so its answers
are checked in code against what the tools really returned.

## Roadmap

The plan is in [ROADMAP.md](ROADMAP.md) and the history in
[CHANGELOG.md](CHANGELOG.md). The most recent versions:

| Version | Added |
| --- | --- |
| 1.7 | Named sites: opens what a box hides behind a hostname |
| 1.8 | Active Directory, tested on a practice domain controller |
| 1.9 | Linux privilege escalation, and the hunt reads sudo, su and cron |
| 1.10 | One command to start, with a menu for everything |

## Licence

[MIT](LICENSE). Use it, change it and share it, for free. Only scan what you own
or have permission to test.
