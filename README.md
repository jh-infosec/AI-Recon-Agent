# ai-recon-agent

**v1.4.2**

ai-recon-agent is a small security study kit with two halves: a **red-team
recon agent** for practicing enumeration on machines you're authorized to
test, and a **blue-team threat-hunting agent** for practicing incident
analysis over log files. Both use an AI model as the reasoning engine driving
a tool-calling loop (the way Horizon3's NodeZero or Pentera work internally),
scaled down to something you can read end-to-end, run against your own lab,
and learn from - not a commercial product.

## Start here

```bash
git clone https://github.com/jh-infosec/AI-Recon-Agent.git
cd AI-Recon-Agent
./start
```

That's the only command you need. The first time, it sets itself up. Then it
opens a menu: scan a box, hunt through logs, compare the two, explain a privesc
check, read your reports, or watch a free demo.

It asks for your API key when a choice needs one, without showing or saving it,
and asks before anything that costs money. You list the boxes you may scan
yourself; the menu opens the file and checks it for mistakes.

Everything below is for running the parts by hand, and for how they work.

## Try it without a lab

```bash
git clone https://github.com/jh-infosec/AI-Recon-Agent.git
cd AI-Recon-Agent
python demo.py
```

This replays a real recorded run against my homelab VM: the recon session
(web fingerprinting, robots.txt, directory brute force), the hunt through the
VM's Apache, firewall and SSH logs, and the purple-team comparison of what the
defender could and couldn't see. `--run 1` replays the earlier SSH-only lab. It needs no API key, no target and no
network, and it scans nothing; it reads the saved reports in
`tests/fixtures/` and prints them the way a live session does. `--fast` skips
the pauses, `--list` shows the recorded runs.

## Authorized use only

This tool will not run against any host that isn't explicitly listed
in `config/targets.yaml`. That's not a bug to work around - it's the whole
point. Only ever add:

- HTB machines spawned on your own HTB VPN connection
- TryHackMe rooms deployed on your own THM VPN connection
- VMs in a home lab you own/built yourself

Running scanning or enumeration tools against systems you don't own and
aren't explicitly authorized to test is illegal in most jurisdictions
(in the US, this falls under the Computer Fraud and Abuse Act) even when
the tooling is "just recon." Keep this pointed at practice environments.

## Red team: recon

### What it actually does

1. You spawn a machine on HTB/THM (or boot a home lab VM) and note its IP.
2. You add that IP to `config/targets.yaml` with a platform tag and a note
   - a deliberate, manual attestation step.
3. You run `python agent.py --target <ip>`.
4. Claude drives a small toolbox - `nmap`, `whatweb`, `gobuster`, `ffuf`
   (directory **and** virtual-host fuzzing), a DNS enumerator (zone-transfer
   attempt + record lookups), and a read-only `searchsploit` title lookup -
   deciding what to run next the way a human would triage a box (ports
   first, then poke at what's open).
5. After every tool result, Claude explains what it means in plain language
   and maps it to a **MITRE ATT&CK technique** and an **HTB Academy module**
   (see `knowledge.py`) so you have something concrete to go study.
6. Everything - every command, raw output, and explanation - gets logged to
   a timestamped **Markdown _and_ HTML** report in `reports/`. The HTML one
   is nice to read in a browser and to hand to someone else; writing the
   report up in your own words afterward is a genuinely useful exercise
   (client-facing report writing is a real, undervalued pentest skill).
   A third file, JSON, holds the same session as data (every tool call with
   its parsed result, the conclusion, the coverage checks, the cost) for
   other programs to read. Everything in `reports/` is git-ignored: a report
   is a list of a target's ports, paths and banners.

## What it deliberately does NOT do

It does not fire exploits, generate payloads, or take any action beyond
enumeration. When something looks exploitable, it tells you what it found,
names the CVE/technique, and stops - the manual exploitation step (reading
the CVE writeup, building or running the PoC yourself, understanding why
it works) is where the actual learning happens. Automating that part away
would defeat the purpose of a *study* tool.

## Setup

```bash
# 1. Recon tools. Kali and Parrot ship with most. On any Linux this says what is
#    missing and the command to install it:
python3 agent.py --check
#    On Kali:
sudo apt install nmap gobuster whatweb ffuf exploitdb seclists bind9-dnsutils snmp

# 2. Python deps
pip install -r requirements.txt

# 3. Your own Anthropic API key. Paste it at the blank prompt and press Enter.
#    It isn't echoed and doesn't land in your shell history.
read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY

# 4. Create the allowlist and folders (first run only; never overwrites)
python agent.py --init

# 5. Connect to your HTB/THM VPN and spawn a machine, then:
#    edit config/targets.yaml and add the target under `authorized_targets:`

# 6. Run it
python agent.py --target 10.10.11.123
```

Or install it, and use it from anywhere:

```bash
pip install .            # from the repository folder
ai-recon --init          # creates ~/.local/share/ai-recon-agent/
ai-recon --target 10.10.11.123
ai-hunt --logs ./samples
ai-purple --recon <recon>.json --hunt <hunt>.json
```

Installed, the allowlist, reports, state and generated wordlists live in
`~/.local/share/ai-recon-agent/` (or `$XDG_DATA_HOME/ai-recon-agent`). Run from
the repository, they stay in the repository as before. Set `AI_RECON_HOME` to
put them anywhere else.

### Other Linux systems

Kali is what it is written for. It is also tested on Ubuntu 22.04, 24.04 and
26.04. Debian and Mint are close to those; Fedora, Arch and openSUSE have
install hints in `--check` and have not been tested. It needs Python 3.10 or
newer. `exploitdb` and `seclists` are not in Ubuntu's packages, and `--check`
says where to get them.

From 23.10 Ubuntu can stop a normal user's program from setting up a private
network, which the SMB share tool needs so that it cannot be sent to another
machine. If yours does, `--check` says so and how to allow it. Everything else
works without it.

Run this from the machine that's actually on your HTB/THM VPN connection
(e.g. your Kali VM) - the script doesn't manage the VPN for you.

## The recon toolbox

You don't call these directly - Claude decides when to use them - but it
helps to know what's in the box:

- **`nmap`** - sweeps all 65,535 TCP ports first, then runs version detection
  and default scripts on the open ones. The sweep adds a minute or two over a
  VPN. If it can't finish, the scan falls back to the 1000 most common ports
  and the coverage section says so.
- **`rsync`** - lists the modules a daemon advertises. Names only.
- **SNMP** - asks UDP 161 for its description with the default `public`. Never
  guesses another string.
- **Redis** - sends `PING` to see whether a password is needed. Never tries one.
- **`ffuf` (dir mode)** - faster directory/file discovery than gobuster,
  with easy extension fuzzing (`.php,.txt,.bak`).
- **`ffuf` (vhost mode)** - when a scan reveals a hostname like
  `something.htb`, Claude fuzzes the `Host` header to find hidden virtual
  hosts, then opens each one itself with `vhost`. To browse them yourself, add
  them to your `/etc/hosts`.
- **TLS certificate names** - not a tool of its own. nmap's default scripts
  already read the certificate on every TLS port (RDP included), and the
  subject and SAN names in it become hostnames for vhost fuzzing, labelled in
  the console with the port they came from.
- **Target-aware wordlists** - after a first pass, `generate_wordlist` builds
  a list for that target from what the session found: default paths for the
  stack whatweb identified (WordPress, Tomcat, IIS, PHP and others), backup
  copies of files already discovered (`config.php.bak`, `config.php~`), and
  labels from discovered hostnames. It sends nothing itself; the fuzzers run
  it through the same wordlist gate as any other list.
- **DNS enum** - if port 53 is open, Claude attempts a zone transfer (AXFR)
  and record lookups. A successful AXFR against a misconfigured server is a
  classic, high-value finding.

## On the box: Linux privilege escalation

The agent never logs in to anything. Once you have a shell on a box, this part
helps you read it. Run from your own machine, nothing is saved on the target:

```bash
mkdir -p logs
ssh user@TARGET 'sh -s' < foothold.sh > logs/box.txt
python privesc.py logs/box.txt
```

To see it work first: `python privesc.py tests/fixtures/privesc/weak-ubuntu2204.txt`

`foothold.sh` is plain `sh`, only reads, and hides every password it comes
across. It does leave a trace: asking sudo for your rights is logged.
`privesc.py` runs offline, needs no API key and costs nothing. Each finding says
why it matters, how to fix it and what to study, and leaves the how to you.

If sudo wants a password you know, run `sudo -l` yourself and paste the output at
the end of the file. Anything that couldn't be checked is listed as not checked.
It skips library and test folders when it looks for passwords and keys.
Only use it where you're allowed to test, and check the rules before using it in
an exam.

## Blue team: threat hunting

The defensive counterpart. Instead of enumerating a target, `hunt.py` points
Claude at a folder of **logs** and has it reconstruct what happened, map the
evidence to MITRE ATT&CK, and write the same kind of study report.

```bash
# Try it immediately against the bundled synthetic incident:
python hunt.py --logs samples

# Or point it at your own logs, optionally with a starting hunch:
python hunt.py --logs /var/log/mybox --focus "possible SSH brute force"
```

Two safety properties, mirroring the recon side's target allowlist:

- **Read-only.** The log tools only ever *read*. Nothing modifies, moves, or
  deletes a log - preserving evidence is the whole discipline in real IR.
- **Path-locked.** Every tool call is confined to the `--logs` workspace; it
  can't wander to `/etc/shadow` via `../..` or a planted symlink.

The tools Claude drives: `list_sources`, `read_lines`, `search` (regex),
`auth_summary` (SSH brute force, including "failed many times then succeeded",
and how anyone became root or tried to: sudo, su, account, group and cron
changes, with refused attempts kept apart from what ran), and
`web_log_summary` (path traversal, SQLi, scanner user-agents, and web-shell
hits - flagging any probe that returned HTTP 200), and `timeline`, which
puts every log on one UTC clock so one IP can be followed across them. It
reads classic and ISO syslog, Apache/nginx and JSON-lines timestamps; where a
log states no timezone it borrows the one the box's other logs state, and
says so. The bundled
`samples/` folder contains a synthetic intrusion you can read by hand first,
then compare against the agent's findings (see `samples/README.md`).

## Purple team: both sides of one engagement

Run recon against a box you own, collect that box's logs, hunt through them,
then hand both JSON reports to `purple.py`:

```bash
python purple.py --recon reports/<recon>.json --hunt reports/hunt_<...>.json \
                 --attacker-ip <your Kali IP>
```

It walks the engagement step by step: each recon action beside the log lines
it left, or marked as a **blind spot** when it left none, with what would have
caught it. That is the exercise a purple team runs, scaled down to one box.

Two rules are enforced in code, not asked for:

- **Every recon step is answered.** A step the model skipped is not a step
  that went unseen, so an incomplete answer is sent back.
- **Evidence is quoted and checked.** A step marked as seen must quote the log
  line that shows it, and the quote must appear word for word in the hunt
  report. A quote that does not is sent back once, then reported as
  *unproven* and the run exits 3.
- **A step marked unseen is checked against its own lines.** Each step goes to
  the model with the hunt-record lines carrying its signature (its tool's
  user agent, its path). Marking a step a blind spot while those lines exist,
  or matching a page fetch to someone else's request, is sent back once
  (v1.1.0).

A recon call that was refused before it sent anything is listed as *never
ran*, not as a blind spot: there was no traffic to miss.

It reads two files and calls the API; it never touches a target. It needs a
box whose logs you can collect, so a homelab VM, not an HTB or THM machine.

## Collecting a homelab target's logs

The hunt needs the target's own logs. `collect.py` fetches them for one recon
session, over your own SSH access to the VM:

```bash
python collect.py --recon reports/<session>.json --user kali --dry-run   # see what it will do
python collect.py --recon reports/<session>.json --user kali
python hunt.py --logs logs/<the folder it prints>
```

It runs one short script on the target (sudo asks once) that copies the sshd
journal, the kernel's `FW-SYN` firewall lines and any Apache or nginx access
log into a folder in your home directory, then copies that folder to `logs/`
here and trims the web logs to the session. The window is the recon session,
padded by two minutes, and it always ends before the collector logs in, so
your own login is never in the logs being analysed.

It only works on targets allowlisted as `homelab`, refuses this machine, and
only reads: the one thing it leaves on the target is the folder of copies,
and it prints the command to remove it.

## Sigma rules

`sigmarules.py` turns the detections the lab kept producing into Sigma, the
rule format SIEMs import, and checks each one against the logs before
writing it:

```bash
python sigmarules.py --logs logs/<folder>     # what fired, and rules/ai-recon-agent.yml
python sigmarules.py --list                   # the rule set
```

| Rule | Fires on |
|---|---|
| Web recon tool user agent | nmap's scripts, WhatWeb, gobuster, ffuf, nikto, sqlmap and others |
| Web content brute force | 100 or more 404s from one client in a minute |
| SSH fingerprinting burst | 4 or more connections dropped before authentication in a minute |
| Port scan from one source | 25 or more ports from one source in a minute (iptables `FW-SYN` lines) |

Only rules that fired on the given logs are written. On the two lab runs: the
first (SSH only) gives two SSH fingerprinting alerts, one per nmap scan; the
second gives one brute force alert and one port scan alert, both on the
attacker, and nothing on the VM's own traffic. Every rule is validated by
pySigma in the test suite.

## The findings envelope

Every recon and hunt session also writes a `<name>.findings.json` in the
portfolio's findings envelope, the format Shadowfax ingests through
`POST /findings`. The format is specified in the Shadowfax repository
(`findings-envelope.md`); `envelope-emitter.md` here records what this tool
puts in it: which keys, which severities, and what it marks as verified.

Two rules from the specification shape it most. Evidence must be observed: a
hunt finding goes in only if its evidence is a log line the hunt's own tools
returned, word for word, and a recon session's leads, being the model's
reasoning, never go in. And `validated` means this tool checked it: an open
port or a path that answered is validated, a banner or a hostname is the
target describing itself.

```bash
ai-hunt --logs ./samples                      # writes reports/hunt_<...>.findings.json
# from the Shadowfax folder, with Shadowfax running:
python cli.py ingest ~/JH/AI-Recon-Agent/reports/hunt_<...>.findings.json
```

## Project layout

```
agent.py                  - RED TEAM: recon loop (Claude + tool-use)
version.py                - single source of the project version
parsers.py                - raw tool output -> structured objects
surface.py                - attack surface model + methodology coverage gate
state.py                  - per-target memory across sessions (path-locked)
telemetry.py              - per-turn token counts and cost estimate, cache-aware
caching.py                - prompt-cache breakpoints for both agent loops
console.py                - coloured output, command echo, finding highlights
theme.py                  - the colour palette, shared with ShadowSnip
completeness.py           - validates finish-tool payloads
apiclient.py              - API retry with backoff
hunt.py                   - BLUE TEAM: threat-hunting loop over logs
collect.py                - fetches a homelab target's logs for one recon session
sigmarules.py             - Sigma rules for the lab's detections, checked against its logs
foothold.sh               - you run it on a box you have a shell on; read-only
privesc.py                - explains its output: what could lead to root, and why
start, menu.py            - the menu, and first-time setup
demo.py                   - replays a recorded lab run; no key, target or network
purple.py                 - PURPLE: one engagement from both sides, quotes checked
safety.py                 - recon-side allowlist gate
paths.py                  - one home folder for allowlist, reports, state, wordlists
wordgen.py                - target-aware wordlists built from the attack surface
envelope.py               - emits the portfolio findings envelope (spec lives in Shadowfax)
logtime.py                - log timestamps from four formats onto one UTC clock
knowledge.py              - recon finding -> MITRE ATT&CK -> HTB Academy lookup
detections.py             - hunt log-signal -> MITRE ATT&CK lookup
tools/recon.py            - nmap / whatweb / gobuster / ffuf / dns / smb / ldap / ftp / nfs / rpc / searchsploit
tools/loganalysis.py      - read-only, path-locked log tools
report.py                 - SessionReport (recon) + HuntReport (blue) -> MD + HTML + JSON
config/targets.example.yaml - template; copy to targets.yaml (gitignored)
samples/                  - synthetic logs for the hunt agent (safe to run)
reports/                  - generated reports land here (git-ignored)
tests/                    - pytest suites: safety gate, workspace lock, regressions
tests/fixtures/real/      - verbatim tool output the parser tests read (never hand-edited)
tests/fixtures/capture_fixtures.sh - re-captures it against a local web server
tests/fixtures/capture_ad_fixtures.sh, capture_tls_fixtures.sh - AD and TLS captures
state/                    - session snapshots, one folder per target (git-ignored)
pyproject.toml            - ruff + pytest config
requirements.txt          - runtime deps       requirements-dev.txt - dev/CI deps
.github/workflows/ci.yml  - lints, tests, and audits deps on push
CHANGELOG.md              - what changed between versions
envelope-emitter.md       - what this tool puts in the findings envelope, and why
ROADMAP.md                - what ships when, and why it is placed there
architecture.md           - design principles, constraints, cleared defects
```

## Development

```bash
pip install -r requirements-dev.txt
ruff check .      # lint
python -m pytest -q  # run the full suite
pip-audit -r requirements.txt   # supply-chain audit
```

The same three checks run in CI on every push (`.github/workflows/ci.yml`) -
the "run it through a CI/CD pipeline and layer in supply-chain scanning"
habit, applied to keeping *this tool's* codebase clean, not to attacking
anything. The test suite concentrates on the two boundaries - the allowlist gate and the workspace lock - plus a regression test for every defect ever cleared, since a regression in either boundary is the only kind of bug here that could cause harm outside the project.

### Releasing

`./ship.sh` does a whole release: it takes the newest `ai-recon-agent-v*.zip`
from `~/Downloads` (or the branch `claude/release`), checks that no allowlist,
report or key is about to be published, runs lint and the tests, shows what
changed and asks before it commits, tags and pushes. If anything fails first,
it puts the folder back.

## Choosing a model

`agent.py` uses `MODEL = "claude-sonnet-5-5"` - the sweet spot of agentic
tool-use quality and cost, which matters because each session fires many
tool-use turns. Swap to `claude-opus-5` for heavier reasoning per step if
you don't mind the cost. Verify current model IDs at
https://docs.claude.com/en/docs/about-claude/models/overview

## Colours

The terminal and the HTML reports use the same palette as
[ShadowSnip](https://github.com/jh-infosec), defined once in `theme.py`. The
terminal needs 24-bit colour for it, which Kali's terminal and Windows
Terminal both have; anywhere else it falls back to plain red, green and grey.
To choose yourself:

```
export AI_RECON_THEME=shadowsnip   # or classic
```

`NO_COLOR=1` still turns colour off completely.

## Running a box more than once

A box is rarely finished in one session. Each run writes a snapshot to
`state/<target>/`, and the next run against the same target:

- opens with a summary of what the previous session found, framed as a record
  to confirm rather than as fact, because a lab machine is redeployed between
  sessions and its address reused;
- reports what CHANGED at the top of both reports: new ports, ports that have
  gone, a service whose version moved, new hostnames, new paths;
- counts the earlier session's work towards methodology coverage, marking
  those checks PRIOR rather than PASS, so an inherited pass never reads as one
  earned today. A step that was blocked or empty last session stays a gap, not
  an inherited pass.

Snapshots accumulate rather than overwrite, so `state/<target>/` is a history
of the box. The folder is git-ignored: a committed state directory is a list of
machines someone scanned, along with their services and paths.

## Exit codes

`agent.py` exits `0` when the methodology coverage gate is satisfied, `3` when
the session ran but left gaps (a web port never fingerprinted, a discovered
hostname never fuzzed), `1` on error, and `4` when the API key was rejected. The distinct code exists so a harness
can tell "incomplete" from "broken" - and so you notice when the agent declared
itself finished before it was. A web check counts as satisfied only when the
tool produced usable output: a scan that was blocked, timed out, or came back
empty is reported as a gap (BLOCKED / PARTIAL / EMPTY), not a pass, because
each needs a different response and none of them is "redo the step".

If the model calls finish while a step was never attempted at all (a
discovered hostname never fuzzed, a directory search never sent), the finish
is handed back once with the list, so it can do the work while it still can.
Only never-attempted steps count: a scan that ran and came back empty or
blocked is not sent back to be repeated. The return is noted on the console
and in both reports, so an exit 0 that needed one does not look the same as
one that did not.

An empty scan is the exception worth knowing. It passes when something
actually fetched a page from that port, because a site that was reached and
has nothing more to find is finished work, not an open gap. It stays a gap
when nothing fetched a page. The bar is whether the site was seen: a 404
proves the server was there to say no, so a session that only ever got a 404
has not established that the blank is real.

## Roadmap

`ROADMAP.md` is the source of truth for what ships when, and
`architecture.md` carries the design reasoning, the known constraints and a
record of every defect cleared so far.

v1.0.0 is the first release proven end to end on a real machine: recon, a
hunt over the target's own logs, purple matching the two, and both findings
envelopes accepted by a running Shadowfax. That run is kept in
`tests/fixtures/live-20261023/` and re-checked by the test suite. Still to
come: Windows logs (v0.9.1), from a real export.

Exploitation, payload generation and anything that writes to a target are
explicitly not planned, at any version.

## Costs

Each session makes multiple Claude API calls (one per tool-use turn). This
uses your own `ANTHROPIC_API_KEY` and bills to your own Anthropic account -
check current pricing at https://www.anthropic.com/pricing before running
it against a long session or a box with a lot of open services.

Every turn re-sends the conversation so far, so most of a session's input is
text the API has already seen. Both agents use prompt caching, which bills
that repeated part at a tenth of the input price; the saving grows with the
length of the session. The cost line at the end shows how much input came
from the cache and what the session would have cost without it.
