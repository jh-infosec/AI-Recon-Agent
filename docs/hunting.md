# Hunting and purple

The defender's half: logs, comparing both sides, and what to do with the results. Back to the [README](../README.md).

## Threat hunting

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

Both summaries put what matters first and give the line number, so a break-in
shows up in weeks of ordinary traffic too.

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
