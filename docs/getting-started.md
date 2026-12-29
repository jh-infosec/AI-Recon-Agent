# Getting started

Every way to run it, and the settings. Back to the [README](../README.md).

## The short way

Run `./start`. It sets itself up the first time and opens the menu. Press `a` to
add a box: type its IP, say where it's from, and confirm it's yours to scan.

## By hand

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
