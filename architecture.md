# ai-recon-agent Architecture

## Overview

ai-recon-agent is a study kit with two halves. `agent.py` drives
enumeration against a host you are authorised to test. `hunt.py` drives
analysis over a directory of logs. Both use a language model as the reasoning
engine inside a tool-calling loop, and both produce a report whose purpose is
to be studied rather than acted on.

This document is the source of truth for the project architecture. Where this
document and the code disagree, one of them is wrong and should be corrected
deliberately rather than left to drift.

```
   RED                                    BLUE

   agent.py                               hunt.py
      │                                      │
      ▼                                      ▼
   safety.py  ── allowlist gate           _safe_path ── workspace lock
      │           (fail closed)              │            (fail closed)
      ▼                                      ▼
   tools/recon.py                         tools/loganalysis.py
      │  subprocess, argv list               │  pure Python, no shell
      ▼                                      ▼
   nmap whatweb gobuster ffuf dig         read / search / parse
      │                                      │
      └──────────────┬───────────────────────┘
                     ▼
              knowledge.py / detections.py
                ATT&CK + study mapping
                injected into the prompt
                     │
                     ▼
                 report.py
            Markdown + HTML in reports/
```

The two halves share `report.py`, the `reports/` directory and nothing else.
They do not import each other and neither can invoke the other's tools.

## Design Principles

These are the invariants the rest of the system depends on. Changing any of
them is a redesign, not a refactor.

### The gate is a single choke point, and it fails closed

Every network-touching wrapper in `tools/recon.py` calls
`safety.assert_authorized` before anything else. A target absent from
`config/targets.yaml` produces a refusal, not a default.

The allowlist is filled in by a person, once per session, with a platform tag
and a note: in the menu since v1.13.0, or in the file. There is no auto-detect path and there must never be one, because
that convenience is precisely what would make it easy to point this at
something you are not authorised to touch. The friction is the feature.

`searchsploit_lookup` is the one wrapper that does not call the gate, because
it queries a local database and never leaves the machine. `known_vulns_lookup`
(v1.12.0) is the other: it does use the internet, but it talks to the NVD and
never to a target, and only a product name and version can be sent. These are the
only exceptions and they are stated here rather than left for a reader to find.

### The gate validates the destination, not every argument

The allowlist answers "may this tool talk to this host". It does not answer
"is every other argument safe", and treating it as though it does is how the
v0.3.0 wordlist defect happened: a model-supplied path was checked only for
existence, and a wordlist is read line by line and transmitted to the target,
so any readable file became an exfiltration primitive.

Every model-controlled argument that reaches a subprocess needs its own
constraint. Paths are locked to allowed roots, hostnames go through
`validate_host_format`, and free-form strings are pattern-checked.

### Blue tools are read-only and path-locked

`tools/loganalysis.py` opens files for reading and nothing else. Nothing
writes, moves or deletes a log, because preserving evidence is the discipline
being taught.

Every source is resolved through symlinks and confirmed to sit inside the
`--logs` workspace. This is the defensive analogue of the target allowlist and
it fails closed the same way.

### Fetched pages are evidence, never instruction

`fetch_page` is the first tool that pulls a full target-controlled document
into the model's context, and that context drives what runs next. A page can
contain text shaped like directions to whatever reads it.

Three things hold the line. The payload is labelled as untrusted target
content in the prompt. Paths and redirects are validated so the request cannot
leave the authorized host - a redirect is a request to talk to a different
host, so it is re-checked rather than followed. And the model has no tool that
acts on a target, so the worst a successful injection achieves is a wasted
scan and a wrong sentence in a report.

Log lines get the same treatment on the blue side. Attackers write much of
what lands in a log (user agents, usernames, request paths), so since v1.5.1
the hunt prompt says log content is untrusted evidence, and every hunt tool
result carries the same WARNING label recon puts on fetched pages. purple.py
already said so in its prompt.

The first two are mitigations. The third is the reason the first two do not
have to be perfect, and it is the strongest argument for the no-exploitation
rule below being a structural property rather than a limitation.

### No exploitation, by absence rather than by instruction

There is no tool that fires an exploit, generates a payload or writes to a
target. The model is told not to, and separately is not given the capability.

The second half is what actually holds. A prompt is guidance; an absent tool
is a boundary. When a service looks vulnerable the agent names the technique
and stops, because the manual exploitation step is where the learning is and
automating it away would defeat the tool's purpose.

### Knowledge is supplied, not invented

`knowledge.py` and `detections.py` map findings and log signals to MITRE
ATT&CK technique ids and study material. They are injected into the system
prompt so that mapping is consistent across sessions.

A model asked to recall a technique id will produce a plausible one. Shipping
the table costs a few hundred tokens and removes an entire class of confident
error from the reports.

### The report is the deliverable

Every command, its output and the model's explanation are recorded.

Parsed results are rendered as tables, with raw output kept beneath them in a
collapsed block. When v0.4.0 moved nmap to `-oX -` for the model's benefit,
the report started showing XML - a change that improved the reasoning and
degraded the artifact. Both audiences are served deliberately: structured for
the model, legible for the operator, raw retained for diagnosis.
Reports are written incrementally, so a session that dies partway still leaves
what it had.

All target-derived content is HTML-escaped on the way into the HTML report. A
service banner is attacker-controlled text and a report is a document someone
opens in a browser.

### A schema is a request, not a guarantee

Everything arriving from the model is checked at the boundary it crosses.
That rule was learned on tool arguments - the wordlist path, the web port -
and it applies just as much to the finish payload: a schema declaring
`study_pointers` as objects did not stop a model returning strings, and the
report writer trusted the declaration and died.

So payloads are shape-normalised before anything consumes them, the report
tolerates the shape rather than trusting it, and finalisation is wrapped. The
last of those matters most: the report runs after every tool has been paid
for, which makes it the most expensive thing in the session to lose to a
crash.

### An expiring lab box looks like a defended one

Measured on a healthy THM box over a VPN: 46 requests/sec, zero errors, a
4614-word fuzz finished in about 100 seconds. Scanning a lab machine is not
slow and targets do not generally push back.

This section previously said the opposite, on the strength of a real
measurement taken from a box that was quietly dying - 5-9 requests/sec, errors
climbing from 0 to 122, eventually no response at all. That reading led to the
fuzzing concurrency being cut by four in v0.5.5, which was wrong and was
reverted in v0.5.6.

The lesson is the useful part, and it is now what the empty-scan and
partial-scan notes tell the model. A THM/HTB machine degrades before it stops:
responses slow, connection errors climb, and the box stays pingable while
serving almost nothing. That is indistinguishable, from inside a scan, from a
target rate-limiting an aggressive client - and the two have opposite fixes.
Redeploy the machine; do not scan it more gently.

The more general point, which cost three releases here: a number measured once
under unknown conditions is not a property of the system. This document should
not have recorded it as one.

### Test fixtures must come from the tool, not from the assumption

The gobuster parser required a leading slash that gobuster does not print. It
matched nothing, for eight releases, and 364 tests never noticed because the
fixture had been written from the same belief as the parser.

Any test written from an assumption tests that assumption. Where a parser
reads another program's output, its fixture must be a verbatim capture of that
program actually running - the whole point of parsing is that the format is
someone else's to define.

The same applies to diagnosis. Three releases theorised about why gobuster
returned nothing (rate limiting, mod_pagespeed, wordlist mismatch, quiet mode
hiding errors) and each theory produced a code change. Running the tool by
hand answered it in fifteen seconds. When behaviour is unexplained, reproduce
it with the underlying tool before changing anything - it is faster, it is
free, and unlike another agent run it produces evidence rather than another
instance of the symptom.

v0.5.11 applied this to every parser rather than only the one that had failed.
All of their fixtures had been typed, and the whatweb parser had no test at
all. Each tool was run against a throwaway local web server by
`tests/fixtures/capture_fixtures.sh` and its output kept verbatim in
`tests/fixtures/real/`, and reading the old parsers over those captures found
four defects in an afternoon - none needing a lab box, a VPN or an API call.
Parser tests read from that folder, and its README says what is still
inferred rather than captured.

### A check proven at the parser is not proven where it is used

v0.5.9 taught the gobuster parser to notice a format change and say so, and
its tests confirmed the parser said so. The console showed the warning. The
model never saw it: `compact_for_model` carried its own copies of the notes
and its empty-result branch ran last, so a format-change warning with zero
readable results was replaced with "This scan found NO paths at all" - the
very reading v0.5.9 existed to prevent, delivered to the one consumer that
acts on it.

A result here has three readers: the console, the report and the model. A
note or warning is not delivered until a test reads it from each of them.
Where a result is rewritten on its way to a reader, the rewrite must take its
text from the same function as everyone else, never from a copy - copies that
are identical today are a drift waiting to happen. Whitelisted views have the
same failure in a quieter form: the DNS view named three keys, so every new
field, including a warning, was dropped without a trace.

### An absence must be stated, not implied

A tool that finds nothing has to say so. An empty list arriving as an absence
is indistinguishable from a broken tool, and a live session responded to three
empty port scans by running the same scan three times, then escalating to all
65535 ports and burning the full timeout.

The fix has two halves and needs both. Identical calls are refused outright by
`repeats.py`, which is deterministic and cannot be reasoned around. And the
empty result is labelled in the payload, because refusing repeats alone would
only have moved the loop to a slightly different scan - the model's actual
difficulty was that it could not tell success-with-nothing from failure.

The general form: anywhere the model has to distinguish "no result" from "no
answer", say which one it is rather than leaving it to be inferred from a hole
in the data.

### Prior work counts, and says that it is prior

Coverage is cumulative across sessions: a fuzz completed last week satisfies
its check today, because demanding it again is the wasted work that carrying
state exists to prevent. But a check satisfied by an earlier run is labelled
PRIOR rather than PASS, in the console and both reports, with the timestamp of
the session that earned it.

The distinction matters because the alternative is a run that did nothing
showing five of five green. That is the same failure as an empty scan arriving
as an absence, or a model calling the finish tool without a conclusion: a true
statement arranged so the reader draws a false one. Cumulative coverage is
correct; silently cumulative coverage is not.

For the same reason only ACTIONS carry forward, never findings. A port that
was open last week is not evidence it is open now, since lab machines are
redeployed and their addresses reused, so every session still establishes the
surface with its own scan.

### A step that ran is not a step that produced evidence

The coverage gate's job is to catch work that was declared done but not
reached. For a while it did that for a step never attempted, but not for a step
attempted and come back empty: a port counted as content-enumerated the moment
gobuster or ffuf was invoked, whatever the result. A scan blocked by bot
protection, cut short by a timeout, or returning nothing on a live site all
passed.

That is the same failure the gate exists to catch, one level down. "The tool
ran" and "the tool produced the evidence it was supposed to" are different
claims, and a gate that conflates them reports the first while implying the
second. So a fingerprint or enumeration check now passes only on usable output,
and a run that came back blocked, empty or cut short is a stated gap with its
own state, because it calls for a different response: confirm the target is
reachable, not redo a scan that already ran.

This came from watching how someone building the same kind of agent at scale
describes the problem. They call it completion bias and answer it with a review
pass that checks every step left a real, non-empty artifact. The deterministic
coverage gate is where that check belongs here, and it was half-built: it
counted attempts, not evidence.

### A combined result is not one result

`run_dns_enum` fires six dig queries and joins their output into one string.
`parse_dig` then read that string as though it described a single query, and
decided a zone transfer had succeeded because an SOA record and more than one
record type were present somewhere in it. On a live domain controller the MX
and TXT lookups each returned an SOA in their authority section, so a transfer
that had answered `; Transfer failed.` was reported as a success and became the
session's headline finding.

Every record in that text was real. What was invented was the attribution: a
record from one query was used to answer a question about another. Counting the
SOA twice would not have helped, because there were two, from two different
queries. The only fix that holds is to scope the question to the output of the
query that can answer it.

The general rule: when several invocations share a buffer, a claim about one of
them must be read from that one's own output. If the structure to do that is
not there, the claim cannot be made. And when two derived flags are
contradictory, say so rather than letting one win by order of evaluation:
`axfr_succeeded` and `axfr_refused` were both true, and nothing looked.

This is also the most expensive kind of defect this project has had. A parser
that drops findings costs you a rerun. A parser that invents one costs you the
report, because everything downstream reasons from it and sounds right.

### A gate that flags correct work is a broken gate

The coverage gate exists to catch a session that declared itself finished
before it was. The second live run against a domain controller did the
opposite: it re-scanned rather than trusting stored state, finished the
previous session's outstanding work, found nothing on the web port, and then
fetched `/` and `/robots.txt` to establish that the blank was real and not a
dead target. It was marked incomplete.

Nothing that session could have done would have changed that. The box serves a
stock IIS page, so a directory scan will always come back empty, so the check
could never be satisfied. v0.5.11 cleared the identical shape when an IP
address was recorded as a hostname and produced a vhost-fuzzing obligation
that no amount of fuzzing could meet.

An unsatisfiable check is worse than a missing one. It is noise that arrives
every run, and the operator learns to read exit 3 as "the usual", which is
precisely the state in which a real gap goes unnoticed. So an empty scan
corroborated by a successful fetch is finished work and passes.

The bar for corroboration is that the site was SEEN, not that the server
answered. A 404 proves something was there to say no; it says nothing about
whether the site has content. Only a 2xx supports the claim "there is nothing
more here to find".

### A capability that cannot be given a credential cannot spray

`run_smb_enum` and `run_ldap_enum` take no username and no password, and there
is no code path that would accept one. That is deliberate in the same way the
absence of an exploit tool is deliberate.

A credential parameter is not dangerous because a model is malicious. It is
dangerous because "try administrator with a blank password" is a reasonable
next step for a model reasoning about a domain controller, and a wrapper that
accepts credentials will carry it out. Prompt instructions do not reliably
prevent that; a missing parameter does. The constraint lives in the signature,
where it cannot be reasoned around, and a test asserts no credential-shaped
argument exists on either function or in either tool schema.

The same reasoning keeps Kerberos user enumeration and AS-REP roasting out.
Those produce a crackable hash, which is the attack on this class of box, and
the attack is where the studying happens.

### The model reasons; it does not decide what is true

Tools produce observations. The model orders them, explains them and decides
what to look at next. It does not create findings, and a claim in a summary
that no tool result supports is a defect rather than an insight.

## Components

### agent.py

The red loop. Validates the target through the gate, builds the toolbox,
runs up to `MAX_TURNS` tool-use exchanges, and ends when the model calls
`finish_session` with a structured summary.

Owns `MODEL`, `MAX_TURNS` and the system prompt.

### hunt.py

The blue loop. Validates the workspace before spending anything on the API,
then runs the same shape of loop over read-only log tools, ending at
`finish_hunt`.

### safety.py

The allowlist gate and every argument constraint. Loads
`config/targets.yaml`, skips entries whose platform is not one of `htb`,
`thm`, `homelab`, and raises `NotAuthorizedError` for anything absent.

Also owns the constraints on model-controlled arguments that the gate itself
does not cover: `resolve_wordlist` (paths, locked to allowed roots),
`validate_host_format`, `validate_extensions` and `validate_ports`. They live
here rather than in the wrappers so there is one place to read what the
project will and will not pass to a subprocess.

### tools/recon.py

Thin wrappers around `nmap`, `whatweb`, `gobuster`, `ffuf`, `dig` and
`searchsploit`. Each confirms the binary exists, invokes subprocess with an
argument list rather than a shell string, and applies a timeout.

### tools/loganalysis.py

`list_sources`, `read_lines`, `search`, `auth_summary`, `web_log_summary`.
Pure file IO and parsing. No network, no shell, no subprocess.

### knowledge.py

Recon finding to ATT&CK technique to HTB Academy module. Keyed on short
lowercase substrings matched against tool output.

### detections.py

Log signal to ATT&CK technique, with the investigative next step. The
defensive counterpart to `knowledge.py`.

### completeness.py

Validates and repairs what a finish tool was called with. Deterministic, for
the same reason the coverage gate is: a model asked whether it really finished
is being asked by the faculty that just said yes.

`normalise_text` repairs whitespace escapes a model emitted literally. Only
whitespace - decoding arbitrary escapes would mean reinterpreting text that
came from the target.

### parsers.py

Turns raw tool output into structured objects: nmap XML, ffuf JSON, whatweb
JSON, gobuster text, dig text. Every parser is total - it returns a dict with
`parse_error` set rather than raising, because a format surprise from a tool
whose output changes between versions must degrade the session rather than end
it.

Every parser also distinguishes "the tool found nothing" from "I could not
read what the tool printed", and sets `parse_warning` for the second. Each
uses whatever the format offers as ground truth: dig's header states its
answer count, ffuf's document always has a `results` key, whatweb always
reports some plugin for a target it reached, and nmap's root element is
`<nmaprun>`. Notes attached to fuzz results come from one function,
`annotate_fuzz_result`, whichever reader receives them.

`render_markdown` and `render_html` turn a parsed result into a readable
table for the report; `compact_for_model` renders it down to a payload budget
for the prompt by degrading detail progressively. It never drops an item: a port is what the
model and the coverage gate both reason from, and a banner is not.

### state.py

Per-target memory. Each session writes a timestamped snapshot to
`state/<target>/`; the next run against that target loads the most recent,
summarises it into the kickoff message, reports the delta and carries the
earlier work into the coverage gate. Snapshots accumulate rather than being
replaced, so the directory is a record of the box over time.

Two properties make this the most security-sensitive module after `safety.py`,
because it is the only place the project writes a path named after something a
target influenced and then reads that file back into a prompt:

**A snapshot path cannot leave the state directory.** The filename is reduced
to a single component, and the resolved path is confirmed to sit under the
state root before any read or write. The resolution check is the one that
holds: it survives symlinks and anything the name rules failed to anticipate,
and it is the same containment the blue-team log tools use.

**A snapshot is data, never instruction.** It is rendered into the model's
opening message, so a hand-edited or planted file is an injection path. The
file on disk cannot be proven to be the file we wrote, so everything is
re-validated on load. Values are coerced and bounded; hostnames go through
`is_vhost_candidate`, paths must match a URL-path shape, check names must match
the closed set the coverage gate emits, and all text is flattened so nothing
can present itself as a new instruction line. Unknown fields are dropped
rather than passed through. A service banner is the one field that cannot be
validated structurally, because it is free text the target chose; it is kept
short and stripped to banner characters, and what actually contains it is the
allowlist gate, which does not consult state at all.

Nothing in a snapshot widens authorization. `assert_authorized` runs first and
is unaffected by anything stored here.

### surface.py

`AttackSurface` accumulates what was discovered and what was done about it;
`coverage()` compares the two and returns a list of checks. Deterministic, and
deliberately not a second model pass - the failure being caught is a model
declaring completion it did not reach, and asking a model to check that is
asking the faculty that just failed.

The gate does not judge quality. It cannot tell a thorough enumeration from a
lazy one. It answers only whether each discovered thing was followed up at
all, which is the question a study tool should ask, because the methodology is
what is being learned.

This distinction has now been wrong three times, in three different costumes:
WinRM on 5985 reported as `http`, Amazon DCV on 8443 reported as `https-alt`,
and an EC2 private DNS name treated as a virtual host worth fuzzing. Each was
a service or name that speaks the right protocol while serving nothing a
directory fuzz could find. Expect a fourth; the rule to apply when it appears
is that the gate must be taught the exception rather than the model taught to
tolerate a false failure.

It also cannot, by itself, tell "was not done" from "correctly did not apply",
and that distinction is where it does real damage when it gets it wrong. The
first live run against a Windows box failed because nmap labels WinRM on 5985
as `http`: the gate demanded directory enumeration against a PowerShell
remoting endpoint, and marked the session incomplete when the model correctly
refused. A gate that penalises good judgment teaches the opposite of what it
was built for, so known non-content HTTP endpoints are excluded by port and by
product string - and the exclusion is reported rather than hidden, because a
check that silently vanishes is indistinguishable from one that was never
written.

### Coverage states

A `Check` carries a `state`, finer than its satisfied flag: `pass` and `prior`
are satisfied; `miss` never ran; `empty`, `blocked` and `partial` ran but did
not produce usable evidence. The surface records a per-port outcome for
fingerprinting and enumeration (`ok` / `empty` / `blocked` / `partial`),
derived from the parser's signals plus the tool result's timeout and exit
code, and the best outcome a port saw in a session wins. Outcomes are stored in
the snapshot and carried forward, so a prior clean result satisfies a check
while a prior gap does not. A pre-v0.6.1 snapshot has no outcomes, so a prior
enumeration from one is re-verified rather than trusted.

### Anonymous AD enumeration

`run_smb_enum` and `run_ldap_enum` enumerate a Windows domain without
credentials. Both join several commands under `### label` headers and parse
each command's verdict from its own section, because reading a combined buffer
as one result is what made a refused zone transfer report as a success.

The parsers never infer "nothing is there" from an empty list. The capture
that shaped them is `tests/fixtures/real/ad/smb.shares.txt`: a live DC printed
"Anonymous login successful", exited 0, and returned a share table with no
rows. Every Windows host has IPC$ and a DC also has NETLOGON and SYSVOL, so an
empty table is a refusal, reported as `listing_restricted`. The same applies to
LDAP, where an anonymous search is refused with a bind error and zero entries
does not mean zero users.

A refusal satisfies the coverage check. The question was asked, the target
answered, and correct configuration is a finding; leaving it outstanding would
mean a hardened domain controller could never complete the gate.

### Footprinting and UNCOVERED (v1.5.0)

Up to v1.4.2 the gate only had rules for web, DNS, SMB and LDAP. On THM Kenobi
that meant FTP, rpcbind and NFS were open, nobody looked at them, and the
session reported 4 of 4. A check that does not exist cannot fail.

Each service with a read-only tool now has its own check: FTP (`run_ftp_enum`),
rpcbind (nmap's rpcinfo script or `run_rpcinfo`), NFS (`run_nfs_enum`) and each
non-default disk share the null session listed (`run_smb_share_list`). SSH is
satisfied by nmap reading its version and host keys, which is all a read-only
look can get. As with SMB, a refusal is a pass: anonymous FTP turned off is
correct configuration.

Every other open port gets a check in a new state, `uncovered`. It is not
satisfied, so "N of N" never quietly includes a port nobody examined. It is not
a `miss` either, so it is never handed back to the model, which has no tool
for it and would only burn a turn. Its detail is built from nmap's service
label with everything but plain characters stripped, because that label came
from the target.

### What happens to a returned finish (v1.6.2)

The gate returned its first live finish on THM Attacktive Directory. It was
right to: two hostnames had never been fuzzed. The model did the fuzzing and
then ended its turn without calling `finish_session` again, and the report had
no summary, because the returned payload had been discarded. A check meant to
improve a report had emptied it.

Two things now stand behind a return. A model that stops without finishing is
asked for it once. If that fails, or the API does, the returned payload is
used, with a line saying which steps it was written before. The session still
exits as incomplete. `hunt.py` sends findings back for their evidence in the
same way and had the same hole, so it has the same fix.

### Every port, or say which (v1.6.0)

UNCOVERED can only speak for ports the scan found. On THM VulnNet Internal the
agent scanned nmap's top 1000 and reported 6 of 7, while Redis on 6379 and
Java RMI on 42929 were open and never mentioned, because neither port is in
that list.

`run_nmap` now does two passes by default: a plain sweep of all 65,535 TCP
ports at 1000 packets a second, then `-sV -sC` on whatever was open. Running
version detection across every port in one pass is what used to hit the
wrapper's time limit. The result carries `scope` (`all`, `top1000` or `list`)
and the gate has a check for it, "Every TCP port checked". Choosing a narrower
scan is a miss and is handed back. A sweep that was tried and failed is
`partial`, because repeating it would only cost time.

The sweep's word is not taken for granted. nmap exits 0 after scanning no
hosts at all, so an empty host list counts as a failed sweep and not as 65,535
closed ports. More than 200 open ports usually means a firewall answering for
everything, and falls back to the top 1000. If the second pass fails, the
sweep's open ports are kept and their service names are marked as guesses.

The model is told how much the previous session scanned (v1.6.1). The first
v1.6.0 run found Redis, which v1.5.2 had not looked for, and the model wrote
that the box "was probably redeployed". The session comparison had it right,
but nothing in the prompt said the two scans were of different widths.

The two passes can disagree, and the sweep wins (v1.6.3). An open port is one
that answered, and a later silence doesn't undo that. On a second run against
Attacktive Directory the version scan got replies from 17 of the 27 ports the
sweep had found, and the tool reported 17. The model only recovered the rest
because the previous session's port list was in its prompt. Missing ports now
get one more version scan, and any that stay silent are kept as open with a
note that their service name is a guess. The reverse gets a second look too:
ports the sweep called filtered are only reported as such if the version scan
agrees, because a lost reply and a firewall look the same.

Time limits cover the whole conversation (v1.6.4). A socket timeout restarts
with every read, so a server that sends one byte every few seconds never trips
it. `fetch_page` and `run_ftp_enum` run under a total deadline, and the page
tool keeps whatever had arrived.

A redirect is a request to talk to another host, so it needs the allowlist's
answer too. `fetch_page` always checked; WhatWeb follows redirects itself and
went wherever the target pointed until v1.6.5 (`--follow-redirect=same-site`).
Any new tool that wraps an HTTP client needs the same question asked of it.

Log lines are partly written by the attacker (v1.6.5). In an sshd line the
username is free text, so `auth_summary` requires the program tag, matches the
message from its start and takes the address from its end.

A wordlist result is judged before it is believed (v1.6.6).
`parsers.judge_fuzz_result` compares the hits with how many requests were
answered, refused or lost. It removes a page the server gives to every address
and marks a scan that lost requests PARTIAL. `parsers.fold_decoys` does the same
job for ports, and only for identical real banners in bulk: a domain controller
can have more than 25 open ports that a slow scan leaves unnamed, and hiding
those would be worse than listing a decoy.

Scanners run without proxy variables and without the API key (`_tool_env`,
v1.6.7). A proxy is a third machine between the tool and the target, and the
allowlist only speaks for the target.

Logs are opened in one place, `_open_log` (v1.6.7). It unpacks gzip, bzip2 and
xz up to a limit, reads UTF-16, and refuses binary formats by name. A log that
could not be read must never come out as zero events.

Active Directory (v1.8.0). `ad.py` turns what the tools already collected into
facts about the domain and never talks to a target. It works from anonymous
answers only: the rootDSE, the null session, SRV records and nmap's scripts.

`contained.py` exists because of one tool. smbclient follows a DFS referral to
whatever machine the server names, and no option stops it, so the kernel does:
the program runs in a network namespace with only a loopback device, and each
connection is handed out and joined to the allowlisted address. It fails
closed. Any future tool that can be told where to go next by a server belongs
in it.

`doors.py` (v1.11.0) is one function and a table of protocols, not a tool per
service, because the answer has the same shape every time: open, wants a login,
turned away, or can't tell. "Can't tell" passes the coverage check but is never
a finding. Each connection has one deadline for everything, since a timeout per
read is no limit against a server that keeps sending a little.

`crawl.py` (v1.12.0) is ours and not a wrapper around a crawler, so the rules
that matter can't be switched off by a flag: every address is built from the
allowlisted target, a link elsewhere is a line in the report, and anything that
looks like it changes state isn't opened. A GET can still delete something on a
badly written site, and a word list can't catch every one of those.

Which addresses count is decided in `safety.py` (v1.13.1). `undoes_something` is
the short list no tool opens, redirects included. `changes_something` is wider
and only for the crawler, which opens links nobody chose.

Log summaries (v1.14.0) are ordered by what an analyst has to act on, because the
output has a limit and whatever comes last is what gets lost. Each kind of alert
has its own quota, so a flood of one can't push out another, and anything not
kept is said to be not kept. Commands are judged by what they do and not by the
program's name: a list per program caught 52 of GTFOBins' 270 shell tricks.

Patterns that read a page must take time in step with its size (v1.13.1). A
pattern can't be interrupted, so a deadline doesn't help. A test feeds each one a
full-size page of the input it likes least.

`vulns.py` (v1.12.0) downloads everything the NVD has on a product and compares
the version ranges here, since asking for one exact version misses versions the
NVD never listed. "Nobody answered" and "nothing known" are kept apart.

Other systems (v1.8.2). `doctor.py` is imported before the packages in
requirements.txt, because a machine without them is the one that needs it, so
it may only use the standard library and modules that do the same. Wordlist
locations live in `paths.py` for that reason; `safety.py` still enforces them.

Named sites (v1.7.0). The web tools take a `vhost`, which is a header and never
an address: the URL is always built from the allowlisted target, and
`validate_vhost` refuses anything but a plain hostname. When a named site
redirects to itself by name, `fetch_page` swaps the name for the target's
address, so nothing is looked up. A directory scan of a named site is recorded
under `site:<host>:<port>` and does not count for the port's default site,
unless that default only redirects there.

Results are cleaned once, in the agent loop (v1.6.4). `parsers.visible` turns
control characters into text before a result reaches the screen, the report or
the model. They're shown and not deleted, because an escape code planted in a
banner or a log line is evidence.

UDP is still not scanned, so "every TCP port" is as far as the claim goes.

Two consequences in `state.py`. A port missing from a narrower scan is no
longer reported as closed, and ports that appear in a wider one are "not seen
before" and not "NEW". NFS helper services (mountd, nlockmgr) get random high
ports at every boot, so the session comparison ignores them.

The FTP wrapper is the one new tool that speaks the protocol itself (Python's
`ftplib`) instead of running a binary, so what it sends is fixed in the code:
USER and PASS for the RFC 1635 anonymous account, PASV, LIST and QUIT. A test
reads its source and fails if a transfer or a `SITE` command appears. `SITE
CPFR/CPTO` is the ProFTPD mod_copy bug; finding it is the operator's job.

### telemetry.py

Per-turn token counts and an estimated session cost. Prices are a local table
that defaults to the standard (higher) rates rather than promotional ones, so
an estimate errs toward over-reporting a bill.

### apiclient.py

Retry with exponential backoff and full jitter, honouring `Retry-After`. Only
transient failures are retried; a 400 fails identically on the fifth attempt.

`explain()` renders a non-retryable failure as something actionable. Correct
behaviour is not sufficient on its own: a 401 was already handled correctly -
not retried, raised immediately - and still cost real time because the useful
sentence sat under twenty-five lines of stack from inside the SDK. Both agents
use it; both must, and a test asserts so, because `hunt.py` went four releases
without the retry wrapper purely because only `agent.py` was remembered.
A recon session is a chain of dependent turns, so one transient error costs
the whole session rather than one call - that asymmetry is why this exists.

### console.py

Terminal output: colour, the exact command that ran, and extracted findings.

The command matters because reproducing a run by hand is the point of a study
tool, and the full invocation - flags, wordlist path, matched status codes -
is what makes that possible. It was already being recorded for the report and
simply was not shown.

Colour is off unless it will work: NO_COLOR, FORCE_COLOR, a dumb TERM and
whether stdout is a terminal, in that order. The symbols carry the meaning
without it.

Since v1.5.2 the colours themselves come from `theme.py`, sampled from
ShadowSnip so the two projects look related, and the HTML report's stylesheet
is built from the same values. The ShadowSnip palette needs 24-bit escapes,
and a 24-bit escape on a terminal that cannot show one comes out as the wrong
colour rather than no colour. So it is used only when COLORTERM says
`truecolor` or `24bit`, or under Windows Terminal (WT_SESSION), and the
original 16-colour palette stays as the fallback. `AI_RECON_THEME` overrides
the guess either way.

ShadowSnip draws a state as a colour on a dark tint of itself (its red Remove
button, its blue selected row), so the coverage badges do the same instead of
black on a solid block. ShadowSnip has no amber or orange and its green is
too dark for text, so those three are derived in the same style. Every text
pair clears WCAG AA, and test_v152 checks that, so a palette change that
hurts readability fails the build.

The test suite pins `AI_RECON_THEME=classic` in conftest.py. Without that,
Kali's terminal and CI would run the console tests against different colours.

`highlights()` reports what a tool found and never what it might mean. A `[+]`
on an interpretation would be the console asserting something no tool
established, which is the same line `report.py` holds between observation and
analysis.

It does two things beyond filtering, because a highlight list that buries the
useful line is not doing its job. Responses that are a property of the server
rather than the target are suppressed - every Apache host on earth returns 403
for `.ht*`, so those say nothing about this one - and the remainder is ranked
before the cap applies, so truncation drops the least interesting entries
rather than whatever sorted last. Both are display decisions only; the report
keeps everything.

### demo.py

Replays a recorded lab run from `tests/fixtures/`: recon, hunt and purple,
printed through `console.py` exactly as a live session prints them. It imports
no network or API code, which a test checks in a fresh interpreter with every
socket connect replaced by an error. It exists so the project can be seen
working without a key, a lab or Kali (v1.3.0).

### sigmarules.py

Sigma rules written from what the lab logged, not by the model, and only
emitted for a workspace whose logs they fire on. Carries a small evaluator for
the Sigma subset the rules use, so the tests can run each rule against the
real lab logs; pySigma validates the YAML. Named to avoid shadowing pySigma's
own `sigma` package in this flat layout (v1.4.0).

### collect.py

Fetches a homelab target's logs for one recon session over the student's own
SSH access. The only module that logs in to a target, so it is held to more:
homelab targets only, never this machine, a validated user, and a remote
script built only from datetimes and a folder name. Its time window ends
before its own login so that login is never analysed (v1.4.0).

### start and menu.py

A front door, not a second way in (v1.10.0). The menu only runs the same scripts
with the same arguments a person would type, so every check they make still
applies. The key lives in the menu's own
environment and ends with it. Network hints come from local settings only and
send nothing to the target.

Until v1.13.0 the menu only opened the allowlist in an editor. That caught
nothing except YAML mistakes. What matters is that a person types the address
and says it's theirs, and that is still so: `targets.py` takes one typed lab
address and a yes. It suggests nothing, refuses ranges, public addresses and
website names, and only `menu.py` may import it, which a test checks. It edits
the text around your comments, reads the result back before saving, and leaves
the file alone if the two don't match.

### foothold.sh and privesc.py

The only part about the inside of a box, and split so the tool still never logs
in (v1.9.0). The student runs `foothold.sh` by hand; `privesc.py` reads the text
offline, with fixed rules and no model.

Every output line starts with its section name, added after the content is read,
so text inside a file on the target can't pose as another section. `echo` isn't
used for names, because dash turns `\n` in one into a real new line. The script
sits inside `main`, so half a download does nothing and no command can swallow
the rest of it from standard input.

Whether something is writable is asked of the kernel (`[ -w ]`), so ACLs and
groups count. For a file root runs, every folder above it is asked too, except
sticky ones. Each section says when it began and ended, and a missing end is
reported as not checked.

It names weaknesses and never gives a command that uses one, for the same reason
the recon side has no exploit tool.

### report.py

`SessionReport` and `HuntReport`, both rendering Markdown and self-contained
HTML with shared styling and severity badges.

### config/targets.yaml

The authorised-target allowlist. Filled in per session, by a person, on purpose.

### samples/

A synthetic intrusion across `auth.log` and `access.log`, using reserved
documentation IP ranges. Lets the hunt agent be run and tested with no live
system. No real logs are committed.

### tests/

pytest suites concentrated on the two boundaries: the allowlist gate and the
workspace lock. A regression in either is the only kind of bug in this project
that could cause harm outside it.

Parser tests read real tool output from `tests/fixtures/real/`, captured by
`tests/fixtures/capture_fixtures.sh`. Never hand-edit those files; re-capture.

## Data Flow

### Red

1. Target validated against the allowlist, or the run refuses
2. API key confirmed present before any spend
3. Report opened, kickoff message sent
4. Model returns text and tool-use blocks; text is logged, tool calls are
   dispatched
5. Each wrapper re-checks the gate, runs, and returns a result dict
6. Results are truncated and returned as `tool_result` content
7. Loop continues until `finish_session`, `MAX_TURNS`, or a turn with no
   tool use
8. Report finalised

### Blue

Identical, with the workspace lock in place of the allowlist and
`finish_hunt` in place of `finish_session`.

## Known Constraints

These are accepted limitations of the current design, recorded so they are not
rediscovered as bugs.

The five defects previously listed here as *open defect* were cleared in
v0.3.1 and have moved to "Cleared Defects" at the end of this section, where
they are kept as a record of what the code once did and what test now holds
it. What remains below is limitation rather than defect.

### The schema is the instruction the model actually follows

Both finish tools require the fields the report is built from, not just a
summary. When `findings` was optional, three consecutive live runs produced a
full narrative and an empty structure - despite the prompt and the tool
description both saying the payload was the report. The prose said one thing
and the schema said another, and the schema won every time.

The validation in `completeness.py` stays as the backstop. It catches what
gets through; the schema is what stops it being attempted.

### Calling the finish tool is not producing a conclusion

The finish payload is validated before completion is recorded: an empty
summary or an empty findings list is rejected, the model is told which, and
asked again. Only a usable payload sets `completed`.

This was found the run after the truncation fix, and is the same failure one
step later: v0.4.2 made the loop reach `finish_hunt`, and the model then
called it with nothing in it, having written a genuinely good timeline as
prose in the conversation instead. The exit code said success.

Each layer of this check exists because the previous one turned out to be a
proxy. "Did the loop finish" stood in for "did the model call the tool", which
stood in for "did the model produce output". Only the last one is the thing
anybody cares about, and it is the only one that can be checked by looking at
what is actually there.

### Truncation is recoverable, incompleteness is reported

A turn that stops on `max_tokens` is a half-finished thought, not a decision
to stop, so the loop continues it - bounded by `MAX_CONTINUATIONS` so a model
that never converges cannot loop to `MAX_TURNS` paying full price each time.

If a session ends without calling its finish tool, both reports carry a
"session incomplete" banner and the process exits 3. On the red side this sits
alongside the coverage gate; on the blue side it is the only completeness
signal there is.

This was found by running the tool, not by testing it. Every test mocks the
API and none had ever produced a `max_tokens` stop - a fixture only covers the
situations someone thought to write down.

### No state between runs

Every invocation starts from nothing. Running recon, doing manual work, and
returning means rediscovering the same attack surface and paying for it again.

### The whole knowledge table is injected every turn

`format_for_prompt` renders all entries into every request for the whole
session, most of them irrelevant to the box in hand. `lookup()` exists and is
not used on the prompt path.

Measured in v0.7.4, this is about 500 tokens a turn, and since prompt caching
it is billed at a tenth of that on every turn after the first. It is a prompt
quality question now, not a cost one.

### The prompt cache expires after five minutes

The cache's lifetime is refreshed by each read, so an ordinary session keeps
it warm. A single turn whose tools run longer than five minutes in total
(several fuzzers near their `maxtime`) lets it lapse, and the next turn pays a
fresh write. That costs money, never correctness. The one-hour cache would
avoid it at twice the write price; not worth it at current turn lengths.

### Log parsers stream, under bounds (v1.5.1)

Until v1.5.1 `auth_summary` and `web_log_summary` read the whole file into
memory before parsing it, so the output cap applied only after a large log
had already been loaded. Both now stream through `_LineStream`: at most
`MAX_SUMMARY_LINES` lines, at most `MAX_SUMMARY_LINE_CHARS` of any one line
(the rest of an over-long line is skipped, not held), and at most `MAX_KEPT`
examples per list. When a bound stops the read, the output's first line says
so and how far it got, because a summary that silently covered part of a file
reads as a summary of all of it.

### Regex execution is bounded (v1.5.1)

`search` used to rely on a screen for dangerous pattern shapes plus per-line
truncation, and this section called that a limitation: Python's `re` has no
timeout, `signal.alarm` is Unix-only, and a watchdog thread cannot interrupt a
match. An outside review found a pattern the screen missed, `(a|aa)+$`, which
against one long line of a's backtracks for as long as you let it.

The model's pattern now runs on the third-party `regex` module, whose search
takes a timeout. `SEARCH_BUDGET_S` (5 seconds) covers the whole file, not each
line, so a million slow but legal lines stop too. When the budget runs out,
`search` returns the matches it already has, says at which line it stopped,
and marks the result `timed_out`. The shape screen stays, because a clear
refusal before running is better than a timeout after it.

`regex` is the hunt side's first runtime dependency. The alternative, a
subprocess, would have broken the "no network, no shell, no subprocess"
property, which is worth more than one well-maintained wheel.

### Cost is reported but still unbounded

`telemetry.py` reports tokens and an estimated cost per session, so a long run
is no longer a surprise after the fact. Nothing caps spend mid-session;
`MAX_TURNS` remains the only bound. The price table is a local estimate that
will go stale - see the module docstring.

### The VPN is not managed

The tool assumes it is run from a machine already on the relevant VPN. It does
not check, and a target that is simply unreachable looks like a target with no
open ports.

### Cleared Defects

Fixed in v0.3.1, each with a regression test in `tests/test_regressions.py`
built from the case that exposed it. Kept here because knowing what the code
once did is how you avoid reintroducing it.

**Wordlist paths were unconstrained.** `run_gobuster` and `run_ffuf` accepted
a model-supplied `wordlist` and checked only that it existed. A wordlist is
read line by line and each line is transmitted to the target, so any readable
file was an exfiltration channel. Paths now resolve through
`safety.resolve_wordlist` and must sit under an allowed root; existence was
never the constraint, location is.

**The brute-force correlation was not temporal.** `auth_summary` flagged any
IP present in both the failure counter and the accepted set with at least five
failures, without checking order, so an administrator who logged in and then
mistyped five times was reported as a successful brute force at the top of the
report. Syslog timestamps are now parsed into an ordered per-source event list
and failures must precede the first success.

**Unrecognised log formats failed silently.** `web_log_summary` skipped every
line that was not Apache combined format and then reported no suspicious
requests, which reads as an all-clear. Parsed and unparsed lines are now
counted separately and a zero-parse file says so loudly.

**Model-supplied regexes were unbounded.** Each line is now truncated to
`MAX_LINE_SCAN` before `rx.search` rather than the hit being truncated
afterwards, so a catastrophically backtracking pattern has bounded input.

**Recorded commands were not reproducible.** `_run` recorded `" ".join(cmd)`,
which loses the quoting needed to re-run anything containing a space or a
metacharacter. Now `shlex.join`.

**`safety.py`'s docstring overclaimed.** It said every tool call routes
through the gate. `searchsploit_lookup` does not, because it queries a local
database and never leaves the machine; the exception is now named in the
docstring and asserted by a test.

**Model-controlled argv values had no format constraint.** `ports` and
`extensions` are now pattern-checked by `safety.validate_ports` and
`safety.validate_extensions`.

Fixed in v0.3.2, from an external review of v0.3.1. Tests in
`tests/test_regressions_v032.py`.

**The web `port` was never validated, which bypassed the allowlist.** The web
wrappers build `f"{scheme}://{target}:{port}"`, so a port of
`80@unapproved.example` produced `http://10.10.11.42:80@unapproved.example` -
under URL syntax everything before the `@` is userinfo, so the host contacted
was `unapproved.example` and the authorized target was never touched. The tool
schema declared `port` as an integer, but a schema is a request to the model,
not an enforcement. Now `safety.validate_web_port` returns an int or refuses.

This is the same mistake as the v0.3.0 wordlist defect, in the argument next
to the one v0.3.1 fixed, and it is the reason "the gate validates the
destination, not every argument" is stated as a design principle above: the
principle was written and the adjacent argument was still missed.

**`list_sources` followed file symlinks and opened them.** It walked with
`rglob` and called `is_file()`, both of which follow links, so a symlink
inside the workspace pointing at a file outside it was listed and read to
count its lines. `read_lines` blocked the same escape correctly, which made
the inconsistency the bug. Now walks with `followlinks=False`, skips
symlinks, and resolves every entry against the workspace root. Anything
listed is now something `read_lines` would allow.

**The v0.3.1 ReDoS fix did not fix ReDoS, and its test asserted that it did.**
Truncating to `MAX_LINE_SCAN` bounds the input, not the work. Worse, the
regression test used `(a+)+$` against a string of all `a`, which matches
immediately - catastrophic backtracking only occurs when a match FAILS - so
it passed while the defect was open. Patterns with nested quantifiers are now
refused outright, and the replacement test puts the failing character inside
the scan window. See "Regex execution is screened, not bounded" above for
what this still does not do.

**`searchsploit_lookup` accepted flag-shaped input.** It passed the query
straight to argv, so `--update` invoked update mode, which fetches over the
network and writes to disk - falsifying the "never leaves the machine" claim
that is the sole justification for this wrapper being exempt from the gate.
`safety.validate_search_term` now requires a non-empty term and refuses a
leading hyphen.

**Markdown reports could be broken out of, and footers lied about the
version.** Tool output was interpolated inside a fixed ``` fence, so a banner
containing a triple backtick closed it early and rendered the rest as
Markdown. Fences are now sized to exceed the longest backtick run in the
content. Reports are written UTF-8 explicitly rather than at the platform
default. The two HTML footers hardcoded "v0.2.0" and "v0.3.0"; the version is
now single-sourced in `version.py` and asserted by a test.


Fixed in v0.5.11, found by running the parsers over real captures. Tests in
`tests/test_regressions_v0511.py`.

**DNS enumeration made the coverage gate unsatisfiable.** `parse_dig` treated
every token that looked like a DNS name as a hostname, and an IPv4 address
does. Each A record's address became a hostname, each hostname became a
vhost-fuzzing obligation, and no fuzz could ever satisfy one, so any box with
DNS open finished with exit code 3. The reverse lookup `run_dns_enum` always
performs did the same with `in-addr.arpa` names. The old fixture contained an
A record; its test checked that the real name was present and never that the
address was absent. Hostnames now come only from record names and from the
data of record types that hold one (NS, CNAME, PTR, MX, SRV, and the SOA
mname), and the surface model refuses anything that cannot be a vhost
whichever parser produced it. The MISS detail, which read "vhost fuzzing ran"
beside a host that was never fuzzed, now names what was.

**Format-change warnings never reached the model.** See "A check proven at
the parser is not proven where it is used". `compact_for_model` now takes
every note from `annotate_fuzz_result`, the nmap view lets a warning override
the "no open ports" success message, and the DNS view carries status,
refusal and warning.

**An empty vhost fuzz was reported as a dying machine.** The only empty-result
note was written for directory fuzzing: paths, expiring boxes, WordPress
logins. For vhost fuzzing, finding nothing is the usual outcome. The mode is
now read from ffuf's own config block and the note matches it.

**ffuf's redirect target was discarded, under a comment saying ffuf does not
supply one.** It does, as `redirectlocation`. Redirects from both fuzzers are
now kept and shown on the console and in both reports; gobuster's had been
captured since v0.5.8 and displayed nowhere.

**A timed-out ffuf scan printed as complete.** `run_ffuf` set `partial` after
the parser had attached its note, so the partial note never attached and the
console printed a cut-short scan as a whole one. The note is re-attached
after the flag is set, and qualifying notes print first so the highlight cap
cannot drop them.

**dig's response status was thrown away,** so NXDOMAIN, REFUSED, NOTIMP and a
refused zone transfer all read as "no records". They are now reported.

Fixed in v0.5.13.

**The style test scanned from the wrong root when run from outside the repo.**
Its root was `Path(__file__).parent.parent`, unresolved, so a relative
`tests/test_style.py` gave a root of `.`, and `rglob` walked the current
directory. From the repo that passed; from a home directory it walked the whole
tree and failed on dependency and editor files. The test written to enforce
"an absence must be stated" and to guard the project's own text was itself a
check that passed only because of where it was run. The root is resolved to an
absolute path now, and the file set comes from `git ls-files` so it is the
tracked project, not whatever directory happens to be current. The general
point: a test that reads files must anchor to the repo by resolved path, never
by a path relative to the working directory.

Fixed in v0.6.2, all four found by one run against a live Windows domain
controller.

**A refused zone transfer was reported as succeeded.** See "A combined result
is not one result" above. The verdict is scoped to the AXFR query's own output,
a genuine transfer must bracket the zone with the SOA, and the two flags can no
longer contradict each other. The three tests that covered this had encoded the
bug: they defined a successful transfer as a single SOA plus other records, a
shape no real transfer has, hand-written from an assumption exactly as the
gobuster fixture was.

**A query that never reached the server looked like one that found nothing.**
The reverse lookup timed out three times on that run and the result was silent
about it.

**The same hostname in two cases counted as two hosts.** nmap and dig disagreed
on capitalisation, and the coverage gate raised a vhost obligation for each.
DNS is case-insensitive, so hostnames are lowercased on the way in.

**The empty-scan advice contradicted evidence the session already had.** It
told the operator to check the target was up, in a session that had already
fetched HTTP 200 from that port. `fetch_page` was never ingested into the
surface, so the gate could not see what the session had proved. Ports that
answered a fetch are recorded now. The same shape as v0.6.1's parse-warning
defect: the evidence existed and the thing that needed it never received it.

Fixed in v0.6.3, from the second run against the same domain controller.

**The last fetch overwrote the best one.** The surface recorded one response
status per port and took whichever arrived last, so fetching `/` (200) and then
`/robots.txt` (404) left the 404 on record, and the report offered a 404 as its
evidence that the service was up. Statuses are ranked and the strongest kept.

**The summary contradicted the checks it was summarising.** One warning line
covered blocked, cut-short and empty results and gave a single piece of advice
for all three, so it told the operator to confirm the target was up directly
below a check stating the target was confirmed up. It now reports each kind
separately and names what is outstanding.

Fixed in v0.7.1, from the first live session with the AD tools.

**A step nobody took passed as a refusal.** A rootDSE-only LDAP call sends no
search, and the gate scored it "the target refused anonymous enumeration".
Completion bias inside the gate, not the model: the check asked whether a call
had happened rather than whether the question had been put. Whether a search
was sent is now recorded, and only a search that was sent can be refused.

**A field name told the model the opposite of the result.** `anonymous_login:
true` reached the model raw and came back as a reported weakness on a host that
listed nothing. The third time this project has fixed the same shape (the zone
transfer in v0.6.2, the format warning in v0.6.1): a view of a result is a
claim about it, so outcomes go to the model in words, not in field names.

**A state field was written and never read.** SMB and LDAP outcomes went into
every snapshot and were dropped on load. The test that should have caught it
seeded the surface with a hand-built dict. A persistence test that skips the
save and the load tests nothing about persistence.

**The site root counted as a find.** A fuzz hit on the wordlist's blank entry
is a fetch of `/`. It now corroborates the site rather than counting as content.

**Model prose escaped the style rule.** The style test checks files; the
model's narration never becomes one. It is normalised at the point it is
printed and logged.

Fixed in v0.7.2, from the TLS capture.

**The issuer was harvested as a hostname.** A regex over nmap's ssl-cert
output matched `commonName=` on the Issuer line as well as the Subject line.
Self-signed lab certificates carry the same name in both, so it went unseen
from v0.4.0 until the first capture. Names now come from nmap's structured
tables, which separate subject from issuer. A parser written from an
assumption passes every test written from the same assumption; this one had
been in the code since v0.4.0.

**A bare NetBIOS name became a vhost obligation.** Certificate names now need
a dot.

Changed in v0.7.3.

**The gate reported early finishes but never prevented one.** It ran after
the loop ended, so a model that stopped with a hostname never fuzzed was
scored incomplete with no chance to act. The gate now also runs when
finish_session is called, and a finish with MISS checks is returned once.
The design constraint is unchanged: the gate is code reading the surface, not
a model judging a model. Only the timing moved. Bounded to one return and to
never-attempted steps, so it cannot become a retry loop.

**The agent loop had no behavioural test.** Every test of agent.py read its
source. One of them asserted a line fell within 2500 characters of another
and broke on the first change to the branch. test_v073.py now runs main()
against a scripted fake client.

Fixed in v0.7.5.

**The ignore rule listed extensions, not the directory.** `reports/*.md` and
`reports/*.html` kept two formats out of git; the JSON report added in the
same release would have gone straight in. Ignore rules for output that
contains target data name the directory, never the file types currently in
it.

Added in v0.8.0.

**purple.py checks quotes, not judgement.** The obvious way to make a
narrative of two reports trustworthy is a second model reviewing the first,
which this project ruled out: the faculty that invents a connection is the
one being asked to spot it. Instead every claim of "this step showed up in
the logs" must carry a quote, and the quote is matched against the recorded
hunt output. That catches the specific failure that matters, a log line that
does not exist, deterministically. It does not catch a real line attributed
to the wrong step; the per-step timestamps added in schema 2 are there for
the student to check that, and for a future version to check in code.

Added in v0.9.0.

**A missing timezone is borrowed, and the borrowing is reported.** Classic
syslog and Sysmon's UtcTime carry no offset, and merging them with logs that
do needs one. The logs of one box share a clock, so the offset its other logs
state is the best evidence available; the timeline's Clock line says which
offset was used and why, or that UTC was assumed for lack of any. A silently
assumed timezone is how a two-hour shift turns cause and effect around.

Added in v0.10.0.

**Paths come from one place.** Four modules each anchored a directory to
their own location, which only worked from a checkout. `paths.py` now
decides the home once. The allowlist moves with it, which widens nothing:
whoever can set `AI_RECON_HOME` can already edit the allowlist.

**Generated wordlists are evidence, not model output.** `generate_wordlist`
takes no words from the model, only a port, and builds from the attack
surface. Its words still come from the target, so each is shape-checked
before it is written, and the file reaches the fuzzers through the same
wordlist gate as any list on disk.

**The envelope is derived, not parallel.** It is built from each report's
`to_json()`, so it cannot drift from the report or say anything the report
does not.

Fixed in v0.10.1.

**A format was invented when one already existed.** v0.10.0's envelope was
designed from this repository's roadmap alone, which named a
`findings-envelope.md` that lived in the Shadowfax repository, not here. The
real specification had a different shape, a five-level severity ladder with
no room for the `unrated` v0.10.0 invented, deterministic ids and a
`validated` flag, and Shadowfax's validator would have rejected every
envelope at its first field. The tests passed because they checked the code
against the document written alongside it. The same lesson as every parser
fixed in this project, at the scale of a whole format: a contract that
already exists is captured from where it lives, not reconstructed from a
reference to it. The emitter is now tested against Shadowfax's own validator
whenever a checkout is present, and Shadowfax's suite ingests its output.

## Accepted Designs

Decided, not yet built. Recorded so the implementation has something to be
checked against, and so the reasoning survives the gap between deciding and
building. When one ships, its section moves up into the body of this document
and stops being provisional.

### Per-target state (shipped in v0.6.0, see state.py above)

Held as `state/<target>/<timestamp>.json` rather than one file per target, so
the history of a box is kept rather than overwritten.

### Playbooks and scoped knowledge injection

Phase definitions as markdown loaded on demand, with knowledge entries
selected by `lookup()` against what has been found so far rather than injected
wholesale. Smaller prompts, and the phase structure becomes readable as
architecture rather than buried in one string constant.

### Findings envelope (shipped in v0.10.0)

Recon and hunt reports emit the portfolio findings envelope beside their
other files, and Shadowfax ingests them. The specification is
`findings-envelope.md` in the Shadowfax repository; `envelope-emitter.md`
here records this emitter's choices. Emitting is additive; no report
changes.

## Required Files

The following files are part of the project structure and must be preserved:

```
agent.py            hunt.py             safety.py
version.py          knowledge.py        detections.py       report.py
parsers.py          surface.py          telemetry.py        apiclient.py
caching.py          completeness.py     console.py          repeats.py
state.py            logtime.py          purple.py           paths.py
wordgen.py          envelope.py         envelope-emitter.md
demo.py             sigmarules.py       collect.py
tools/recon.py      tools/loganalysis.py
config/targets.yaml samples/
requirements.txt    requirements-dev.txt
pyproject.toml      architecture.md     README.md
CHANGELOG.md        ROADMAP.md          .gitignore
.github/workflows/ci.yml
tests/
```

`tools/` is a package rather than a flat module, which departs from the layout
used elsewhere in this portfolio. It is kept because the two tool families
have different trust properties, one running subprocesses against a network
and one doing bounded file IO, and keeping that split visible in the tree is
worth the inconsistency. `pyproject.toml` carries the `E402` per-file ignore
this requires.

`config/targets.yaml` is git-ignored. A committed allowlist is a list of
machines someone once scanned.
