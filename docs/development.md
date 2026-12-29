# Developing and testing

How the project is laid out, tested and released. Back to the [README](../README.md).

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
targets.py                - adds or removes a box in the allowlist, for the menu only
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
doors.py                  - one harmless question per service: does it open without a login?
crawl.py                  - follows a site's own links; one site, GET only
vulns.py                  - known vulnerabilities for a version, from the NVD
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

## Tests and checks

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
