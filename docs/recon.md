# Recon

What the red-team half does, and every tool it has. Back to the [README](../README.md).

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

## How a session goes

### What it actually does

1. You spawn a machine on HTB/THM (or boot a home lab VM) and note its IP.
2. You add that IP in the menu (`./start`, then `a`) or in
   `config/targets.yaml`, with where it's from and a note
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
- **Databases, mail, MQTT, Docker, proxies, VNC** - one harmless message to see
  whether the service works without a login. For MySQL, PostgreSQL, ZooKeeper and
  mail that can't be told from outside, so it says what it could see and no more.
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
- **Crawler** - follows the site's own links and lists pages, forms and
  parameters no wordlist would find. One site only, GET only. It lists links that
  look like they change something and doesn't open them. It judges by the words in
  the link, so on a site you don't want touched, look before you crawl.
- **Known vulnerabilities** - looks up the version nmap found in the US National
  Vulnerability Database. This is the one tool that uses the internet. It sends
  the product and version, never the target. A match still has to be checked, and
  no match doesn't mean safe. This product uses the NVD API but is not endorsed or
  certified by the NVD.
- **DNS enum** - if port 53 is open, Claude attempts a zone transfer (AXFR)
  and record lookups. A successful AXFR against a misconfigured server is a
  classic, high-value finding.

## What it deliberately does NOT do

It does not fire exploits, generate payloads, or take any action beyond
enumeration. When something looks exploitable, it tells you what it found,
names the CVE/technique, and stops - the manual exploitation step (reading
the CVE writeup, building or running the PoC yourself, understanding why
it works) is where the actual learning happens. Automating that part away
would defeat the purpose of a *study* tool.
