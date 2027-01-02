# Changelog

## [1.14.1] - 2027-01-02 - a real attack on a real server

First run of all three parts together on one practice server with real OpenSSH, sudo, cron and Apache logs behind three weeks of history. A script scanned it, broke in and covered its tracks. Made-up logs had hidden these:

Fixed: **a password spray went unnoticed.** With keyboard-interactive logins, OpenSSH writes only "error: PAM: Authentication failure for root" for a real account. Those lines weren't counted.

Fixed: the timeline was out by an hour or more when a server's clock offset changes, as it does in the UK in summer. Each line now takes the offset the other logs state nearest to it.

Fixed: a log deleted through `find` wasn't called tampering.

Fixed: `search` showed the first 100 matches and didn't say there were more.

Fixed: purple counted lookups that never leave your machine (searchsploit, the vulnerability lookup, building a wordlist) as blind spots. Older purple reports have this too.

Fixed: the crawler, the door check and the vulnerability lookup were empty cards in the report.

Changed: the HTML reports start with what was found. The steps come after it.

Added: both summaries give the exact log lines behind the alerts, so findings can quote them.

## [1.14.0] - 2026-12-29 - the hunt on a real server's logs

I buried a made-up break-in in three weeks of ordinary traffic. The hunt tools showed 1 of its 15 signs in the login log and 1 of 6 in the web log. On a small log they had done well. The important lines came last, and routine filled the output before them. Now it's 15 of 15 and 6 of 6, on up to 330,000 lines.

Changed: **both log summaries start with what matters**: who got in and how, root shells, logs being wiped, ways back in, and which address to follow first. Each line says where in the log it is.

Added: spots one password tried on many accounts, one account attacked from many addresses, and a login from an address that user hardly ever uses.

Added: spots root shells opened through any program, tampering with logs or auditing, new ways back in, and secrets being read. Programs that can hide a shell inside (less, vim) are named, since a log can't show what was typed there.

Changed: web requests are sorted by what they try: running commands, scripts in upload folders, reading files, SQL injection, script injection. Encoding three layers deep doesn't hide them.

Fixed: filling a log on purpose could push the real events out.

Fixed: logs where sshd only reports through PAM (older Red Hat) counted as having no logins at all.

Fixed: if Claude's side went silent, a scan could sit there for over an hour. It gives up on each try after four minutes and says it's retrying.

Checked against lists and logs other people made:

| Test | Caught |
| --- | --- |
| GTFOBins sudo tricks that give a shell | 196 of 270 |
| Command injection (commix list) | 1,500 of 1,500 |
| Reading files (Jhaddix list) | 782 of 930 |
| Script injection (Jhaddix list) | 105 of 110 |
| SQL injection (generic list, many entries are fragments) | 157 of 268 |

The rules were adjusted while looking at these lists, so expect less on new ones. In 10,000 requests to a real public website they called one address an attacker, and that was a broken crawler. The shell tricks they miss sit inside a file or are typed later, which sudo doesn't log.

## [1.13.1] - 2026-12-29 - the crawler must not change anything

Update before you use `run_crawl` on a box. This came out of a full run against a practice box with real software on it (WordPress, DokuWiki, phpMyAdmin, MariaDB, a Docker image store) and one site written badly on purpose.

Fixed: **the crawler could open links that delete things.** It skipped `/delete?id=1` but opened `/deleteUser.php?id=1`, `/doDelete` and `/panel?action=deleteAll`. On a site that deletes on a plain click, that deletes. These are now listed and never opened, by the crawler or by `fetch_page`, and a redirect can't lead there either. It goes by the words in the address, so a link that hides what it does can still get through. gobuster and ffuf also still ask for whatever names are in the wordlist.

Fixed: **a hostile page could freeze the scan for hours**, in `fetch_page` too. Reading a page now takes under a second whatever is in it.

Fixed: **a folder scan that never ran could pass as clean.** With the wordlist missing, the report said the site had nothing more to find.

Fixed: the vulnerability lookup could be asked about the target's own address, which would have sent it to the NVD. Refused now.

Fixed: MariaDB was looked up as MySQL 5.5.5, which would have brought back bugs it doesn't have.

Fixed: on sites with many scripts the crawler ran out of pages before it reached the real ones. It reads pages first and at most 12 scripts.

Fixed: nmap no longer asks your DNS server about the target. With no internet, the vulnerability lookup gives up once and not once per service.

## [1.13.0] - 2026-12-29 - add a box without opening a file

Added: **press `a` in the menu to add a box.** Type its IP, pick TryHackMe, Hack The Box or your own lab, give it a name if you like, and confirm it's yours to scan. You can also type the IP straight at the menu. If the list is empty, "Scan a box" asks for one and carries on to the scan.

Added: when you add a new box, it offers to take the old TryHackMe and Hack The Box ones off the list. Their addresses go to someone else once they stop.

Added: "Take a box off the list". Opening the file in an editor still works.

It takes one lab address at a time. Ranges, public addresses and website names are refused and have to go in the file. Nothing is detected or filled in for you, and the agent itself can't add a box. Your comments in the file are kept.

## [1.12.0] - 2026-12-28 - follow the links, look up the versions

Added: **`run_crawl`**. gobuster and ffuf guess names. This reads the pages and follows their links, so it finds the page no wordlist has, and lists forms and parameters. It stays on one site, only sends GET, and stops at 60 pages or 150 seconds. Links that look like they change something (logout, delete, reset) are listed and not opened.

Added: **`known_vulns_lookup`**. Takes the version nmap found and asks the US National Vulnerability Database what is known about it. Bugs already used in real attacks come first. It sends the product and version and nothing about the target. You can run it yourself: `python vulns.py apache:http_server:2.4.49`.

Added: the Linux check spots the anacron package that had a backdoor in it (CVE-2026-159651, Debian and Kali, versions 2.3-46 to 2.3-53).

Fixed: form fields written without quotes (`<input name=q>`) were missed.

A match means the version number fits. Linux distributions fix bugs without changing it, so check before calling it real. No match doesn't mean safe either, because many newer entries don't say which products they affect.

The crawler was tried on a made-up shop and five sites built to trap it. The lookup was tested against a stand-in for the database, not the live one.

This product uses the NVD API but is not endorsed or certified by the NVD.

## [1.11.0] - 2026-12-24 - databases, mail, Docker and the rest

Three new practice boxes, filled with software the agent had never met: MySQL, PostgreSQL, Memcached, ZooKeeper, Docker, a Docker image store, MQTT, Squid, VNC, distcc, git, CUPS, Postfix and Dovecot. The port scan found everything, and then the agent could say nothing about 15 of the services. One was a Docker port that hands over the whole machine.

Added: **`run_door_check`**, which asks a service one harmless question to see whether it works without a login. It covers Docker, Docker image stores, IMAP, Memcached, MQTT, MySQL, POP3, PostgreSQL, proxies, SMTP, VNC and ZooKeeper. It never sends a password or a user name, never reads stored data and never writes. The one list it asks for is the names in an open image store.

Added: an open one is a finding for Shadowfax, with what it means and how to fix it.

Added: services it still can't check (distcc, git, Java, MongoDB, telnet and others) now come with a line on what they are.

Fixed: a proxy or a Docker image store counted as a website, so the agent was told to look for hidden folders on it.

Checked by asking all twelve questions of all 28 open ports on four boxes, one of them with everything locked down: every answer was right and nothing was called open that wasn't. Nineteen hostile servers followed. One hung the first version of the check by sending headers for ever, so each connection now has one deadline.

Not covered: MongoDB, SQL Server, Oracle and searchsploit weren't available in the sandbox.

## [1.10.7] - 2026-12-24 - the tests no longer ship the real release

Fixed: **with a VMware shared folder set up, `ship.sh` could fill the memory and close the desktop.** Its tests run it in a throwaway folder, but it still looked in the real shared folder. It found the real release there and tested that, which ran `ship.sh` again, and so on. The tests now never look outside their own folder.

Fixed: `ship.sh` no longer deletes the release zip from the shared folder after a push, only the copy in Downloads.

Fixed: keys pressed while the tests run no longer count as an answer to "push this?".

## [1.10.6] - 2026-12-24 - MIT licence

Added: an MIT licence, so anyone can use, change and share this for free.

No code changes.

## [1.10.5] - 2026-12-24 - a new README

Changed: the README has a banner, a recorded demo, screenshots of real output and short sections. It used to say v1.4.2 at the top.

The banner is a 3D scene made for this project: a globe of 65,535 dots, one for each port, above a dial engraved with port numbers. The open ports, and the three marked as not checked, are from a real Kenobi run. Red is the attacker's side, blue the defender's, violet both, and amber always means "nobody looked". People who turn animation off get a still picture.

Changed: the long details moved from the README into guides in `docs/`, word for word.

No code changes.

## [1.10.1] - 2026-12-23 - a rejected key no longer forgets your last scan

Fixed: **a session that failed at the start wiped the memory of the one before it.** A rejected API key was enough. The reports were safe, but the next scan no longer knew what had been finished and could do it again at your cost. A session where nothing ran is now not saved at all.

Fixed: a scan stopped early with Ctrl+C had the same effect for the steps it didn't reach. What was finished in the day before is now kept. Older than that isn't, because a lab address may be a different box by then.

Fixed: after a rejected key, the menu went on saying the key was set. It now forgets it and asks again.

Changed: exit code 4 means the API key was rejected.

Tested through the menu against Samba running as a domain controller: scan, stop, scan again, hunt through the logs that left, and compare the two. The model was a scripted stand-in.

Tests: 6 new (1,479 passed, 6 skipped without a Shadowfax checkout).

## [1.10.0] - 2026-12-23 - one command to start

Added: `./start`. It sets the project up the first time and opens a menu for everything. It shows the command behind each choice, so you can learn them. It never adds a target for you, never saves the API key, and asks before anything that costs money.

Added: the API key is asked for when it's missing, hidden as you paste. Spaces and quotes that come along with a copy are removed, and half a key is noticed before it's used.

Added: a timer while a scan or the model is busy, so a long scan doesn't look frozen.

Added: `python purple.py --latest` compares the newest recon and hunt reports.

Changed: `python agent.py 10.10.11.123` and `python hunt.py samples` work. The older `--target` and `--logs` still do.

Changed: messages say what to type next. A box that isn't in the list shows the lines to add. A key that's rejected, or an account out of credit, says so. The menu points out when the machine has no network or the VPN looks disconnected.

Fixed: a Tab or a wrong indent in `config/targets.yaml` gave a page of Python errors. It now names the line. Nothing is allowed until the file reads correctly, as before.

Tested as a new user on a clean copy, from first setup to quitting, with a scripted stand-in for the model.

Tests: 25 new (1,473 passed, 6 skipped without a Shadowfax checkout).

## [1.9.0] - 2026-12-23 - Linux privilege escalation

Added: `foothold.sh` and `privesc.py`. The agent stops at the door of a box, so this part starts with you: once you have a shell, run the script there and read its output here. The script only reads and saves nothing on the target. The second half works offline, needs no API key and costs nothing. It ranks what could lead to root, says why, how to fix it and what to study. It doesn't say how to use any of it.

It covers sudo and doas rules, SUID and SGID files, capabilities, cron, systemd, writable system files, library, Python and PATH folders, groups, container sockets, NFS, keys, hashes, passwords in files and history, open terminal sessions and services only the box itself can reach. Passwords, hashes and keys are never printed, only where they are.

Tested on Ubuntu 22.04 and 26.04 with 28 weaknesses planted (all found), a second box with harder ones and things that only look bad (none of those reported), a BusyBox system, and clean installs of both, which gave no high or medium findings. One known gap: a home-made SUID program that was compiled statically can hide the name of the command it calls. It's still listed as unusual.

Anything missing, cut short or timed out is listed as not checked.

Fixed: **the hunt reported refused sudo commands as if they had run.** A line saying `carol : user NOT in sudoers` came back as "carol ran id". Refused attempts now have their own list.

Added: the hunt's `auth_summary` reads failed and successful `su`, new accounts with uid 0, accounts changed to uid 0, additions to groups close to root, root shells through sudo, password, shell and crontab changes, and cron jobs that run from `/tmp` or a hidden file. Built on logs these programs really wrote. pkexec and doas are read from their documented format and haven't been seen live.

Worth knowing: sudo on Ubuntu 26.04 (sudo-rs) logged nothing when it refused a command. The hunt says so when it recognises that sudo. It also says when a sudo line has no session line to go with it, because any local user can write such a line.

Tests: 62 new (1,447 passed, 7 skipped without BusyBox and a Shadowfax checkout).

## [1.8.2] - 2026-12-23 - other Linux systems

Added: `python agent.py --check` says which tools, Python packages and wordlists this machine is missing and gives the command to get them. It works before anything is installed, contacts nothing and never shows the API key.

Added: wordlists are found where other systems keep them: the `dirb` package's folder, or a SecLists clone in your home folder, `/opt` or `/usr/share`.

Added: a second way to make the private network the SMB share tool needs. Ubuntu can refuse the built-in one to a normal user, and bubblewrap is tried next. If both are refused the share is still not listed.

Fixed: the install hints named `dnsutils`, which no longer exists on Ubuntu 26.04.

Tested on fresh installs of Ubuntu 22.04 and 26.04 as a normal user, installing with the command `--check` printed. Ubuntu's own block on private networks couldn't be switched on in the sandbox, so that path is tested by turning the built-in method off. Debian, Fedora, Arch and openSUSE have not been run.

Tests: 18 new (1,386 passed, 6 skipped without a Shadowfax checkout).

## [1.8.0] - 2026-12-23 - Active Directory, tested on a real domain controller

Built and tested against Samba running as a domain controller: DNS, Kerberos, LDAP, SMB, 46 accounts and a set of planted facts. v1.7.0 brought back 5 of 15 of them with default settings and 6 with the directory left open. This version brings back 14 and 15. The one it misses is the computer list, which the default server hides from strangers. It hasn't been run against real Windows since these changes.

Security fix: **listing a share could take the agent off the allowlist.** A share can be a pointer to another machine (DFS), and smbclient follows it whatever its options say. Ordinary domain controllers do this, not only hostile ones. The listing now runs in a private network that contains the target and nothing else (`contained.py`). If the system can't make one, the tool isn't run. A share that points elsewhere is reported with the machine it names.

Fixed: account descriptions were cut at about 78 characters, and any with an accent came out as base64. They're now whole, readable, and listed first, because that is where passwords get written.

Fixed: a directory that accepts an anonymous search and then hides every account was reported as having answered it. It's now called restricted.

Fixed: the user search stopped at 25 results, computers included, without saying so.

Added: SMB signing, the clock difference that Kerberos would refuse, and the Windows version. nmap already reported all three and they were dropped.

Added: password and lockout policy, the domain SID and account descriptions over the null session; the domain's functional level; the SRV records that name every domain controller; LDAP over TLS when plain LDAP is closed; SYSVOL and NETLOGON can be listed.

Changed: Kerberos, RPC, password change and AD web service ports on a domain controller are explained in one check and no longer counted as uncovered. RDP counts as looked at when nmap read its certificate or names.

Not added, on purpose: password guessing, username guessing against Kerberos, roasting. The agent says what it found and what to study.

Tests: 23 new (1,368 passed, 6 skipped without a Shadowfax checkout).

## [1.7.0] - 2026-12-23 - named sites: open what the box hides behind a hostname

Four rounds of testing asked whether the agent breaks. This one asked what a careful person would find that it can't. On a benchmark box with twelve things planted behind hostnames, odd headers, old TLS and SNMP, v1.6.7 could reach none of them. This version reaches all twelve. The box was built around these gaps, so read that as "the gaps are closed", not as a score for every machine.

Added: **`vhost` on whatweb, gobuster, ffuf and `fetch_page`.** Most Hack The Box machines redirect to a name like `box.htb` and serve their content only there. The agent could find `dev.box.htb` and had no way to open it. The connection still goes to the allowlisted address and only the Host header changes. 76 attempts to turn that into a way off the allowlist reached nothing.

Added: a coverage check for every named site found, so discovering one and not looking inside is a MISS.

Added: `run_snmp_check`, the first look at UDP. It asks port 161 for its description with the default string `public` and nothing else. Needs `sudo apt install snmp`.

Changed: `fetch_page` passes on every unusual header, up to 4,000 characters of a plain text file (it was 600), paths quoted in scripts, and lab hostnames written in the page. It can also open old TLS 1.0 sites.

Changed: a port nmap couldn't name counts as a web port once it serves a page.

Changed: a session may take 24 turns (it was 16) and the model is told when four are left. A box with several sites will cost more than before.

Tests: 24 new (1,345 passed, 6 skipped without a Shadowfax checkout).

## [1.6.7] - 2026-12-23 - fourth sandbox round: a whole engagement checked against the answers

A real recon session, an innocent user at a similar address and an SSH password attack, all against one box, then the hunt and purple tools checked against what really happened.

The hunt's numbers were exactly right: every failed login, the right attacker, every tool's request count. These weren't:

Fixed: **purple mixed up similar addresses.** 10.10.10.50 counted as 10.10.10.5, so 91 of 254 evidence lines belonged to someone else. `timeline` had the same mistake.

Fixed: **gobuster found nothing on HTTPS sites with a self-signed certificate**, which is nearly every lab box. It now accepts them, as the other web tools already did.

Fixed: **rotated logs were invisible to the hunt.** `auth.log.1` and `auth.log.2.gz` weren't listed, and reading a compressed or Windows-encoded log said "0 failed logins". They're now read. Damaged files, systemd journals and Windows event logs are named as unread, and a file with no login lines in it says so.

Fixed: the agent's own page fetches weren't in the hunt's summary, so purple could call them blind spots.

Fixed: the same request repeated could fill the suspicious list and push others out. It's now one line with a count.

Fixed: two sessions on one target started in the same second wrote into one report.

Changed: the scanners no longer use a system proxy, which is a machine that isn't on the allowlist, and no longer get the API key in their environment. If you route tools through Burp with a proxy variable, that stops working here.

Changed: every result that quotes the target is labelled for the model as evidence and not instructions. Before, only fetched pages were.

Tests: 23 new (1,321 passed, 6 skipped without a Shadowfax checkout).

## [1.6.6] - 2026-12-23 - third sandbox round: lying servers and dying sessions

Two separated machines this time, with a target that lies about what it has, an API that dies halfway, a model that sends nonsense, and zips with traps in them.

Fixed: **a site that says "found" to everything produced hundreds of fake paths, and the coverage check passed it.** ffuf listed all 305 test words as real. The repeated page is now recognised and removed, and only pages that differ are listed. If every answer is different, nothing is listed and it says why.

Fixed: **a scan that lost requests was called complete.** If more than 5% fail, or the server starts refusing (429 or 503), the result is PARTIAL. A hostname search that crashed or timed out no longer counts as done.

Fixed: a box with every port open ran past ten minutes and came back empty, because nmap's output was longer than the limit and got cut. It now takes about a minute. Ports that share one identical banner in bulk are folded into a single note.

Fixed: **an API failure lost what the session had learned.** A revoked key or a dropped connection now ends like Ctrl+C does, with the coverage table and the saved state written.

Fixed: one malformed tool call from the model ended the session with a traceback. It's now told what was wrong and carries on.

Fixed: gobuster threw away everything it had found if it hit its time limit.

Fixed: running `collect.py` twice for one session put a second, untrimmed copy inside the first, so the hunt counted every event twice.

`ship.sh`: an older zip left in Downloads is no longer offered as an upgrade. A zip that tries to write to your allowlist under another spelling, to `.git`, or outside the folder is refused before it's opened.

Tests: 33 new (1,298 passed, 6 skipped without a Shadowfax checkout).

## [1.6.5] - 2026-12-22 - second sandbox round: redirects, forged logs, Ctrl+C

The first round tested the recon tools. This one went after everything around them: a trap host outside the allowlist, log lines written by an attacker, damaged files, and sessions cut short.

Security fix: **a target could send WhatWeb to a host that isn't on the allowlist.** WhatWeb follows redirects anywhere by default, and the trap host was contacted through both a 302 and a meta refresh. It now stays on the same host. 130 attempts through every other tool and argument didn't reach the trap.

Security fix: **an SSH username could rewrite the hunt's login summary.** The username in an sshd line is whatever the attacker typed. Logging in as `x from 1.2.3.4` blamed 1.2.3.4, `Accepted password for root from 8.8.8.8` was reported as a real root login, and a space in the name hid a brute force completely. The parser now reads the address from the end of the line, which the server writes, and only trusts messages from the right program.

Fixed: a quote in a URL or user agent hid that request from the web log summary and the Sigma check. Encoded probes like `UNION%20SELECT` weren't marked suspicious.

Fixed: "message repeated 5 times" lines counted as one failed login.

Fixed: **Ctrl+C lost the session.** It ended in a traceback with no HTML, no JSON and nothing remembered. Recon and the hunt now stop and write up what was done.

Fixed: a full disk crashed the session at the end. It now warns once and carries on, with the results on screen.

Fixed: a log that is one giant line filled the memory. A 3 GB one now takes 16 MB.

Fixed: a damaged state file could stop a session from starting.

Fixed: a port nmap couldn't identify was reported UNCOVERED even after the FTP, rsync or Redis tool had examined it.

Checked and fine: script tags in every field of the HTML reports, and NFS exports against a real NFS server, which the first round couldn't test.

Tests: 26 new (1,265 passed, 6 skipped without a Shadowfax checkout).

## [1.6.4] - 2026-12-22 - sandbox testing: hostile servers and escape codes

No live box this time. Every recon tool ran against real services in an isolated sandbox (vsftpd, Samba, BIND, OpenLDAP, nginx, Redis, rsync), then against servers built to misbehave. The parsers were also fed 14,400 damaged inputs.

Security fix: **a target could send escape codes to your terminal.** A crafted FTP banner, page title or share name was printed as it came, so it could clear the screen, retitle the window or hide a line. Control characters now show as text, like `\x1b[2J`, on screen, in the reports and in what the model reads. The hunt does the same with log lines.

Fixed: **a server that never stops talking could hang a session.** The timeouts covered each read and not the whole visit. A page now gets 45 seconds and an FTP server 60, and whatever a page sent by then is kept.

Fixed: `fetch_page` followed redirects to `ftp://` on the same host. Only http and https now.

Fixed: a crafted share listing could keep the parser busy for over 40 seconds, and an absurdly long number in WhatWeb's output crashed it.

Fixed: one byte that wasn't UTF-8 in a tool's output lost the whole result.

Fixed: gobuster 3.6 paths came out with a terminal code stuck to the front.

Fixed: an LDAP search counted as one entry however many it returned. If the user and computer searches come back empty, a third one checks whether the directory can be read at all.

Fixed: SMB shares with a space in the name were skipped.

Changed: when nmap only guesses a service from its port number, the name gets a `?`, and the coverage check says so. An empty share, a refused one and one that didn't answer now read differently.

Not covered: NFS exports, IPv6 and searchsploit weren't available in the sandbox.

Tests: 18 new (1,239 passed, 6 skipped without a Shadowfax checkout).

## [1.6.3] - 2026-12-22 - stop losing ports between scans

From a second run against THM Attacktive Directory. The coverage score was as expected and the summary was there, but the port count was wrong.

Fixed: **open ports could vanish between the two port scans.** The sweep found 27 open ports. The version scan that follows only got answers from 17, and the tool reported 17. DNS, SMB, RDP and the web server were among the ten it dropped, and the coverage check still said every port had been checked. The agent recovered because it remembered the previous run. A first run would have missed them. Ports that go quiet are now scanned again, and if they stay quiet they're still listed as open, with a note.

Fixed: ports are only called filtered if both scans agree. That run listed ten random high ports as filtered, which looks like packet loss and not a firewall.

Fixed: Windows' dynamic RPC ports are left out of the session comparison, like the NFS helpers. They move around, and "ports no longer open" was reporting that as a change.

Tests: 8 new (1,221 passed, 6 skipped without a Shadowfax checkout).

## [1.6.2] - 2026-12-22 - keep the summary after an early finish

From a run against THM Attacktive Directory, a Windows domain controller. The all-ports scan found 26 open ports and the coverage check sent an early finish back for the first time on a live box.

Fixed: **a session sent back for missing steps could end with no summary.** The coverage check rightly returned the first finish because two hostnames had never been fuzzed. The agent did the work, then stopped without finishing again, and the summary it had already written was gone. It's now asked once to finish, and if it still doesn't, the earlier summary is used and labelled as such. The hunt had the same problem and has the same fix.

Fixed: Windows' high-numbered RPC over HTTP ports count as part of RPC, like the plain RPC ones, instead of as a separate uncovered service.

Fixed: filtered ports are remembered between sessions. On VulnNet Internal the agent called port 9090 new when the last run had seen it too.

Changed: the console lists every open port. It used to stop after 11.

Tests: 12 new (1,213 passed, 6 skipped without a Shadowfax checkout).

## [1.6.1] - 2026-12-22 - one-command releases, Redis check

From the first live run of v1.6.0, which checked all 65,535 ports on THM VulnNet Internal and scored 8 of 10 with Redis and Java RMI correctly UNCOVERED.

Added: **`ship.sh`**, which turns a release into one command. It installs the new version, checks that nothing private is about to be published, runs lint and the tests, asks, then commits, tags and pushes. If something fails first, the folder goes back to how it was.

Added: `run_redis_check` sends Redis a `PING` to see whether it needs a password. It never tries one and never touches the data.

Fixed: **the summary called the box "probably redeployed" when it wasn't.** The earlier session had only scanned the top 1000 ports, and the agent wasn't told that, so it took Redis for a new service. It's now told how much the last scan covered.

Fixed: "port 2049 changed: nfs 3-4 -> nfs_acl 3" no longer appears. Both names are registered on that port and nmap prints either one.

Tests: 30 new (1,201 passed, 6 skipped without a Shadowfax checkout).

## [1.6.0] - 2026-12-22

From the first live run of v1.5.2, against THM VulnNet Internal. UNCOVERED worked: rsync was open, no tool could look at it, and the report said so. But the agent only scanned nmap's top 1000 ports. An all-ports scan by hand found Redis on 6379 and Java RMI on 42929, and nothing in the report had said that any ports were left out.

Changed: **the agent now checks every TCP port.** `run_nmap` sweeps all 65,535 quickly, then runs version detection on the open ones. The sweep took 70 seconds on that box. If it can't finish, the scan falls back to the top 1000 and says so.

Added: **a coverage check for how much was scanned**, "Every TCP port checked". A narrower scan no longer passes quietly.

Added: `run_rsync_list`, which lists an rsync daemon's modules. It doesn't enter a module, so it reads no file names and transfers nothing.

Fixed: **a large nmap result could lose its port list.** Output was cut to its last 20,000 characters before the XML was parsed, which removes the opening tag, and the parse then failed. Kenobi, with seven services, was already at 16,717. The full output is now parsed and only the copy in the report is trimmed.

Fixed: searchsploit results now show on the console. They were only in the report.

Fixed: comparing two sessions no longer calls a port closed when the later scan didn't check it, or "NEW" when the later scan simply checked more. NFS helper ports that change at every boot are ignored.

Changed: the prompt tells the agent to look up only versions a service reported. On this run it read rsync's "protocol version 31" as rsync 3.1 and searched for that.

Tests: 27 new (1,171 passed, 6 skipped without a Shadowfax checkout).

## [1.5.2] - 2026-12-09

Changed: **the terminal and the HTML reports now use ShadowSnip's colours**, so the two projects look like a set. The colours were sampled from ShadowSnip's own window and live in one new file, `theme.py`, which both the console and the report stylesheet read from.

- Terminal: the dark navy and blue palette, with coverage badges drawn ShadowSnip-style as a colour on a dark tint of itself (green PASS, blue PRIOR, red MISS, amber for EMPTY, BLOCKED, PARTIAL and UNCOVERED). The `$` before each command is ShadowSnip's accent blue.
- This needs 24-bit colour, which Kali's terminal and Windows Terminal both have. Other terminals keep the old 16-colour look. `AI_RECON_THEME=shadowsnip` or `=classic` picks one by hand.
- HTML reports: same palette. A MISS in the coverage table is now red, as it is in the terminal, instead of orange.
- ShadowSnip has no amber or orange, and its green is too dark to read as text, so those are derived in its style. Every text colour clears WCAG AA contrast, and a test checks it.

The test suite now pins the classic palette, so it gives the same result in Kali's terminal and in CI.

Tests: 31 new (1,144 passed, 6 skipped without a Shadowfax checkout).

## [1.5.1] - 2026-12-07

Fixes from an outside code review of v1.5.0. I checked each finding against the code before changing anything, and all six held up. Each has a test that fails on v1.5.0.

Fixed: **DNS could pass the gate without being checked.** Any `run_dns_enum` call satisfied "DNS service enumerated" and was saved as done for later sessions. That included a run with no domain, where only the reverse (PTR) lookup happens, and a run whose zone transfer timed out. The wrapper now records what each `dig` did, and the gate only passes when a zone transfer was asked and the server answered (a refusal counts as an answer). A PTR-only run is `partial`, or a miss handed back to the model if a domain is already known. A timed-out run is `blocked`. Older snapshots that only say "DNS ran" are checked again rather than trusted.

Fixed: **a failed SMB share listing counted as an empty share.** A timeout ("Timed out after 30s"), a share that doesn't exist (`NT_STATUS_BAD_NETWORK_NAME`) or any other unrecognised error passed the share check as "answered, and empty". An empty share is now believed only when smbclient exited cleanly in time.

Fixed: **one regex could still hang the hunt.** The screen for dangerous patterns missed ambiguous alternations like `(a|aa)+$`. The model's search pattern now runs on the `regex` module with a 5 second budget for the whole file. When it runs out, the search returns what it found and says where it stopped. `regex` joins requirements.txt.

Fixed: **the hunt prompt never said logs are untrusted.** Attackers write much of what ends up in a log. Hunt's prompt now says to treat log content as evidence and never follow instructions in it, and every tool result carries the same warning label recon puts on fetched web pages.

Fixed: **large logs were read whole into memory.** `auth_summary` and `web_log_summary` now stream line by line, stop at a million lines, never hold more than 8 KB of a single line, and say at the top of their output when they stopped early.

Fixed: **IPv6 targets made broken URLs.** `http://fe80::1:80` isn't a URL. A new `safety.url_host()` adds the brackets, and all six URL-building sites use it (whatweb, gobuster, ffuf dir and vhost, fetch_page, LDAP). The fetch_page redirect guard now compares hosts in normalised form, so an IPv6 target's own redirects aren't refused for a difference in spelling. SMB and FTP take the bare address and are unchanged.

Changed: **all three agents use `claude-sonnet-5-5`.** Sonnet 5 is now a legacy model. Sonnet 5.5 is cheaper ($2 / $10 per million tokens against $3 / $15). The price table matched model names by prefix, so `claude-sonnet-5-5` would have been costed as Sonnet 5. It now has its own row, ahead of the shorter name.

Tests: 34 new (1,113 passed, 6 skipped without a Shadowfax checkout).

## [1.5.0] - 2026-11-27

From the first TryHackMe run, against Kenobi (FTP, SSH, HTTP, rpcbind, Samba, NFS). The agent found all seven services with correct versions for $0.10, but the run showed three problems.

Fixed: **the SMB parser lost the share that mattered.** Kenobi's `anonymous` share has an empty comment. The share-row regex used `\s*` before the comment, which ran over the line break, so the whole `IPC$` row became the comment of `anonymous`. The model then said the hostname leaked through "an IPC$ comment" and left `anonymous` out of its summary. It's the same bug v0.7.0 fixed in the LDAP parser, and the fix is the same: `[ \t]` instead of `\s`. The parser now also reads each share's path from `netshareenumall` (`anonymous` is `/home/kenobi/share`) and the server name from `querydominfo`.

Fixed: **the model was told the null session failed when it worked.** `session_setup_accepted` came from smbclient printing "Anonymous login successful", which newer versions no longer do. On Kenobi it read `false` beside three shares and the domain info, and the model had to argue its way past it. Data returned over a null session now counts as the session being accepted.

Fixed: **the coverage gate said 4/4 with three services never looked at.** It had rules for web, DNS, SMB and LDAP only, so FTP, rpcbind and NFS had nothing to fail. It now has a check for each service this agent has a tool for, and any open port nothing examined is reported as **UNCOVERED**. Uncovered ports count against the total and are never handed back to the model, because it has no tool for them. Replayed through the new gate, the Kenobi run scores 6 of 9 and the finish would have been returned for FTP, NFS and the `anonymous` share. That's also the first real target that would trip the early-finish return.

Added: **four read-only footprinting tools**, matching the first pass of the HTB Footprinting module:
- `run_ftp_enum`: banner, anonymous login, top-level `LIST`. It sends USER, PASS, PASV, LIST and QUIT and nothing else. No downloads, no uploads, and never `SITE`, which is where ProFTPD's mod_copy bug lives.
- `run_rpcinfo`: `rpcinfo -p`. Not needed when nmap's default scripts already printed the table, and the gate accepts either.
- `run_nfs_enum`: `showmount -e`, flagging exports open to `*`. Mounts nothing.
- `run_smb_share_list`: `smbclient -N -c ls` on one non-default share. Names and sizes only. Default shares and odd names are refused before anything runs.

Recon envelopes gain `anonymous_ftp_login`, `nfs_exports_listed` and `anonymous_smb_share_readable` findings when those come back open. A refused login is correct configuration and produces no finding.

The Kenobi report is kept as `tests/fixtures/thm-kenobi-20261127/`, with the broken v1.4.2 parse still in it so the fix stays visible.

Changed: the README sets the API key with `read -rs` instead of `export ANTHROPIC_API_KEY=...`, so the key never sits in shell history.

Tests: 44 new (1,079 passed, 6 skipped without a Shadowfax checkout). Three older tests changed because they treated an unexamined RDP, MSRPC or readable share as done.

## [1.4.2] - 2026-11-18

Added: **the web lab is now the demo's default.** `demo.py` replays the second homelab run (Apache, `robots.txt`, directory brute force, three logs) with the hunt and purple reports made by v1.2.0 after the fixes that lab led to: all 6 hunt findings delivered, 11 of 13 recon steps matched to their exact log lines, two honest blind spots, and the two refused ffuf calls shown as never ran. The three reports join `tests/fixtures/live-20261027/` beside the earlier v1.0.2 ones, which the tests still replay to show what went wrong. `--run 1` replays the SSH-only lab.

Tests: 3 new (1,033 passed, 8 skipped without a Shadowfax checkout or a git checkout).

## [1.4.1] - 2026-11-18

Fixed: **the allowlist was tracked by git.** `config/targets.yaml` was committed in September 2026 and stayed tracked, because `.gitignore` only stops untracked files from being added. Its history holds every target ever allowlisted (lab VPN and homelab addresses, no credentials), contradicting this project's own rule that the allowlist is never committed, and release zips built from a clone carried it, so unzipping a release since v1.0.2 overwrote the student's own allowlist with the committed copy. The file is removed from the index (it stays on disk, still ignored), release zips no longer include it, and `tests/test_v141.py` fails in any git checkout where the allowlist, or anything from a session (reports, state, logs, generated rules or wordlists), is tracked again. The old commits still hold the history; they are lab addresses, so it is left there rather than rewritten.

## [1.4.0] - 2026-11-17

Added: **`sigmarules.py`, Sigma rules for what the lab showed.** purple.py ends with detection ideas in plain English; Sigma is what a SIEM imports. Seven rules (four detections, three of them correlations with their base rules) cover what both homelab runs logged: recon tools by user agent, web content brute force, SSH fingerprinting bursts, and port scans from iptables SYN logging. They are templates written from the real logs, not model output, and only the ones that fire on a workspace's logs are written for it, with the lines and alerts they produced. A small evaluator for the Sigma these rules use (field contains and equals, keywords, `event_count` and `value_count` with a timespan and group-by, and one alert per burst) runs them against the logs; pySigma validates every rule in the tests.

On the real logs: the first run gives two SSH fingerprinting alerts, at 10:39 and 10:41, one per nmap scan; the second gives one brute force alert and one port scan alert at 10:03:20, three seconds after recon started, both on the attacker. The second run's 50 lines from the VM itself, and short constructed sessions of normal browsing, an ordinary SSH login and a client reaching three services, raise nothing.

Added: **`collect.py`, fetching a homelab target's logs for one session.** Collecting by hand went wrong every way it could on the lab runs: commands run on Kali instead of the target, the time window guessed, the student's own SSH login landing in the log, a root-owned copy needing a separate chown. One SSH session now runs a short script on the target (sudo asks once) that copies the sshd journal, the kernel's `FW-SYN` lines and any Apache or nginx access log for the recon session's window into a folder in the home directory; scp brings it to `logs/`, and the web logs are trimmed to the window here. The window always ends a minute before the collector logs in, and it refuses outright when that would cut off the end of the session. It only runs against targets allowlisted as `homelab`, refuses this machine, validates the SSH user, and builds the remote script only from datetimes and a folder name. Tested with stand-in `sudo` and `journalctl`, and against the second run's real access log, where trimming removes the student's curl tests from twelve minutes before recon.

`pysigma` joins the dev requirements. New commands: `ai-sigma`, `ai-collect`.

Tests: 38 new (1,028 passed, 6 skipped without a Shadowfax checkout).

## [1.3.0] - 2026-11-04

Added: **`demo.py`, a replay of a recorded lab run.** Seeing the agents work used to need an Anthropic key, a lab VM and Kali. `python demo.py` (or `ai-demo` when installed) replays the first homelab run end to end: the recon session with every tool call, its exact command, what it found and the model's reasoning; the hunt through the VM's SSH log and its findings; and purple's step-by-step table of what the defender saw, with the one blind spot and the detection ideas. It reads the saved reports in `tests/fixtures/` and prints them through the same console functions a live session uses, so it looks like the real thing because it is the real thing, recorded. It says at the top that it is a replay. `--fast` skips the pauses, `--run` picks a recorded run, `--list` lists them.

It touches nothing: no network, no target, no API. A test runs it in a fresh interpreter with every socket connect replaced by an error and checks that `anthropic` is never imported.

The second lab run is not offered yet. Its saved hunt and purple reports are the early ones (purple's 6 blind spots, before v1.1.0 and v1.2.0 fixed them); the corrected ones will be added as fixtures and offered as run 2.

Tests: 10 new (990 passed, 6 skipped without a Shadowfax checkout).

## [1.2.4] - 2026-11-01

From the third homelab run: the same VM with a second web port (8081, a "dev build" site with an empty `/notes/` listing), set up to give the early-finish return something to catch. The agent fingerprinted and enumerated both web ports on its own (5 of 5 checks), so the return still has not run live. SSH, broken on the last run by an OpenSSL mismatch, now answers as OpenSSH 10.6p1 after the VM's packages were updated.

Fixed: **real paths were cut from a saved session by Apache's `.ht*` noise.** The 2026-10-27 session (v1.0.1) saved 129 paths on port 80, 124 of them server-default 403s, which sort first. Loading a snapshot kept the first 100 paths per port and cut all five real ones, so this run was carried forward with nothing on port 80. The model concluded the box had been redeployed and that `robots.txt` was new, and the change report listed `/admin`, `/backup`, `/index.html`, `/javascript` and `/robots.txt` as new paths. v1.0.2 had kept these 403s out of the session diff but not out of the cap. They are now dropped before it, on load, so snapshots already on disk read correctly without a new run.

Tests: 3 new, built from the real 2026-10-27 session (981 passed, 6 skipped without a Shadowfax checkout).

## [1.2.3] - 2026-11-01

Fixed: **the Shadowfax category guard failed against an older checkout.** `test_v0101.py` asserted that our copy of Shadowfax's native categories equals the checkout's. With v1.2.2's copy updated for Shadowfax v0.32, an older Shadowfax checkout beside the repo (without `forwarding_failed`) failed the test, though being ahead of it is harmless. The guard now checks what it is for: every category the checkout has is in our copy.

## [1.2.2] - 2026-11-01

Updated: **Shadowfax's native detector categories.** Shadowfax v0.27 to v0.32 added one, `forwarding_failed`. It does not collide with any key this emitter uses, so no envelope changes, but the copy in `envelope.py` was out of date and the guard test in `test_v0101.py` failed against a v0.32 checkout, which is what it is there for. Both live runs' envelopes are still accepted by Shadowfax v0.32's validator.

## [1.2.1] - 2026-10-28

From the confirming run of v1.2.0 on 2026-10-27: hunt and purple again over the second live run's logs. Both v1.1.0 and v1.2.0 held up live. The hunt's evidence check sent two findings back once and every finding reached the envelope (6 of 6, against 3 of 5 before), and purple needed one call with no corrections: 11 of 13 steps seen, 2 refused calls counted as never ran, at $0.24 against $0.41. One of its two blind spots was not the network's.

Fixed: **one sample line per tool hid the directories it worked in.** The known-tools sweep gave one verbatim line per tool, and ffuf's was an `/admin/` request, so its 312 requests under `/backup/` never reached the hunt record and purple rightly called that step a blind spot from what it could see. The sweep now keeps one sample per directory a tool worked in, busiest first, up to eight per tool (`MAX_TOOL_DIRS`), with a count for each: on the live log, ffuf shows `/admin (306)` and `/backup (306)`, gobuster `/`, `/backup` and `/admin` at 4,606 each. Replayed offline, ffuf's `/backup` step now has a candidate line for purple.

Tests: 8 new (978 passed, 6 skipped without a Shadowfax checkout).

## [1.2.0] - 2026-10-27

Both fixes from the hunt half of the second live run, built and replayed against its real logs and hunt report (`tests/fixtures/live-20261027/`), offline.

Fixed: **hunt findings without a real log line.** Two of the five findings, the two rated high (the directory brute force, and the 200s on `/admin/` and `/backup/`), gave a summary as evidence: lines elided with `...`, or two lines joined with ` ; ` on one line. The envelope rightly left both out of Shadowfax, so the two most important findings never reached it. The `finish_hunt` schema has asked for verbatim lines since v0.10.1; asking was not enough. `unobserved_findings()` now checks each finding's evidence against the hunt's own tool output with the envelope's rule before the hunt ends, and sends the answer back once naming the findings at fault and asking for one log line per line. An answer still loose after that is kept, and its loose findings stay out of the envelope as before. `envelope.hunt_corpus` and `envelope.observed` are the shared names, so the two checks cannot drift apart.

Added: **known tools by user agent in `web_log_summary`.** WhatWeb's four requests were in the access log, but its user agent matched nothing in the scanner pattern and the hunt never searched for it, so purple, which works only from the hunt record, could not see that recon step. `KNOWN_TOOL_UAS` names fifteen tools and clients (nmap's script engine, WhatWeb, gobuster, ffuf, feroxbuster, dirb, wfuzz, nikto, sqlmap, WPScan, hydra, nuclei, curl, wget, Python clients). Each one seen is reported with a count, its first and last time, and one log line verbatim, ready to quote. On the live log: gobuster 13,845 requests, ffuf 624, nmap 25, WhatWeb 4, curl 2 (the student's own tests). WhatWeb's line now gives purple a candidate for that step.

Tests: 17 new (970 passed, 6 skipped without a Shadowfax checkout).

## [1.1.0] - 2026-10-27

The second live run, kept as `tests/fixtures/live-20261027/`: recon (v1.0.1) against the homelab VM with Apache added, a hunt over its Apache log, firewall SYN log and sshd journal (v1.0.2), and purple over the two (v1.0.2). Recon and the hunt did well. The hunt rebuilt the whole chain from three logs: the port scan from firewall SYNs, nmap's web scripts by their user agent, 14,558 gobuster and ffuf requests, and sshd failing on every probe to port 22, tied to the scan by timing alone because those lines name no IP. (The sshd failures were the lab: installing Apache upgraded OpenSSL under an OpenSSH built against an older one.)

Purple's count was wrong. It reported 9 of 15 steps seen and 6 blind spots; checked against the raw logs, one was a real blind spot. All four defects are fixed and replayed here against the real run, offline.

Fixed: **refused calls counted as blind spots.** Two ffuf calls refused over their extension list (fixed in v1.0.2) sent nothing, and a blind spot is traffic a defender missed. `recon_steps()` now marks whether a step was sent; one that was not is listed as *never ran* in the report and the console, and is not put to the model.

Fixed: **steps called blind with their own lines in front of the model.** The agent's requests for `/backup/` and `/admin/index.html` were in the hunt record and in the evidence, near the end of 300 lines that were mostly firewall SYNs, and both were reported as blind spots. The `robots.txt` fetch was matched to the student's manual `curl` from eight minutes earlier, with the agent's own line also present. Each step now goes to the model with `candidate_lines`, the hunt-record lines carrying its own signature (`step_signatures()`: its tool's user agent, its path), and `find_contradictions()` checks the answer against them in code: a step marked unseen while its lines exist, or a page fetch quoting a line that is not its own, is sent back once with those lines, in the same return as unverified quotes. Replaying the live answer flags exactly steps 3, 4 and 14. Step 2 (whatweb) is correctly not flagged: its requests are in the raw log but the hunt never searched for them, so they are not in the record purple works from.

Fixed: **the narrative contradicted recon.** It called `/admin/` and `/backup/` "the single most actionable finding" though recon had found both empty: purple was given recon's commands and never its conclusions. Recon's summary now goes to the model as `conclusions`.

Changed: **evidence lines are chosen per step, then spread, and deduplicated.** Before, they were the first 300 lines naming the attacker. They were not the cause of the misses above (an earlier reading in this release's development said they were, and was wrong), but each step's candidates are now guaranteed a place, duplicates no longer take space, and the rest is spread across the record instead of taken from the top.

Tests: 21 new against the real run (953 passed, 6 skipped without a Shadowfax checkout). `ROADMAP.md` sets v1.2.0: the hunt quoting a log line for every finding, and a sweep for known tools' user agents.

## [1.0.2] - 2026-10-27

From the second homelab run: the same VM with Apache added, a `robots.txt` naming `/backup/`, an empty `/admin/` listing, and firewall logging. The agent followed `robots.txt` to `/backup/`, found `/admin/` on its own, generated a target-aware wordlist for the first time on a live target, and concluded correctly that both directories held nothing real. Its output exposed three defects.

Fixed: **subdirectory scans were recorded as site-root scans.** gobuster and ffuf report what they find relative to the URL they were given, so a scan of `/backup` reports `index.html`. Every consumer read that as `/index.html`: the attack surface, the change-since-last-session list, the findings envelope and the model. Shown `index.html` under a scan of `/backup`, the model asked for `/admin/index.html`, which does not exist. A dirb blank entry under a subdirectory also counted as a hit on the site root. `parsers.rebase_fuzz_results()` now rewrites a subdirectory scan's results to full paths at the source, so every consumer sees `/backup/index.html`. Present since v0.5.0 added the `path` argument.

Fixed: **Apache's own `.ht*` 403s became findings.** The console has hidden them since v0.5.x, but only the console: about a hundred went into the session's "NEW paths" line, pushing `/admin` and `/backup` out of it, and into the findings envelope as validated `web_path_found` findings that Shadowfax would have ingested. The rule moved from `console.py` to `parsers.is_server_default()`, and the envelope and the session diff now apply it too. It reads the last path segment, so `/admin/.htaccess` is caught as well as `/.htaccess`, and it accepts a saved snapshot's text status (`"403"`). They stay in the full report.

Fixed: **a two-part extension refused the whole list.** `.tar.gz` made `.php,.txt,.zip,.tar,.tar.gz,.sql,.bak` invalid, and the model dropped it and retried. One extension may now have two parts; anything else malformed is still refused.

Tests: 23 new (932 passed, 6 skipped without a Shadowfax checkout).

## [1.0.1] - 2026-10-23

Fixed: **CI was red from v0.10.4 to v1.0.0.** The tests passed, but the lint step failed before they ran. `test_v0104.py` and `test_v0105.py` imported the purple fixtures from `test_v080.py` by name and then took them as arguments, which pytest accepts and ruff reports as a redefinition (F811), twelve times. The shared fixtures are now registered once in `tests/conftest.py`, and the test files import nothing they do not call. The suite was run locally before each of those releases; `ruff check` was not, and now is.

Fixed: **`logs/` was not ignored**, so the target's SSH log from the v1.0.0 run was committed as `logs/lab131/ssh.log`. It holds only lab addresses and the same lines kept on purpose in `tests/fixtures/live-20261023/`, but a log copied off a target is the target's data and should never be published by accident. `logs/` is now in `.gitignore` and the file is removed from the repository (it stays on disk).

## [1.0.0] - 2026-10-23

**Proven end to end.** On 2026-10-23 all three agents ran against a homelab VM (192.168.92.131, SSH only) from Kali (192.168.92.129), and the result went into Shadowfax:

- **Recon** (v0.10.3): a top-1000 scan, a full 65,535-port sweep to make sure nothing was hiding, and a searchsploit lookup. One open port, SSH, OpenSSH 9.3p2. About $0.06, with 15,186 input tokens read from the prompt cache.
- **Hunt** (v0.10.3), over the VM's sshd journal: both scans found as two identical bursts of eight pre-authentication failures two minutes apart, identified as SSH fingerprinting (nmap's `ssh2-enum-algos` and `ssh-hostkey`) and not brute force, with a search confirming no password was ever tried. All three findings passed the envelope's verbatim-evidence filter.
- **Purple** (v0.10.5): both scans matched to their log bursts with quotes verified word for word, and the searchsploit lookup correctly named the blind spot, since it never touched the target. It matched on content despite the VM's clock writing local time labelled as UTC, two hours off. One call, about $0.09.
- **Shadowfax** v0.26.0 ingested both envelopes through its own validator: 1 recon finding (`open_port`, validated) and 3 hunt findings (`hunt_t1595`, unvalidated, as a log line's contents should be).

Getting there took three releases the same day: v0.10.3 (a failed check printed PASS), v0.10.4 and v0.10.5 (purple lost three complete answers to a schema-order problem, found from its own record of what was rejected).

Added: **the run, kept.** `tests/fixtures/live-20261023/` holds the recon, hunt and purple reports, both envelopes and the log, exactly as written. `tests/test_v100.py` re-checks them against the current code: every purple quote still verifies, the purple answer still passes its own check, both envelopes rebuild identically from their reports, every log line parses, and, when a Shadowfax checkout is present, Shadowfax still accepts both envelopes.

Fixed: purple said "1 were blind spots".

Not exercised by this run, because an SSH-only box gives them nothing to do: the early-finish return (v0.7.3), the web and AD tools, and target-aware wordlists. The web and AD tools have run live on earlier boxes; the other two are tested offline only. `ROADMAP.md` puts a richer lab next.

Tests: 13 new (909 passed, 6 skipped without a Shadowfax checkout; 915 with one).

## [0.10.5] - 2026-10-23

From the second live purple run. v0.10.4 guessed the first failure's cause (a list sent as JSON text) and guessed wrong, but it also recorded what the model sent, and that record settled it without another paid run: all three answers were `{narrative, detection_ideas}` with **no `steps` field at all**. The narrative held the whole step-by-step analysis.

Fixed: **the model wrote the steps into the narrative and never sent `steps`.** A model fills a tool's fields in the order the schema lists them, and `narrative` came first, so it told the whole story there and stopped. Asking again produced the same narrative again. `steps` now comes first and `narrative` last, described as a short summary (under 300 words) that does not repeat the step detail. And an answer with a good narrative and no usable steps no longer starts over: the narrative is kept, and the next call is forced through `finish_purple_steps`, a tool that can carry only `steps` and `detection_ideas`. Both tools are offered on every call so the cached prefix does not change.

Fixed: **the attacker's IP was never stated.** `--attacker-ip` only filtered the log lines, so the narrative said the attacking machine's address "isn't given" and was "assumed from the ssh.log activity". The prompt now says it outright.

The record also shows the analysis was right before it was rejected: it matched both nmap scans to the two log bursts and worked out the target's two-hour clock offset on its own.

Tests: 8 new, replaying the live failure (900 total, 4 skipped without a Shadowfax checkout).

## [0.10.4] - 2026-10-23

From the first live end-to-end run: recon against a homelab VM (192.168.92.131, SSH only), a hunt over that VM's SSH log, then purple over the two reports. Recon and hunt worked. The hunt found both nmap scans as two identical bursts of SSH negotiation failures two minutes apart, named them fingerprinting rather than brute force, and all three of its findings passed the envelope's verbatim-evidence filter (`envelope_excluded: []`). It also caught something in the lab itself: the VM's clock writes local time labelled as UTC, two hours off.

Fixed: **purple threw away three complete answers.** Every `finish_purple` attempt was rejected with "steps must be a list", and the run ended with no analysis after about $0.20. The cost showed full answers (about 2,800 output tokens a call, far below the limit) and the narrative passed its check, so the content was there. A forced tool call can return a nested array as a string holding its JSON, and nothing decoded it. `decode_lists()` now does, for `steps` and `detection_ideas`, before any check, and the report notes that it happened. Quotes are untouched by the decoding, so the verbatim check still sees the log line as written. The retry message now asks for a JSON array, not a string containing JSON.

Fixed: **a failed purple run could not be diagnosed without paying again.** Nothing recorded what the model sent. Each rejected payload's field types and a short excerpt now go in the JSON report under `rejected` (and a line per attempt in the Markdown), a rejection says what the field actually held (`got str: '[{"step": 1, ...'`), a reply cut off at `max_tokens` says so, and a run with no usable answer says so on the console instead of ending on "Done".

Tests: 15 new (892 total, 4 skipped without a Shadowfax checkout).

## [0.10.3] - 2026-10-23

From the first homelab run. The allowlist held 192.168.92.129, which was the Kali machine's own address, so the agent scanned itself, found nothing listening, and spent ten minutes on a full-range scan before concluding the network was broken. The run did confirm one thing live: **prompt caching works** (4,703 input tokens read from the cache in a three-turn session). It also exposed three defects.

Fixed: **a failed check printed a PASS badge.** "Open ports found" was built as unsatisfied with no state, so it kept the dataclass default, `pass`, and the console showed two PASS lines under "1/2 checks satisfied". The same default meant a session that never ran nmap at all would not have been sent back by v0.7.3's early-finish return, which looks for `miss`. A check that is unsatisfied with no stated outcome is now `miss`, and "Open ports found" says what actually happened: `empty`, the scan ran and found nothing. That is not sent back to be repeated, and its advice now says to confirm the target is up and is the machine you meant, not only to check a VPN that a homelab does not use. Present since v0.6.1.

Fixed: **the list of report files left two out.** The console printed the Markdown and HTML paths and not the JSON report or the findings envelope, so nothing said they had been written. All four are listed now, by both agents.

Added: **a warning when the target is this machine.** `safety.is_this_machine()` binds a UDP socket to the target address, which succeeds only for a local address and sends nothing. The agent warns and carries on, since scanning yourself is not unauthorized; it is just rarely what was meant.

Tests: 17 new (877 total, 4 skipped without a Shadowfax checkout).

## [0.10.2] - 2026-10-23

Updated: **Shadowfax's native detector categories.** Shadowfax v0.21 to v0.25 added five (`history_rewritten`, `console_recovery`, `admin_account_created`, `admin_role_granted`, `mfa_removed`). None collides with a key this emitter uses, so no envelope changes, but the copy in `envelope.py` was out of date and the guard test in `test_v0101.py` said so the first time it ran against Shadowfax v0.26.0. That is the test working as intended.

Checked against Shadowfax v0.26.0: its validator accepts both envelopes, and its full suite (761 checks) passes with this emitter's fixtures ingested.

Fixed: two README leftovers. A stray fragment ("itself finished before it was.") at the end of the empty-scan paragraph, and a roadmap summary still describing v0.8.0 as future work.

## [0.10.1] - 2026-10-19

Fixed: **v0.10.0's findings envelope was the wrong format.** The roadmap pointed at a `findings-envelope.md`, the file was not in this repository, and v0.10.0 wrote one. The real one already existed in the Shadowfax repository, version 1.0, with Shadowfax's `POST /findings` and validator built against it since Shadowfax v0.11. The two shapes shared almost nothing: v0.10.0 had a sixth severity (`unrated`) where the specification forbids a sixth, different field names, no deterministic ids and no `validated` flag. Shadowfax would have refused every envelope at its first field. The tests passed because they checked the code against the document written beside it.

`envelope.py` is rewritten to the real specification, and v0.10.0's `findings-envelope.md` is removed in favour of `envelope-emitter.md`, which records only what this emitter chooses inside the format:

- **Recon** (`host`): `open_port` (info, validated: our scan connected; the service name goes in `data.service_claimed` because it is the service describing itself), `web_path_found` (info, validated), `discovered_hostname` (info, not validated), and `anonymous_smb_enumeration` / `anonymous_ldap_search` (medium, only when anonymous access returned data). Leads and study pointers are the model's reasoning and are never findings.
- **Hunt** (`log_workspace`): one finding per hunt finding, keyed by technique (`hunt_t1110`, `hunt_t1505_003`, or `hunt_unmapped`), with the severity the hunt gave it. Evidence must be observed: a finding goes in only if its evidence is a log line the hunt's tools returned, word for word. One whose evidence is a summary stays in the hunt report and is listed under `envelope_excluded` in its JSON. `validated` is false, because what a log line says was written by whatever produced the log. A severity off the ladder becomes `info` with the original kept in `data`.
- **Ids** follow the specification's rule, sha256 of tool, subject, key and discriminator. A finding stated twice is emitted once, since Shadowfax refuses a whole envelope over a duplicate id.
- **Purple** emits no envelope: its findings are conclusions drawn from two other tools' records, and the specification asks an emitter not to restate what it took from elsewhere.
- `source.tool` is `ai-recon-agent`. Keys are checked against a copy of Shadowfax's native detector categories, which no external key may use.

Tested against the real consumer: `test_v0101.py` loads Shadowfax's own `envelope.py` from a checkout (`SHADOWFAX_DIR`, or the repositories side by side) and validates both envelopes with it, converts them to Shadowfax events, and checks the copied category list is current. Without a checkout those four tests skip and a local check of every validator rule still runs.

The other side: a patch for the Shadowfax repository adds two envelopes from this emitter as fixtures, and `test_api.py` ingests them over `POST /findings`. Both are accepted whole, re-ingest is idempotent, the flags and severities arrive as sent, and the technique ids resolve against the shared registry. Shadowfax needed no code change.

The hunt agent's `finish_hunt` schema now says a finding without a verbatim log line will not reach the envelope.

Tests: 19 new, 5 v0.10.0 envelope tests retired (860 total, 4 skipped without a Shadowfax checkout).

## [0.10.0] - 2026-10-19

Three roadmap items in one release, plus a fix found on the way.

Added: **packaging, and one home folder.** Until now the allowlist, reports and state each lived beside the module that used them (`Path(__file__).parent / "reports"`), which is right for a checkout and wrong for an installed copy: installed, reports would have been written into site-packages and the allowlist looked for there. A new `paths.py` chooses one home folder: `AI_RECON_HOME` if set, the checkout if the code is running from one (so nothing changes for anyone using the repository), otherwise `~/.local/share/ai-recon-agent`. `pip install .` now gives three commands, `ai-recon`, `ai-hunt` and `ai-purple`, and `ai-recon --init` (or `python agent.py --init`) creates the folders and an empty allowlist from the template. It never overwrites an existing allowlist, and the new one is readable only by its owner. Dependencies still come from `requirements.txt`, read by the package rather than repeated. A test fails if a module is added to the repository and left out of the package; it caught `envelope.py` on its first run. A wheel was built and installed outside the repository, and `--init` put everything in the data folder.

Added: **target-aware wordlists** (`wordgen.py`, the old v0.7.6). After a first pass, the new `generate_wordlist` tool builds a list for one port from what the session found: default paths for the stack whatweb or nmap identified (WordPress, Joomla, Drupal, Tomcat, IIS, ASP.NET, PHP, phpMyAdmin, Jenkins, Grafana, GitLab, Apache, nginx, Flask, Express), backup-copy probes for files already discovered (`.bak`, `.old`, `.orig`, `~`, `.save`, a vim swap file), and labels from discovered hostnames. It is built from the attack surface only, never from words the model supplies, and every word is shape-checked because all of it came from the target: no `..`, no leading slash, no control characters, at most 100 characters, at most 2,000 words. The file goes into `wordlists/generated/`, inside a root the wordlist gate already allows, written with no-overwrite and no-symlink flags and checked to land in that folder. It sends nothing to the target; the fuzzers read it through the same gate as any other list. Generated lists are git-ignored, since they name a target's paths and hosts.

Added: **the findings envelope** (`envelope.py`, `findings-envelope.md`, from the old v1.0.0). Every recon, hunt and purple report now also writes `<name>.findings.json`: one fixed shape for all three, built from the report's own JSON so it can only say what the report says. Recon gives open services as `info` exposures and its leads as `unrated`; a hunt gives its findings with the severity it set; purple gives its blind spots, its unproven claims and its detection ideas. Severity is never invented: what nobody rated is `unrated`, for the consumer's policy to decide. `findings-envelope.md` is the specification and the handoff note for Shadowfax: check the header, treat every string as data, deduplicate on producer, source report and id, map `unrated` by policy. The roadmap pointed at this file, but it had never been written; it now exists, and a test checks it names every field the code emits.

Fixed: **an allowlist using `targets:` was refused with no reason given.** The key is `authorized_targets:`. A file using the wrong key authorized nothing, which is correct, but the refusal only said the host was not listed. It now names the key. A file that is not a mapping, or whose list is not a list, is refused with the reason too, and an entry that is not a mapping is skipped instead of crashing the loader. Nothing under a wrong key is ever read as authorization.

Not done here: the Shadowfax side of the handoff (its ingest endpoint belongs in that repository), and Windows logs (v0.9.1, waiting for a real export).

Tests: 44 new (850 total, 1 skipped outside a git checkout).

## [0.9.0] - 2026-10-14

Added: **a `timeline` tool for the hunt agent.** The other log tools look at one file at a time, and an incident runs across them: a port scan in one log, a directory brute force in another, a login after both. `timeline` merges the timestamped lines of every log in the workspace into one UTC-ordered view, filtered by a plain substring (an IP, a username, never a regex, so it needs no screening) and an optional start and end. It returns a bounded page and says where to continue.

It reads four timestamp shapes (new module `logtime.py`):

- **classic syslog** (`Oct 14 10:02:11`): no year, no timezone.
- **rsyslog ISO** (`2026-10-14T10:02:11.123456+02:00`): the default on Debian 12 and recent Ubuntu, so the likeliest format on a homelab VM.
- **Apache and nginx** (`[14/Oct/2026:10:03:40 +0200]`).
- **JSON lines**, under any of the common field names, as ISO text or epoch seconds or milliseconds. Sysmon's offset-less `UtcTime` is read too, ahead of v0.9.1.

A timestamp with an offset is converted exactly. One without (classic syslog, Sysmon) borrows the offset the box's other logs state, because one box's logs share a clock, and the tool says that it did; with nothing to borrow, it assumes UTC and says that too. Classic syslog's missing year comes from the same evidence, and a file that crosses New Year steps back a year for the lines before the crossing. Lines with no timestamp are counted per file, not silently dropped.

Logs are streamed line by line for the timeline, so memory follows what matches, not file size. `.jsonl` files are now listed as log sources. The file walk is shared with `list_sources`, so the two can never disagree about what is in scope, and the symlink rule from v0.3.2 applies to both.

Checked: **`auth_summary` on ISO syslog.** Every earlier test used the classic format, and a current-distribution VM writes the ISO one. It still finds a brute force followed by a login, because its patterns match anywhere in the line and its ordering falls back to file order. Now there is a test that says so.

Checked: a timeline line is valid evidence for `purple.py`. Its quote check matches the raw log line inside the timeline's output.

Not yet validated on real logs. The formats are constructed in each writer's documented shape. The homelab run's auth.log and access.log belong in `tests/fixtures/real/logs/` once checked.

Roadmap: Windows EVTX and Sysmon parsing move to v0.9.1, since they need a real export to build from. The v0.9.0 item "`list_sources` stops following directory symlinks" was already done in v0.3.2 and is struck.

Tests: 41 new (807 total).

## [0.8.0] - 2026-10-14

Added: **`purple.py`, one engagement told from both sides.** Give it the JSON report of a recon session against a box and the JSON report of a hunt over that box's logs, and it walks the engagement step by step: each recon action beside the log lines it left, or marked as a blind spot, with what would have caught it. It ends with detection ideas for the biggest gaps. Markdown, HTML and JSON output, like the other two.

Two rules keep it honest, and both are code, not prompt:

- **Every recon step must be answered,** as seen or not seen. A step the model skipped is not a step that went unnoticed, and the report would otherwise present an omission as a blind spot. A missing, duplicated or invented step number is sent back.
- **Evidence is quoted, and the quote is checked.** A step marked as seen must quote the log line that shows it, and every line of the quote must appear verbatim (whitespace aside) in the hunt record. A model asked to connect two stories will find connections; this checks that the connection is in the record. An unverified quote is returned once; if it survives, it is kept, labelled *unproven* in every output, and the run exits 3. This is the approach ROADMAP.md's "Not planned" section asked for in place of a second model: check the report against recorded tool results.

Quotes are never restyled. The model's prose gets the house style (no long dashes), but a quote is a log line, and rewriting it would falsify it and fail its own check.

The model answers through a forced tool call, with prompt caching. Everything from the two reports goes into the prompt inside data tags with an instruction never to follow text found there, because some of it was written by the target. `purple.py` imports nothing that reaches the network and has no allowlist check, because it reads two local files: a test asserts it imports no recon wrapper, subprocess, socket or safety module.

Changed: **JSON reports are schema 2.** Every tool call now carries `started_at` and `finished_at`, recorded by both agent loops around each call, so a recon step can be lined up with the log lines it produced. `purple.py` still reads schema 1 reports, matches on content alone, and says so in the output.

Not yet validated live. No real recon-plus-hunt pair of the same box exists yet; the tests use a pair written by the real report writers with constructed content. The homelab run produces the real pair, which belongs in `tests/fixtures/real/purple/`.

Tests: 38 new (766 total).

## [0.7.5] - 2026-10-11

Added: **a JSON report beside the Markdown and HTML, for both agents.** The next two roadmap items need a report a program can read: v0.8.0 feeds a recon report and a hunt report of the same box to the model, and v1.0.0's findings envelope is built from the same data. Parsing either back out of Markdown would repeat the mistake behind every parser bug this project has had, a format assumed rather than defined.

The file holds the whole session as data: a versioned header (`schema`, `schema_version`), whether the session was complete on the same two conditions the exit code uses, the finish payload, every coverage check with its state, the attack surface, the change since the last session, the cost including the cache, and the full timeline of tool calls and analysis in order. Each tool call keeps its parsed result whole; raw stdout and stderr are capped (20,000 and 2,000 characters, flagged when cut), since the Markdown report keeps them in full. It is written atomically, so a crash never leaves half a file.

It also carries a plain statement of which fields came from the target. v0.8.0 will put this file in front of a model, and banners, paths and log lines in it are evidence to analyse, never instructions.

Fixed: **the new report would have been published.** `.gitignore` listed `reports/*.md` and `reports/*.html` by extension, so the first `git add -A` after a session would have committed the JSON, with the target's ports, paths and banners, to a public repository. The rule now covers everything in `reports/` except the placeholder, and a test asks git itself whether each report name is ignored.

Moved: target-aware wordlists, the other half of the old v0.7.5, are now v0.7.6.

Tests: 21 new (728 total).

## [0.7.4] - 2026-10-10

Added: **prompt caching, in both agents.** The roadmap's plan for cost was playbooks, on the theory that injecting the whole knowledge table every turn was the expense. Measured before building, the table is about 500 tokens. The second live AD run sent 41,880 input tokens over five turns, and nearly all of it was the conversation itself: every turn re-sends every earlier tool result. Playbooks would have saved about 6%.

Caching bills a repeated prefix at a tenth of the input price, after a one-off write at 1.25x. Each request now carries two breakpoints: one on the system prompt (which caches the tool definitions with it) and one on the last block of the conversation, so the next turn reads everything before it back cheaply and pays full price only for what is new. Rough arithmetic on that five-turn run puts the input cost at under half and the session at about a third cheaper overall; output tokens are unchanged, and the saving grows with session length. The live number will say.

The API rejects a request carrying more than four breakpoints, so the conversation breakpoint is placed on a copy of the message list at request time. Marking each turn as it was appended to the history would have failed every session within a few turns. The prompt text is identical with or without caching; a breakpoint is billing metadata.

Changed: **the cost estimate counts cached tokens.** With caching on, the API's `input_tokens` covers only the uncached remainder, with cache reads and writes reported separately. Summing `input_tokens` alone, as telemetry did, would have dropped every cached token from both the token count and the bill: an under-report, the one direction an estimate here is never allowed to err. Each kind is now priced on its own (writes 1.25x, reads 0.1x; some newer models read cheaper, and the higher figure is kept so the estimate errs high). `input_tokens` in the summary remains the total the model was sent. The console, the Markdown report and the HTML report show how much came from the cache and what the session would have cost without it.

Fixed: the agent loop tests in `test_v073.py` patched `state.load_latest` with a lambda that called `state.load_latest`, which by then was the lambda, so every scripted session quietly logged "could not read prior state" and started cold. The originals are captured before patching.

Moved: playbooks stay on the roadmap, judged on prompt clarity, not cost. Smarter recon is now v0.7.5.

Tests: 16 new (707 total), including a scripted eleven-turn session asserting every request carries exactly two breakpoints and that only the newest message is ever marked.

## [0.7.3] - 2026-10-09

Added: **the coverage gate hands an early finish back, once.** On the first live run with the AD tools the model wrote "I have a solid, complete picture" and called finish_session with port 80 open and two hostnames never fuzzed. The gate caught it after the session had ended: exit 3. The next run, given those gaps in its kickoff summary, did the work and exited 0. The model could close the gap; nothing told it while it still could.

Now, when finish_session arrives with checks in the MISS state, it is returned with each gap named and its detail, and the model can do the work or say in its summary why it cannot. Three limits:

- **MISS only.** A step that ran and came back blocked, empty or cut short has been tried. Sending the model back to repeat it is the retry loop v0.5 spent several releases removing.
- **Once.** The next finish is accepted whatever it says, so a check the model cannot satisfy costs one turn, not a loop.
- **Never on the last turn,** where a return could not be acted on and would cost the session its summary.

The gate is still code, not a second model pass. It decides from the surface; the model only hears the result.

The return is recorded on the console, in the Markdown report and in the HTML coverage section, including when the session goes on to complete. Exit 0 after a return is a different result from exit 0 first time, and the exit code alone would hide it.

Added: **the agent loop is now tested by running it.** `tests/test_v073.py` drives `agent.main()` with a scripted fake client and canned tool results: an early finish returned and then completed, a model that ignores the return, a session that never needs one, an EMPTY step that must not be returned, the last-turn exception, and payload validation still running first. Until now the loop was only ever tested by reading its source, and the one source-reading test that touched this branch broke on this change because it measured a 2500-character window. It is now bounded by the branch's structure.

Fixed: the HTML coverage section opened its table and then appended the prior-session note inside it, putting a paragraph inside a table. Notes now come before the table.

Moved: smarter recon (target-aware wordlists, JSON report output) is now v0.7.4.

Tests: 9 new (691 total). Against v0.7.2, the three that expect a return fail; the other six are guards that the return does not fire where it should not.

## [0.7.2] - 2026-10-09

Hostnames from TLS certificates. The feature already existed: since v0.4.0 the nmap parser has run a regex over the ssl-cert script's output and harvested anything after `commonName=` or `DNS:`. It was written without a capture. `tests/fixtures/capture_tls_fixtures.sh` took one, from a throwaway certificate with six SAN entries of different kinds and from the live domain controller, and the capture showed three things wrong.

Fixed: **The issuer's name was harvested as if it were this server's.** The regex matched `commonName=` anywhere in the output, which includes the `Issuer:` line. A self-signed lab certificate has the same name in both, which is why nothing noticed. On a CA-signed certificate the issuer is the CA, and its name became a vhost obligation. Names now come from nmap's structured tables, which the capture shows it always writes: the subject's common name and the DNS entries of the SAN, nothing else. The output-text path remains as a fallback and skips the issuer too.

Fixed: **A single-label name became a vhost obligation.** A workgroup Windows host puts its bare NetBIOS name in the RDP certificate, and a name with no dot is not a domain anyone can fuzz under. Certificate names now need a dot. The unsatisfiable-check shape again (v0.5.11, v0.6.3, v0.7.0).

Fixed: **No provenance.** A certificate name printed as a plain hostname, indistinguishable from a DNS answer. The parser records which port each name came from, the console prints `hostname: x (TLS certificate on 3389)`, and the model view keeps the mapping at every budget level, since script output is the first thing trimmed.

Also: names are lowercased in the parser, and a wildcard keeps its parent (`*.staging.box.htb` gives `staging.box.htb`, which is the domain to fuzz). IP and email SAN entries are skipped.

Decided: **no new tool.** The capture settled it. nmap read the RDP certificate on the DC, which openssl cannot do because RDP negotiates before TLS starts, and both LDAPS ports reset the handshake with no certificate for either tool. Everything a separate TLS tool would add is already in the scan the agent runs first, so this is a parser change and sends no extra traffic.

Moved: target-aware wordlists and JSON report output, the rest of the old v0.7.2, are now v0.7.3.

Tests: 17 new (682 total). Run against v0.7.1, 10 fail; the other 7 are guards.

## [0.7.1] - 2026-10-09

From the first live session with the AD tools. The tools worked: the model read `defaultNamingContext` out of the rootDSE and passed it back as `base_dn`, the validator accepted it, and both refusals were classified correctly. Everything around the tools, the layer that says what a result means, got something wrong. Every defect below was reproduced offline from the existing captures before anything was changed; none needed a second paid run.

Fixed: **A rootDSE-only LDAP call passed the coverage gate as a refusal.** The first `run_ldap_enum` call, with no base DN, sends no search at all. v0.7.0 classified it as "restricted" and passed the check with "the target refused anonymous enumeration", a refusal nobody had asked for. A session that stopped after that first call would have reported a hardened directory it never tested. The parser now records whether a search was sent, a rootDSE-only result is its own outcome, and the check stays open with the next call spelled out: run it again with `base_dn` set to the reported naming context. The same completion-bias shape v0.6.1 closed for web scans, this time in the gate itself.

Fixed: **The model was told `anonymous_login: true` and reported it as a weakness.** "The anonymous SMB door is cracked", on a host that listed nothing. smbclient prints "Anonymous login successful" when the null session setup succeeds; what that session can read is a separate control, and here it read nothing. The model view renames the field to `session_setup_accepted` and states the outcome in words, as v0.6.2 did for the zone transfer.

Fixed: **The model said "an anonymous search returned zero entries" about a search that never ran.** The LDAP model view now carries `searched` and a plain result sentence for each case: not searched (with the base DN to use), refused, or answered.

Fixed: **SMB and LDAP outcomes were never read back from state.** They were written into each snapshot and dropped on load, so the PRIOR path for both checks could not fire. The v0.7.0 test fed a hand-built dict straight to the surface and never went through a save and a load. Both outcomes now round-trip, validated against a closed set like every other stored value, and a prior rootDSE-only session does not count as a pass.

Fixed: **Both AD outcomes were last-write-wins.** A later failed call erased an earlier one that worked. Best wins now, as it already did for web enumeration.

Fixed: **The console printed nothing for either AD tool,** so a refusal looked exactly like a crash. Both now print the DC name, the base DN, and the outcome.

Fixed: **The site root counted as discovered content.** dirb's `common.txt` has a blank entry, so ffuf requests the bare URL. On the IIS box that was the only hit, the 703-byte default page, and it printed as a nameless line and passed the check as "the tool returned usable results". A root hit is now evidence that the site answered (it corroborates an empty scan, per v0.6.3) rather than a find, and prints as `/ (site root)`. Tested against `tests/fixtures/real/ffuf.rootonly.json`, captured from the live box after the run: one result in 4,614 requests, `input` an empty string.

Fixed: **The model's narration put long dashes on the terminal and into both reports.** The style test checks the source, and this text never touches the source. Model prose (narration and finish payloads, in both agents) is now normalised to hyphens before it is printed or logged. Raw tool output is evidence and is never rewritten.

Not a defect: the run exited 3 because the model declared "a solid, complete picture" without fuzzing vhosts, with port 80 open and two hostnames known. That is the gate catching exactly what it exists to catch.

Moved: smarter recon, previously v0.7.1, is now v0.7.2.

Tests: 34 new (665 total). Run against the shipped v0.7.0, 27 of the original 33 fail; the other six are guards that the fixes do not overreach, and the 34th checks the capture itself.

## [0.7.0] - 2026-10-01

Anonymous, read-only Active Directory enumeration. Three sessions against a live domain controller all ended the same way: the agent correctly worked out that the web port was a decoy and the real surface was AD, then said it had no tools for it. Now it has two.

Added: **`run_smb_enum`** lists shares over a null session and runs null-session domain queries through rpcclient. **`run_ldap_enum`** reads the rootDSE, which names the domain controller and its naming contexts with no credential at all, and attempts bounded user and computer searches when given a base DN.

Both are read-only and anonymous, and **neither takes a username or password, by construction**. A credential field would turn a recon wrapper into a spraying primitive the first time a model decided to try one, and no prompt reliably prevents that. What cannot be passed cannot be abused, which is the same argument as having no exploit tool. Kerberos user enumeration and AS-REP roasting are absent for the same reason they always were: that is the attack on this class of box, and the attack is the operator's to run.

Both parsers were written from captured output in `tests/fixtures/real/ad/`, taken from the live DC before any code existed. That paid for itself immediately, because the capture contains a trap worse than the zone transfer one:

```
do_connect: Connection to ... failed (NT_STATUS_RESOURCE_NAME_NOT_FOUND)
Anonymous login successful

	Sharename       Type      Comment
	---------       ----      -------
### EXIT: 0
```

Exit 0, an explicit success string, a connection error that did not stop anything, and a share table with no rows. Read naively that says the null session worked and the server has no shares. A domain controller always has IPC$, NETLOGON and SYSVOL, so an empty table is a refusal, which rpcclient confirms independently with NT_STATUS_ACCESS_DENIED. The parser reports `listing_restricted` rather than an absence of shares.

Writing them also exposed two bugs of my own that the fixtures caught on the first run: `\s?` in the LDAP attribute pattern matched a NEWLINE, so a bare `dn:` swallowed the following line and the DC hostname was lost entirely; and the capture script's own `### ---` bookkeeping lines were being read as section headers.

Added: SMB and LDAP coverage checks. A Windows host with 139/445 or 389/3268 exposed and no attempt made against either is a gap, because on a domain controller that is where the surface actually is. A target that refuses anonymous enumeration SATISFIES the check: the question was asked and answered, correct configuration is a result, and leaving it outstanding would mean a properly hardened DC could never complete the gate.

Fixed: **A hostname on a box with no web port raised a vhost-fuzzing obligation nothing could satisfy.** Vhost fuzzing sends a Host header to a web server; a DC serving no web has nothing to send one to. Latent until now, because hostnames mostly arrived from nmap and DNS on boxes that had a web port, and the LDAP rootDSE yields them on pure-AD boxes. The same unsatisfiable-check shape v0.5.11 cleared. The hostnames are still reported, as a satisfied check saying why they were skipped.

Added: `tests/fixtures/capture_ad_fixtures.sh`, which produced these captures and needs a real DC rather than a local server.

Tests: 42 new (631 total).

## [0.6.3] - 2026-10-01

From the second run against the same domain controller, which confirmed every v0.6.2 fix and then exposed three more things. The zone transfer read `refused`, the unreachable reverse lookup was reported, the duplicate hostname was gone, and one vhost fuzz of the parent domain satisfied both hostname checks. Then the session did everything right and exited 3.

Changed: **An empty enumeration now passes when something actually fetched a page from that port.** That session re-scanned rather than trusting stored state, finished the previous run's unfinished work, fuzzed vhosts, found nothing on the web port, and then fetched `/` and `/robots.txt` to prove the service was alive before concluding the blank was genuine. It was marked incomplete anyway. A stock single-page site could never satisfy the gate no matter how well the session was run, and a gate that flags correct work teaches you to ignore it, which costs exactly the case it exists to catch. v0.5.11 cleared the same shape when an IP address became a hostname and produced a vhost check nothing could satisfy.

An empty scan stays a gap when nothing fetched a page. The bar is whether the site was seen, not merely whether the server answered: a 404 proves something was there to say no, which is why a 404-only session is still a gap.

Fixed: **The strongest fetch evidence is kept, not the last one.** The live run fetched `/` (200) and then `/robots.txt` (404), and the record was last-write-wins, so the report cited a 404 as its proof the service was up. Statuses are ranked now and the best is kept.

Fixed: **The summary line contradicted the checks above it.** It told the operator to "confirm the target is up" on the same screen as a check reporting the target confirmed up. One piece of advice was being given for three different situations. It now names only what is actually outstanding, and says what is wrong with each: blocked, cut short, or empty with nothing confirming the service serves content.

Tests: 24 new (589 total), verified against v0.6.2.

## [0.6.2] - 2026-10-01

From the first run against a live Windows domain controller (TryHackMe Attacktive Directory). It produced a confidently false headline finding, which is a worse failure than any defect cleared so far: the gobuster bug lost findings, this one invented one.

Fixed: **A refused zone transfer was reported as a successful one.** The agent printed "zone transfer (AXFR) succeeded" and the session summary built a narrative on it, a textbook DNS misconfiguration leaking an internal address. The raw output said `; Transfer failed.`

`run_dns_enum` fires six queries (AXFR, NS, A, MX, TXT, PTR) and joins their output into one string, which `parse_dig` read as a single result. The success test was "an SOA record exists and there is more than one record type". On that box the MX and TXT lookups each answered with an SOA in their authority section and the NS lookup returned an NS, so the test passed while the transfer itself returned nothing. Requiring the SOA twice would not have helped: there were two, from two different queries.

The verdict is now scoped to the zone-transfer query's own output, a real transfer must bracket the zone with the SOA, `; Transfer failed.` is decisive, and succeeded and refused can no longer both be true. That contradiction was sitting in the result with nothing to notice it. The model is now also told in plain words when a transfer was refused, so it cannot infer otherwise from a record list that mixes every query together.

The three existing tests for this encoded the bug: they defined a successful transfer as one SOA plus other records, a shape no real transfer has. Hand-written again, from an assumption again. They now use the correct shape.

Fixed: **A query that never reached the server was indistinguishable from one that found nothing.** The reverse lookup on that run timed out three times and nothing reported it.

Fixed: **The same hostname in two cases counted as two hosts.** nmap reported `AttacktiveDirectory.spookysec.local`, dig reported `attacktivedirectory.spookysec.local`, and the gate raised a separate vhost obligation for each. DNS is case-insensitive; hostnames are lowercased on the way in.

Fixed: **The empty-scan advice contradicted the session's own evidence.** It told the operator to "check the target is up rather than trusting the blank" in a session that had already fetched HTTP 200 from that exact port. `fetch_page` was never ingested into the surface at all, so the gate could not see the proof it already had. A port that answered a fetch is recorded now, and an empty enumeration against a confirmed-live service says the blank is most likely genuine. It stays a gap either way.

Added: `tests/fixtures/real/dig.multi.txt`, the verbatim six-query output from that run. It is the capture that makes this defect testable. A successful transfer still has not been captured from a live target, so that one case remains inferred.

Tests: 22 new (565 total). Eleven of them were verified against v0.6.1, where they fail.

## [0.6.1] - 2026-10-01

Evidence-aware coverage. Prompted by a conference talk on building recon agents, whose most repeated lesson was *completion bias*: an agent marks a step done that produced nothing, and the fix is to verify every step left a real artifact. Our coverage gate had the same blind spot. A port counted as fingerprinted or content-enumerated the moment the tool was invoked, no matter what came back, so a scan that was blocked by bot protection, timed out with nothing, or returned zero paths on a live site all read as PASS.

Changed: **A fingerprint or enumeration check now passes only when the tool produced usable evidence.** A scan that ran but came back blocked, empty or cut short is a stated gap with its own state (EMPTY, BLOCKED or PARTIAL), shown as its own badge in the console and both reports, and called out with advice to confirm the target is reachable rather than re-run the same scan. A clean full run still completes exactly as before.

This reuses signals the parsers already produced (`parse_warning`, `partial`, the empty-scan note) and adds one the gate could not previously see: a scan that timed out with no results. That required passing the full tool result to the surface, not just the parsed output, since a clean empty result and a timed-out-empty one look identical once parsed.

Changed: **Per-port outcomes are carried across sessions.** A prior clean enumeration still satisfies its check as PRIOR, but a prior run that was blocked or empty stays a gap rather than being laundered into a pass. A v0.6.0 snapshot, which recorded that a port was enumerated but not how it went, does not grant a pass: the safe reading is to re-verify, not to inherit a result we cannot substantiate.

This is the project's own "an absence must be stated" principle applied to its own gate: a step that ran but produced nothing is not the same as one that produced content, and reporting it as complete is the failure the gate exists to catch.

What the talk also covered, and what was deliberately NOT taken: techniques for defeating model safety classifiers to run unauthorized testing (a fabricated authorization document on disk, context-overloading, a classifier-evasion trick). Those are the opposite of this project's premise - authorized targets only, allowlist that fails closed, no exploitation - and have no place in it.

Tests: 29 new (543 total). The behavioural tests were verified against v0.6.0, where a blocked or empty enumeration was a silent PASS.

## [0.6.0] - 2026-09-30

State across runs. A session now records what it found, and the next session against the same target loads it, reports what CHANGED, and counts the earlier work towards methodology coverage instead of demanding it again.

Added: `state.py`. Each session writes a timestamped snapshot to `state/<target>/`. Snapshots are kept rather than overwritten, so the folder becomes a history of the box as you worked it. A rerun opens with a summary of the previous session and a new "Change since last session" section at the top of both reports: new ports, ports that have gone, services whose version changed, new hostnames and new paths. On a first run it says so rather than reporting everything as new.

Added: The attack surface now tracks discovered paths per port, merged from both fuzzers, which is what makes "NEW paths on 8099: /config.php" possible. Paths from a scan flagged `parse_warning` are not recorded, because a hole in the output is not a finding.

Changed: **Coverage is cumulative across sessions, and says when it is.** A check satisfied by an earlier run passes, and is labelled PRIOR rather than PASS, in the console, the Markdown report and the HTML report, with the timestamp of the session that earned it. The summary counts inherited checks separately. Reporting last week's work as though it happened today would be the same "absence implied rather than stated" failure this gate exists to catch.

Only actions carry forward, never findings. A port that was open last week is not evidence it is open now, because lab machines are redeployed and their addresses reused, so the surface is still established by this session's scan.

Security: a snapshot is written to a path named after the target, and read back into the model's opening message, so it gets treated as hostile input. The filename is reduced to one safe component and the resolved path is confirmed to sit under the state directory, which is the check that actually holds and which refuses a symlink pointing out of it. On load, every value is re-validated: hostnames against the same rule the surface model uses, paths against a URL-path shape, check names against the closed set the coverage gate emits, ports against a range, and all text flattened so nothing can pose as a new instruction line. Unknown fields are dropped rather than passed through. Nothing in a snapshot can widen authorization; the allowlist check runs first and is unaffected by it.

Fixed: `is_vhost_candidate` accepted a hostname of any length, so a 500-character string was a valid vhost target. DNS limits are now enforced: 253 characters overall, 63 per label. Found by a state test, and it tightens the v0.5.11 hostname validation as well.

Fixed: **The HTML report contained an em dash**, as the named entity, which renders as one in a browser. It had survived three releases of the style test because the test searched for the character and an entity is plain ASCII. The style test now checks for the entity forms too, verified by planting one and watching it fail.

`state/` is gitignored for the same reason `config/targets.yaml` is: a committed state folder is a list of machines someone scanned, with their services and paths.

Security, from an adversarial review of `state.py` by a separate agent that read the module cold. Four of its findings were real and are fixed, each with a regression test verified against the code as first written:

- **A planted symlink could redirect a snapshot write outside the state directory.** Containment was checked on the snapshot path, then the write went to a sibling `.json.tmp` that was never checked. The temp path is contained now and opened with `O_NOFOLLOW|O_EXCL`, which also closes the window between the check and the write that a check alone cannot.
- **A symlink named like a snapshot was read and fed to the model.** The listing filtered on `is_file()`, which follows symlinks, so any readable JSON file under 5MB could be pulled into the opening message. Snapshots must now be regular files that resolve inside the state root.
- **A deeply nested snapshot destroyed a target's whole history.** `RecursionError` is a `RuntimeError`, so it escaped the fallback loop instead of costing one file.
- **Two different targets could share a state folder**, through truncation or separator flattening, which would have shown one machine's findings in the other's kickoff. A digest of the full target is appended whenever the name is altered; an ordinary IP or hostname still gets a readable folder.

Also tightened: a snapshot written by a newer schema is refused rather than partly understood, vhost domains in a snapshot are validated on load as well as on use, and a bare string where a list belongs no longer yields one entry per character.

Fixed: **The coverage gate matched hostnames by substring, so one vhost fuzz could satisfy every hostname check on a box.** Fuzzing `htb`, or even a single character, marked `box.htb`, `dev.box.htb` and `secret.internal.htb` all covered, and `box.htb` wrongly covered `boxes.htb`. A hostname is covered now when it is the fuzzed domain or sits under it, and a covering domain needs at least two labels. This is a pre-existing defect, not one state introduced: it has been in the gate since vhost checks were added in v0.4.0, and it is exactly the false pass the gate exists to prevent.


Tests: 71 new (514 total).

## [0.5.13] - 2026-09-29

Fixed: **The style test scanned the wrong directory when run from outside the repo.** It set its scan root to `Path(__file__).parent.parent` without resolving the path first. Run from inside the repo that was the repo; run with `python -m pytest` from your home directory, the relative path collapsed to `.` and it walked all of `~`, failing on em dashes in pip's vendored packages, VS Code extensions and old lab files. The test that exists to catch "a check that passes for the wrong reason" had that bug itself, and it hid because every prior run happened from inside the repo.

Two independent fixes: the root is now `Path(__file__).resolve().parent.parent`, absolute whatever the working directory, and the file list comes from `git ls-files` so it is scoped to tracked project files rather than a directory walk. A bounded walk with a skip-list is kept as a fallback for a non-git tree, such as an unpacked release zip. One consequence worth knowing: under git, a new file is style-checked once you `git add` it, not before.

Verified by running the suite from the home directory with a decoy em-dash file present: it passes, where before it failed, and it still catches a real em dash in a tracked project file.

Tests only; no change to the agent. Tests: 443 total.

## [0.5.12] - 2026-09-29

Tests only; no behaviour changes.

Added: Two more real captures, from a second run of the capture script: a reverse DNS lookup (`dig.ptr.txt`) and whatweb following a redirect (`whatweb.redirect.json`). v0.5.11's handling of both was inferred from the record format. It turned out to be right, and is now tested against the real thing. The reverse lookup matters because `run_dns_enum` runs one against every target, and its `in-addr.arpa` name is what v0.5.11 stopped turning into an impossible coverage check.

The second run also showed gobuster and ffuf return results in a different order each time; the tests already look results up by name, and the fixtures README now says why.

Changed: ROADMAP.md had two headings numbered v0.6.0. Playbooks is now v0.6.1. The README's roadmap summary still said state across runs was v0.5.0; it is v0.6.0.

Only a successful zone transfer remains uncaptured. It needs a lab box with port 53 open.

Tests: 4 new (443 total).

## [0.5.11] - 2026-09-29

Every parser is now tested against real tool output. After the gobuster parser turned out to have been broken for eight releases by a hand-typed fixture, the obvious question was which other fixtures had been typed. All of them had, and the whatweb parser had no test at all. Each tool was run against a throwaway local web server (`tests/fixtures/capture_fixtures.sh`: no lab box, no VPN, no API credits) and its output kept verbatim in `tests/fixtures/real/`. Running the old parsers over those captures found the following.

Fixed: **DNS enumeration made the coverage gate impossible to pass.** Every A record's IP address was recorded as a hostname, and every hostname becomes a "fuzz its virtual hosts" check that nothing can satisfy for an IP. Any box with port 53 open finished with exit code 3. The reverse lookup that runs on every DNS enum did the same with `.arpa` names. Hostnames now come only from record types that hold one, and the surface model refuses anything that cannot be a vhost whichever parser sent it.

Fixed: **v0.5.9's format-change warning never reached the model.** The parser raised it and the console showed it, but `compact_for_model` kept its own copies of the notes and overwrote the warning with "This scan found NO paths at all", the exact reading v0.5.9 was built to prevent. It now takes every note from the same function as the console. The same function also turned an unreadable nmap run into "SCAN COMPLETED SUCCESSFULLY", and the DNS view dropped every field it did not name.

Fixed: **An empty vhost fuzz was reported as a dying machine**, with advice about paths and WordPress logins. For vhost mode an empty result is normal. The mode is read from ffuf's own output and the note matches it.

Fixed: **A timed-out ffuf scan printed as complete on the console.** The partial flag was set after the note was attached. Warnings and partial notes now print first, where the highlight cap cannot drop them.

Fixed: The coverage MISS for an unfuzzed hostname said "vhost fuzzing ran". It now names what was fuzzed instead.

Added: **Every parser distinguishes "found nothing" from "could not read the output"**, using whatever the format offers as ground truth: dig's header announces its answer count, ffuf always writes a `results` key, whatweb always reports a plugin, nmap's root is `<nmaprun>`.

Added: Redirect targets from ffuf and gobuster on the console and in both reports (`admin -> /admin/`). ffuf supplies `redirectlocation`; the v0.5.8 entry below saying it does not was wrong. Also nmap's `extrainfo` (often the only OS hint), ffuf's content type and learned calibration filter, and dig's response status and refused zone transfers.

Added: `tests/fixtures/capture_fixtures.sh` in the repo, now also capturing a PTR lookup and whatweb following a redirect, and writing a plain-text bundle because a tarball dragged out of a VMware guest arrives empty.

Tests: 56 new (439 total). Every one aimed at a defect was run against v0.5.10 first and failed.

## [0.5.10] - 2026-09-13

Changed: All em dashes removed from the project, 50 of them in this changelog, and replaced with hyphens. The rule covers everything the project produces: source, comments, docs, report text and terminal output.

Added: `tests/test_style.py` enforces it, on source files and on generated report and console text, so it is checked on every commit rather than remembered. Verified by planting a violation and watching the test fail.

Tests: 6 new (383 total).

## [0.5.9] - 2026-09-13

Added: **The gobuster parser now detects that it cannot read the output**, rather than reporting an empty scan. Two checks: a line containing `(Status:` that the pattern cannot match is counted as unreadable, and output with several substantive lines but zero parsed results is flagged whatever its shape. Either produces a warning that says the paths are MISSING and the scan is not complete - the dangerous reading being "the site has nothing there".

This does not make the parser handle unknown versions; nothing can, without a capture of them. It makes the next format change visible on the first run instead of hiding for eight releases as the last one did. A genuinely empty scan is still reported as an empty scan, because that needs a different response - redeploy the box, versus fix the parser.

Tests: 6 new (377 total).

## [0.5.8] - 2026-09-13

Fixed: **The gobuster parser never matched real gobuster output.** gobuster 3.8.2 prints the bare word - `admin   (Status: 301) [Size: 236] [--> http://host/admin/]` - and the parser required a leading slash. Every line failed to match, so a scan that found 44 paths, including all 11 `wp-*` entries, was reported as finding none. Broken since v0.4.0.

Both forms are now accepted and normalised, and the redirect target is captured - gobuster supplies it, ffuf does not, and a 302 to `/wp-admin/` is worth knowing.

The bug survived eight releases and 364 tests because the fixture was written from the same wrong assumption as the parser: `/admin (Status: 301)`, with a slash the tool does not emit. A fixture invented alongside the code tests the assumption rather than the behaviour. The new fixture is a verbatim capture of a real run, and it was found by running gobuster by hand for fifteen seconds - not by another paid agent session, three of which had already theorised about rate limiting, mod_pagespeed and wordlist mismatch.

Tests: 7 new (371 total), verified against v0.5.7.

## [0.5.7] - 2026-09-13

Fixed: **The empty-scan note still never reached the console.** It was attached during `compact_for_model`, but `console.highlights` is handed the raw parsed dict, so the model was told a scan found nothing while the operator saw an empty tool call - indistinguishable from a crash. Two releases claimed to fix this and neither did. The note is now attached at parse time, where both consumers see it, because a note that explains a result belongs with the result.

Changed: **gobuster no longer runs with `-q`.** On a live box it returned zero paths where a manual ffuf found thirty, and quiet mode had discarded the one thing that would explain why - gobuster reports wildcard detection, connection failures and filter problems on stdout. The parser only matches lines beginning with a path, so the banner is ignored. No guess has been made about the cause; this makes the next occurrence diagnosable.

Tests: 7 new (364 total).

## [0.5.6] - 2026-09-13

Corrects v0.5.5, which was based on a bad measurement.

A fresh box does **46 requests/sec with zero errors**, finishing a 4614-word fuzz in about 100 seconds. The figures behind v0.5.5 - 5-9 req/sec, errors climbing from 0 to 122 - came from a machine that was quietly expiring, not from a target objecting to concurrency.

Reverted: **Fuzzing threads back to 40 (ffuf) and 20 (gobuster).** Cutting them was solving a problem that did not exist.

Changed: **The empty-scan and partial-scan notes now name an expiring machine as the most likely cause** and tell the model to check the site responds at all before concluding anything. This is the genuinely useful finding: a THM/HTB box degrades before it dies - responses slow, connection errors climb, the box stays pingable while serving almost nothing - and from inside a scan that is indistinguishable from a target rate-limiting an aggressive client. The two have opposite fixes. Redeploy the machine; do not scan it more gently.

The `architecture.md` section that recorded the wrong figures as a property of the system has been replaced with the correct measurement and a note about how it went wrong. A number measured once under unknown conditions is not a property of the system, and the document should not have said it was.

Kept from v0.5.5: partial results are still preserved and labelled, and "missing does not mean absent" still holds - both are right whatever caused the truncation.

Tests: 2 new, 3 corrected (357 total).

## [0.5.5] - 2026-09-13

Measured against a live box rather than guessed at. A single request returns in 195ms, so the server is healthy and fuzzing throughput is latency-bound, not server-bound - but under sustained load the target degrades: 596 words and 0 errors at 1:44, 1786 words and 122 errors at 6:50. A 4614-word list at 5-9 requests/sec needs 8+ minutes. On a lab box over a VPN, a full wordlist sweep will not finish, and partial results are the normal case.

Changed: **Fuzzing concurrency lowered** from 40 (ffuf) and 20 (gobuster) to 10 for both, since more threads made the erroring worse rather than the scan faster. **The partial-scan note now says missing does not mean absent** and explains that wordlists are alphabetical, so a scan cut off early says nothing about paths later in the list - the failure mode where a model reads truncation as evidence of absence. **The empty-scan note names rate limiting** and points at reading the site and requesting implied paths directly, which is what actually worked on that box.

Fixed: **Result notes now reach the console.** In v0.5.4 the model was told a scan found nothing and the operator was not - an empty scan printed no output at all, indistinguishable from a crash.

Tests: 7 new (355 total).

## [0.5.4] - 2026-09-13

From a live Mr Robot run where directory enumeration produced nothing on a WordPress site whose paths are in the default wordlist.

Fixed: **ffuf's partial results were being discarded.** The output file is read after the process returns and lives in a `TemporaryDirectory`, so a scan killed by the wrapper timeout had everything it had already written deleted along with it. ffuf is now given `-maxtime` below the wrapper timeout so it exits cleanly and flushes, the file is read even on timeout, and a cut-short scan is labelled `PARTIAL` rather than passed off as complete. The bug dated from v0.4.0 and was masked because the model recovered by guessing WordPress paths from the page theme.

Changed: **An empty directory scan now says it is unusual** - on a server that is serving pages, finding no paths at all is more often a scanning problem (wordlist mismatch, rate limiting, uniform responses) than an empty site, and the payload now says so and points at `fetch_page` and `robots.txt`, which is what actually worked on that box. Same reasoning as the empty-nmap signal in v0.5.3.

Changed: **Colour scheme** is now red, white, grey and green, with black used only as text on a colour badge - black as a foreground is invisible on a dark terminal, but reads well on a block. Coverage marks render as ` PASS ` and ` MISS ` badges, and the words survive when colour is off.

Tests: 8 new (348 total).

## [0.5.3] - 2026-09-13

A live session looped. nmap returned zero open ports and the model, unable to tell "nothing is listening" from "the scan did not work", retried - five nmap calls, three of them byte-identical, plus an escalation to all 65535 ports that ran the 600-second timeout to its end. Every retry is a full API turn and up to ten minutes of wall clock, and none could have returned anything different.

Added: **`repeats.py`** refuses an identical tool call and tells the model what the earlier one returned. Deterministic, and unlike a prompt instruction it cannot be reasoned around by a model that has decided the scan must be broken. `fetch_page` and `searchsploit_lookup` are exempt - both are cheap, and re-fetching a URL is a legitimate way to check whether something changed.

Changed: **An empty scan now says it is empty.** `SCAN COMPLETED SUCCESSFULLY AND FOUND NO OPEN PORTS ... not an error`, and it names an unreachable host as the other likely cause, since a VPN that is down looks exactly like a host with no services. Refusing repeats alone would have moved the loop elsewhere; the model's real difficulty was that an absence of ports was indistinguishable from a failure.

Tests: 18 new (340 total), including a replay of the exact five-call sequence from the live run.

## [0.5.2] - 2026-09-13

A live session crashed at the final step, losing the report after every tool had run and been paid for. The model returned `study_pointers` as a list of plain strings where the schema declared objects; the report writer called `.get()` on a `str` and raised.

Fixed: **Finish payloads are shape-normalised** - a bare string becomes `{"topic": ...}` rather than being discarded, since the content is usually right even when the shape is not. Same for the hunt's `findings`. **The report writer no longer trusts the shape it is given**, because it runs last and a crash there throws away the whole session. **Finalisation is wrapped** in both agents, so a rendering bug costs one section rather than everything. **`validate_session` checks the shape** of `study_pointers`, so a bad payload is caught before the report rather than by it.

Also: **`fetch_page` no longer verifies TLS certificates.** A live run failed with `CERTIFICATE_VERIFY_FAILED` against an Amazon DCV endpoint and learned nothing from it. Lab boxes serve self-signed certs as a matter of course, and this client sends a GET with no credentials - verification protects nothing here and costs information. The identity that matters is the allowlist, which is unaffected.

Tests: 20 new (322 total), verified against v0.5.1.

## [0.5.1] - 2026-09-13

Three defects from the first live run of v0.5.0. `fetch_page` itself worked well - the model used it unprompted to confirm an exposed `.git` directory by fetching `/.git/HEAD` rather than inferring it from an nmap script hit.

Fixed: **`fetch_page` highlights showed almost nothing for non-HTML responses.** A 200 on `/.git/HEAD` printed only the Server header, because the body was not HTML so every extractor came back empty - and the status code, which was the actual finding, never reached the operator. Status now leads every fetch, and a short body preview is shown when nothing structured came out. **The coverage gate demanded web checks against Amazon DCV** on 8443, a remote desktop service nmap labels `https-alt` with product `dcv` - the WinRM false positive from v0.4.6 in a new costume, now caught by product string as well as service name. **It also demanded vhost fuzzing against `ip-172-31-39-192`,** an EC2 private DNS name; infrastructure hostnames are now recognised and skipped, since nothing is served under them. Of the four gaps that run reported, three were the gate being wrong. **`run_dns_enum` double-prefixed its command** with `$`, so the console printed `$ $ /usr/bin/dig`.

Tests: 17 new (302 total), built from the live scan and verified against v0.5.0.

## [0.5.0] - 2026-09-11

Both features come from comparing a live RootMe run against the box's actual path: the agent found `/panel`, correctly guessed it was an upload area, and could neither enumerate inside it nor read it.

Added: **Subpath fuzzing.** `run_gobuster` and `run_ffuf` take a `path`, so `/panel` fuzzes `/panel/FUZZ`. Previously both always started at the web root - the model tried to enumerate inside a discovered directory, got the root scan back, and said so. **`fetch_page`.** A read-only GET that returns status, useful headers, page title, HTML comments, form actions and field names, links and scripts. This turns "probably an upload form at /panel" into "POST upload.php, multipart/form-data, field fileToUpload", and is also how `robots.txt` gets read.

Containment, since `fetch_page` is the first tool pulling a full target-controlled document into the model's context: paths are validated so they cannot become absolute URLs or network-relative references, redirects are followed only back to the authorized host (a target pointing the agent at a link-local metadata endpoint is refused), and the parsed result is handed to the model wrapped in a warning that the content is evidence and never instruction. Argument validation now runs before any other work in the fuzzers - previously a missing wordlist short-circuited the path check.

Tests: 36 new (285 total), including a live local HTTP server for the fetch path.

## [0.4.9] - 2026-09-11

Documentation only. The README had drifted from the code: it still claimed the test suite "concentrates on safety.py" (it now spans eight files and both boundaries), still listed `config/targets.yaml` in the project layout although that file is gitignored and no longer ships, and omitted `console.py` and `completeness.py`. Setup now includes copying the allowlist template on first run, and notes that gitignore only applies to files git is not already tracking - which is why a committed `targets.yaml` stayed committed.

## [0.4.8] - 2026-09-11

Found on a live Kenobi run.

Fixed: **Console highlights were drowned by server defaults.** An ffuf run returned one interesting hit and thirteen Apache `.ht*` denials; the twelve-line cap kept the denials and evicted `index.html` and `admin.html` into "...and 8 more". Responses that are a property of the web server rather than the target (`.ht*` and `server-status` 403s) are now suppressed with a count, and the remainder is ranked - 200s, then redirects, then 401s, then other 403s - before capping, so truncation loses the least interesting entries rather than whatever came last in the wordlist. A 403 on a meaningful path still shows, because it tells you the path exists. Everything suppressed remains in the report.

Tests: 7 new (249 total), built from the actual scan output and verified to fail against v0.4.7.

## [0.4.7] - 2026-09-11

Added: Coloured console output (`console.py`). The **exact command** each tool ran is now printed in yellow, prefixed with `$`, so it can be copied straight into a shell and re-run by hand - `recon.py` already recorded it via `shlex.join`, it just was not being shown. **Findings are pulled out of the noise** and marked `[+]` in green: open ports with versions, discovered paths with status codes, whatweb plugins, a successful zone transfer. Coverage checks render `[✓]`/`[✗]`, and the hunt prints its findings by severity.

Colour switches itself off when output is not a terminal, or when `NO_COLOR` is set, or on a dumb terminal - a session piped to a file should not be full of escape sequences. The `[+]`, `$` and `[tool]` markers carry the meaning on their own, so plain text loses decoration and nothing else.

Highlights report only what a tool FOUND, never what it might mean; interpretation stays with the model and the report.

Tests: 19 new (242 total).

## [0.4.6] - 2026-09-11

Found by the first live offensive run, against a THM Windows box.

Fixed: **The coverage gate failed a session for correct judgment.** nmap reports WinRM on 5985 as service `http`, product `Microsoft HTTPAPI`, so the gate treated it as a web service, demanded a fingerprint and directory enumeration, and exited 3 when the model rightly declined to run gobuster against a PowerShell remoting endpoint. Ports that speak HTTP as a transport without serving content (5985/5986 WinRM, 623 IPMI, 9100 JetDirect) and products that identify a management API are now excluded - and the exclusion is shown in the coverage table with its reason, rather than dropped silently, so the report explains why no web checks ran. A genuine web server is still required to be checked.

Tests: 10 new (223 total), built from the actual scan output.

## [0.4.5] - 2026-09-11

Changed: Both finish-tool schemas now require the fields the report is built from. `finish_hunt` requires `findings` (min 1, each with title, severity, MITRE id, evidence and recommendation) alongside `summary`; `finish_session` requires `study_pointers`. They were optional, and across three live runs the model read that as permission to write the whole analysis as narrative and leave the structure empty - a rejected first attempt, and a wasted API turn, every single session. A schema is a stronger signal than a sentence in the prompt.

Tests: 5 new (213 total).

## [0.4.4] - 2026-09-11

Three defects from live use.

Fixed: **A 401 printed ~25 lines of SDK traceback** ending in the sentence that mattered. Non-retryable API errors now print an actionable message naming the likely cause and the fix, with the raw detail kept underneath. **Literal `\n` in model text** - a model writing a long summary emitted the characters backslash-n where it meant a line break, so reports rendered a timeline as one unbroken line. Whitespace escapes in finish payloads are now repaired; other escapes are left alone so target-derived text survives as written. **`hunt.py` had no retry at all** - `call_with_retry` was added to `agent.py` in v0.4.0 and the blue half was missed, so every hunt ran with no backoff. Found only because adding the error handler produced an undefined-name error on an import that should already have been there.

Tests: 15 new (208 total), verified to fail against v0.4.3.

## [0.4.3] - 2026-09-11

Found by the next live run after v0.4.2. The hunt reached `finish_hunt`, printed "Hunt complete" and exited 0 - and the report still had no findings. The model had written its entire timeline as prose in the conversation and called the finish tool with an empty payload; `completed = True` was set on the strength of the call alone.

Fixed: `completeness.py` validates finish payloads - an empty summary, a missing findings list, or untitled findings are rejected, and the model is handed the specific reason and asked to call again (bounded by `MAX_FINISH_RETRIES`). The retry message states plainly that conversation prose is not saved, since the observed failure was good analysis in the wrong place. If it still fails, the session is marked incomplete and exits 3 rather than reporting success. Both system prompts and both finish-tool descriptions now say the payload is the report. `log_findings` no longer writes a bare heading for an empty payload.

Tests: 17 new (193 total). The v0.4.2 artifact - a `## Hunt summary` heading followed by blank lines - is reproduced and asserted against.

## [0.4.2] - 2026-09-11

Found by running the hunt agent against real logs for the first time. A detailed analysis turn hit the 2048-token ceiling and was cut off mid-word, so `stop_reason` was `max_tokens` rather than `tool_use`, and the loop treated a truncated sentence as a decision to stop - ending before `finish_hunt` was ever called. The report looked ordinary and silently contained no findings, no IOCs and no next steps.

Fixed: `max_tokens` raised to 4096. A `max_tokens` stop now continues the turn instead of ending the session, bounded by `MAX_CONTINUATIONS`. A session that never calls its finish tool now says so in both reports and exits 3 - the blue-side equivalent of the red side's coverage gate, closing the "an incomplete session is indistinguishable from a complete one" gap on the hunt half. Both agents affected; both fixed.

Tests: 11 new (176 total), verified to fail against v0.4.1.

## [0.4.1] - 2026-09-04

Changed: Project renamed to **ai-recon-agent** (from claude-recon-agent), matching the repository. `--version` now reports `ai-recon-agent` / `ai-hunt-agent`, and report footers follow.

Fixed: Reports render parsed tool output as readable tables again. v0.4.0 switched nmap to `-oX -`, which made stdout XML, and the report writes stdout verbatim - so the study artifact showed raw XML where v0.3.2 showed nmap's readable table. Structuring output for the model should not cost the operator legibility. Raw output is kept beneath each table in a collapsed block, so nothing is lost and a parser bug stays diagnosable. Rendered values are HTML-escaped, same as everything else target-derived.

Tests: 5 new (165 total).

## [0.4.0] - 2026-09-04

The model now sees what the tools actually found, and a deterministic gate checks the methodology against it.

Added: **Structured tool output** - `nmap -oX -`, `ffuf -of json` and `whatweb --log-json` are parsed into objects (`parsers.py`) instead of the model receiving 4000 characters of truncated text. Payloads degrade progressively under a budget, dropping script detail before ever dropping a port. **Methodology coverage gate** (`surface.py`) - accumulates the attack surface from parsed results and checks every open web port was fingerprinted and enumerated, DNS was enumerated if exposed, and each discovered hostname was vhost-fuzzed; renders a coverage table into both reports and exits 3 when incomplete. Deterministic Python, not a second model pass, since the failure it catches is a model overstating its own completeness. **Token and cost telemetry** (`telemetry.py`) per turn, totalled in the report. **API retry with backoff** (`apiclient.py`) - jittered, honours Retry-After, retries only transient failures.

Also: TLS certificate common names are harvested from nmap's `ssl-cert` script into the hostname set, so a cert that leaks an internal name feeds vhost fuzzing automatically.

Tests: 42 new (160 total).

## [0.3.2] - 2026-08-29

Containment fixes from an external review of v0.3.1, ahead of v0.4.0 - the coverage gate makes the agent more autonomous, so the boundary should be airtight first. No new capability; regression tests written to fail against v0.3.1 first.

Fixed: **Allowlist bypass via the web `port`** - an unvalidated port turned `http://<target>:<port>` into a URL whose host was attacker-chosen (`80@evil.example` makes the target userinfo), so scans could leave the allowlist entirely. `list_sources` no longer follows file or directory symlinks, closing an out-of-workspace read that `read_lines` already blocked. Nested-quantifier regexes are refused (the v0.3.1 truncation bounded input, not execution, and its test passed for the wrong reason - it used a pattern that matches, and backtracking only explodes when a match fails). `searchsploit_lookup` refuses flag-shaped queries such as `--update`, which fetches and writes and would falsify its "never leaves the machine" exemption. Markdown code fences are sized to survive backticks in tool output; reports are written UTF-8; the version is single-sourced in `version.py` so footers stop claiming v0.2.0.

Tests: 41 new (118 total).

## [0.3.1] - 2026-08-29

Correctness and boundaries. No new capability; every item is a defect found by reading v0.3.0 against its own stated guarantees, each with a regression test.

Fixed: Wordlist paths locked to allowed roots (a model-supplied path was previously checked only for existence, and a wordlist is transmitted to the target line by line, so any readable file was an exfiltration channel). Brute-force correlation is now temporal - failures must precede the first success, so an admin who logs in then mistypes is no longer reported as a compromise. Unrecognised web log formats now say so loudly instead of reading as a clean result. Model-supplied regexes are bounded before matching. `shlex.join` for recorded commands, so the report shows what would reproduce. Pattern checks on `extensions` and `ports`. `safety.py` docstring corrected to name `searchsploit_lookup` as the local-only exception to the gate.

Tests: 37 new (77 total).

## [0.3.0] - 2026-08-22

Added: Blue-team threat-hunting agent (`hunt.py`) with read-only, path-locked log tools (`auth_summary`, `web_log_summary`, `search`, `read_lines`). Defensive MITRE ATT&CK mapping (`detections.py`). Bundled synthetic sample logs for demo/testing. `HuntReport` with severity-ranked findings table. 12 new tests (40 total).

## [0.2.0] - 2026-08-19

Added: `run_ffuf` (dir + vhost fuzzing), `run_dns_enum` (zone transfer + record lookups), `knowledge.py` (finding -> MITRE ATT&CK -> HTB Academy mapping), HTML reports alongside Markdown, structured `finish_session` with study pointers, pytest suite for `safety.py` (28 tests).
Changed: Model bumped to `claude-sonnet-5`. Gobuster accepts wordlist override. CI runs tests.

## [0.1.0] - 2026-08-13

Initial release: Claude-driven recon loop (nmap, whatweb, gobuster, searchsploit lookup), allowlist-gated, Markdown reports, CI with ruff + pip-audit.
