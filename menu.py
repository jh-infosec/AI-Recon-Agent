"""
menu.py
=======
The menu behind `./start`: every part of the project without remembering a
command. It asks, then runs the same scripts you could run by hand, and shows
the command so you can learn it.

What it never does, on purpose:
  - Add a target by itself. You type the address, say what it is and confirm
    it is yours to scan. Nothing is detected or suggested. See safety.py for why.
  - Save the API key. You type it hidden, and it is gone when the menu closes.
  - Spend money without a yes. Every choice that calls the API says so first.
"""

import argparse
import contextlib
import io
import ipaddress
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import webbrowser
from datetime import date, datetime
from pathlib import Path

import apiclient
import console
import paths
import safety
import targets
from parsers import visible
from version import __version__

HERE = Path(__file__).resolve().parent
SCHEMAS = {"ai-recon-agent/recon-report": "recon", "ai-recon-agent/hunt-report": "hunt",
           "ai-recon-agent/purple-report": "purple"}
MAX_REPORT = 20_000_000
SHOWN = 9


class Back(Exception):
    """The user pressed Enter on nothing, or Ctrl+D: go back one step."""


def ask(question: str) -> str:
    try:
        return input(f"{question} ").strip()
    except EOFError:
        print()
        raise Back from None


def yes(question: str) -> bool:
    return ask(f"{question} [y/N]").lower() in ("y", "yes")


def choose(title: str, options: list, extra: dict | None = None, also=None):
    """A numbered list. Returns the index, the letter of one of `extra`, or text `also` accepts."""
    extra = extra or {}
    print("\n" + console.heading(title))
    for n, text in enumerate(options, 1):
        print(f"  {console.c(str(n), console.ACCENT, console.BOLD)}  {text}")
    for key, text in extra.items():
        print(f"  {console.c(key, console.ACCENT, console.BOLD)}  {text}")
    while True:
        a = ask("Choose, or press Enter to go back:").lower()
        if not a:
            raise Back
        if a in extra:
            return a
        if a.isdigit() and 1 <= int(a) <= len(options):
            return int(a) - 1
        if also and also(a):
            return a
        print(console.note("Type one of the choices shown."))


# --------------------------------------------------------------------------- #
# running the other scripts
# --------------------------------------------------------------------------- #
def run(script: str, *args: str) -> int:
    """Run one of the project's scripts here in the terminal."""
    print("\n" + console.note("The command, if you want to run it yourself:"))
    print(console.command(shlex.join(["python", script, *args])) + "\n")
    # Ctrl+C is for the script, which saves its work. A handler that does
    # nothing (not SIG_IGN, which a child would inherit) keeps the menu alive.
    old = signal.signal(signal.SIGINT, lambda *_: None)
    try:
        code = subprocess.run([sys.executable, str(HERE / script), *args], cwd=Path.cwd()).returncode
    finally:
        signal.signal(signal.SIGINT, old)
    return code


def have_key() -> bool:
    return bool(os.environ.get(apiclient.KEY_VAR))


def need_key() -> bool:
    return bool(have_key() or apiclient.ask_for_key())


def after(code: int, kind: str, before: set) -> None:
    """Say how it went in plain words, then offer the new report."""
    new = [r for r in reports() if r["path"] not in before and r["kind"] == kind]
    print()
    if code == 4:
        os.environ.pop(apiclient.KEY_VAR, None)
        print(console.warn("The API key was not accepted, so the menu has forgotten it. "
                           "Choose the same thing again and it will ask for a new one."))
        return
    if code == 0:
        print(console.finding("Finished."))
    elif code == 3:
        print(console.warn("Finished, with gaps. What it found is saved; the lines above say what is missing."))
    else:
        print(console.warn("It stopped before finishing. The lines above say why."))
    if new:
        open_report(new[0])


# --------------------------------------------------------------------------- #
# reports
# --------------------------------------------------------------------------- #
def reports() -> list:
    """Every report this tool wrote, newest first. Unreadable files are skipped."""
    out = []
    if not paths.REPORTS_DIR.is_dir():
        return out
    for p in paths.REPORTS_DIR.glob("*.json"):
        if p.name.endswith(".findings.json"):
            continue
        try:
            if p.stat().st_size > MAX_REPORT:
                continue
            doc = json.loads(p.read_text(encoding="utf-8"))
            kind = SCHEMAS[doc["schema"]]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        summary = doc.get("summary")
        out.append({
            "path": p, "kind": kind, "when": str(doc.get("started") or ""),
            "what": visible(str(doc.get("target") or doc.get("workspace") or "?"))[:60],
            "platform": str(doc.get("platform") or ""), "complete": not doc.get("incomplete_reason"),
            "summary": visible(str(summary.get("summary") or "")) if isinstance(summary, dict) else "",
        })
    return sorted(out, key=lambda r: (r["when"], r["path"].name), reverse=True)


def label(r: dict) -> str:
    try:                                  # reports are kept in UTC; people are not
        when = datetime.fromisoformat(r["when"].replace("Z", "+00:00")).astimezone().strftime("%d %b %Y %H:%M")
    except (ValueError, OverflowError):
        when = "unknown date"
    return f"{r['kind']:7} {r['what']:28} {when}" + ("" if r["complete"] else "  (incomplete)")


def open_report(r: dict) -> None:
    html = r["path"].with_suffix(".html")
    print("\n" + console.note(f"Report: {html if html.exists() else r['path']}"))
    while True:
        a = ask("o = open in the browser, s = short summary here, Enter = back:").lower()
        if a == "o":
            if html.exists() and has_screen() and webbrowser.open(html.as_uri()):
                print(console.note("Opening."))
            else:
                print(console.note(f"Could not open a browser here. The file is {html}"))
        elif a == "s":
            print("\n" + (r["summary"].strip() or "This report has no summary.") + "\n")
        else:
            return


def has_screen() -> bool:
    return sys.platform in ("darwin", "win32") or bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


# --------------------------------------------------------------------------- #
# targets
# --------------------------------------------------------------------------- #
def allowed() -> tuple:
    """({host: details}, problem). The problem is a sentence, or ""."""
    try:
        with contextlib.redirect_stderr(io.StringIO()) as said:
            hosts = safety.load_allowlist()
        return hosts, said.getvalue().replace("[safety] WARNING: ", "").strip()
    except safety.NotAuthorizedError as e:
        return {}, str(e)


PLATFORMS = (("thm", "TryHackMe"), ("htb", "Hack The Box"), ("homelab", "My own lab"))


def is_address(text: str) -> bool:
    """Typed at a menu, an IP means "this box". A name could be a typo, so only an IP."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def add_box(typed: str = "") -> str:
    """Ask for one box and put it on the list. Returns its address, or "" if nothing was added."""
    hosts, problem = allowed()
    if problem and not hosts:
        print(console.warn(problem))
        edit_targets()
        return ""
    while True:
        host = typed or ask("The box's IP address (Enter to go back):")
        typed = ""
        if not host:
            raise Back
        try:
            host = targets.check_host(host)
            break
        except targets.CantEdit as e:
            print(console.warn(str(e)))
    if host in hosts:
        print(console.note(f"{host} is already on the list."))
        return host
    platform, where = PLATFORMS[choose(f"Where is {host} from?", [name for _, name in PLATFORMS])]
    name = ask("Its name, so you know it later (Enter to skip):")
    if not yes(f"Did you {'build or own' if platform == 'homelab' else 'start'} {host} yourself, "
               f"and may you scan it?"):
        print(console.note("Not added."))
        return ""
    try:
        targets.add(host, platform, f"{name or where + ' box'}, added {date.today().isoformat()}")
        if host not in allowed()[0]:
            raise targets.CantEdit("It was saved but can't be read back. Look at the file in the editor.")
        print(console.finding(f"Added {host}."))
        old = [h for h, d in hosts.items() if d["platform"] in ("thm", "htb")]
        if old and platform != "homelab":
            print(f"\nStill on the list: {', '.join(old)}. When a box stops, its address goes to someone else.")
            if yes("Are you done with " + ("it" if len(old) == 1 else "all of those") + "? Yes takes "
                   + ("it" if len(old) == 1 else "them") + " off the list."):
                targets.remove(old)
                print(console.note("Taken off."))
    except targets.CantEdit as e:
        print(console.warn(str(e)))
    return host if host in allowed()[0] else ""


def remove_box() -> None:
    hosts, _ = allowed()
    names = list(hosts)
    if not names:
        print(console.note("The list is empty."))
        return
    host = names[choose("Take which box off the list?", [box_line(h, hosts[h]) for h in names])]
    try:
        targets.remove([host])
        print(console.finding(f"{host} is off the list."))
    except targets.CantEdit as e:
        print(console.warn(str(e)))


def box_line(host: str, d: dict) -> str:
    return f"{host}  ({d['platform']}) {visible(str(d['note'] or ''))[:60]}"


def edit_targets() -> None:
    """Open the allowlist in an editor until it reads correctly."""
    paths.init_home()
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or next(
        (e for e in ("nano", "micro", "vim", "vi") if shutil.which(e)), "")
    print("\nPut the box under authorized_targets, like this:\n")
    print(safety.example_entry("10.10.11.123"))
    print("\nplatform is thm, htb or homelab. Only list boxes you started yourself, and take\n"
          "old ones out: the address goes to someone else when your box stops.")
    if not editor:
        print(console.warn(f"No editor found. Open {paths.TARGETS_FILE} yourself."))
        return
    if "nano" in editor:
        print(console.note("In nano: Ctrl+O then Enter saves, Ctrl+X closes."))
    while True:
        ask("Press Enter to open the file.")
        try:
            subprocess.run([*shlex.split(editor), str(paths.TARGETS_FILE)])
        except (OSError, ValueError) as e:
            print(console.warn(f"Could not start {editor}: {e}"))
            return
        hosts, problem = allowed()
        if not problem:
            print(console.finding("Allowed: " + (", ".join(hosts) or "nothing yet")))
            return
        print(console.warn(problem))
        if not yes("Open it again to fix that?"):
            return


def network_hint(host: str, platform: str) -> str:
    """Why this box may not answer, from this machine's own settings. Sends nothing."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, 9))              # UDP: picks a route, no packet leaves
    except socket.gaierror:
        return (f"{host} is a name this machine can't look up. Add a line with its IP and "
                f"that name to /etc/hosts.")
    except OSError:
        return ("This machine has no network right now. On Kali this usually helps: "
                "sudo ip link set eth0 up; sudo dhclient eth0")
    if platform in ("htb", "thm"):
        try:
            links = os.listdir("/sys/class/net")
        except OSError:
            return ""
        if not any(x.startswith(("tun", "tap", "wg")) for x in links):
            return (f"The {platform.upper()} VPN doesn't look connected. In another terminal: "
                    f"sudo openvpn your-file.ovpn")
    return ""


def my_address(host: str) -> str:
    """This machine's address as that host would see it. Sends nothing."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, 9))
            return s.getsockname()[0]
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
# the menu's choices
# --------------------------------------------------------------------------- #
def do_recon() -> None:
    while True:
        hosts, problem = allowed()
        if problem:
            print(console.warn(problem))
        names = list(hosts)
        if not names and not problem:
            print("\nNo boxes on your list yet, so let's add one.")
            host = add_box()
            if not host:
                return
            hosts = allowed()[0]
            break
        extra = {"a": "Add a box"} | ({"r": "Take a box off the list"} if names else {}) | {"e": "Open the file"}
        pick = choose("Which box? You can also type a new IP.", [box_line(h, hosts[h]) for h in names], extra, is_address)
        if pick == "e":
            edit_targets()
        elif pick == "r":
            remove_box()
        elif isinstance(pick, int):
            host = names[pick]
            break
        else:
            host = add_box("" if pick == "a" else pick)
            if host:
                hosts = allowed()[0]
                break
    hint = network_hint(host, hosts[host]["platform"])
    if hint:
        print(console.warn(hint))
        if not yes("Go on anyway?"):
            return
    if not need_key():
        return
    print("\nChecking every port takes a while, and a timer shows it is still busy. This calls the\n"
          "API: the three boxes tried so far cost $0.06 to $0.11 each. Ctrl+C stops it early and\n"
          "keeps what it found.")
    if yes(f"Start on {host}?"):
        before = {r["path"] for r in reports()}
        after(run("agent.py", "--target", host), "recon", before)


def log_folders() -> list:
    """Folders under logs/ that hold files, newest first."""
    root = paths.HOME / "logs"
    try:
        found = [d for d in root.iterdir() if d.is_dir() and any(f.is_file() for f in d.iterdir())]
        return sorted(found, key=lambda d: d.stat().st_mtime, reverse=True)[:SHOWN]
    except OSError:
        return []


def do_hunt() -> None:
    folders = log_folders()
    homelab = [r for r in reports() if r["kind"] == "recon" and r["platform"] == "homelab"][:SHOWN]
    extra = {"p": "Another folder or file"}
    if homelab:
        extra["f"] = "Fetch the logs from my homelab VM first"
    if (HERE / "samples").is_dir():
        extra["s"] = "The practice logs that come with the project"
    pick = choose("Which logs?", [str(d) for d in folders], extra)
    if pick == "f":
        r = homelab[choose("Logs for which recon session?", [label(x) for x in homelab])]
        user = ask("Your username on that VM:")
        if user and run("collect.py", "--recon", str(r["path"]), "--user", user) == 0:
            return do_hunt()
        return None
    if pick == "p":
        logs = os.path.expanduser(ask("Folder or file:").strip("'\""))
        if not logs or not os.path.exists(logs):
            print(console.warn(f"There is nothing at {logs}." if logs else "Nothing typed."))
            return None
    else:
        logs = str(HERE / "samples") if pick == "s" else str(folders[pick])
    if not need_key():
        return None
    focus = ask("Anything you already suspect? (Enter to skip)")
    if yes("This calls the API and costs a few cents. Start?"):
        before = {r["path"] for r in reports()}
        after(run("hunt.py", "--logs", logs, *(["--focus", focus] if focus else [])), "hunt", before)
    return None


def do_purple() -> None:
    all_ = reports()
    recon = [r for r in all_ if r["kind"] == "recon"][:SHOWN]
    hunt = [r for r in all_ if r["kind"] == "hunt"][:SHOWN]
    if not recon or not hunt:
        print(console.warn("This compares a recon report with a hunt through the same box's logs. "
                           f"You have {len(recon)} recon and {len(hunt)} hunt report(s), so do "
                           f"{'a recon' if not recon else 'a hunt'} first."))
        return
    r = recon[choose("Which recon? The newest is first.", [label(x) for x in recon])]
    h = hunt[choose("Which hunt, of the same box's logs?", [label(x) for x in hunt])]
    guess = my_address(r["what"])
    ip = ask(f"The IP you scanned from{f' (Enter for {guess})' if guess else ''}:") or guess
    if not need_key():
        return
    if yes("This calls the API and costs a few cents. Start?"):
        before = {x["path"] for x in all_}
        after(run("purple.py", "--recon", str(r["path"]), "--hunt", str(h["path"]),
                  *(["--attacker-ip", ip] if ip else [])), "purple", before)


def privesc_files() -> list:
    out = []
    for p in (paths.HOME / "logs").glob("*.txt"):
        try:
            with open(p, "rb") as f:
                if b"FOOTHOLD|" in f.read(4000):
                    out.append(p)
        except OSError:
            continue
    return sorted(out, key=lambda p: p.stat().st_mtime, reverse=True)[:SHOWN]


def do_privesc() -> None:
    print("\nFor a Linux box you already have a login on. You run the check there yourself; from\n"
          "this folder, in another terminal:\n")
    print(console.command("mkdir -p logs; ssh USER@TARGET 'sh -s' < foothold.sh > logs/box.txt"))
    files = privesc_files()
    extra = {"p": "Another file"}
    example = HERE / "tests" / "fixtures" / "privesc" / "weak-ubuntu2204.txt"
    if example.is_file():
        extra["x"] = "Show me an example"
    pick = choose("Explain which result? (free, nothing is sent)", [p.name for p in files], extra)
    path = example if pick == "x" else ask("File:").strip("'\"") if pick == "p" else files[pick]
    if str(path):
        run("privesc.py", os.path.expanduser(str(path)))
        ask("\nPress Enter for the menu.")


def do_reports() -> None:
    while True:
        found = reports()[:20]
        if not found:
            print(console.note("No reports yet."))
            return
        open_report(found[choose("Your reports, newest first", [label(r) for r in found])])


def do_setup() -> None:
    while True:
        pick = choose("Setup", ["Add a box I may scan", "Type the API key" + (" again" if have_key() else ""),
                                "Check what this computer is missing", "Take a box off the list",
                                "Open the list of boxes in an editor"])
        if pick == 0:
            add_box()
        elif pick == 1:
            apiclient.ask_for_key()
        elif pick == 3:
            remove_box()
        elif pick == 4:
            edit_targets()
        else:
            run("agent.py", "--check")


def do_demo() -> None:
    run("demo.py")
    ask("\nPress Enter for the menu.")


CHOICES = (
    ("Scan a box", "recon: what's open and what it means", do_recon),
    ("Hunt through logs", "find an attack in log files", do_hunt),
    ("Compare both sides", "purple: which of your scans showed up in the logs", do_purple),
    ("Explain a privesc check", "you have a login: what's weak on the box", do_privesc),
    ("My reports", "read what you already have", do_reports),
    ("Setup", "boxes, API key, missing tools", do_setup),
    ("Watch a demo", "a recorded run, free", do_demo),
)


def status() -> list:
    hosts, problem = allowed()
    boxes = (", ".join(list(hosts)[:4]) + (f" and {len(hosts) - 4} more" if len(hosts) > 4 else "")
             if hosts else "the target file has a mistake, see Setup" if problem and paths.TARGETS_FILE.exists()
             else "none yet, press a to add one")
    return [f"Boxes you may scan: {boxes}",
            f"API key: {'set for this session' if have_key() else 'not set, you will be asked when it is needed'}"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="The menu for everything in this project. Just run ./start")
    ap.add_argument("--version", action="version", version=f"ai-recon-agent {__version__}")
    ap.parse_args(argv)
    if not sys.stdin.isatty() and "AI_RECON_MENU_TEST" not in os.environ:
        print("The menu needs a terminal. To use a script instead, see README.md.", file=sys.stderr)
        return 2
    paths.init_home()
    while True:
        print("\n" + console.c(f"AI RECON AGENT {__version__}", console.ACCENT, console.BOLD))
        for line in status():
            print(console.c(line, console.GREY))
        print()
        for n, (name, what, _f) in enumerate(CHOICES, 1):
            print(f"  {console.c(str(n), console.ACCENT, console.BOLD)}  {name:25}{console.c(what, console.GREY)}")
        print(f"  {console.c('a', console.ACCENT, console.BOLD)}  {'Add a box':25}"
              f"{console.c('type its IP here, no file to open', console.GREY)}")
        print(f"  {console.c('q', console.ACCENT, console.BOLD)}  Quit")
        try:
            a = ask("\nChoose:").lower()
        except (Back, KeyboardInterrupt):
            a = "q"
        if a in ("q", "quit", "exit", "0"):
            print("Bye.")
            return 0
        if a == "a" or is_address(a):
            try:
                if add_box("" if a == "a" else a):
                    print(console.note("Choose 1 to scan it."))
            except (Back, KeyboardInterrupt):
                print()
            continue
        if not (a.isdigit() and 1 <= int(a) <= len(CHOICES)):
            print(console.note(f"Type a number from 1 to {len(CHOICES)}, a, or q."))
            continue
        try:
            CHOICES[int(a) - 1][2]()
        except Back:
            pass
        except KeyboardInterrupt:
            print()


if __name__ == "__main__":
    sys.exit(main())
