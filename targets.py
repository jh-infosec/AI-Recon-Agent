"""
targets.py
==========
Adds a box to config/targets.yaml, or takes one out, from what you type in the
menu. It saves you opening the file.

Only menu.py uses this, and the menu only runs for a person at a terminal. The
agent can't reach it, nothing is filled in or suggested from the network, and
there is no command line option for it. safety.py says why.

The rest of the file (your comments, your other boxes) is left as it was. The
new text is read back before it is saved, and if it doesn't say exactly what it
should, nothing is written and you're sent to the editor.
"""

import ipaddress
import json
import os
import re
import tempfile

import yaml

import paths
import safety

LAB_NAMES = (".htb", ".thm", ".local", ".lan", ".lab", ".test", ".internal", ".home.arpa")
_KEY = re.compile(r"^authorized_targets:[ \t]*(?:\[[ \t]*\]|null|~)?[ \t]*(#.*)?$", re.M)


class CantEdit(RuntimeError):
    """The message is for the user."""


def check_host(text: str) -> str:
    """The one address typed, cleaned up. CantEdit when it isn't one lab box."""
    host = text.strip().strip("'\"").rstrip(".")
    if "/" in host or "*" in host or " " in host or "," in host or re.fullmatch(r"[\d.]+-\d+", host):
        raise CantEdit("Type one box, just its IP or name. No ranges, lists or web addresses.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        if re.fullmatch(r"[\d.]+", host):
            raise CantEdit(f"{host} is not a complete IP address.")
        host = host.lower()
        try:
            safety.validate_host_format(host)
        except safety.NotAuthorizedError:
            raise CantEdit("That doesn't look like an IP or a name.") from None
        if "." in host and not host.endswith(LAB_NAMES):
            raise CantEdit(f"{host} looks like a real website, not a lab box. If you really are allowed "
                           f"to test it, add it in the file yourself.")
        return host
    if ip.is_multicast or ip.is_unspecified or ip == ipaddress.ip_address("255.255.255.255"):
        raise CantEdit(f"{host} is not the address of one box.")
    if ip.is_global:
        raise CantEdit(f"{host} is a public internet address. Lab boxes normally start with 10, 172 or 192. "
                       f"If you really are allowed to test it, add it in the file yourself.")
    return str(ip)


def _read() -> tuple:
    try:
        text = paths.TARGETS_FILE.read_text(encoding="utf-8")
        data = yaml.safe_load(text) or {}
        entries = data.get("authorized_targets") or []
        if not isinstance(entries, list):
            raise ValueError
    except (OSError, ValueError, AttributeError, yaml.YAMLError):
        raise CantEdit("The target file has a mistake in it, so it has to be fixed in the editor first.") from None
    return text, data, entries


def _save(text: str, data: dict, entries: list) -> None:
    """Write `text` if it reads back as `data` with exactly `entries`."""
    try:
        now = yaml.safe_load(text) or {}
        got = now.pop("authorized_targets", None) or []
        ok = got == entries and now == {k: v for k, v in data.items() if k != "authorized_targets"}
    except (yaml.YAMLError, AttributeError):
        ok = False
    if not ok:
        raise CantEdit("The target file is laid out in a way the menu can't change safely. Use the editor.")
    real = paths.TARGETS_FILE.resolve()
    tmp = ""
    try:
        fd, tmp = tempfile.mkstemp(dir=real.parent, prefix=".targets-")     # private from the start
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, real)
    except OSError as e:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
        raise CantEdit(f"Could not save the target file: {e}") from None


def _items(text: str):
    """The YAML node of the list, or None when it is empty."""
    root = yaml.compose(text)
    for key, value in root.value if isinstance(root, yaml.MappingNode) else []:
        if key.value == "authorized_targets" and isinstance(value, yaml.SequenceNode) and value.value:
            return value
    return None


def add(host: str, platform: str, note: str) -> None:
    """Put one box at the top of the list."""
    host = check_host(host)
    if platform not in safety.ALLOWED_PLATFORMS:
        raise CantEdit("The platform is thm, htb or homelab.")
    note = "".join(c for c in note if c.isprintable()).strip()[:120]
    text, data, entries = _read()
    node = _items(text)
    pad = " " * (node.start_mark.column if node else 2)
    # json.dumps quotes a string the way YAML reads it, whatever is in it.
    new = (f"{pad}- host: {json.dumps(host) if ':' in host else host}\n{pad}  platform: {platform}\n"
           f"{pad}  note: {json.dumps(note, ensure_ascii=False)}\n")
    if node:
        lines = text.splitlines(keepends=True)
        lines.insert(node.start_mark.line, new)
        text = "".join(lines)
    elif m := _KEY.search(text):
        text = text[:m.start()] + "authorized_targets:" + (f"  {m[1]}" if m[1] else "") + "\n" + new \
            + text[m.end():].removeprefix("\n")
    else:
        text = text.rstrip("\n") + ("\n" if text.strip() else "") + "authorized_targets:\n" + new
    _save(text, data, [{"host": host, "platform": platform, "note": note}, *entries])


def _last_line(node) -> int:
    """Last line a node's own text is on. A mapping's own end runs on over the comments below it."""
    if isinstance(node, yaml.MappingNode) and node.value:
        return max(_last_line(v) for pair in node.value for v in pair)
    if isinstance(node, yaml.SequenceNode) and node.value:
        return max(_last_line(v) for v in node.value)
    end = node.end_mark
    return end.line - 1 if end.column == 0 and end.line > node.start_mark.line else end.line


def remove(hosts: list) -> None:
    """Take these boxes out, every entry of each."""
    text, data, entries = _read()
    gone = {str(h).strip() for h in hosts}

    def out(entry) -> bool:
        return isinstance(entry, dict) and str(entry.get("host", "")).strip() in gone

    node, lines = _items(text), text.splitlines(keepends=True)
    for item, entry in reversed(list(zip(node.value if node else [], entries, strict=True))):
        if out(entry):
            del lines[item.start_mark.line:_last_line(item) + 1]
    _save("".join(lines), data, [e for e in entries if not out(e)])
