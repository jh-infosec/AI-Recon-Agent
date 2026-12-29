"""
One harmless question for services that nmap can name but not judge.

"Memcached 1.6 on 11211" says what is there. Whether a stranger can use it is
the part that matters, and it takes one message to find out. That is all this
does: say hello the way a normal client would, read the first answer, hang up.

What it never does: send a password, try a user name, ask for data, or write
anything. An MQTT client connects and leaves without subscribing. An open
Docker port is asked for its version number and nothing else.

Every answer is text the target chose. It is cut short and stripped here, and
nothing below ever follows an address found in one.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import struct
import time

from safety import assert_authorized, url_host, validate_web_port

SERVICES = ("docker", "docker-registry", "imap", "memcached", "mqtt", "mysql", "pop3",
            "postgresql", "proxy", "smtp", "vnc", "zookeeper")
TIMEOUT = 8            # one connection
MAX_REPLY = 32_768
HELLO = "ai-recon-agent"
TLS_FIRST = {465, 993, 995, 2376, 8883}

# What an open one means, in a sentence a beginner can use.
OPEN_MEANS = {
    "docker": "whoever controls Docker controls the whole machine",
    "docker-registry": "anyone can download the images, and images often hold source code and keys",
    "imap": "a mailbox is open without a login",
    "memcached": "anyone can read and change what the application keeps in it",
    "mqtt": "anyone can listen to the messages, and maybe send them",
    "proxy": "anyone can use it to reach what this machine can reach",
    "vnc": "anyone can see and control the screen",
}
FIX = {
    "docker": "Listen on the local socket only, or require client certificates.",
    "docker-registry": "Require a login, and keep it off open networks.",
    "imap": "Turn off pre-authenticated access.",
    "memcached": "Bind it to 127.0.0.1 or the application's own network.",
    "mqtt": "Set allow_anonymous false and give each client a login.",
    "proxy": "Allow only your own clients to use it.",
    "vnc": "Set a password and reach it through SSH.",
}
# Services with no question to ask: being reachable is already the answer, or
# the next step needs a real client. Shown so "look at it by hand" says at what.
BY_HAND = {
    "ajp13": "the back door of a Tomcat server, meant for a web server in front of it and not for you",
    "distccd": "a compile server that runs what it is sent, so an open one is a serious finding",
    "git": "a git server without logins; it hands out any project whose name you know",
    "java-object": "a Java service; look up Java RMI and deserialization",
    "java-rmi": "a Java service directory; look at what is registered in it",
    "jdwp": "a Java debugger left open, which gives full control of the program",
    "ipp": "a printer service (CUPS); it usually has a web page on the same port",
    "mongodb": "a database that older versions leave open without a login",
    "telnet": "a login that sends the password unencrypted",
    "x11": "a graphical desktop; check whether it accepts strangers",
}
_BY_SERVICE = {
    "docker": "docker", "imap": "imap", "imaps": "imap", "mariadb": "mysql",
    "memcached": "memcached", "memcache": "memcached", "mosquitto": "mqtt", "mqtt": "mqtt",
    "secure-mqtt": "mqtt", "mysql": "mysql", "pop3": "pop3", "pop3s": "pop3",
    "postgresql": "postgresql", "smtp": "smtp", "smtps": "smtp", "submission": "smtp",
    "submissions": "smtp", "vnc": "vnc", "zookeeper": "zookeeper",
}
# For ports nmap could only guess at. It calls 2181 "eforward".
_BY_PORT = {1883: "mqtt", 2181: "zookeeper", 2375: "docker", 2376: "docker", 3306: "mysql",
            5432: "postgresql", 5900: "vnc", 5901: "vnc", 8883: "mqtt", 11211: "memcached"}
_PROXIES = ("squid", "tinyproxy", "privoxy", "polipo", "ccproxy", "wingate")


def service_for(service: str, product: str = "", port: int = 0, guess: bool = False) -> str:
    """Which question fits what nmap reported, or "" when there is none."""
    svc, prod = (service or "").lower(), (product or "").lower()
    if svc in ("http", "https", "http-proxy"):
        if "docker registry" in prod:
            return "docker-registry"
        return "proxy" if any(p in prod for p in _PROXIES) else ""
    return _BY_SERVICE.get(svc, "") or (_BY_PORT.get(port, "") if guess or not svc else "")


def by_hand(label: str) -> str:
    return BY_HAND.get((label or "").split(" ", 1)[0].lower().rstrip("?"), "")


def _clean(raw, limit: int = 200) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    return re.sub(r"[^\x20-\x7e]+", " ", text).strip()[:limit]


class _Line:
    """A connection with one deadline for all of it, so a slow drip can't hold it."""

    def __init__(self, target: str, port: int, tls: bool):
        self.end = time.monotonic() + TIMEOUT
        self.sock = socket.create_connection((target, port), timeout=TIMEOUT)
        self.buf = b""
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # lab certificates
            try:
                self._left()
                self.sock = ctx.wrap_socket(self.sock)
            except BaseException:
                self.sock.close()
                raise

    def _left(self) -> None:
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        self.sock.settimeout(left)

    def send(self, data: bytes) -> None:
        self._left()
        self.sock.sendall(data)

    def _more(self) -> bool:
        self._left()
        got = self.sock.recv(4096)
        self.buf += got
        return bool(got) and len(self.buf) < MAX_REPLY

    def take(self, n: int) -> bytes:
        while len(self.buf) < n and self._more():
            pass
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def until(self, pattern: bytes) -> bytes:
        """Everything up to and including `pattern`, or what came before the end."""
        rx = re.compile(pattern, re.M)
        while not (m := rx.search(self.buf)):
            if not self._more():
                m = rx.search(self.buf)
                break
        cut = m.end() if m else len(self.buf)
        out, self.buf = self.buf[:cut], self.buf[cut:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()


def _memcached(c: _Line, **_) -> dict:
    c.send(b"version\r\n")
    said = c.until(rb"\n")
    if said.startswith(b"VERSION "):
        return {"access": "open", "version": _clean(said[8:], 60)}
    if b"unauthenticated" in said.lower():
        return {"access": "login"}
    return {}


def _zookeeper(c: _Line, **_) -> dict:
    c.send(b"srvr")
    said = c.until(rb"^Zookeeper version: [^\n]*\n|not in the whitelist")
    if m := re.search(rb"Zookeeper version: ([\w.]+)", said):
        return {"access": "info", "version": _clean(m[1], 60),
                "notes": ["ZooKeeper has no login of its own; what is protected depends on "
                          "permissions set on each entry"]}
    if b"not in the whitelist" in said:
        return {"access": "info", "notes": ["it keeps its status commands switched off"]}
    return {}


def _mqtt(c: _Line, **_) -> dict:
    # CONNECT, MQTT 3.1.1, clean session, no user name, then DISCONNECT.
    name = HELLO.encode()
    body = b"\x00\x04MQTT\x04\x02\x00\x0a" + struct.pack(">H", len(name)) + name
    c.send(bytes([0x10, len(body)]) + body)
    said = c.take(4)
    if len(said) < 4 or said[0] != 0x20 or said[1] != 2:
        return {}
    if said[3] == 0:
        c.send(b"\xe0\x00")
        return {"access": "open"}
    return {"access": "login" if said[3] in (4, 5) else "refused"}


def _vnc(c: _Line, **_) -> dict:
    hello = c.take(12)
    if not (m := re.match(rb"RFB (\d{3})\.(\d{3})\n", hello)):
        return {}
    out = {"version": f"RFB {int(m[1])}.{int(m[2])}"}
    old = (int(m[1]), int(m[2])) < (3, 7)
    c.send(b"RFB 003.003\n" if old else b"RFB 003.008\n")
    if old:
        kinds = [int.from_bytes(c.take(4), "big")]
    else:
        count = c.take(1)
        kinds = list(c.take(count[0])) if count else []
    kinds = [k for k in kinds if k]
    if not kinds:       # it said why not, for example too many wrong passwords
        return {**out, "access": "refused"}
    return {**out, "access": "open" if 1 in kinds else "login"}


def _mysql(c: _Line, **_) -> dict:
    head = c.take(4)
    if len(head) < 4 or head[3] != 0:
        return {}
    body = c.take(min(int.from_bytes(head[:3], "little"), 1024))
    if body[:1] == b"\xff" and len(body) > 3:
        return {"access": "refused", "said": _clean(body[3:])}
    if body[:1] != b"\x0a" or b"\0" not in body:
        return {}
    version, rest = body[1:].split(b"\0", 1)
    # MariaDB calls itself 5.5.5-10.11.14 for the sake of old clients. It is not 5.5.5.
    version = version.removeprefix(b"5.5.5-")
    out = {"access": "info", "version": _clean(version, 80), "notes": []}
    if len(rest) >= 15 and not int.from_bytes(rest[13:15], "little") & 0x0800:
        out["notes"].append("it offers no encryption, so logins cross the network readable")
    return out


def _postgresql(c: _Line, **_) -> dict:
    c.send(struct.pack(">II", 8, 80877103))        # "do you speak TLS?", before any login
    said = c.take(1)
    if said not in (b"S", b"N"):
        return {}
    return {"access": "info", "notes": [] if said == b"S" else
            ["it offers no encryption, so what is sent to it crosses the network readable"]}


def _smtp(c: _Line, tls: bool, **_) -> dict:
    banner = c.until(rb"^220[ \r][^\n]*\n|^[45]\d\d[^\n]*\n")
    if not re.search(rb"^220", banner, re.M):
        return {"access": "refused", "said": _clean(banner)} if re.match(rb"[45]\d\d", banner) else {}
    c.send(f"EHLO {HELLO}\r\n".encode())
    said = c.until(rb"^\d{3}(?: [^\n]*)?\r?\n")
    c.send(b"QUIT\r\n")
    offers = sorted({_clean(w, 60).upper() for w in re.findall(rb"^250[- ]([^\r\n]+)", said, re.M)[1:]})
    notes = []
    if not tls and any(o.startswith("AUTH") for o in offers):
        notes.append("it accepts logins before encryption starts")
    if not tls and "STARTTLS" not in offers:
        notes.append("it offers no encryption")
    return {"access": "info", "banner": _clean(banner), "offers": offers[:20], "notes": notes}


def _imap(c: _Line, tls: bool, **_) -> dict:
    hello = c.until(rb"\n")
    if not (m := re.match(rb"\* (OK|PREAUTH|BYE)\b", hello)):
        return {}
    if m[1] == b"BYE":
        return {"access": "refused", "said": _clean(hello)}
    if m[1] == b"PREAUTH":
        return {"access": "open", "banner": _clean(hello)}
    c.send(b"a CAPABILITY\r\n")
    said = c.until(rb"^a (?:OK|NO|BAD)[^\n]*\n")
    c.send(b"b LOGOUT\r\n")
    caps = re.search(rb"^\* CAPABILITY ([^\r\n]+)", said, re.M)
    offers = _clean(caps[1], 600).upper().split() if caps else []
    notes = (["it accepts logins without encryption"]
             if offers and not tls and "LOGINDISABLED" not in offers else [])
    return {"access": "info", "banner": _clean(hello), "offers": offers[:30],
            "notes": notes}


def _pop3(c: _Line, tls: bool, **_) -> dict:
    hello = c.until(rb"\n")
    if not hello.startswith(b"+OK"):
        return {"access": "refused", "said": _clean(hello)} if hello.startswith(b"-ERR") else {}
    c.send(b"CAPA\r\n")
    said = c.until(rb"^\.\r?\n|^-ERR[^\n]*\n")
    c.send(b"QUIT\r\n")
    offers = ([_clean(w, 60).upper() for w in said.splitlines()[1:] if w.strip() not in (b"", b".")]
              if said.startswith(b"+OK") else [])
    plain = any(o == "USER" or (o.startswith("SASL") and {"PLAIN", "LOGIN"} & set(o.split()))
                for o in offers)
    return {"access": "info", "banner": _clean(hello), "offers": offers[:20],
            "notes": ["it accepts logins without encryption"] if plain and not tls else []}


def _get(target: str, port: int, tls: bool, path: str) -> tuple:
    """
    One GET, on the same connection class as everything else so that one
    deadline covers it all. http.client times each read on its own, and a
    server sending one header every 100 ms held it open for ever.
    """
    with _Line(target, port, tls) as c:
        # HTTP/1.0, so the answer is never sent in chunks.
        c.send(f"GET {path} HTTP/1.0\r\nHost: {url_host(target)}:{port}\r\n"
               f"User-Agent: {HELLO}\r\nConnection: close\r\n\r\n".encode())
        top = c.until(rb"\r?\n\r?\n")
        m = re.match(rb"HTTP/1\.[01] (\d{3})\b", top)
        if not m:
            return 0, {}, b""
        headers = {}
        for line in top.splitlines()[1:]:
            name, sep, value = line.partition(b":")
            if sep:
                headers.setdefault(_clean(name, 60).lower(), _clean(value))
        size = headers.get("content-length", "")
        body = c.take(min(int(size), MAX_REPLY) if size.isdecimal() and len(size) < 12 else MAX_REPLY)
        return int(m[1]), headers, body


def _json(body: bytes) -> dict:
    try:
        got = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return got if isinstance(got, dict) else {}


def _docker(target: str, port: int, tls: bool) -> dict:
    status, headers, body = _get(target, port, tls, "/version")
    got = _json(body)
    if status == 200 and "ApiVersion" in got:
        return {"access": "open", "version": _clean(got.get("Version", ""), 60)}
    if status in (401, 403) and "docker" in headers.get("server", "").lower():
        return {"access": "login"}
    return {}


def _registry(target: str, port: int, tls: bool) -> dict:
    status, headers, _ = _get(target, port, tls, "/v2/")
    if "registry" not in headers.get("docker-distribution-api-version", "").lower():
        return {}
    if status == 401:
        return {"access": "login"}
    if status != 200:
        return {}
    status, _, body = _get(target, port, tls, "/v2/_catalog?n=50")
    names = _json(body).get("repositories") if status == 200 else None
    names = [_clean(n, 100) for n in names[:50]] if isinstance(names, list) else []
    return {"access": "open", "names": names}


def _proxy(target: str, port: int, tls: bool) -> dict:
    # Asked to fetch from the target itself, a port nothing is on, so the
    # question never leaves the box. "Couldn't connect" means it was willing.
    status, headers, _ = _get(target, port, tls, f"http://{url_host(target)}:65535/")
    if status == 407:
        return {"access": "login"}
    # A web server answers this too, with its own page or its own error, and a
    # 502 from one means its backend is down. It has to say it is a proxy.
    why = headers.get("x-squid-error", "")
    names = " ".join(headers.get(h, "") for h in ("server", "via", "proxy-agent")).lower()
    if not why and not any(p in names for p in _PROXIES):
        return {}
    if status == 403 or "ACCESS_DENIED" in why:
        return {"access": "refused"}
    if status in (500, 502, 503, 504):
        return {"access": "open"}
    return {"access": "info", "said": f"HTTP {status}"}


_TALK = {"imap": _imap, "memcached": _memcached, "mqtt": _mqtt, "mysql": _mysql, "pop3": _pop3,
         "postgresql": _postgresql, "smtp": _smtp, "vnc": _vnc, "zookeeper": _zookeeper}
_WEB = {"docker": _docker, "docker-registry": _registry, "proxy": _proxy}
_ASKS = {
    "docker": "GET /version", "docker-registry": "GET /v2/ and the list of names",
    "imap": "CAPABILITY", "memcached": "version", "mqtt": "CONNECT without a login",
    "mysql": "nothing, read its greeting", "pop3": "CAPA", "postgresql": "SSLRequest",
    "proxy": "GET a closed port on the target itself", "smtp": "EHLO", "vnc": "which logins it takes",
    "zookeeper": "srvr",
}


def ask(target: str, service: str, port: int) -> dict:
    """
    Ask one service its one question. `access` in the result is "open" (it
    works without a login), "login" (it wants one), "refused" (it turned this
    machine away), "info" (it answered, and this can't tell), or "" when what
    came back was not that service.
    """
    assert_authorized(target)
    port = validate_web_port(port)
    if service not in SERVICES:
        raise ValueError(f"unknown service {str(service)[:40]!r}; one of {', '.join(SERVICES)}")
    got, error = {}, ""
    first = port in TLS_FIRST
    for tls in (first, not first):
        try:
            if service in _WEB:
                got = _WEB[service](target, port, tls)
            else:
                with _Line(target, port, tls) as c:
                    got = _TALK[service](c, tls=tls)
        except (OSError, ValueError) as e:
            error = error or f"{type(e).__name__}: {_clean(e)}"
            if isinstance(e, ConnectionRefusedError):
                break
            continue
        if got:
            got["encrypted"] = tls
            error = ""
            break
    parsed = {"access": "", **got, "service": service, "port": port}
    if parsed["access"] == "open":
        parsed["means"] = OPEN_MEANS.get(service, "")
    if service == "docker" and not got and "certificate" in error.lower():
        parsed["access"] = "login"      # TLS that wants a client certificate
        error = ""
    return {"command": f"{service} {target}:{port} ({_ASKS[service]})",
            "returncode": 0 if parsed["access"] else 1, "stdout": "", "stderr": error,
            "timed_out": "timed out" in error.lower(), "parsed": parsed}
