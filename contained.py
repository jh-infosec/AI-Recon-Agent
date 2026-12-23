#!/usr/bin/env python3
"""
contained.py
============
Run one program so that the only machine it can reach is the target.

    python contained.py HOST PORT -- smbclient //HOST/share -N -I 127.0.0.1 -p {port} -c ls

{port} is replaced by the loopback port that leads to HOST:PORT.

smbclient follows DFS referrals: a server can answer "that share is on
another machine" and smbclient connects there, whatever its options say. On
the v1.8.0 sandbox run that took it to a host that was not on the allowlist,
and an ordinary domain controller with a DFS namespace does the same thing.

So the kernel enforces it instead. The program runs in a network namespace of
its own holding nothing but a loopback device. A listener on that loopback
hands each connection to this process, outside, which joins it to HOST:PORT
and nowhere else. No root is needed: an unprivileged user namespace is enough.

Ubuntu lets a program make such a namespace and then takes away the rights to
set it up (from 23.10, by default from 24.04). There the job goes to bubblewrap,
which Ubuntu has a security profile for, if it is installed.

Exit code UNAVAILABLE means the namespace could not be made and the program
was not run. The caller must not fall back to running it unprotected.
"""

import ctypes
import fcntl
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading

UNAVAILABLE = 97
CLONE_NEWUSER, CLONE_NEWNET = 0x10000000, 0x40000000
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
PR_SET_PDEATHSIG = 1


def _die_with_parent():
    ctypes.CDLL(None).prctl(PR_SET_PDEATHSIG, signal.SIGKILL)


def _isolate():
    uid, gid = os.getuid(), os.getgid()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0:
        raise OSError(ctypes.get_errno(), "unshare")
    for name, text in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"),
                       ("gid_map", f"{gid} {gid} 1")):
        with open(f"/proc/self/{name}", "w") as f:
            f.write(text)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        req = struct.pack("16sH14s", b"lo", 0, b"")
        flags = struct.unpack("16sH14s", fcntl.ioctl(s, SIOCGIFFLAGS, req))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14s", b"lo", flags | IFF_UP, b""))


def _only_loopback() -> bool:
    return [name for _, name in socket.if_nameindex()] in (["lo"], [])


def _inside(channel, cmd: list) -> int:
    """The namespace side: listen on loopback, pass connections out, run cmd."""
    # Whatever made the namespace, look before trusting it.
    if not _only_loopback():
        return UNAVAILABLE
    try:
        server = socket.create_server(("127.0.0.1", 0))
        with socket.create_connection(server.getsockname(), 2):
            server.accept()[0].close()
    except OSError:
        return UNAVAILABLE       # loopback is there and down
    port = str(server.getsockname()[1])

    def hand_over():
        while True:
            conn, _ = server.accept()
            socket.send_fds(channel, [b"c"], [conn.fileno()])
            conn.close()
    threading.Thread(target=hand_over, daemon=True).start()
    try:
        return subprocess.run([a.replace("{port}", port) for a in cmd],
                              stdin=subprocess.DEVNULL,
                              preexec_fn=_die_with_parent).returncode
    except OSError as e:
        print(e, file=sys.stderr)
        return 127


def _pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _outside(channel, host: str, port: int):
    """The normal side: join each connection to the one permitted address."""
    while True:
        try:
            msg, fds, _, _ = socket.recv_fds(channel, 1, 1)
        except OSError:
            return
        if not msg:
            return
        for fd in fds:
            conn = socket.socket(fileno=fd)
            try:
                out = socket.create_connection((host, port), timeout=20)
                out.settimeout(None)
            except OSError:
                conn.close()
                continue
            for pair in ((conn, out), (out, conn)):
                threading.Thread(target=_pump, args=pair, daemon=True).start()


def _direct(channel, cmd: list) -> int:
    """
    Make the namespace ourselves, in a fresh process that is thrown away after:
    a failed attempt leaves its process half inside, and no use to anyone.
    """
    fd = channel.fileno()
    return subprocess.run([sys.executable, os.path.abspath(__file__), "--isolate", str(fd),
                           "--", *cmd], pass_fds=[fd]).returncode


def _bubblewrap(channel, cmd: list) -> int:
    """Let bwrap make it, for systems that allow bwrap and not us."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return UNAVAILABLE
    fd = channel.fileno()
    r = subprocess.run(
        [bwrap, "--unshare-user", "--unshare-net", "--die-with-parent", "--dev-bind", "/", "/",
         sys.executable, os.path.abspath(__file__), "--inside", str(fd), "--", *cmd],
        pass_fds=[fd], stderr=subprocess.PIPE)
    text = r.stderr.decode("utf-8", "replace")
    if r.returncode != 0 and text.startswith("bwrap: "):
        return UNAVAILABLE       # bwrap itself was refused; cmd never started
    sys.stderr.write(text)
    return r.returncode


METHODS = (("built in", _direct), ("bubblewrap", _bubblewrap))


def run(host: str, port: int, cmd: list) -> tuple:
    """(exit code, name of the method that worked or "")"""
    for name, method in METHODS:
        ours, theirs = socket.socketpair()
        threading.Thread(target=_outside, args=(ours, host, port), daemon=True).start()
        try:
            code = method(theirs, cmd)
        finally:
            theirs.close()
        if code != UNAVAILABLE:
            return code, name
    return UNAVAILABLE, ""


def available() -> str:
    """The method that works on this machine, or "". Contacts nothing."""
    if not sys.platform.startswith("linux"):
        return ""
    return run("127.0.0.1", 9, [sys.executable, "-c", ""])[1]


def main(argv: list) -> int:
    if argv[:1] == ["--isolate"]:
        _die_with_parent()
        try:
            _isolate()
        except (OSError, AttributeError):
            return UNAVAILABLE
    if argv[:1] in (["--isolate"], ["--inside"]):
        return _inside(socket.socket(fileno=int(argv[1])), argv[3:])
    host, port, dashes, *cmd = argv
    if dashes != "--" or not cmd:
        raise SystemExit("usage: contained.py HOST PORT -- COMMAND ...")
    code, method = run(host, int(port), cmd)
    if not method:
        print("could not make a private network for this tool, so it was not run. "
              "`python agent.py --check` says how to allow one here.", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
