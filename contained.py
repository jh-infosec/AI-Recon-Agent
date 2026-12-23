#!/usr/bin/env python3
"""
contained.py
============
Run one program so that the only machine it can reach is the target.

    python contained.py HOST PORT -- smbclient //HOST/share -N -I 127.0.0.1 -c ls

smbclient follows DFS referrals: a server can answer "that share is on
another machine" and smbclient connects there, whatever its options say. On
the v1.8.0 sandbox run that took it to a host that was not on the allowlist,
and an ordinary domain controller with a DFS namespace does the same thing.

So the kernel enforces it instead. The program runs in a network namespace of
its own holding nothing but a loopback device. A listener on that loopback
hands each connection to this process, outside, which joins it to HOST:PORT
and nowhere else. No root is needed: an unprivileged user namespace is enough,
which Kali and Debian allow.

Exit code UNAVAILABLE means the namespace could not be made and the program
was not run. The caller must not fall back to running it unprotected.
"""

import ctypes
import fcntl
import os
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


def _inside(channel, port: int, cmd: list) -> int:
    """The namespace side: listen on loopback, pass connections out, run cmd."""
    _die_with_parent()
    try:
        _isolate()
        server = socket.create_server(("127.0.0.1", port))
    except (OSError, AttributeError) as e:
        print(f"could not make a private network for this tool ({e}); it was not run",
              file=sys.stderr)
        return UNAVAILABLE

    def hand_over():
        while True:
            conn, _ = server.accept()
            socket.send_fds(channel, [b"c"], [conn.fileno()])
            conn.close()
    threading.Thread(target=hand_over, daemon=True).start()
    try:
        return subprocess.run(cmd, stdin=subprocess.DEVNULL,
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


def main(argv: list) -> int:
    host, port, dashes, *cmd = argv
    if dashes != "--" or not cmd:
        raise SystemExit("usage: contained.py HOST PORT -- COMMAND ...")
    ours, theirs = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        ours.close()
        code = 1
        try:
            code = _inside(theirs, int(port), cmd)
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(code if code >= 0 else 128 - code)
    theirs.close()
    threading.Thread(target=_outside, args=(ours, host, int(port)), daemon=True).start()
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
