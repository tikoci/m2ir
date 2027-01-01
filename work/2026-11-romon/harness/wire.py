# cspell:ignore DGRAM RCVBUF SNDBUF ENOBUFS
"""Sit in the middle of a quickchr socket link, for wire.ts.

    python3 -I wire.py <socket of a> <socket of b>

Every frame a router sends is a line on stdout, `a <ms> <hex>` or `b ...`, and
is not passed on. A line on stdin, `a <hex>` or `b <hex>`, goes to that router.
`ready` comes first. At the end of stdin the link is as it was.

Each router sends to the path of the other one's socket and looks it up for
every frame. So the sockets are renamed and ours take their places. What we send
is not lost, as a full socket is tried again; what a router sends still is when
our own socket is full, which has room for far more frames than the bare link.
"""

import errno
import fcntl
import os
import selectors
import signal
import socket
import sys
import tempfile
import time

paths = {"a": sys.argv[1], "b": sys.argv[2]}
aside = {k: p + ".r" for k, p in paths.items()}
# What a sends arrives at b's path, and the other way round.
sender = {"b": "a", "a": "b"}
out = sys.stdout


def give(to, frame):
    for _ in range(2000):
        try:
            tx.sendto(frame, aside[to])
            return
        except OSError as e:
            if e.errno != errno.ENOBUFS:
                raise
            time.sleep(0.0005)
    raise SystemExit(f"wire: {to} does not read")


tx = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
# One wire at a time: a second one would take the first one's sockets for the
# routers' own.
lock = open(os.path.join(tempfile.gettempdir(), "m2ir-romon-wire.lock"), "w")
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit("wire: another one runs")

# A wire that is killed still puts the sockets back; one that could not left the
# routers' own ones aside, and those are never to be replaced.
signal.signal(signal.SIGTERM, lambda *_: sys.exit("wire: terminated"))
signal.signal(signal.SIGHUP, lambda *_: sys.exit("wire: terminated"))
signal.signal(signal.SIGINT, lambda *_: sys.exit("wire: terminated"))
for k, p in paths.items():
    if os.path.exists(aside[k]):
        os.replace(aside[k], p)
moved = []
try:
    waiting = selectors.DefaultSelector()
    for k, p in paths.items():
        os.rename(p, aside[k])
        moved.append(k)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind(p)
        s.setblocking(False)
        waiting.register(s, selectors.EVENT_READ, k)
    os.set_blocking(0, False)
    waiting.register(0, selectors.EVENT_READ, "stdin")
    print("ready", flush=True)
    rest = b""
    running = True
    while running:
        for key, _ in waiting.select():
            if key.data == "stdin":
                chunk = os.read(0, 1 << 16)
                if not chunk:
                    running = False
                    break
                *lines, rest = (rest + chunk).split(b"\n")
                for line in lines:
                    to, frame = line.decode().split(" ")
                    give(to, bytes.fromhex(frame))
                continue
            for _ in range(64):
                try:
                    frame = key.fileobj.recv(1 << 16)
                except BlockingIOError:
                    break
                ms = time.monotonic() * 1000
                out.write(f"{sender[key.data]} {ms:.2f} {frame.hex()}\n")
            out.flush()
finally:
    for k in moved:
        if os.path.exists(paths[k]):
            os.unlink(paths[k])
        os.rename(aside[k], paths[k])
