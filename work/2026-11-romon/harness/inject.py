# cspell:ignore DGRAM
"""Send Ethernet frames to one end of a quickchr socket link.

    python3 -I inject.py <unix socket path> [<ms between frames>] < frames

One frame per line of stdin, in hex. A socket's buffer is 4 KB on macOS, so
frames that come faster than QEMU reads them are lost or refused. The link is a pair of Unix datagram
sockets, one per VM, and QEMU takes a datagram from any sender as a frame
arriving at that VM's NIC. Bun has no Unix datagram sockets.
"""

import socket
import sys
import time

pause = float(sys.argv[2]) / 1000 if len(sys.argv) > 2 else 0

with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
    for line in sys.stdin:
        s.sendto(bytes.fromhex(line.strip()), sys.argv[1])
        time.sleep(pause)
