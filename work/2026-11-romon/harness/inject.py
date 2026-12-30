# cspell:ignore DGRAM
"""Send Ethernet frames to one end of a quickchr socket link.

    python3 -I inject.py <unix socket path> < frames

One frame per line of stdin, in hex. The link is a pair of Unix datagram
sockets, one per VM, and QEMU takes a datagram from any sender as a frame
arriving at that VM's NIC. Bun has no Unix datagram sockets.
"""

import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
    for line in sys.stdin:
        s.sendto(bytes.fromhex(line.strip()), sys.argv[1])
