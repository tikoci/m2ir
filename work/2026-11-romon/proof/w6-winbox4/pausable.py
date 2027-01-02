"""TCP forwarder that can stop reading from the far side.

    python3 pausable.py <port to forward to>

Prints the port it listens on, for one connection. `pause` and `resume` on
stdin. A small receive buffer, so that little fits between us and the router.
"""

import select
import socket
import sys

lst = socket.create_server(("127.0.0.1", 0))
print(lst.getsockname()[1], flush=True)
client, _ = lst.accept()
far = socket.socket()
far.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
far.connect(("127.0.0.1", int(sys.argv[1])))
paused = False
got = 0
while True:
    wait = [client, sys.stdin] + ([] if paused else [far])
    for s in select.select(wait, [], [])[0]:
        if s is sys.stdin:
            word = sys.stdin.readline().strip()
            if not word:
                sys.exit(0)
            paused = word == "pause"
            print(f"{word} after {got} bytes", flush=True)
            continue
        data = s.recv(16384)
        if not data:
            sys.exit(0)
        if s is far:
            got += len(data)
        (far if s is client else client).sendall(data)
