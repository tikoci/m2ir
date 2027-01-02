# cspell:ignore RCVBUF
"""TCP forwarder that can stop reading from the far side.

    python3 pausable.py <port to forward to>

Prints the port it listens on, for one connection. `pause`, `resume` and
`state` on stdin; each is answered with one line, which also tells when the far
side had ended the connection. What the client sends after that is dropped. A small receive buffer, so that little fits between us and the router.
"""

import json
import select
import socket
import sys
import time

server = socket.create_server(("127.0.0.1", 0))
print(server.getsockname()[1], flush=True)
client, _ = server.accept()
far = socket.socket()
far.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
far.connect(("127.0.0.1", int(sys.argv[1])))
paused = False
got = 0
ended = None
while True:
    wait = [client, sys.stdin] + ([] if paused or ended else [far])
    for s in select.select(wait, [], [])[0]:
        if s is sys.stdin:
            word = sys.stdin.readline().strip()
            if not word:
                sys.exit(0)
            if word != "state":
                paused = word == "pause"
            print(json.dumps({"bytes": got, "ended": ended}), flush=True)
            continue
        try:
            data = s.recv(16384)
            if s is client:
                if not data:
                    sys.exit(0)
                if not ended:
                    far.sendall(data)
                continue
            if not data:
                ended = ended or {"at": time.time(), "how": "closed"}
                continue
        except OSError as e:
            ended = ended or {"at": time.time(), "how": type(e).__name__}
            continue
        got += len(data)
        client.sendall(data)
