"""Direct Connection's stand-ins from the a-Shell build's tests (ashell/tests/test_direct.py), for the Node tests.

    direct_remote.py pairing PUBLIC_KEY_HEX     the RemotePairing service, for any number of connections
    direct_remote.py tunnel [refuse] [noconsent] [code]   the untrusted tunnel service, for one
                                                ("code": it expects another one)

Prints its port; "tunnel" then prints one JSON line when it is done: the host paired with, the sequence numbers, error.
It ends with its standard input."""
import json
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "..", "ashell"), os.path.join(HERE, "..", "..", "..", "ashell", "tests")]
os.environ.setdefault("SIBOOTX_HOME", os.path.join(HERE, ".scratch"))

import test_direct  # noqa: E402

if sys.argv[1] == "pairing":
    d = test_direct.PairingService(bytes.fromhex(sys.argv[2]))
    print(d.port, flush=True)
    sys.stdin.read()
    os._exit(0)

listener = socket.create_server(("127.0.0.1", 0))
print(listener.getsockname()[1], flush=True)
conn, _ = listener.accept()
unused = socket.socket()
test_direct.socket.socketpair = lambda: (unused, conn)
opts = sys.argv[2:]
t = test_direct.TunnelService(refuse="refuse" in opts, consent="noconsent" not in opts,
                              code=b"123456" if "code" in opts else b"000000")
t.join(30)
host = {str(k): v.hex() for k, v in (t.host or {}).items()}
print(json.dumps({"host": host, "irk": t.irk.hex(), "error": repr(t.error) if t.error else None,
                  "sequence": [e["sequenceNumber"] for e in t.envelopes]}), flush=True)
sys.stdin.read()
