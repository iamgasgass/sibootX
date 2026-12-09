"""The a-Shell build's stand-in for the device's side of pairing
(ashell/tests/mock_pairing_device.py), run for the Node tests: argv host,
port. Starts pair-setup (handshake, M1), prints "M1", reads the code from a
line of stdin, finishes (M2-M6, the host's M6 signature checked) and prints
one JSON line: the host's identifier, public key and info, or the error."""
import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "..", "ashell"), os.path.join(HERE, "..", "..", "..", "ashell", "tests")]

import mock_pairing_device  # noqa: E402


def plain(v):
    if isinstance(v, bytes):
        return {"hex": v.hex()}
    if isinstance(v, dict):
        return {k: plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [plain(x) for x in v]
    return v


d = mock_pairing_device.Device(sys.argv[1], int(sys.argv[2]))
try:
    handshake = d.start()
    print("M1", flush=True)
    code = sys.stdin.readline().strip()
    result = d.finish(code)
    result["handshake"] = handshake
    print(json.dumps(plain(result)), flush=True)
except Exception as e:  # noqa: BLE001
    print(json.dumps({"exception": repr(e)}), flush=True)
finally:
    d.close()
