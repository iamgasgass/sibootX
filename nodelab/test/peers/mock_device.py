"""The a-Shell build's stand-in iPhone (ashell/tests/test_device.py's
MockDevice), run for the Node tests: argv[1] is the host public key (hex)
the device knows. Prints its port, then, when it is done, one JSON line:
verified, error, the first tunnel packet (hex)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "..", "ashell"), os.path.join(HERE, "..", "..", "..", "ashell", "tests")]
os.environ.setdefault("SIBOOTX_HOME", os.path.join(HERE, ".scratch"))

import test_device  # noqa: E402

d = test_device.MockDevice(bytes.fromhex(sys.argv[1]))
print(d.port, flush=True)
d.start()
d.join(30)
print(json.dumps({"verified": d.verified, "error": repr(d.error) if d.error else None,
                  "first": d.first_packet.hex() if d.first_packet else None}), flush=True)
