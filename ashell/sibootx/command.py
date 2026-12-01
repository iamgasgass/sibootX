#!/usr/bin/env python3
"""The `sibootx` command. The install line and `sibootx update` write this file
to ~/Documents/bin/sibootx (a-Shell looks for commands in ~/Documents/bin and
runs a file that starts with `#!` through the interpreter it names); it runs
the build ~/Documents/.sibootx/app/current names, a zip Python imports the
`sibootx` package from."""

import os
import sys

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".sibootx", "app")


def build():
    """The installed build's zip, or "" when there's none."""
    try:
        with open(os.path.join(APP, "current"), encoding="utf-8") as f:
            name = f.read().strip()
    except OSError:
        return ""
    path = os.path.join(APP, name)
    return path if name.startswith("sibootx-") and os.path.isfile(path) else ""


if not build():
    print("siboot X isn't installed whole. Paste its install line again:")
    print("curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/ashell/install.sh | sh")
    sys.exit(1)
sys.path.insert(0, build())
from sibootx import launcher  # noqa: E402

sys.exit(launcher.run(sys.argv[1:], build))
