"""Anisette made on the device by Apple's own macOS code.

`adid` is the macOS daemon that keeps a Mac's ADI identity. `Adi` loads it
into the interpreter in x86.py, answers the few system calls it makes
(system.py) and talks to it as AuthKit does. Nothing of Apple's is here: the
daemon is downloaded from Apple's own servers (source.py) and used only when
its SHA-256 is the expected one."""

from .daemon import Adi, AdiError, NOT_PROVISIONED  # noqa: F401
