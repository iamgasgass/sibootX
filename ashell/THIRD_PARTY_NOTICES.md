# Third-party notices

## BariStore

The page's tab bar (`sibootx/web.html`: its CSS, the glass lens and sliding it with a
finger) is BariStore's, from `baristore/page.html` at BariStore 1.3.2 (`24d6ae6`),
under the same MIT licence below, in siboot X's colours and with its tabs.

Most of this program's engine is [BariStore](https://github.com/barismd/BariStore)'s
code for a-Shell, from its `ashell` branch at 1.2.4-alpha.6 (2026-12-01), in
Python, under the MIT licence below: `sibootx/apple`, `sibootx/device` (JIT and
its XPC included), `sibootx/pairing` (the pairable host, its ways to
mDNSResponder, the pairing flow), `sibootx/sign` (the .p12 reader and writer
included), `crypto.py`, `der.py`, `srp.py`, `http.py`, `log.py`, `state.py`,
`held.py`, `ashell.py`, `launcher.py`, `certs/`, and the tests that came with
it (`tests/` but `test_siboot.py` and `test_install.py`, with
`tests/peers/`); `app.py`, `main.py`, `web.py` and the page's Picture in
Picture follow its `app.py`, `main.py`, `web.py` and `page.html`. siboot X
changed it where it differs from a store: its names, `~/Documents/.sibootx`,
the certificate's machine name ("sibootx"), the anisette server chosen in a
file of its own, HTTP requests that can leave a redirect unfollowed,
lockdownd's values, the iPhone's profiles and AMFI's Developer Mode switch,
capabilities other than Increased Memory Limit, the certificate looked up by
its key, and without BariStore's pairing-tool import and its store.

siboot X 2.1.0 ports what BariStore 1.3.2 (`24d6ae6`) has beyond that, under
the same licence: `sibootx/icons.py`, `png.py` and `doctor.py`; `sign/bundle.py`
whole (an app's icon, extensions left out, LiveContainer copies, a picture of
the user's as an app's icon); `enterprise.py`; and, following its `app.py`,
`web.py` and `page.html`, Settings (appearance, anisette servers of the user's,
install options, storage, the log and its checks, Shortcuts, Reset), the
certificate import, an app's options and Sign again, updates from sources and
their tracks, Install to LiveContainer (its `Share`), `sibootx refresh` and
`sibootx openjit`, and JIT scripts per app. siboot X 2.2.0 adds `switch.py` (taking BariStore's
switch files too) and, following its `app.py`, LiveContainer given the
certificate, deleted apps forgotten and the newer build listed in Updates. siboot X 2.3.0 takes
BariStore 1.3.3 (`c0b19f9`): `sibootx/awake.py`, and its changes to
`device/` (the pairing service looked for, the heartbeat, JIT served as
StikDebug serves it), `pairing/mdns.py`, `sign/` (the JIT requests in an
app's code), `icons.py`, `doctor.py` and `enterprise.py`, with the tests
`tests/test_device.py`, `test_icons.py` and `test_png.py`. BariStore's own notices
(`THIRD_PARTY_NOTICES.md` on its `ashell` branch) say which projects its code
reads protocols and behaviour from, a-Shell's source among them; siboot X adds
none.

```
MIT License

Copyright (c) 2026 BariStore contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

siboot's own parts (`sibootx/app.py`, `catalog.py`, `install.py`,
`handoff.py`, `sources.py`, `update.py`, `command.py`, `main.py`, `web.py`,
`web.html`, `build.py`, `install.sh`, `tests/test_siboot.py`,
`tests/test_install.py`) are [siboot by FrizzleM](https://github.com/FrizzleM/siboot)'s
rootshell build written again in Python for a-Shell (siboot 2.0.0, `c1a963e`),
MIT. siboot X's changes to them are MIT too. So are siboot 2.4.0's
(`8ca90ee`, MIT): its Import pairing file, the two kinds of record, the
lockdown route through lockdownd's heartbeat and CoreDeviceProxy, and the
personalized disk image below iOS 26.4 (`pairing/imported.py`,
`device/lockdown.py`, `device/jit.py`, `tests/test_import.py`), taken into
siboot X 2.10.0 and written again in JavaScript for Node.js Lab and in Rust
for iSH.

## iLoader X

siboot X installs [iLoader X](https://github.com/iamgasgass/iLoaderX) (a fork of
SideInstaller) where siboot installs SideInstaller, and hands it its pairing
and certificate where iLoader X reads them (`handoff.py`), as iLoader X for
rootshell does. The page's garnet colours are iLoader X's (its `Theme.swift`).
`AppLogo` is iLoader X's own logo (its `Assets.xcassets`). The rest of the art in
`sibootx/assets/` (`SibootLogo` and the tools' tiles) is
siboot's own, exactly as siboot has it, recoloured to iLoader X's garnet (each
pixel's hue turned 120°, its saturation, brightness and alpha kept).
siboot X downloads iLoader X's own releases from its GitHub releases; it
doesn't redistribute them.

## SideInstaller

siboot (and so siboot X) is [SideInstaller by FrizzleM](https://github.com/FrizzleM/SideInstaller)
from a terminal, and takes from it what the rootshell build does
([`../rootshell/THIRD_PARTY_NOTICES.md`](../rootshell/THIRD_PARTY_NOTICES.md),
with SideInstaller's licence): its design (the page), and how it installs,
signs and sets up each app and what it hands each one (`catalog.py`,
`install.py`, `handoff.py`, `app.py`). siboot X does not download or install
SideInstaller: it installs iLoader X in its place (above).

## What it runs on

a-Shell's own Python (3.13) and its standard library, and `cryptography`
(Apache-2.0 OR BSD-3-Clause), which a-Shell ships (3.4.8): nothing is
installed with pip, and no library is carried here. TLS to the web is
Python's `ssl`; the tunnel's TLS-PSK is BariStore's own.

Test-only (not in the program): `tests/peers/smolpeer` uses `smoltcp` (0BSD) as
a TCP peer; `tests/peers/oracle` builds the rootshell build's SRP, SipHash and
OPACK code with `num-bigint`, `sha2`, `rand` and `plist` (MIT OR Apache-2.0).
OpenSSL checks the TLS-PSK client, the PKCS#12 files, the CSR and the
signatures.

## Apple certificates (`sibootx/certs/`)

Apple Root CA, Apple Root CA - G3 and the Apple Worldwide Developer Relations
intermediates G2–G6: Apple's public CA certificates, to complete code-signing
chains and to trust Apple's servers.
