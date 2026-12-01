# siboot for iSH

siboot, the same app as [in rootshell](../rootshell#readme), running in
[iSH](https://apps.apple.com/app/id1436902243) (free, App Store). It installs
SideInstaller, SideStore, LiveContainer + SideStore, Madeira, AltStore or any
IPA onto the iPhone it runs on, signed with your own Apple Account, and has
SideInstaller's tools: My apps and their refresh, pairing, JIT, certificates,
entitlements, sideloaded apps and sources. The page in Safari, its tabs and
its install steps are rootshell's, word for word, apart from what this page
says differs.

It's built from the same source as rootshell's (`../rootshell`, with
`--features ish`): one 32-bit x86 Linux program, `bin/siboot-i586`, since iSH
runs Alpine Linux for x86 by emulating it.

> [!IMPORTANT]
> **rootshell 1.0.18** (App Store, 1 December 2026) turned WebAssembly off in
> its iOS shell and stopped sending multicast (its CHANGELOG, "Local
> Networking on iPhone and iPad"; App Store Review Guideline 2.5.2). siboot
> for rootshell doesn't run in it, so on an iPhone kept up to date iSH is
> where siboot runs.

## What's different in iSH

| | rootshell (1.0.17 and earlier) | iSH |
|---|---|---|
| **Pairing the first time** | Settings › Developer Mode › Pair with siboot | **a pairing file**, imported once ([below](#pairing-in-ish)) |
| Keeping siboot running behind Safari | Location Diary Mode | **Location for iSH: Always** (siboot reads iSH's `/dev/location`) |
| Opening the page | rootshell opens Safari | tap **Tap here to open siboot** in iSH (the address is also copied, to paste) |
| TLS (Apple, GitHub, anisette) | rootshell's (Network.framework) | siboot's own (rustls, Mozilla's and Apple's roots) |
| Speed | WebAssembly | emulated x86: signing and the upload take longer |

### Pairing in iSH

Settings › Privacy & Security › Developer Mode lists "Pair with …" for a
host that announces `_remotepairing-pairable-host._tcp` on the local network.
iOS lets an app send that announcement only with Apple's multicast
entitlement, or for a Bonjour type its Info.plist declares. iSH has neither
(its `iSH.entitlements` and `Info.plist`, read 2026-12-01), a program in iSH
can't reach the system's Bonjour daemon (iSH's Unix sockets stay inside
iSH), and it can't share mDNS's port 5353. So iOS refuses siboot's
announcement in iSH, and "Pair with siboot" can't show.

The first time, siboot asks for a **pairing file** instead, made once by an
app that can announce:

1. **[LL Pair: Developer Mode](https://apps.apple.com/app/id6819981217)**
   (free, App Store, iOS 27). Pair in Settings › Privacy & Security ›
   Developer Mode as it shows, then save its pairing file to Files (saving
   the file is a one-time purchase in LL Pair).
2. In siboot, tap **Import pairing file** on the pairing popup (or Tools ›
   Pairing › **Import pairing file**) and pick the file.

Any RemotePairing file made for this iPhone works: an `rp_pairing_file.plist`
with `private_key`, `public_key`, `identifier` (and `alt_irk`), the layout of
idevice's `RpPairingFile`, which siboot also writes. So does the one SideStore,
StikDebug or siboot in rootshell 1.0.17 or earlier (Tools › Pairing ›
**Export pairing file**) made. An older `.mobiledevicepairing` (lockdown)
file won't do, and siboot says so. Importing needs no LocalDevVPN.

The pairing is kept in `~/.siboot/rp_pairing_file.plist`, as in rootshell,
and isn't asked for again until the iPhone forgets it (Developer Mode turned
off, or Settings › General › Transfer or Reset › Reset Location & Privacy).

**What was tried.** siboot 1.0.0 for iSH (1 December 2026) let Settings
find "Pair with siboot" through unicast DNS-SD: the iPhone's Wi-Fi DNS
pointed at the iPhone, with the search domain `siboot.home.arpa`, and siboot
answered on port 53. On an iPhone, DNS reached siboot and the search domain
was used (iOS asked for `_aaplcache._tcp.siboot.home.arpa`), but Settings
never asked for the pairable host there: it looks on the local link only.
That way is gone. What stays: if an iPhone's DNS still points at itself from
that version, siboot says so at start, answers DNS meanwhile, and resolves
its own lookups through the servers the iPhone had
([`src/pairing/dnssd.rs`](../rootshell/src/pairing/dnssd.rs)). Set it back
anyway: Settings › Wi-Fi › ⓘ › Configure DNS › **Automatic**.

## Running it

Needs iOS 27 or later, Wi-Fi, Developer Mode on, iSH and
[LocalDevVPN](https://apps.apple.com/app/id6755608044) from the App Store,
and, the first time, a pairing file ([above](#pairing-in-ish)).

1. **Developer Mode: On** (Settings › Privacy & Security › Developer Mode,
   then Restart).
2. **LocalDevVPN:** on Wi-Fi, open it and tap **Connect**.
3. **Location for iSH: Always.** iSH asks the first time siboot starts; or
   Settings › Privacy & Security › Location Services › iSH. It's what keeps
   siboot running while you're in Safari, Files or Settings. siboot reads
   the location only to stay awake: nothing is kept or sent.
4. **Local Network:** tap **Allow** when iSH asks.
5. In iSH, paste this and press Return:

   ```sh
   wget -qO- https://raw.githubusercontent.com/iamgasgass/siboot/main/ish/install.sh | sh
   ```

   Where GitHub is blocked:

   ```sh
   wget -qO- https://fastly.jsdelivr.net/gh/iamgasgass/siboot@main/ish/install.sh | sh
   ```

The first time the terminal shows the same list; press Return. Tap **Tap
here to open siboot** (or paste the copied address in Safari). Pick the app
on the Install tab and tap **Install**; the first time, the pairing popup asks
for the pairing file, then sign in with your Apple Account, and trust it in
Settings › General › VPN & Device Management after the first install. A free
account's apps last 7 days (**My apps** refreshes them); a paid team's last a
year.

While siboot runs it has iSH's terminal: what you type there isn't run. Its
log is in its Settings › **Show log** (**Copy** to share it); or quit siboot
and type `siboot log`.

[`install.sh`](install.sh) downloads [`bin/siboot-i586`](bin) (from jsDelivr
when GitHub doesn't answer), runs it only if it matches the SHA-256 the
script carries, keeps it at `~/.siboot/bin/siboot-i586` and puts the `siboot`
command in `/usr/local/bin`.

| Command | |
|---|---|
| `siboot` | Opens siboot. |
| `siboot update` | Puts the published build in place of this one (also About › Check for updates). |
| `siboot log` | Prints siboot's log. |
| `siboot --version` | Its version. |

siboot runs in iSH until it's quit: Settings › **Quit siboot**, Ctrl-C, or
ten minutes with neither the page open nor anything running.

### Behind a network that inspects TLS

siboot trusts Mozilla's root certificates and Apple's. Put any other root a
network needs, as PEM, in `~/.siboot/extra-ca.pem`.

## Building

From `../rootshell`:

```sh
rustup target add i586-unknown-linux-musl
cargo build --release --target i586-unknown-linux-musl --no-default-features --features ish
cp target/i586-unknown-linux-musl/release/siboot ../ish/bin/siboot-i586
sha256sum ../ish/bin/siboot-i586   # into install.sh's SHA256, the size into SIZE
```

Why i586 and these flags (`../rootshell/.cargo/config.toml`): iSH's CPUID
says the CPU has SSE2, and iSH emulates only part of SSE. So siboot for iSH
is built for i586 (x87, no SSE at all), every crypto crate that would pick
SIMD or AES-NI code by CPUID is held to its portable code (`aes_force_soft`,
`polyval_force_soft`, `chacha20_force_soft`, `sha1_backend` and
`sha2_backend` soft, curve25519-dalek serial), inflating is miniz_oxide's
rather than zlib-rs's (which also picks SIMD by CPUID: the `zlib-rs` feature,
on for rootshell, off here) and TLS is rustls with RustCrypto's pure-Rust
provider, no assembly. It's a static musl binary: iSH needs no package.

The `ish` feature changes, against rootshell's build: pairing is a file
import (`app.rs`, `pairing_question`); sockets are the system's
(`src/rootshell/native.rs`, as in tests), with TLS in `src/rootshell/tls.rs`
and receive time limits waited for with `poll` (iSH hands `SO_RCVTIMEO` to
iOS untranslated, and a 32-bit timeval isn't iOS's); the page is opened by a
tapped OSC 8 link (iSH's hterm opens it in Safari) and the clipboard, and
notifications are terminal lines (`src/rootshell/osc.rs`); the background is
kept with `/dev/location` (`src/rootshell/keepalive.rs`); sleeping is
`poll`, since iSH has no `clock_nanosleep` and std's `thread::sleep` panics
there (`rootshell::nap`); a name the system's DNS can't resolve is asked of
the DNS servers the iPhone had (`src/pairing/dnssd.rs`); the words that
name the terminal say iSH (`rootshell::HOST`, and `host` in the page's
state); and `siboot update` reads `ish/install.sh` and
`ish/bin/siboot-i586`. The WebAssembly build for rootshell is unchanged: its
dependency tree is the same, its features the same.

## Tests

Rootshell's 81 tests and 3 of the DNS code, three ways:

```sh
cargo test --no-default-features --features ish
cargo test --release --target i586-unknown-linux-musl --no-default-features --features ish
```

and inside iSH's own emulator, built for Linux from
[ish-app/ish](https://github.com/ish-app/ish) (`meson setup build && ninja -C
build ish`; `-r` runs a folder as the root file system), skipping those that
start OpenSSL, as the WebAssembly run in rootshell's worker does (under a
shell, as in the app: iSH's Linux build crashes when PID 1 exits with
threads blocked, which can't happen in the app):

```sh
mkdir -p root/bin root/tmp && cp target/i586-unknown-linux-musl/release/deps/siboot-<hash> root/bin/siboot-tests
cd root && ../ish/build/ish -r . /bin/sh -c '/bin/siboot-tests --test-threads=1 --skip openssl \
  --skip csr_verifies --skip signature_in_one_pass --skip redirects_chunks --skip a_lost_connection \
  --skip signs_and_packs --skip opens_ours_and_openssls'
```

## What's been tested

- **On an iPhone in iSH** (iOS 27, 1 December 2026): siboot starts, serves
  its page to Safari, and keeps running behind it (`/dev/location`: "iSH's
  location is on"); its DNS server answered the iPhone. Settings never asked
  for the pairable host in the DNS search domain, which is why pairing is a
  file now.
- **1.0.1 for iSH**, off an iPhone: 84 tests natively with `--features ish`,
  natively as the i586 binary, and 74 of them (all but the OpenSSL ones) as
  that binary inside iSH's own emulator. In that emulator: the pairing popup
  with no LocalDevVPN, **Import pairing file** through the page's file picker
  with an idevice-layout `rp_pairing_file.plist`, paired on the page (a wrong
  file refused with its reason); the tappable OSC 8 link; rustls reaching
  GitHub and Apple's sign-in server; the page (ping, page, art, state saying
  iSH; a wrong key answered 404 and another Host 403); Sources and Check for
  updates over TLS; `siboot update` with the system's DNS not answering;
  `install.sh` under busybox: the download checked and installed, the
  `siboot` command, the second run up to date, a missing or tampered download
  refused and never run.
- **Not yet run on an iPhone in iSH**: a file from LL Pair (its format isn't
  published; on iOS 27 a device-made pairing is a RemotePairing identity, the
  layout siboot reads, and siboot says so if it isn't); and everything that
  needs the paired iPhone: the tunnel through LocalDevVPN, sign-in, signing,
  installing, refreshing, JIT. Those are rootshell's code unchanged, which is
  itself not yet run on an iPhone (../rootshell#whats-been-tested).
