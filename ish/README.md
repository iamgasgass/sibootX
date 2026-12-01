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

## What's different in iSH

| | rootshell | iSH |
|---|---|---|
| **Pairing the first time** | Settings › Developer Mode › Pair with siboot | the same, after pointing Wi-Fi's DNS at the iPhone for a minute ([below](#pairing-in-ish)); or a pairing file |
| Keeping siboot running behind Safari | Location Diary Mode | **Location for iSH: Always** (siboot reads iSH's `/dev/location`) |
| Opening the page | rootshell opens Safari | the address is **copied**: paste it in Safari |
| The pairing code | a notification | in iSH's terminal and on the page |
| TLS (Apple, GitHub, anisette) | rootshell's (Network.framework) | siboot's own (rustls, Mozilla's and Apple's roots) |
| Speed | WebAssembly | emulated x86: signing and the upload take longer |

### Pairing in iSH

iSH pairs the iPhone by itself, as rootshell does: **Settings › Privacy &
Security › Developer Mode › Pair with siboot**, your passcode and siboot's
code. What's different is how Settings finds siboot.

Settings lists a host that announces `_remotepairing-pairable-host._tcp`
over Bonjour. rootshell sends that announcement as mDNS, which iOS allows
only with Apple's multicast entitlement (rootshell has it) or with the type
in the app's Info.plist; iSH has neither (its `iSH.entitlements` and
`Info.plist`, read 2026-12-01), and it can't share mDNS's port 5353 either,
so iOS refuses iSH's announcement. But Bonjour isn't only multicast:
mDNSResponder also browses the domains DNS points it to ("wide-area
Bonjour", DNS-SD over unicast DNS, RFC 6763), with ordinary DNS questions,
which any program may answer. So, for the minute pairing takes:

1. **Settings › Wi-Fi › ⓘ next to your network › Configure DNS › Manual.**
   Delete the servers there, **Add Server**: the address siboot shows (this
   iPhone's own), **Add Search Domain**: `siboot.home.arpa`. Save.
2. Back in Safari, **Start pairing**, then Settings › Privacy & Security ›
   Developer Mode › **Pair with siboot**, the passcode and the code.
3. siboot then says to set **Configure DNS** back to **Automatic**.

Meanwhile siboot, in iSH, is the iPhone's DNS server on port 53
([`src/pairing/dnssd.rs`](../rootshell/src/pairing/dnssd.rs)): it answers
`siboot.home.arpa` itself (the browse domain, then the pairing host's PTR,
SRV, TXT and A records, the same as rootshell's mDNS announcement) and
passes every other question on to the DNS servers the iPhone had (from
iSH's `/etc/resolv.conf`, saved the first time), so the internet keeps
working. Settings then dials siboot at the iPhone's Wi-Fi address (siboot's
pairing listener takes Wi-Fi connections; its page stays on the loopback),
and the pairing goes on exactly as in rootshell. siboot keeps answering DNS
until it quits, in case DNS isn't set back at once; set it back anyway,
since the iPhone has no DNS while iSH isn't running.

That siboot does all of this is tested in iSH's own emulator, against a
stand-in for Settings that finds siboot only through its DNS
([below](#whats-been-tested)). That **Settings browses the DNS search
domain** for pairable hosts, as Bonjour browsing does by default, is
mDNSResponder's documented behaviour, but it hasn't been seen on an iPhone
yet. If "Pair with siboot" doesn't show within a minute, turn Wi-Fi off and
on, and failing that use a **pairing file**:

- Tap **Import pairing file** on the pairing popup (or Tools › Pairing ›
  **Import pairing file**) and pick an `rp_pairing_file.plist` from Files:
  a RemotePairing file (`private_key`, `identifier`, `public_key`, the layout
  idevice and StikDebug read) made for this iPhone, by siboot in rootshell
  (Tools › Pairing › **Export pairing file**), SideStore, StikDebug,
  LiveContainer, SideInstaller, or idevice's tools on a computer. An older
  `.mobiledevicepairing` (lockdown) file won't do: siboot says so.

Either way the pairing is kept in `~/.siboot/rp_pairing_file.plist`, as in
rootshell, and isn't asked for again until the iPhone forgets it.

## Running it

Needs iOS 27 or later, Wi-Fi, Developer Mode on, iSH and
[LocalDevVPN](https://apps.apple.com/app/id6755608044) from the App Store,
and, the first time, a minute with Wi-Fi's DNS pointed at the iPhone
([above](#pairing-in-ish)).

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

The first time the terminal shows the same list; press Return. siboot copies
its page's address: open Safari, tap the address bar, paste and go. Pick the
app on the Install tab and tap **Install**; the first time, the pairing
popup says what to set ([above](#pairing-in-ish)), then sign in with your
Apple Account, and trust it in
Settings › General › VPN & Device Management after the first install. A free
account's apps last 7 days (**My apps** refreshes them); a paid team's last a
year.

[`install.sh`](install.sh) downloads [`bin/siboot-i586`](bin) (from jsDelivr
when GitHub doesn't answer), runs it only if it matches the SHA-256 the
script carries, keeps it at `~/.siboot/bin/siboot-i586` and puts the `siboot`
command in `/usr/local/bin`.

| Command | |
|---|---|
| `siboot` | Opens siboot (or, while it runs, prints its page's address again). |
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

The `ish` feature changes, against rootshell's build: pairing is found
through siboot's own DNS server (`src/pairing/dnssd.rs`, threads of its
own beside the runtime's one) and the pairing listener takes Wi-Fi
connections; sockets are the
system's (`src/rootshell/native.rs`, as in tests), with TLS in
`src/rootshell/tls.rs`; the page is opened through the clipboard and
notifications are terminal lines (`src/rootshell/osc.rs`); the background is
kept with `/dev/location` (`src/rootshell/keepalive.rs`); this iPhone's
Wi-Fi address, for the announcement, comes from the route iOS takes rather
than `ifconfig`, which iSH can't run (`src/mdns.rs`); sleeping is `poll`,
since iSH has no `clock_nanosleep` and std's `thread::sleep` panics there
(`rootshell::nap`); the words that name the
terminal say iSH (`rootshell::HOST`, and `host` in the page's state); and
`siboot update` reads `ish/install.sh` and `ish/bin/siboot-i586`. The
WebAssembly build for rootshell is unchanged: its dependency tree is the
same, its features the same.

## Tests

Rootshell's 81 tests and the DNS server's 3, three ways:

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

Pairing end to end: siboot running in iSH's emulator
(`SIBOOT_DEVICE=127.0.0.1:49152` passes its LocalDevVPN check), and
`src/pairing/settings_e2e.rs` playing Settings from outside: it taps Pair
again and Start pairing, finds the pairing host only through siboot's DNS,
connects to the address and port that gives, pairs as the fake iPhone with
the code the page shows, and checks the popup to set DNS back, the page
saying it's paired, and the host withdrawn:

```sh
SIBOOT_E2E_URL=http://127.0.0.1:<port>/<key>/ SIBOOT_E2E_DNS=127.0.0.1:53 \
  cargo test --no-default-features --features ish -- --ignored settings_
```

## What's been tested

- **1.0.0 for iSH** (December 2026), off an iPhone: 84 tests natively with
  `--features ish`, natively as the i586 binary, and 74 of them (all but the
  OpenSSL ones) as that binary inside iSH's own emulator, built for Linux from
  ish-app/ish's master. In that emulator:
  - **Pairing through DNS, end to end** (above): found as
    `<Wi-Fi address>:<port>` with siboot's TXT, paired, the popup to set DNS
    back, paired on the page, withdrawn from DNS; other names passed on to
    the upstream servers (UDP and TCP); quitting with the DNS threads waiting
    ends siboot cleanly and leaves the shell.
  - rustls reaching GitHub and Apple's sign-in server; siboot serving its
    page (ping, the page, its art, its state saying iSH; a wrong key answered
    404 and another Host 403) and the page drawn at iPhone size; importing a
    pairing file (a wrong one refused with its reason) and exporting it;
    Sources and Check for updates over TLS; `install.sh` under busybox: the
    download checked and installed, the `siboot` command, the second run up
    to date, a missing or tampered download refused and never run.
- Found and fixed on the way: iSH hands `SO_RCVTIMEO` to iOS untranslated,
  so a 32-bit program's receive time limit never takes and siboot's one
  thread would wait for ever on the first connection (siboot waits with
  `poll`); iSH has no `clock_nanosleep`, so `std::thread::sleep` panics
  (siboot naps with `poll`); the pairing listener has to take Wi-Fi
  connections, since Settings dials the address it's given.
- **Not yet run on an iPhone in iSH**: whether Settings lists a pairable
  host it finds through the DNS search domain; iSH's emulator on iOS (the
  same code as on Linux, but slower); `/dev/location` keeping siboot
  running; the clipboard; port 53 in iSH on iOS (iOS lets apps take ports
  under 1024 on every address, as macOS does since 10.14); and everything
  that needs the iPhone itself: the tunnel through LocalDevVPN, sign-in,
  signing, installing, refreshing, JIT. Those are rootshell's code
  unchanged, which is itself not yet run on an iPhone
  (../rootshell#whats-been-tested).
