<div align="center">

<img src="ashell/sibootx/assets/SibootLogo.png" alt="siboot X" width="120" />

# siboot X

**iLoader X from a terminal. Sideload straight from your iPhone. No PC, no certificate.**

[![Install](https://img.shields.io/badge/Install-siboot%20X-AC1A32?style=for-the-badge)](#how-to-use-it)
[![Version](https://img.shields.io/badge/version-2.0.0-AC1A32?style=for-the-badge)](ashell#whats-been-tested)
[![Platform](https://img.shields.io/badge/platform-iOS%2027%2B-lightgrey?style=for-the-badge&logo=apple)](#requirements)
[![Runs in](https://img.shields.io/badge/runs%20in-a--Shell-orange?style=for-the-badge)](https://apps.apple.com/app/id1473805438)
[![iLoader X](https://img.shields.io/badge/installs-iLoader%20X-AC1A32?style=for-the-badge)](https://github.com/iamgasgass/iLoaderX)

</div>

---

**siboot X** ([iamgasgass/sibootX](https://github.com/iamgasgass/sibootX)) is a fork of
[siboot by FrizzleM](https://github.com/FrizzleM/siboot), kept up to date with it (siboot 2.0.0,
`c1a963e`), that installs **[iLoader X](https://github.com/iamgasgass/iLoaderX)** instead of
SideInstaller. It is not the official siboot and is not affiliated with FrizzleM.

> [!CAUTION]
> **Only run siboot X from its official source.**
>
> siboot X asks for your Apple Account email and password. Anyone can fork this code, add a line that
> uploads them to their own server, and pass it around under the same name with a different address in
> its install line.
>
> - **Repository:** https://github.com/iamgasgass/sibootX
> - **Install lines:** the ones [below](#how-to-use-it), which download from
>   `raw.githubusercontent.com/iamgasgass/sibootX` (or jsDelivr's copy of it, `@iamgasgass/sibootX`)
>
> If the address in a line isn't `iamgasgass/sibootX`, it isn't siboot X.

---

## What it is

[iLoader X](https://github.com/iamgasgass/iLoaderX) installs SideStore and LiveContainer on an iPhone
without a PC. But iLoader X is itself a sideloaded app, so something has to install it first. On
iOS 27 that something can be siboot X.

siboot X is one small program that runs in [a-Shell](https://apps.apple.com/app/id1473805438), a free
terminal on the App Store (or in [iSH](https://apps.apple.com/app/id1436902243)). It pairs the iPhone
with itself, signs iLoader X with **your own Apple Account**, installs it onto the iPhone it's running
on, and then **hands iLoader X what it needs**:

- **the pairing file**, where iLoader X keeps it and marked imported, so iLoader X is paired from its
  first launch;
- **the certificate siboot X signed it with** (`handoff_certificate.p12`, its password beside it and in
  iLoader X's preferences), which iLoader X imports as soon as you sign in with the same Apple Account.
  Both then sign with one certificate, so on a free account neither revokes the other's.

It isn't only a bootstrapper. siboot X opens as a page, in iLoader X's garnet design, with iLoader X's
tools:

- **Install** iLoader X, SideStore, LiveContainer + SideStore, Madeira, AltStore, or any IPA from Files
  or a link, each signed and set up as iLoader X sets it up.
- **My apps** shows what siboot X installed and how many days each has left, and refreshes them.
- **Tools:** the pairing file (export it, or hand it to iLoader X, SideStore, LiveContainer, StikDebug and
  the rest), JIT, certificates, entitlements, every sideloaded app on the iPhone, and app sources, with
  [iLoader X's source](https://iamgasgass.github.io/iLoaderX/iloaderx.json) built in.

## Requirements

- An iPhone or iPad on **iOS 27 or later**
- Wi-Fi
- [a-Shell](https://apps.apple.com/app/id1473805438) (or [iSH](https://apps.apple.com/app/id1436902243))
  and [LocalDevVPN](https://apps.apple.com/app/id6755608044), all free on the App Store
- Your Apple Account (a free one works; it's never stored)

## How to use it

### In a-Shell (recommended)

1. **Turn on Developer Mode.** Settings › Privacy & Security › Developer Mode, then restart. Not
   there yet? It appears once siboot X is waiting to pair, so turn it on then.
2. **Connect LocalDevVPN.** On Wi-Fi, open it and tap **Connect**.
3. **Run siboot X.** Paste this into a-Shell and press Return:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/ashell/install.sh | sh
   ```

   It installs siboot X and opens it. Tap **Allow** when a-Shell asks for the local network.
4. **Pair, the first time only.** Tap **Start pairing**: a Picture in Picture keeps siboot X running
   while you're in Settings, and shows the code. Open **Settings › Privacy & Security › Developer
   Mode**, scroll to the bottom, tap **Pair with siboot X**, and enter your passcode and the 6-digit
   code. Then go back to a-Shell.

Keep a-Shell open while siboot X works: iOS stops it in the background. The full walkthrough is in
[ashell/README.md](ashell#readme).

### In iSH

Connect LocalDevVPN on Wi-Fi, then paste this into iSH and press Return:

```sh
wget -qO- https://raw.githubusercontent.com/iamgasgass/sibootX/main/ish/install.sh | sh
```

Pairing works as in a-Shell: tap **Start pairing**, then **Pair with siboot X** in Settings › Privacy &
Security › Developer Mode (siboot X announces it by unicast and broadcast, as siboot 2.0.0 does in
a-Shell). **Location for iSH: Always** keeps it running behind Safari. On a network where that doesn't
show, **Import pairing file** (from [LL Pair: Developer Mode](https://apps.apple.com/app/id6819981217),
SideStore or StikDebug) still works. Details: [ish/README.md](ish#readme).

### Then, in both

1. **Install iLoader X:** it's the first app on the Install tab. Tap **Install iLoader X**.
2. **Sign in** with your Apple Account email, password and verification code. siboot X keeps the
   sign-in Apple gives back, never the password.
3. **Trust it** the first time in **Settings › General › VPN & Device Management**.
4. **Open iLoader X** (the finished install has the button) and sign in with the **same** Apple Account:
   it imports siboot X's certificate by itself and is already paired. Then install SideStore or
   LiveContainer from iLoader X.

A free account's apps last 7 days (**My apps** refreshes them); a paid team's last a year. Later, type
`sibootx` in the terminal. `sibootx update` gets the newest build.

### Where GitHub is blocked

The install lines fall back to jsDelivr when `raw.githubusercontent.com` doesn't answer, and siboot X
keeps each download, so later installs work even when GitHub can't be reached.

## What it installs

| App | From | Handed over after the install |
| --- | --- | --- |
| **iLoader X** | [its latest GitHub release](https://github.com/iamgasgass/iLoaderX/releases/latest) (`iLoaderX.ipa`) | the pairing file and the signing certificate |
| SideStore | GitHub, stable or nightly | the pairing file, anisette server and certificate, so it refreshes itself |
| LiveContainer + SideStore | GitHub, stable or nightly | the same, plus LiveContainer's certificate link |
| Madeira | its releases, or its newest build of main | the pairing file and signing account |
| AltStore | apps.altstore.io, for this iOS | the pairing file |
| Any IPA | Files or a link | as above, when it's one of these |

## Compatibility

| | Is it compatible? |
| --- | --- |
| iOS 27+ in a-Shell | ✅ Yes ([`ashell/`](ashell#readme)) |
| iOS 27+ in iSH | ✅ Yes: pairs as in a-Shell, or with a pairing file ([`ish/`](ish#readme)) |
| iOS 27+ in a current rootshell | ❌ No: rootshell turned WebAssembly off ([`rootshell/`](rootshell#readme), discontinued) |
| iOS 26 and older | ❌ No: use [iLoader X's other ways](https://iamgasgass.github.io/iLoaderX/install.html) |

## Is siboot X safe?

**Your Apple Account goes only to Apple.** The password is sent to Apple's sign-in and nowhere else, and
is never saved. siboot X keeps only the sign-in token Apple gives back, and its log never holds an email,
a password or a code.

**No server, no analytics, no account.** There's nothing between your iPhone and Apple.

**The page is yours alone.** It's served on the iPhone's loopback under a random 128-bit key, and checks
every request's host and origin ([how](ashell#how-the-page-is-kept-to-this-iphone-and-to-itself)).

**Checked before it runs.** The install lines check `sibootx.zip`, `sibootx-i586` and `sibootx.wasm`
against the SHA-256 they carry, and run nothing that doesn't match.

## Project layout

| Path | What's in it |
| :-- | :-- |
| `ashell/` | siboot X 2.0.0 for a-Shell: a Python package (`sibootx/`), built into `bin/sibootx.zip` by `build.py`, its page, tests and `install.sh` |
| `ish/` | siboot X for iSH: the rootshell source built as a 32-bit x86 Linux program (`bin/sibootx-i586`), and its `install.sh` |
| `rootshell/` | siboot X's Rust source; for rootshell a WebAssembly program (`bin/sibootx.wasm`), discontinued there |

Pushing `main` publishes siboot X: the install lines and `sibootx update` read each folder's
`install.sh` and its build in `bin/` straight from it.

### Building

```sh
python3 ashell/build.py          # ashell/bin/sibootx.zip, its SHA-256 into ashell/install.sh
cd ashell && for t in tests/test_*.py; do python3 -I "$t"; done
```

The Rust builds (iSH and rootshell), from `rootshell/`:

```sh
rustup target add wasm32-wasip1 i586-unknown-linux-musl
cargo build --release --target wasm32-wasip1
cp target/wasm32-wasip1/release/sibootx.wasm bin/
cargo build --release --target i586-unknown-linux-musl --no-default-features --features ish
cp target/i586-unknown-linux-musl/release/sibootx ../ish/bin/sibootx-i586
sha256sum bin/sibootx.wasm ../ish/bin/sibootx-i586   # into the install.sh files (and ish's SIZE)
```

## Thanks

- [siboot](https://github.com/FrizzleM/siboot) by FrizzleM: what siboot X is a fork of (MIT)
- [iLoader X](https://github.com/iamgasgass/iLoaderX), and [SideInstaller](https://github.com/FrizzleM/SideInstaller)
  by FrizzleM, which iLoader X is a fork of
- [BariStore](https://github.com/barismd/BariStore): the a-Shell and rootshell engine (MIT,
  [notices](ashell/THIRD_PARTY_NOTICES.md))
- [idevice](https://github.com/jkcoxson/idevice): device protocols (MIT)
- [StikDebug](https://github.com/StephenDev0/StikDebug): JIT
- SideStore, LiveContainer, AltStore and Madeira: the apps siboot X installs
- [a-Shell](https://github.com/holzschu/a-shell) and [iSH](https://github.com/ish-app/ish): the terminals
  siboot X runs in

<div align="center">

**siboot X by [iamgasgass](https://github.com/iamgasgass)** · based on siboot by [FrizzleM](https://github.com/FrizzleM)

</div>
