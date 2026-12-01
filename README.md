<div align="center">

<img src="rootshell/assets/art/SibootLogo.png" alt="siboot X" width="120" />

# siboot X

**iLoader X from a terminal. Sideload straight from your iPhone. No PC, no certificate.**

[![Install](https://img.shields.io/badge/Install-siboot%20X-AC1A32?style=for-the-badge)](#how-to-use-it)
[![Version](https://img.shields.io/badge/version-1.0.0-AC1A32?style=for-the-badge)](rootshell#whats-been-tested)
[![Platform](https://img.shields.io/badge/platform-iOS%2027%2B-lightgrey?style=for-the-badge&logo=apple)](#requirements)
[![iLoader X](https://img.shields.io/badge/installs-iLoader%20X-AC1A32?style=for-the-badge)](https://github.com/iamgasgass/iLoaderX)

</div>

---

siboot X is a fork of [siboot by FrizzleM](https://github.com/FrizzleM/siboot) (1.0.1, via
[iamgasgass/siboot](https://github.com/iamgasgass/siboot) `120c3a5`) that installs
**[iLoader X](https://github.com/iamgasgass/iLoaderX)** instead of SideInstaller. It is not the
official siboot and is not affiliated with FrizzleM.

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

siboot X is one small program that runs in a free App Store terminal
([iSH](https://apps.apple.com/app/id1436902243) or [rootshell](https://apps.apple.com/app/id6755794662)).
It pairs the iPhone with itself, signs iLoader X with **your own Apple Account**, installs it onto the
iPhone it's running on, and then **hands iLoader X what it needs**:

- **the pairing file**, where iLoader X keeps it and marked imported, so iLoader X is paired from its
  first launch;
- **the certificate siboot X signed it with** (`handoff_certificate.p12`, its password beside it and in
  iLoader X's preferences), which iLoader X imports as soon as you sign in with the same Apple Account.
  Both then sign with one certificate, so on a free account neither revokes the other's.

It isn't only a bootstrapper. siboot X opens as a page in Safari, in iLoader X's garnet design, with
iLoader X's tools:

- **Install** iLoader X, SideStore, LiveContainer + SideStore, Madeira, AltStore, or any IPA from Files
  or a link, each signed and set up as iLoader X sets it up.
- **My apps** shows what siboot X installed and how many days each has left, and refreshes them.
- **Tools:** the pairing file (export it, or hand it to iLoader X, SideStore, LiveContainer, StikDebug and
  the rest), JIT, certificates, entitlements, every sideloaded app on the iPhone, and app sources, with
  [iLoader X's source](https://iamgasgass.github.io/iLoaderX/iloaderx.json) built in.

## Requirements

- An iPhone or iPad on **iOS 27 or later**
- Wi-Fi
- [LocalDevVPN](https://apps.apple.com/app/id6755608044) and either
  [iSH](https://apps.apple.com/app/id1436902243) or [rootshell](https://apps.apple.com/app/id6755794662)
  1.0.17 or earlier, all free on the App Store
- Your Apple Account (a free one works; it's never stored)

## How to use it

### In iSH (recommended)

Connect LocalDevVPN on Wi-Fi, then paste this into iSH and press Return:

```sh
wget -qO- https://raw.githubusercontent.com/iamgasgass/sibootX/main/ish/install.sh | sh
```

iOS doesn't let iSH show "Pair with siboot X" in Settings, so the first time siboot X asks for a
**pairing file**, made once by [LL Pair: Developer Mode](https://apps.apple.com/app/id6819981217),
SideStore or StikDebug, and imported on siboot X's page. **Location for iSH: Always** keeps it running
behind Safari. Details: [ish/README.md](ish#readme).

### In rootshell (1.0.17 or earlier)

1. **Turn on Developer Mode.** Settings › Privacy & Security › Developer Mode, then restart.
2. **Connect LocalDevVPN.** On Wi-Fi, open it and tap **Connect**.
3. **Set up rootshell.** In **Settings › General**, turn on **Location Diary Mode** and **Terminal
   Notifications**. In **Settings › Terminal**, turn on **Open Links from Programs**. Tap **Allow** when
   it asks for the local network.
4. **Run siboot X.** Paste this into rootshell and press Return:

   ```sh
   sh -c "$(curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/rootshell/install.sh)"
   ```

5. **Pair, the first time only.** Tap **Start pairing**, open **Settings › Privacy & Security ›
   Developer Mode**, tap **Pair with siboot X**, and enter your passcode and the 6-digit code siboot X
   shows.

The full walkthrough is in [rootshell/README.md](rootshell#readme).

### Then, in both

1. **Install iLoader X:** it's the first app on the Install tab. Tap **Install iLoader X**.
2. **Sign in** with your Apple Account email, password and verification code. siboot X keeps the
   sign-in Apple gives back, never the password.
3. **Trust it** the first time in **Settings › General › VPN & Device Management**.
4. **Open iLoader X** (the finished install has the button) and sign in with the **same** Apple Account:
   it imports siboot X's certificate by itself and is already paired. Then install SideStore or
   LiveContainer from iLoader X.

A free account's apps last 7 days (**My apps** refreshes them); a paid team's last a year. Later, type
`sibootx` in the terminal. `sibootx update` gets the newest build, `sibootx log` prints the log.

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
| iOS 27+ in iSH | ✅ Yes, with a pairing file the first time ([`ish/`](ish#readme)) |
| iOS 27+ in rootshell 1.0.17 or earlier | ✅ Yes |
| iOS 27+ in rootshell 1.0.18 (1 Dec 2026) or later | ❌ No: rootshell turned WebAssembly off and stopped sending multicast |
| iOS 26 and older | ❌ No: use [iLoader X's other ways](https://iamgasgass.github.io/iLoaderX/install.html) |

## Is siboot X safe?

**Your Apple Account goes only to Apple.** The password is sent to Apple's sign-in and nowhere else, and
is never saved. siboot X keeps only the sign-in token Apple gives back, and its log never holds an email,
a password or a code.

**No server, no analytics, no account.** There's nothing between your iPhone and Apple.

**The page is yours alone.** It's served on the iPhone's loopback under a random 128-bit key, and checks
every request's host and origin ([how](rootshell#how-the-page-is-kept-to-this-iphone-and-to-itself)).

**Checked before it runs.** The install lines check `sibootx.wasm` / `sibootx-i586` against the SHA-256
they carry, and run nothing that doesn't match.

## Project layout

| Path | What's in it |
| :-- | :-- |
| `rootshell/` | siboot X's Rust source; for rootshell a WebAssembly program (`bin/sibootx.wasm`), its page, and `install.sh` |
| `ish/` | siboot X for iSH: the same source built as a 32-bit x86 Linux program (`bin/sibootx-i586`), and its `install.sh` |
| `tools/icon/` | siboot X's icon and the tools' tiles, drawn in iLoader X's tool-tile design (`node tools/icon/render.mjs build/icon`, then `python3 tools/icon/build_assets.py build/icon`) |

Pushing `main` publishes siboot X: the install lines and `sibootx update` read `rootshell/install.sh`,
`rootshell/bin/sibootx.wasm`, `ish/install.sh` and `ish/bin/sibootx-i586` straight from it.

### Building

From `rootshell/`:

```sh
rustup target add wasm32-wasip1 i586-unknown-linux-musl
cargo build --release --target wasm32-wasip1
cp target/wasm32-wasip1/release/sibootx.wasm bin/
cargo build --release --target i586-unknown-linux-musl --no-default-features --features ish
cp target/i586-unknown-linux-musl/release/sibootx ../ish/bin/sibootx-i586
sha256sum bin/sibootx.wasm ../ish/bin/sibootx-i586   # into the install.sh files (and ish's SIZE)
```

`cargo test` and `cargo test --no-default-features --features ish` run the tests.

## Thanks

- [siboot](https://github.com/FrizzleM/siboot) by FrizzleM: what siboot X is a fork of (MIT)
- [iLoader X](https://github.com/iamgasgass/iLoaderX), and [SideInstaller](https://github.com/FrizzleM/SideInstaller)
  by FrizzleM, which iLoader X is a fork of
- [BariStore](https://github.com/barismd/BariStore): the rootshell engine (MIT,
  [notices](rootshell/THIRD_PARTY_NOTICES.md))
- [idevice](https://github.com/jkcoxson/idevice): device protocols (MIT)
- [StikDebug](https://github.com/StephenDev0/StikDebug): JIT
- SideStore, LiveContainer, AltStore and Madeira: the apps siboot X installs
- rootshell and [iSH](https://github.com/ish-app/ish): the terminals siboot X runs in

<div align="center">

**siboot X by [iamgasgass](https://github.com/iamgasgass)** · based on siboot by [FrizzleM](https://github.com/FrizzleM)

</div>
