<div align="center">

<img src="ashell/sibootx/assets/SibootLogo.png" alt="siboot X" width="120" />

# siboot X

**iLoader X from a terminal. Sideload straight from your iPhone. No PC, no certificate.**

[![Install](https://img.shields.io/badge/Install-siboot%20X-AC1A32?style=for-the-badge)](#how-to-use-it)
[![Version](https://img.shields.io/badge/a--Shell-2.11.2-AC1A32?style=for-the-badge)](ashell#whats-been-tested)
[![Platform](https://img.shields.io/badge/platform-iOS%2027%2B-lightgrey?style=for-the-badge&logo=apple)](#requirements)
[![Runs in](https://img.shields.io/badge/runs%20in-a--Shell-orange?style=for-the-badge)](https://apps.apple.com/app/id1473805438)
[![Runs in](https://img.shields.io/badge/runs%20in-iSH-orange?style=for-the-badge)](https://apps.apple.com/app/id1436902243)
[![Runs in](https://img.shields.io/badge/runs%20in-Node.js%20Lab-orange?style=for-the-badge)](https://apps.apple.com/app/id1550710789)

</div>

---

**siboot X** ([iamgasgass/sibootX](https://github.com/iamgasgass/sibootX)) is a fork of
[siboot by FrizzleM](https://github.com/FrizzleM/siboot) that installs **[iLoader X](https://github.com/iamgasgass/iLoaderX)**. It is not the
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
iOS 27 that something can be siboot X, and on iOS 17 to 26 too, with a pairing file made on a
computer (a-Shell, Node.js Lab and iSH).

siboot X is one small program that runs in [a-Shell](https://apps.apple.com/app/id1473805438) or
[a-Shell mini](https://apps.apple.com/app/id1543537943), free terminals on the App Store (or in
[iSH](https://apps.apple.com/app/id1436902243) or [Node.js Lab](https://apps.apple.com/app/id1550710789)). It pairs the iPhone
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
- **My apps** shows what siboot X installed and how many days each has left, and refreshes them;
  `sibootx refresh` does it from a Shortcut: in a-Shell or a-Shell mini, the recommended way, with
  [this shortcut](https://www.icloud.com/shortcuts/0c3c4e84df0f4854b6ad93a4dfe4f29d) for Clash Mi (recommended) or [this one](https://www.icloud.com/shortcuts/8dab337838e64e14a9bddce7835cddb5) for LocalDevVPN
  ([how](ashell#refreshing-from-shortcuts));
  in iSH, with its Run Command ([how](ish#refreshing-from-shortcuts)).
- **Tools:** the pairing file (export it, or hand it to iLoader X, SideStore, LiveContainer, StikDebug and
  the rest), JIT (an app inside LiveContainer too, opened with JIT in one tap, or with
  `sibootx openjit lc APP` from a Shortcut; [how](ashell/README.md#whats-new-in-290)), certificates (only those Apple lets it
  revoke, Xcode's counted apart; [why](ashell/README.md#whats-new-in-291)), entitlements, every sideloaded app on the iPhone, and app sources, with
  [iLoader X's source](https://iamgasgass.github.io/iLoaderX/iloaderx.json) built in.

## Requirements

- An iPhone or iPad on **iOS 27 or later**, or on iOS 17 to 26 with a pairing file made on a computer, in
  a-Shell, Node.js Lab or iSH ([how](ashell#below-ios-27-a-pairing-file-from-a-computer))
- Wi-Fi (once paired, mobile data works too in a-Shell, Node.js Lab and iSH: with Personal Hotspot on, through
  [Direct Connection](#direct-connection-no-vpn), or through Airplane Mode, with Loopback in Clash Mi or Clash
  Meta: [Mobile Data Mode, beta](ashell#mobile-data-mode-beta))
- [a-Shell](https://apps.apple.com/app/id1473805438) or [a-Shell mini](https://apps.apple.com/app/id1543537943)
  (or [iSH](https://apps.apple.com/app/id1436902243) / [Node.js Lab](https://apps.apple.com/app/id1550710789)) and,
  for [Loopback](#loopback), [Clash Mi](https://apps.apple.com/app/id6744321968) or
  [WireGuard](https://apps.apple.com/app/id1441195209), all free on the App Store, or
  [Clash Meta](https://apps.apple.com/app/id6809623222) with [the same profile](#loopback-in-clash-meta) as Clash Mi
  (LocalDevVPN, taken down from the App Store, still works where it's installed). With a **Lockdown** pairing file
  from a computer, no VPN at all: [Direct Connection](#direct-connection-no-vpn), on Wi-Fi or Personal Hotspot
- Your Apple Account (a free one works; it's never stored)

## How to use it

### In a-Shell or a-Shell mini (recommended)

Pairing and installing are confirmed on an iPhone in a-Shell (siboot X 2.6.1, December 2026).

1. **Turn on Developer Mode.** Settings › Privacy & Security › Developer Mode, then restart. Not
   there yet? It appears once siboot X is waiting to pair, so turn it on then.
2. **Turn on Loopback.** On Wi-Fi, in Clash Mi, Clash Meta or WireGuard ([how](#loopback)). Clash Mi: on
   [iLoader X's Loopback page](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi), tap **Add to Clash Mi**, then **Add**,
   choose Loopback and connect. Clash Meta: add the same [`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml)
   to it ([how](#loopback-in-clash-meta)) and connect. WireGuard: the first time, siboot X shows how (get WireGuard, **Save
   Loopback.conf**, import it in WireGuard: +, Create from file or archive), and turn it on.
3. **Run siboot X.** Paste this into [a-Shell](https://apps.apple.com/app/id1473805438) (or
   [a-Shell mini](https://apps.apple.com/app/id1543537943), much smaller) and press Return:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/ashell/install.sh | sh
   ```

   It installs siboot X and opens its page in a-Shell's browser. Tap **Allow** when a-Shell asks for
   the local network.
4. **Pair, the first time only.** Tap **Start pairing**: a Picture in Picture appears, which keeps
   a-Shell running while you're in Settings and shows the code. Open **Settings › Privacy & Security ›
   Developer Mode**, scroll to the bottom, tap **Pair with siboot X**, and enter your passcode and the
   6-digit code. Then go back to a-Shell.

Keep a-Shell open while siboot X works: iOS stops it in the background, unless a Picture in Picture
keeps it running (pairing, and SideStore's certificate). Pasted anywhere else, the line installs
nothing and says where siboot X runs. Details: [ashell/README.md](ashell#readme).

### In iSH

Pairing and installing are confirmed on an iPhone in iSH (siboot X 1.1.1, December 2026).

1. **Turn on Developer Mode.** Settings › Privacy & Security › Developer Mode, then restart. Not
   there yet? It appears once siboot X is waiting to pair, so turn it on then.
2. **Turn on Loopback.** On Wi-Fi: **Connect** it in Clash Mi
   ([Add to Clash Mi](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi)) or in Clash Meta
   ([with the same Loopback.yaml](#loopback-in-clash-meta)), or turn it on in
   WireGuard (the first time, siboot X shows how: **Save Loopback.conf**, then import it in WireGuard).
   Clash Mi and Clash Meta work in iSH since siboot X 1.6.1.
3. **Location for iSH: Always** (Settings › Privacy & Security › Location Services › iSH, or when iSH
   asks). It keeps siboot X running while you're in Safari and Settings; the location is never kept or
   sent.
4. **Run siboot X.** Paste this into iSH and press Return:

   ```sh
   wget -qO- https://raw.githubusercontent.com/iamgasgass/sibootX/main/ish/install.sh | sh
   ```

   Press Return at the checklist, tap **Allow** when iSH asks for the local network, then tap **Tap
   here to open siboot X**: its page opens in Safari.
5. **Pair, the first time only.** Tap **Start pairing**, open **Settings › Privacy & Security ›
   Developer Mode**, scroll to the bottom, tap **Pair with siboot X**, and enter your passcode and the
   6-digit code siboot X shows. Then go back to Safari.

siboot X announces "Pair with siboot X" by unicast and broadcast, as siboot 2.0.0 does in a-Shell
(iSH has no multicast entitlement either). On a network where it doesn't show, **Import pairing
file** on the same popup (from [LL Pair: Developer Mode](https://apps.apple.com/app/id6819981217),
SideStore or StikDebug) still works. The full walkthrough is in [ish/README.md](ish#readme).

### In Node.js Lab

Confirmed working on an iPhone in [Node.js Lab](https://apps.apple.com/app/id1550710789) (siboot X 2.6.1-nodelab.4, December 2026).

1. **Developer Mode** on, and **Loopback** on in Clash Mi, Clash Meta or WireGuard, on Wi-Fi ([how](#loopback);
   siboot X shows WireGuard's the first time).
2. Save [`nodelab/bin/app.js`](nodelab/bin/app.js) in Node.js Lab's root folder (the Files app's On
   My iPhone › Node.js Lab › root, its **Local** tab) and run it (▶). The first time, it downloads
   siboot X (one file, `sibootx.js`, checked against its SHA-256 before it runs) and starts it. Tap
   **Allow** when Node.js Lab asks for the local network.
3. Tap Node.js Lab's browser (🌐): siboot X's page opens.

Pairing is the same: **Start pairing**, then **Pair with siboot X** in Settings; a Picture in Picture
keeps Node.js Lab running meanwhile. Later, run `app.js` again; About › **Check for updates** gets the
newest build. It's the a-Shell version written again in JavaScript, with the same page and tools.
Details: [nodelab/README.md](nodelab#readme).

The iSH version (1.10.2), the a-Shell version (2.11.2) and the Node.js Lab version (2.11.2) all have BariStore 1.3.3's extras: themes (OLED black included), your own
anisette servers, install options (extensions, Increased Memory Limit, App ID,
LiveContainer copies), an app's own options and Sign again, updates from sources, Install to
LiveContainer, a certificate imported from Files, enterprise certificates instead of the Apple ID,
`sibootx refresh` for Shortcuts (not in Node.js Lab, which no Shortcut can run), storage, log checks
and Reset, and switching from BariStore with its switch file
([in iSH](ish/README.md#whats-new-in-120), [in a-Shell](ashell/README.md#what-comes-from-baristore-210-to-230)).
All three also have BariStore 1.3.4's: **My Apps › App IDs** (each App ID with the app that holds it and the
day it frees up), Use main profile with a choice when iOS refuses an app's extensions, one source under
several addresses, older .p12 files, Wi-Fi on any interface, and Settings › Help to report a problem on GitHub
([in iSH](ish/README.md#whats-new-in-150), [in a-Shell](ashell/README.md#whats-new-in-260)).

The a-Shell version (2.7.0), the Node.js Lab version (2.7.0) and the iSH version (1.7.0) also have siboot
2.2.0's **Mobile Data Mode (beta)**: on mobile data without Wi-Fi, iOS refuses the loopback's new connections, so siboot X
offers to open its tunnel in Airplane Mode, has you turn Airplane Mode off again before the sign-in,
downloads and signing, and keeps the tunnel ([how](ashell/README.md#mobile-data-mode-beta)). Pairing
still needs Wi-Fi once. It needs a loopback that keeps running in Airplane Mode: **Clash Mi** with
Loopback.yaml ([below](#loopback-in-clash-mi)), **Clash Meta** with the same Loopback.yaml
([below](#loopback-in-clash-meta), since 2.10.2, 1.9.2 in iSH), another mihomo app that hands 10.7.0.1 back, or LocalDevVPN
where it's still installed. WireGuard
stops there, so through WireGuard it isn't offered. In iSH it's the same, with one difference: iSH
can't list interfaces, so siboot X tells Wi-Fi from mobile data by the address iOS sends from, and where
that can't tell, it asks once the pairing port refused, with **This iPhone Is on Wi-Fi** as an answer
([how](ish/README.md#mobile-data-mode-beta)). Confirmed working on an iPhone with Clash Mi in siboot X,
in a-Shell, iSH and the Node.js Lab, as in iLoader X (December 2026).

The a-Shell version (2.10.0), the Node.js Lab version (2.10.0) and the iSH version (1.9.0) also install
on **other iPhones on the same Wi-Fi**, from the same siboot X: **Tools › Devices** lists this iPhone and
the others paired, each with its UDID, last address, pairing file and the apps installed on it with the
days they have left, and the one picked is what Install, My Apps and Tools work on. Another iPhone is
paired as this one is (**Pair with siboot X** in its Settings), found on the network by the identifier
its RemotePairing service publishes, so it's found again when its address changes, or reached at an
address typed. They also have **Every device** in the install options (an app made
for some models installs on this one too), **Tools › Profiles** to remove the provisioning profiles that can go,
**Import pairing file** in Tools › Pairing and in the pairing popup (a-Shell and Node.js Lab as iSH), and
`sibootx install IPA [--lc]` from the command line
([how](ashell/README.md#whats-new-in-2100)). Confirmed working on an iPhone, in a-Shell, iSH and the
Node.js Lab (18 December 2026), with quicker answers and, in iSH, no more freezes
([how](ish/README.md#whats-new-in-190)).

The a-Shell version (2.10.1), the Node.js Lab version (2.10.1) and the iSH version (1.9.1) add **Quick
refresh** (Settings › Refresh, on by default): a refresh renews only the provisioning profiles of the apps
it can, in seconds, without signing and sending each app again, and says why it signed any other again.
a-Shell and iSH add **Full screen** (Settings › Appearance: a-Shell shows the page in a view of its own,
iSH as a Home Screen web app; Node.js Lab's page lives in its own browser, so it has none), and all three
a steadier **Tools › Devices** ([how](ashell/README.md#whats-new-in-2101)).

The a-Shell version (2.10.2), the Node.js Lab version (2.10.2) and the iSH version (1.9.2) keep **any number of
certificates of your own** (Settings › Enterprise certificate): a .p12 and its profile, or the .zip they came
in; one signs, or your Apple ID, and an app that can't go over its old copy is installed beside it, with the
old one named to delete. **Mobile Data Mode** also works through mihomo (Clash Meta) apps that take every route
and still hand 10.7.0.1 back ([Clash Meta, with Loopback.yaml](#loopback-in-clash-meta)), and waits for the pairing port to open in Airplane Mode; iSH finds it there after
a restart too. And they have BariStore's and SideInstaller's latest fixes for installs, sign-in, signing and JIT
([in a-Shell](ashell/README.md#whats-new-in-2102), [in iSH](ish/README.md#whats-new-in-192),
[in Node.js Lab](nodelab/README.md#several-certificates-and-steadier-mobile-data-mode-2102-nodelab1)).

New in the a-Shell version 2.11.0, the Node.js Lab version 2.11.0 and the iSH version 1.10.0:
**[Direct Connection](#direct-connection-no-vpn)**, which needs no VPN, and SideInstaller 2.7.0's changes: sign-in
past Apple's error -29004 (“possible environment mismatch”), your own colors, a pause to switch VPNs, an install that
waits for a lost connection, and five tries at the pairing code
([in a-Shell](ashell/README.md#sideinstaller-270s-changes), [in iSH](ish/README.md#sideinstaller-270s-changes),
[in Node.js Lab](nodelab/README.md#sideinstaller-270s-changes-2110-nodelab1)). Confirmed working on an iPhone
(December 2026).

New in the a-Shell version 2.11.1, the Node.js Lab version 2.11.1 and the iSH version 1.10.1:
**Tools › Developer portal** (the team's devices, App IDs, app groups and profiles), SideStore and AltStore that
**open signed in**, **anisette made on this iPhone** by macOS's own ADI, with SideStore's **Client configuration**,
**Reset to Defaults** and **Reset adi.pb**, a sign-in that gets past Apple's error -20970 and further past -29004
(up to 100 identities with this iPhone's own anisette), and **My apps › Expiry in Calendar**
([in a-Shell](ashell/README.md#whats-new-in-2111), [in iSH](ish/README.md#whats-new-in-1101),
[in Node.js Lab](nodelab/README.md#developer-portal-stores-signed-in-anisette-on-this-iphone-2111-nodelab1)).
Confirmed working on an iPhone (December 2026).

New in the a-Shell version 2.11.2, the Node.js Lab version 2.11.2 and the iSH version 1.10.2
([in a-Shell](ashell/README.md#whats-new-in-2112), [in iSH](ish/README.md#whats-new-in-1102),
[in Node.js Lab](nodelab/README.md#whats-new-in-2112-nodelab1)):

- A **sign-in Apple takes the first time** (iloader's fix for -29004), and installs over Direct Connection that no longer
  stop with "the device did not answer in time" on iOS 27.
- **Customize** (an app's name, icon and tweaks before it's signed), **Side by Side** (sets up someone else's iPhone step by
  step), **Tools › Location**, **several Apple IDs**, **sounds**, and the **crash logs** of the apps siboot X installs.
- Downloads that go on where they stopped, more commands for Shortcuts, LiveContainer copies that share its apps, 64-bit
  universal files signed, and BariStore 1.7.2's signing fixes. Install options no longer repeat what Customize has.
- **SideStore opens signed in** with a sign-in made for it, inside LiveContainer too, and can sign in by itself past
  -29004 ([more](ashell/README.md#sidestore-and-altstore-open-signed-in)). Sources with thousands of apps no longer freeze
  the page.
- In iSH, installs with far less work for the iPhone, a page that answers while an app is signed, and a watch on whether
  iOS keeps iSH running while you're in Safari, which says what to turn on when it doesn't.

Installs over Direct Connection are confirmed on an iPhone: in a-Shell with iOS 27 (28 MB sent in 0.4 seconds) and in iSH
with iOS 27 (27 MB at 3.9 MB/s). So is SideStore inside LiveContainer, installed from a-Shell with its pairing file and
opened signed in. Much of the rest is tested on Linux only
([what, in a-Shell](ashell/README.md#whats-been-tested), [in iSH](ish/README.md#whats-been-tested)).

#### Direct Connection (no VPN)

siboot X can reach the iPhone at its own address, with no loopback VPN: on Wi-Fi, or on mobile data with Personal
Hotspot on (and Wi-Fi left on). It takes a **Lockdown** pairing file, made once on a computer:

1. Connect the iPhone to the computer with a cable and tap **Trust**. In Finder, iTunes or Apple Devices, turn on
   **Show this iPhone when on Wi-Fi** and click **Apply**.
2. In [idevice_pair](https://github.com/jkcoxson/idevice_pair/releases/latest) pick the iPhone, choose **Lockdown**,
   click **Create**, then **Save to file…**. A pairing file exported from iLoader works too.
3. Send the file to the iPhone. In siboot X, Tools › Pairing › Direct Connection › **Import Lockdown pairing file**,
   then **Check Direct Connection**.

It goes first from then on, and Loopback is the backup, under Settings › Backup connection. The pairing siboot X
already has stays. The same file works in iLoader X, in the same place (Tools › Pairing). Signing still needs the
internet, to reach Apple. Details: [in a-Shell](ashell/README.md#direct-connection-no-vpn),
[in iSH](ish/README.md#direct-connection-no-vpn), [in Node.js Lab](nodelab/README.md#direct-connection-no-vpn-2110-nodelab1).

#### Loopback

siboot X reaches the iPhone it runs on through a VPN that hands every connection for 10.7.0.1 back to
it. LocalDevVPN did that until it was taken down from the App Store (December 2026). Now it's Loopback
in **Clash Mi**, in **Clash Meta** or in **WireGuard**, as for iLoader X ([its Loopback page](https://iamgasgass.github.io/iLoaderX/loopback.html), in
English and Italian):

| | Clash Mi | Clash Meta | WireGuard |
|---|---|---|---|
| Profile | [`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml) | the same [`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml) | `Loopback.conf` |
| Hands connections back | by itself, as LocalDevVPN did | by itself, as LocalDevVPN did | through siboot X, while it runs |
| Mobile Data Mode (beta) | yes: it keeps going in Airplane Mode | yes, since 2.10.2 (1.9.2 in iSH) | no: it stops in Airplane Mode |
| a-Shell, a-Shell mini, Node.js Lab | yes | yes | yes |
| iSH | yes, since 1.6.1 | yes, since 1.6.1 | yes |

#### Loopback in Clash Mi

[Clash Mi](https://apps.apple.com/app/id6744321968) (mihomo) takes iLoader X's profile,
[`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml): on the iPhone, open
[iLoader X's Loopback page](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi) and tap **Add to Clash Mi**, then **Add**
(or, in Clash Mi, **+** › **Add Profile Link** with `https://iamgasgass.github.io/iLoaderX/Loopback.yaml`). Choose **Loopback** and
**Connect**. As LocalDevVPN did, only 10.7.x.x goes into it, with the default route left out, and
mihomo's `loopback-address` hands every connection for 10.7.0.1 back to the iPhone: the rest of the
internet goes on as without a VPN, and siboot X needn't stay open for it. siboot X checks Loopback with
a TCP connection, which Clash Mi hands back: in a-Shell and Node.js Lab always, in iSH after the
datagram it tries first, which Clash Mi doesn't hand back (since siboot X 1.6.1 for iSH,
[how](ish/README.md#whats-new-in-161)). In a Shortcut, **Set VPN** connects **Clash
Mi**. iOS connects one VPN at a time: Clash Mi, Clash Meta or WireGuard's Loopback, not two of them.

#### Loopback in Clash Meta

[Clash Meta](https://apps.apple.com/app/id6809623222) (mihomo) takes the same profile as Clash Mi,
[`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml): download it, then in Clash Meta open
**Profiles**, tap **+** and add the file: Clash Meta doesn't take it by its link
(**Add to Clash Mi** opens Clash Mi only; [Clash Meta's steps](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmeta)), then activate it and, on **Home**, turn on **TUN**. As in Clash Mi, mihomo's
`loopback-address` hands every connection for 10.7.0.1 back to the iPhone, there's no proxy, and siboot X
needn't stay open for it. Clash Meta builds the VPN from its own TUN settings, though: every route goes
through its tunnel (198.18.0.1), not only 10.7.x.x, and everything else then goes out directly. **Mobile Data
Mode** takes such a VPN since siboot X 2.10.2 in a-Shell and Node.js Lab and 1.9.2 in iSH
([how](ashell/README.md#whats-new-in-2102)); earlier versions work with it on Wi-Fi. In a Shortcut,
**Set VPN** connects **Clash Meta**.

#### Loopback in WireGuard

Since siboot 2.3.0, siboot X answers **WireGuard** itself, with siboot X itself as the WireGuard server at 127.0.0.1:51820 while it runs:
in a-Shell (2.8.0), Node.js Lab (2.8.0) and iSH (1.6.0). **Save Loopback.conf** on siboot X's Turn on
Loopback popup (or [iLoader X's site](https://iamgasgass.github.io/iLoaderX/loopback.html): the same
file, which iLoader X 1.7.0 answers too), import it in WireGuard, and turn it on. While SideStore or
iLoader X holds the port in the background, siboot X can't answer and says to close it
([how it works](ashell/README.md#loopback-wireguard)). Confirmed working on an iPhone with WireGuard (December 2026), on Wi-Fi only: WireGuard's limits
leave Mobile Data Mode out, so on mobile data use Clash Mi or Clash Meta.

### In rootshell (outdated)

Only in rootshell **1.0.17 or earlier**: a current rootshell has WebAssembly turned off, so siboot X
doesn't start there. Where an older one is still installed:

1. **Developer Mode** on, and **LocalDevVPN** connected on Wi-Fi.
2. In rootshell's **Settings › General**, turn on **Location Diary Mode** and **Terminal
   Notifications**; in **Settings › Terminal**, **Open Links from Programs**. Tap **Allow** when it
   asks for the local network.
3. Paste this into rootshell and press Return:

   ```sh
   sh -c "$(curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/rootshell/install.sh)"
   ```

4. siboot X opens its page in Safari. **Start pairing**, then **Pair with siboot X** in Settings ›
   Privacy & Security › Developer Mode, and enter the code.

Details: [rootshell/README.md](rootshell#readme).

### In Open Minis (discontinued)

Apple removed Open Minis from the App Store. Where it's still installed (1.16 or later), with
LocalDevVPN connected, in its Shell Terminal:

```sh
wget -qO- https://raw.githubusercontent.com/iamgasgass/sibootX/main/minis/install.sh | sh
```

It pairs, signs and installs iLoader X, and hands it the pairing and the certificate, as above.
Details: [minis/README.md](minis#readme).

### Then, in a-Shell, iSH, Node.js Lab and rootshell

1. **Install iLoader X:** it's the first app on the Install tab. Tap **Install iLoader X**.
2. **Sign in** with your Apple Account email, password and verification code. siboot X keeps the
   sign-in Apple gives back, never the password.
3. **Trust it** the first time in **Settings › General › VPN & Device Management**.
4. **Open iLoader X** (the finished install has the button) and sign in with the **same** Apple Account:
   it imports siboot X's certificate by itself and is already paired. Then install SideStore or
   LiveContainer from iLoader X.

A free account's apps last 7 days (**My apps** refreshes them); a paid team's last a year. Later, type
`sibootx` in the terminal (in Node.js Lab, run `app.js`). `sibootx update` gets the newest build (in
Node.js Lab, About › **Check for updates**).

### Commands

The same in a-Shell and iSH; in Node.js Lab, `node sibootx.js` in place of `sibootx` (no Shortcut runs it there).

| Command | |
|---|---|
| `sibootx` | Opens siboot X. |
| `sibootx refresh` | Refreshes every app siboot X installed and answers in one line (for Shortcuts); `sibootx refresh <bundle ID>`: one of them. |
| `sibootx openjit APP [script]` | Enables JIT for an app (its name or bundle ID) and opens it; the script (detach, universal, legacy, geode or macios) is optional. |
| `sibootx openjit lc APP [script]` | Opens an app inside LiveContainer with JIT at once (its identifier, as Tools › JIT › In LiveContainer shows it). |
| `sibootx install IPA` | Signs and installs an IPA, by its https link or a file, as the Install tab's Custom with the install options kept. |
| `sibootx install IPA --lc` | Hands the IPA to LiveContainer instead; with siboot X running (in a-Shell, a link works without it). |
| `sibootx expiry` | Prints when the apps siboot X installed expire, soonest first; `--json` for a Shortcut. |
| `sibootx location PLACE` | Sets this iPhone's location (a saved place, an address or coordinates); `location reset` gives its own back. |
| `sibootx places`, `sibootx route` | The saved places; a route along streets, or a file's. |
| `sibootx pairing save` | Saves the pairing file; `pairing import FILE` takes one, `pairing apps` puts it into the apps that use it. |
| `sibootx devmode`, `sibootx loopback` | Shows Developer Mode in Settings; says whether Loopback is on. |
| `sibootx update` | Puts the published build in place of this one. |
| `sibootx log` | Prints siboot X's log, to share when something goes wrong. |
| `sibootx --version` | Its version. |

Each version's own table: [a-Shell](ashell#readme), [iSH](ish#readme), [Node.js Lab](nodelab#readme).

### Where GitHub is blocked

The install lines (and Node.js Lab's `app.js`) fall back to jsDelivr when `raw.githubusercontent.com`
doesn't answer, and siboot X
keeps each download, so later installs work even when GitHub can't be reached. JIT's developer disk
image falls back to jsDelivr's copy too (siboot 2.1.1).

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
| iOS 27+ in a-Shell or a-Shell mini | ✅ Yes, recommended: pairing and installing confirmed on an iPhone ([`ashell/`](ashell#readme)) |
| iOS 27+ in iSH | ✅ Yes: pairing and installing confirmed on an iPhone ([`ish/`](ish#readme)) |
| iOS 27+ in Node.js Lab | ✅ Yes: confirmed on an iPhone ([`nodelab/`](nodelab#readme)) |
| iOS 27+ in Open Minis 1.16+ | ⚠️ Discontinued (Open Minis left the App Store): still works where it is installed ([`minis/`](minis#readme)) |
| iOS 27+ in a current rootshell | ❌ No: rootshell turned WebAssembly off ([`rootshell/`](rootshell#readme), discontinued) |
| iOS 17–26 in a-Shell, a-Shell mini, Node.js Lab or iSH | ⚠️ With a pairing file made on a computer (idevice_pair, jitterbugpair, or StikDebug's or SideStore's), imported in siboot X ([how](ashell#below-ios-27-a-pairing-file-from-a-computer)); not yet run on an iPhone |
| iOS 16 and older | ❌ No: use [iLoader X's other ways](https://iamgasgass.github.io/iLoaderX/install.html) |

## Is siboot X safe?

**Your Apple Account goes only to Apple.** The password is sent to Apple's sign-in and nowhere else, and
is never saved. siboot X keeps only the sign-in token Apple gives back, and its log never holds an email,
a password or a code.

**No server, no analytics, no account.** There's nothing between your iPhone and Apple.

**The page is yours alone.** It's served on the iPhone's loopback under a random 128-bit key, and checks
every request's host and origin ([how](rootshell#how-the-page-is-kept-to-this-iphone-and-to-itself)).

**Checked before it runs.** The install lines check `sibootx-i586`, `sibootx.zip`, `sibootx-aarch64` and `sibootx.wasm`
against the SHA-256 they carry, and run nothing that doesn't match. In Node.js Lab, `app.js` and **Check
for updates** check `sibootx.js` against the SHA-256 in `nodelab/bin/latest.json`, published beside it,
and keep and run nothing that doesn't match.

## Project layout

| Path | What's in it |
| :-- | :-- |
| `ish/` | siboot X 1.10.2 for iSH: the Rust source in `rootshell/` built as a 32-bit x86 Linux program (`bin/sibootx-i586`), and its `install.sh` |
| `ashell/` | siboot X 2.11.2 for a-Shell and a-Shell mini (recommended): a Python package (`sibootx/`), built into `bin/sibootx.zip` by `build.py`, its page, tests and `install.sh` |
| `nodelab/` | siboot X 2.11.2 for Node.js Lab: the a-Shell version written again in JavaScript (`src/`), built into one file, `bin/sibootx.js` (its SHA-256 in `bin/latest.json`), by `build.js`, its page, tests, and `bin/app.js`, the file kept in Node.js Lab that downloads and starts it |
| `rootshell/` | siboot X's Rust source (the iSH build's too); for rootshell a WebAssembly program (`bin/sibootx.wasm`), discontinued there |
| `minis/` | siboot X 0.23.0 for Open Minis (discontinued): its own Rust program on SideInstaller's vendored idevice and isideload, built for aarch64 Linux (`bin/sibootx-aarch64`), and its `install.sh` |

Pushing `main` publishes siboot X: the install lines and `sibootx update` read each folder's
`install.sh` and its build in `bin/` straight from it, and Node.js Lab's `app.js` and Check for updates
read `nodelab/bin/latest.json` and `nodelab/bin/sibootx.js`.

### Building

siboot X for iSH (and rootshell), from `rootshell/`:

```sh
rustup target add i586-unknown-linux-musl wasm32-wasip1
cargo build --release --target i586-unknown-linux-musl --no-default-features --features ish
cp target/i586-unknown-linux-musl/release/sibootx ../ish/bin/sibootx-i586
cargo build --release --target wasm32-wasip1
cp target/wasm32-wasip1/release/sibootx.wasm bin/
sha256sum ../ish/bin/sibootx-i586 bin/sibootx.wasm   # into the install.sh files (and ish's SIZE)
cargo test --no-default-features --features ish && cargo test
```

siboot X for a-Shell:

```sh
python3 ashell/build.py          # ashell/bin/sibootx.zip, its SHA-256 into ashell/install.sh
cd ashell && for t in tests/test_*.py; do python3 -I "$t"; done
```

siboot X for Node.js Lab:

```sh
cd nodelab && node build.js && node --test test/*.test.js   # nodelab/bin/sibootx.js and its SHA-256 into bin/latest.json
```

The WireGuard server's tests against boringtun, in all three, need the test peer built once
(`WGPEER` set to it; without it they skip):

```sh
(cd ashell/tests/peers/wgpeer && cargo build --release)
export WGPEER=$PWD/ashell/tests/peers/wgpeer/target/release/wgpeer
```

siboot X for Open Minis, from `minis/` (it builds on [SideInstaller](https://github.com/FrizzleM/SideInstaller)'s vendored crates at `58c5ea5`, cloned beside `minis/` first: [minis/README.md](minis#building)):

```sh
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static" \
  cargo zigbuild --release --locked --target aarch64-unknown-linux-musl   # or cargo build on aarch64 Linux
cp target/aarch64-unknown-linux-musl/release/sibootx bin/sibootx-aarch64   # its SHA-256 and SIZE into install.sh
cargo test --locked
```

## Thanks

- [siboot](https://github.com/FrizzleM/siboot) by FrizzleM: what siboot X is a fork of (MIT)
- [iLoader X](https://github.com/iamgasgass/iLoaderX), and [SideInstaller](https://github.com/FrizzleM/SideInstaller)
  by FrizzleM, which iLoader X is a fork of
- [BariStore](https://github.com/barismd/BariStore): the a-Shell, Node.js Lab and rootshell engine and the iSH, a-Shell and Node.js Lab versions' extras (MIT,
  [notices](ashell/THIRD_PARTY_NOTICES.md))
- [iloader](https://github.com/nab138/iloader) by nab138: how a sign-in gets past -29004 and -20970 (MIT)
- [idevice](https://github.com/jkcoxson/idevice): device protocols (MIT)
- [StikDebug](https://github.com/StephenDev0/StikDebug): JIT
- SideStore, LiveContainer, AltStore and Madeira: the apps siboot X installs
- [iSH](https://github.com/ish-app/ish), [a-Shell](https://github.com/holzschu/a-shell) and
  [Node.js Lab](https://apps.apple.com/app/id1550710789): where siboot X runs

<div align="center">

**by [iamgasgass](https://github.com/iamgasgass)**

</div>
