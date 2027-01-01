# siboot X for iSH

> [!TIP]
> **siboot X in a-Shell or a-Shell mini is the recommended one** ([`../ashell`](../ashell#readme)).
> In iSH, pairing with Settings ("Pair with siboot X") and installing iLoader X
> are confirmed on an iPhone (siboot X 1.1.1, December 2026). siboot X 1.6.0 for iSH answers
> WireGuard itself, now that LocalDevVPN is gone from the App Store ([Loopback](#whats-new-in-160)), 1.6.1
> takes Loopback in Clash Mi too ([below](#whats-new-in-161)), 1.7.0 has Mobile Data Mode (beta) as a-Shell's
> ([below](#whats-new-in-170)), 1.7.1 no longer ends with "Bad system call" when another app holds
> WireGuard's port ([below](#whats-new-in-171)), 1.7.2 no longer searches every port for minutes on mobile data
> ([below](#whats-new-in-172)), 1.7.3 keeps the ports the iPhone's pairing service was seen on
> ([below](#whats-new-in-173)), 1.7.4 waits for it in Airplane Mode instead of searching
> ([below](#whats-new-in-174)), 1.8.0 opens an app inside LiveContainer with JIT in one tap
> ([below](#whats-new-in-180)), 1.8.1 leaves out the Xcode certificates Apple won't let it revoke
> ([below](#whats-new-in-181)), 1.9.0 installs on other iPhones on the same Wi-Fi, found by themselves,
> and connects on iOS 17 to 26 with a pairing file made on a computer (siboot 2.4.0)
> ([below](#whats-new-in-190)), 1.9.1 renews apps' profiles alone when it can (Quick refresh), has Full
> screen as a Home Screen web app and keeps the other iPhones steadier ([below](#whats-new-in-191)), 1.9.2
> keeps several certificates of your own and has Mobile Data Mode through Clash Meta apps that take every
> route, quicker and after a restart too ([below](#whats-new-in-192)), 1.10.0 reaches the iPhone without a
> VPN with a Lockdown pairing file and has SideInstaller 2.7.0's changes ([below](#whats-new-in-1100)), 1.10.1 has a developer portal and makes
> anisette on the iPhone itself ([below](#whats-new-in-1101)), 1.10.2 signs and sends with far less work for iSH, watches
> that iOS keeps it running behind Safari, and has Customize, Side by Side and Location
> ([below](#whats-new-in-1102)), and it
> keeps the iPhone through an install (a tunnel that goes is opened again and the upload goes on where it
> stopped), with iLoader X 1.6's JIT ([below](#whats-new-in-140)).

siboot X, the same app as [in rootshell](../rootshell#readme), running in
[iSH](https://apps.apple.com/app/id1436902243) (free, App Store). It installs
iLoader X, SideStore, LiveContainer + SideStore, Madeira, AltStore or any
IPA onto the iPhone it runs on, signed with your own Apple Account, and has
iLoader X's tools: My apps and their refresh, pairing, JIT, certificates,
entitlements, sideloaded apps and sources. The page in Safari, its tabs and
its install steps are rootshell's, word for word, apart from what this page
says differs.

It's built from the same source as rootshell's (`../rootshell`, with
`--features ish`): one 32-bit x86 Linux program, `bin/sibootx-i586`, since iSH
runs Alpine Linux for x86 by emulating it.

> [!IMPORTANT]
> **rootshell 1.0.18** (App Store, 1 December 2026) turned WebAssembly off in
> its iOS shell and stopped sending multicast (its CHANGELOG, "Local
> Networking on iPhone and iPad"; App Store Review Guideline 2.5.2). siboot X
> for rootshell doesn't run in it, so on an iPhone kept up to date iSH is
> where siboot X runs.

## What's new in 1.10.2

Faster installs, a page that always answers, iSH kept running behind Safari, a sign-in Apple takes the first time, and
all of siboot X 2.11.2 for a-Shell. What has run on an iPhone and what hasn't is [below](#whats-been-tested).

### Much less work for the iPhone

iSH emulates its processor, and what siboot X calculates (hashes, encryption, compression) costs many times what it would
in an app. On an iPhone, iLoader X went over at 0.5 MB/s before this and at 3.9 MB/s after.

| In iSH's own code, on a Linux computer (not an iPhone) | Before | 1.10.2 |
|---|---|---|
| Encrypting what goes to the iPhone, Direct Connection (AES-128-GCM) | 0.35 MB/s | 5.7 MB/s |
| Hashing an app's pages (SHA-256) | 1.1 MB/s | 5.1 MB/s |
| Signing and packing iLoader X, the first time: processor time | 82 s | 56 s, on three threads |
| The same IPA again | 82 s | 10 s |
| iLoader X, signed | 30.2 MB | 27.1 MB |

- **Encryption by tables**, for Direct Connection, Loopback's tunnel and every download and sign-in.
- **Four pages, or four files, hashed at a time**, and signing on three threads.
- **What didn't change isn't packed again.** Signing changes the beginning and the end of an executable: what lies
  between goes into the signed IPA as it was packed. That's quicker, and there's less to send.
- **An IPA already signed is remembered.** A refresh, or a second try, of the same file hashes only what changed. An
  install iOS refuses makes siboot X forget it, and the next one starts from nothing.
- **Pauses.** After 45 seconds of the processor in a minute, siboot X rests in between. iOS is said to end apps that use
  more than 80 % for a minute in the background; Apple documents no figure, and whether that's what stopped iSH in the
  middle of an install isn't known.

The calculations that use the processor's SSE2 are checked against the usual ones as siboot X starts using them: iSH gets
a few of its instructions wrong, and where a result differs siboot X goes on the slow way and the log says so.

### A page that always answers

**The page is answered while an app is being signed.** Until now siboot X took the page's requests only once the signing
was done, half a minute later, and the page said it had stopped until Try again. In iSH's own code, on a computer: no
answer in more than a minute before, one in 0.2 seconds now, 1.6 at most.

### iSH kept running behind Safari

iOS lets iSH run in the background only while iSH reads the location, and iSH has no other way to ask. siboot X keeps that
going now where it used to stop by itself, and says so when it can't:

- iOS pauses the location of an iPhone that lies still, and iSH never asks for it again: siboot X does, within seconds.
- The terminal says **iSH keeps running behind Safari** once a position has come, or what to turn on. The page shows the
  same at the top for as long as iOS would stop iSH, and for how long it did (30 seconds or more; the log has the shorter
  ones, and how much of the processor siboot X had used).
- When iSH has been stopped, the page says "siboot X isn't answering" within about 20 seconds, instead of waiting for ever.
- An iPhone that says nothing for a minute counts as a lost connection; before, siboot X waited for it without an end.
- With Direct Connection set up, a task that can't reach the iPhone says to join Wi-Fi or turn on Personal Hotspot, not
  only Loopback, which is the backup.

It needs **Settings › Privacy & Security › Location Services › iSH**: **Always**, with **Precise Location** on. No app can
turn those on for you, and without them iOS stops iSH whatever siboot X does. Don't swipe iSH away either. The location is
only used to stay awake: nothing is kept or sent. iOS can still stop iSH now and then, and an install goes on from there.

### As siboot X 2.11.2 for a-Shell

[How each works](../ashell/README.md#whats-new-in-2112), written again in Rust, with the same words on the page:

- **Sign-in that Apple takes the first time**: a new anisette identity is made with a serial number shaped like a Mac's,
  as [iloader](https://github.com/nab138/iloader) found, so -29004 no longer comes (20 of 20 new identities taken, 1 of
  21 without it, with made-up accounts). When Apple answers siboot X's own name with -20970, it's asked once more as
  Xcode, before the password is sent. Sign-ins that work go on as they are. Everyone's identities say that same number:
  the day Apple refuses it, the next ones are made without it, after two refused in a sign-in or at once when Apple
  won't make one with it (from [siboot](https://github.com/FrizzleM/siboot) 2.6.1 and SideInstaller). What Apple says
  while an identity is made is now in the message.
- **SideStore's own sign-in passes too**, for the day it needs one: after **Not now**, or signed out. The install saves in
  SideStore the serial number of the identity it's given, or `C02000000000` when it's given none: without one Apple
  refuses (-29004) nearly every identity it makes (from [siboot](https://github.com/FrizzleM/siboot) 2.6.1). SideStore
  0.7.0 throws such settings away at its first launch; SignInCourier puts them back ([more](../ashell/README.md#sidestore-and-altstore-open-signed-in)).
- **Very large sources**: a source with thousands of apps (11,000 in SideInstaller's #280) froze the page. It now shows 60
  apps at first, with **Show more** and a search, and asks for the list only when it changed, no longer every second (ten
  megabytes each time with that source; now a few kilobytes).
- **Installs over Direct Connection on iOS 27** no longer stop: one packet in each TLS record, at most 64 KB on its way,
  and a tunnel that falls silent is given up after 10 seconds, the upload going on over a new one from what the iPhone has.
- **Customize** (Install tab, a build › Customize): an app's name, icon, version, tweaks and what it declares, changed
  before it's signed and kept for its refreshes. The icon, the name, the identifier, the minimum iOS and the app's files
  in Files are only there now, no longer in Install options ([what moved](../ashell/README.md#install-options-and-customize)).
  A tweak that hooks with Substrate gets [ElleKit](../rootshell/THIRD_PARTY_NOTICES.md#ellekit).
- **Tools › Side by Side** sets up someone else's iPhone step by step.
- **Tools › Location**: this iPhone's location on a map, saved places, and routes along streets or from a file. It lasts
  while siboot X runs, which doesn't quit by itself meanwhile. The map, the search and the routes come from
  [public servers](../rootshell/THIRD_PARTY_NOTICES.md#the-map-in-tools--location), which see what's asked of them.
- **Several Apple IDs** (Settings › Apple IDs), each refreshing the apps it signed.
- **Crash logs** (Settings): those of the apps siboot X installs, read over the tunnel, to look at, save or send with a
  report.
- **Sounds** (Settings › Sound effects, on to begin with): played by the page.
- **Signing**: 64-bit universal files (`fat64`) are signed, LiveContainer2 and LiveContainer3 share apps with LiveContainer,
  and [BariStore](https://github.com/barismd/BariStore) 1.7.2's fixes: a library whose signature is damaged is signed, not
  left out; a refresh signs an app again when another tool installed it since; an anisette server that doesn't answer in
  time is asked once more.
- **Downloads that go on where they stopped**, the new [commands](#running-it), a log without UDIDs, Apple IDs or
  names, and **Settings › Backup connection › Device IP**.

## What's new in 1.10.1

As siboot X 2.11.1 for a-Shell ([how each works](../ashell/README.md#whats-new-in-2111)), with the same words on the page:

- **Tools › Developer portal**: the team's devices, App IDs and app groups; registers a device, creates and deletes App
  IDs and app groups, saves an App ID's provisioning profile as a file.
- **SideStore and AltStore open signed in** (Settings › SideStore, AltStore): with a developer-portal token where the
  build takes one; with the password only when you allow it. Since 1.10.2 the token comes from a sign-in made for the
  store, as SideStore 0.7.0 can't use siboot X's: Apple sends one more code, once
  ([how](../ashell/README.md#sidestore-and-altstore-open-signed-in)). It worked on an iPhone from a-Shell, for
  SideStore inside LiveContainer; from iSH it hasn't been tried yet.
- **Anisette made on this iPhone** (Settings › Anisette server), beside the servers and only when chosen: macOS's own
  ADI daemon, downloaded from Apple and run by `../rootshell/mac-adi`, iLoader X's x86-64 interpreter in Rust. In iSH
  that's one emulator inside another, on a thread of its own so that the page goes on; how long a code takes on an
  iPhone hasn't been measured.
- **Client configuration** (Tools › Developer portal): SideStore's page of that name, for this iPhone's own anisette,
  and its **Reset adi.pb**.
- **SideInstaller 2.7.1**: sign-in past error -20970, up to 20 anisette identities on each server, and
  up to 100 on this iPhone's own engine ([why](../ashell/README.md#sideinstaller-271)), a clearer message.
- **My apps › Expiry in Calendar**, and `sibootx expiry [--json]`.

Tested on Linux: 240 tests, the page in Chromium, and the engine against Apple with no Apple Account (a daemon
downloaded, an identity provisioned, one-time passwords made, then again from what was kept; and a sign-in with a made-up
address, where Apple took the fourth identity and went on to the account). Then
confirmed working on an iPhone (26 December 2026, its owner's report).

## What's different in iSH

| | rootshell (1.0.17 and earlier) | iSH |
|---|---|---|
| **Pairing the first time** | Settings › Developer Mode › Pair with siboot X (multicast) | Settings › Developer Mode › Pair with siboot X, announced by unicast and broadcast as in a-Shell, or a pairing file ([below](#pairing-in-ish)) |
| Keeping siboot X running behind Safari | Location Diary Mode | **Location for iSH: Always** (siboot X reads iSH's `/dev/location`) |
| Opening the page | rootshell opens Safari | tap **Tap here to open siboot X** in iSH (the address is also copied, to paste) |
| TLS (Apple, GitHub, anisette) | rootshell's (Network.framework) | siboot X's own (rustls, Mozilla's and Apple's roots) |
| Speed | WebAssembly | emulated x86: signing and the upload take longer |

### Mobile Data Mode (beta)

Since 1.7.0, siboot 2.2.0's **Mobile Data Mode (beta)** works in iSH as in siboot X for a-Shell and
Node.js Lab ([how](../ashell/README.md#mobile-data-mode-beta)): the same popups, steps and words. On
mobile data without Wi-Fi, iOS refuses every new connection the loopback carries to the iPhone's pairing
service; in Airplane Mode it takes them, and a tunnel opened then keeps working once mobile data is
back. So what you start (an install, a refresh, a tool, JIT) offers Mobile Data Mode before a new
tunnel, a popup walks you through Control Center to turn Airplane Mode on and carries on by itself,
another has it turned off before the sign-in, the download, Apple's signing or JIT's disk image, and the
tunnel is kept. JIT asks RSD for debugserver through it once the disk image is on; the second tunnel an
app siboot X serves gets has Airplane Mode turned on first too. A task that ends in Airplane Mode says it
can go off. The header says "On mobile data", and Settings has a Mobile Data Mode row.

It needs a loopback that keeps running in Airplane Mode: Clash Mi with Loopback.yaml, Clash Meta
with the same Loopback.yaml (since 1.9.2; [how](#loopback-clash-mi-clash-meta-or-wireguard)), another mihomo app
that hands 10.7.0.1 back, or LocalDevVPN where it's still installed. WireGuard stops there, so through WireGuard it isn't offered: on mobile data
alone, siboot X says to join Wi-Fi. Pairing with Settings needs Wi-Fi once (a pairing file doesn't); a
tool's list read as its page opens, and `sibootx refresh` or `sibootx openjit` with no page to answer
on, never ask.

**What differs from a-Shell: telling Wi-Fi from mobile data.** a-Shell reads `ifconfig` (en0,
pdp_ip0). iSH has no interface list: no `ifconfig`, no netlink, no `/proc/net` (iSH's own source,
`fs/sock.c` and `fs/proc`). Its sockets are iOS's, so siboot X reads the address iOS sends from toward
the internet ([`src/netlinks.rs`](../rootshell/src/netlinks.rs)):

- **No route out** (or only a loopback's own address, 10.7.x.x): Airplane Mode. This it knows for
  certain, so the Airplane Mode popups close by themselves as in a-Shell.
- **Wi-Fi**: an address in 192.168.0.0/16 or 172.16.0.0/12 (home routers, Personal Hotspot), which
  carriers don't hand out.
- **Mobile data**: an address in 100.64.0.0/10 (carriers' shared space), or IPv6 with no IPv4 (an
  IPv6-only carrier). Then it offers Mobile Data Mode before the dial, as a-Shell does.
- **A VPN that takes every route** (the same address toward the internet and toward 10.7.0.1; since
  1.9.2): the address says nothing, so siboot X goes by the pairing port, refused on mobile data and taken
  in Airplane Mode, then by whether the internet answers ([how](#whats-new-in-192)).
- **Anything else** (10.x.x.x, a public address): it can't tell, so it dials as usual. When the saved
  pairing port and 49152 both refuse, which on mobile data alone they always do, it stops there and
  asks, saying why: **Try Mobile Data Mode**, or **This iPhone Is on Wi-Fi**, which searches the other
  ports as before. Where nothing can ask (a list read as its page opens, `sibootx refresh` or `openjit`
  with no page), it stops there too, in a second or two, without searching (since 1.7.2): a load is let
  go, as on mobile data alone, and a command says to join Wi-Fi or try Mobile Data Mode.

The offer always has **This iPhone Is on Wi-Fi**, in case a guess is wrong. What you answer is kept for
that address while siboot X runs; "Wi-Fi" is kept after it too (`~/.sibootx/wifi-addresses`, the
latest 8), so the next run, its loads and its commands search that network's ports as before. Every step is logged under "Mobile Data Mode:". Confirmed working on
an iPhone with Clash Mi (December 2026).

### Loopback: Clash Mi, Clash Meta or WireGuard

All three work in iSH since 1.6.1 ([what's new](#whats-new-in-161)):

- **Clash Mi**: add the Loopback profile from
  [iamgasgass.github.io/iLoaderX/loopback.html](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi)
  (**Add to Clash Mi**) and **Connect** it. It needs nothing of siboot X's running.
- **Clash Meta**: in **Profiles** of [Clash Meta](https://apps.apple.com/app/id6809623222), tap **+** and add the same
  [`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml) (the file
  downloaded, not its link; **Add to Clash Mi** opens Clash Mi only,
  [Clash Meta's steps](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmeta)), then activate it and, on **Home**, turn on **TUN**. It needs nothing of
  siboot X's running either. It takes every route through its own tunnel (198.18.0.1), not only 10.7.x.x, with
  no proxy; Mobile Data Mode works through it since 1.9.2 ([how](#whats-new-in-192)), and earlier versions
  work with it on Wi-Fi.
- **WireGuard**: Loopback.conf, answered by siboot X itself while it runs ([1.6.0](#whats-new-in-160)).

### Pairing in iSH

Settings › Privacy & Security › Developer Mode lists "Pair with …" for a
host that announces `_remotepairing-pairable-host._tcp` on the local network.
iSH, like a-Shell, has no multicast entitlement, so iOS refuses an
announcement sent to the mDNS group (224.0.0.251). siboot X 1.1.0 for iSH
announces the way siboot 2.0.0 does in a-Shell
([`../ashell/sibootx/pairing/ways.py`](../ashell/sibootx/pairing/ways.py)):
the same records go to port 5353 at **this iPhone's own Wi-Fi address**
(unicast) and at the **Wi-Fi subnet's broadcast address**. iOS lets those
through, the iPhone's own mDNSResponder (bound to *:5353) takes them while
Settings' Developer Mode page is open, and "Pair with siboot X" shows. iSH's
sockets are iOS's, so they leave iSH as a-Shell's do; the group is still
tried last ([`src/mdns.rs`](../rootshell/src/mdns.rs), `ways`). Which ways
iOS let through is in the log (`sibootx log`, `pair: way …`).

Two more rules come from a-Shell, and matter (1.1.1). mDNSResponder takes a
datagram that didn't come by multicast **only within 2 seconds of the first
query of a question it has just opened** (mDNSResponder's
`ExpectingUnicastResponseForRecord`, `SET_QU_IN_FIRST_QUERY`), and Settings'
Developer Mode page opens one as it opens: so the announcement goes out
**every second** for as long as pairing waits (every 3 seconds after the
first 30, as before 1.9.0, could miss that window), with a TTL of 2 minutes, and siboot X has to keep running
while Settings is in front (Location for iSH: Always; the log says
`pair: suspended …` when iOS held it). And every pairing has a **fresh host
identity**: the iPhone doesn't list again a host it already knows (an earlier
try, or an imported pairing file).

When iOS stopped siboot X anyway (Location for iSH not on Always), Settings
found nothing meanwhile: "Pair with siboot X" didn't appear, or a tap on it
went nowhere. Since 1.3.0, as siboot 2.1.0 does in a-Shell, siboot X then
reads its Wi-Fi address again and announces itself at once, every second
for 30 seconds again (the listener makes itself again when iOS took it, and
every announcement goes out from a new socket), and the pairing popup says
how long iSH was stopped. It also lists what to check when the entry doesn't
show: Developer Mode's page opened again, Wi-Fi, iSH's Local Network access,
and a restart.

So the first time, as in a-Shell:

1. Tap **Start pairing**, then open **Settings › Privacy & Security ›
   Developer Mode**. Keep **Location for iSH: Always**, so siboot X keeps
   running while you're in Settings.
2. Tap **Pair with siboot X** at the bottom, and enter your passcode and the
   6-digit code siboot X shows.
3. Go back to Safari.

**A pairing file still works**, for a network that lets neither way through
(or a broadcast address that isn't the /24's, which iSH can't see): tap
**Import pairing file** on the pairing popup (or Tools › Pairing ›
**Import pairing file**) and pick one made by
[LL Pair: Developer Mode](https://apps.apple.com/app/id6819981217) (free, App
Store; saving the file is a one-time purchase), SideStore, StikDebug or
siboot X elsewhere. Any RemotePairing file made for this iPhone works: an
`rp_pairing_file.plist` with `private_key`, `public_key`, `identifier` (and
`alt_irk`), the layout of idevice's `RpPairingFile`, which siboot X also
writes. An older `.mobiledevicepairing` (lockdown) file won't do, and siboot X
says so. Importing needs no Loopback.

The pairing is kept in `~/.sibootx/rp_pairing_file.plist`, as in rootshell,
and isn't asked for again until the iPhone forgets it (Developer Mode turned
off, or Settings › General › Transfer or Reset › Reset Location & Privacy).

**What was tried before.** siboot 1.0.0 for iSH (1 December 2026) let Settings
find "Pair with siboot X" through unicast DNS-SD: the iPhone's Wi-Fi DNS
pointed at the iPhone, with the search domain `sibootx.home.arpa`, and siboot X
answered on port 53. On an iPhone, DNS reached siboot X and the search domain
was used (iOS asked for `_aaplcache._tcp.sibootx.home.arpa`), but Settings
never asked for the pairable host there: it looks on the local link only.
That way is gone. What stays: if an iPhone's DNS still points at itself from
that version, siboot X says so at start, answers DNS meanwhile, and resolves
its own lookups through the servers the iPhone had
([`src/pairing/dnssd.rs`](../rootshell/src/pairing/dnssd.rs)). Set it back
anyway: Settings › Wi-Fi › ⓘ › Configure DNS › **Automatic**.

## What's new in 1.10.0

Two things: this iPhone reached with no VPN, and SideInstaller 2.7.0's changes.

### Direct Connection: no VPN

As siboot X 2.11.0 for a-Shell ([details](../ashell/README.md#direct-connection-no-vpn)): with a **Lockdown** pairing
file made on a computer (idevice_pair › Lockdown), siboot X reaches this iPhone without Loopback, on Wi-Fi or with
Personal Hotspot on. It goes first, and Loopback is used when it isn't available. Tools › Pairing ›
**Direct Connection** imports the file (**Import Lockdown pairing file**), checks it, says why it isn't available,
turns it off and removes its file. Confirmed working on an iPhone in iSH (December 2026).

What iSH needed of its own:

- **The iPhone's address.** iSH shows no interface list: siboot X takes the addresses iOS sends from, and tries to
  bind Personal Hotspot's (172.20.10.1), which works only while it's on.
- **The socket.** iSH can't bind it to the loopback interface, as a-Shell and iLoader X do, so the connection
  goes to `::ffff:` and the iPhone's address without that (`rootshell/src/device/direct.rs`). iOS lets
  it reach lockdownd.
- **More than TLS keeps at once.** The Lockdown route takes out what TLS has decrypted as it comes (TLS holds 16 KB,
  and the iPhone's list of services is more) and sends an app's upload past TLS's 64 KB of waiting data, through
  Loopback too (iOS 26.3 and earlier). A tunnel that stops sending says so in the log.
- Where siboot X doesn't know the iPhone's iOS yet, a Lockdown file is tried through Loopback too, as before.

#### With the Remote pairing file, to try

On the `xtools` branch, as [in a-Shell](../ashell/README.md#direct-connection-with-the-remote-pairing-file-to-try): **Check
Direct Connection** tries the Remote pairing file siboot X already has too, and uses it first from then on if it opens;
and **Make a Remote pairing record** adds one to a pairing file that holds a lockdown record alone, over the tunnel that
file opens. Until a check opens it nothing changes, and the pairing siboot X made in Settings is never replaced. iOS has
been seen to close that connection before it reads the file (iOS 27.0.1, in a-Shell and iLoader X): the check says so.
`rootshell/src/device/direct_remote.rs` and `remote_record.rs`; tested on Linux with stand-ins, **not run in iSH on an
iPhone yet**.

```sh
wget -qO- https://raw.githubusercontent.com/iamgasgass/sibootX/xtools/ish/install.sh | sh
```

**Reset siboot X** forgets an imported pairing file too: it used to stay.

### SideInstaller 2.7.0's changes

What [SideInstaller 2.7.0](https://github.com/FrizzleM/SideInstaller) changed, where siboot X has the same thing:

- **Sign-in gets past error -29004** (“possible environment mismatch”). Since December 2026 Apple refuses about half
  of all new anisette identities, whatever the Apple ID and the password. siboot X makes another one and tries
  again, up to six times on each of two servers, and says in plain words when none was taken.
- **Anisette servers in a new order.** Auto starts with iLoader's servers, then SideStore's and StikStore's, then
  jkcoxson's, which run a newer macOS library now and no longer share their identities with the others, then lillq's
  pool (offline since December) and the Windows one. A server that failed goes after the others of its library for
  12 hours.
- **When Apple can't be reached** the sign-in stops after two servers and says so, instead of trying them all.
- **Colors.** Settings › Colors has a main and a secondary color: nine presets, a hex code or the color picker.
- **Direct Connection first, Loopback the backup.** Where a Lockdown file is set up and the iPhone doesn't answer,
  siboot X suggests the other network (Wi-Fi or Personal Hotspot) first, and goes on by itself once the iPhone
  answers. Settings › **Backup connection** has Loopback's state, its check and its setup.
- **Pause to switch VPNs** (Settings › Backup connection, off by default), for where Apple is only reached through a
  VPN of yours: an install stops before the sign-in for you to turn it on, then asks for Loopback again before
  installing.
- **A connection lost while signing** is waited for before the app goes over, instead of ending the install, and one
  to Apple is told apart from Apple's refusals.
- **Pairing takes five wrong codes**, and says that the code is the one siboot X shows, not the iPhone's passcode.
- **An app that needs a newer iOS** is stopped before it's signed. Sources offer as an update the newest version this
  iPhone runs, and the others say “Needs iOS …”.
- **Links in an IPA that could lead out of the app** are left out of it.
- **The log** starts with siboot X's version, where it runs and the iOS, and never holds an imported pairing file's
  name, or the user, query and fragment of a link.
- Clearer words for an Apple Account whose owner is too young for Apple's developer services, and for the limit of three
  apps. Tools › JIT has a search from eight apps on.

Pairing still needs a Wi-Fi with IPv4: iSH shows no interface list, so siboot X can't tell a Wi-Fi with IPv6 alone from
mobile data.

## What's new in 1.9.2

As siboot X 2.10.2 for a-Shell ([details](../ashell/README.md#whats-new-in-2102)), with what iSH needed of its own
for Mobile Data Mode:

- **Mobile Data Mode through a full-tunnel VPN.** Some mihomo (Clash Meta) apps send every route through
  their own tunnel (198.18.0.1), whatever the profile says, and still hand 10.7.0.1 back
  ([Clash Meta](#loopback-clash-mi-clash-meta-or-wireguard), with Loopback.yaml). The address iOS
  sends from is then the same on every network, so siboot X goes by the pairing port, which iOS refuses on
  mobile data and takes in Airplane Mode, in milliseconds; where no known port answers, by whether the
  internet does (captive.apple.com, and 1.1.1.1, which needs no DNS). What you answer about that address holds
  for that action only, and isn't kept in `~/.sibootx/wifi-addresses`.
- **Without the waits:** what was just found holds for the next step, and the internet's return shows at
  once.
- **"On mobile data" in the header** through such a VPN too, as soon as siboot X opens. It's only shown:
  nothing is decided by it.
- **The pairing port in Airplane Mode:** the known ports (49152 and lockdownd's too) are tried every 0.3 s
  for 6 s, as iOS takes a moment to open them. Then, new here, siboot X searches the others, so after the
  iPhone restarts and its pairing service moves it's found without Wi-Fi (since 1.7.4 it waited 20 s and
  gave up). If mobile data comes back, siboot X asks for Airplane Mode again.
- **Your own certificates, as many as you like.** Settings › Enterprise certificate keeps any number of them,
  each with its provisioning profile. The one in use signs installs, refreshes and updates; the others stay
  for later. **Add another certificate**, **Use this certificate**, **Use my Apple ID** (the certificates
  stay), **Remove it**. The last one added signs; removing the one in use gives signing back to the Apple
  ID; the same certificate added with a renewed profile takes the old one's place. A certificate kept by
  an earlier version stays, in use or not.
- **The .zip a certificate came in** is taken whole, with the password its readme names; if that one doesn't
  open the .p12, siboot X asks.
- **What iOS wouldn't install is refused first, saying why**: an App Store profile, one for another
  platform, an expired profile or certificate, and SideStore under a profile without its app group (it
  wouldn't start).
- **A second copy is said.** iOS won't take an app over one signed by another team, or under another
  profile's identifier: siboot X installs the new one beside it and says "Delete the old copy of …", going
  back to the Apple ID too.
- **JIT:** an app siboot X serves already is brought to the front, not started again. One that can't have JIT
  for its signing (an ad hoc or enterprise profile) says so, instead of debugserver's refusal.
- **Fixes from BariStore and SideInstaller:**
  - an install whose answer was lost isn't a failure: siboot X opens the tunnel again and asks the iPhone
    whether the app is there, without sending it twice, and clears its copy from the staging folder;
  - iOS's keepalive probes and repeated segments are answered, so an iPhone checking on a silent connection
    (while it installs a big app, above all) doesn't close it;
  - a saved sign-in goes through the other anisette servers of its library when its own is down, keeps the
    device details it was made with, and gets a new token when Apple refuses the one it has;
  - each file of JIT's developer disk image is checked against its manifest, so one cut short is downloaded
    again;
  - signing: every extension gets an identifier of its own, background tasks are allowed under the old and
    the new bundle ID, Java classes, object files and dSYMs aren't signed as code, and a zip's UTF-8 names
    and missing file modes are read right.

Tests: `cargo test --features ish` passes, the new ones included (several certificates, the full-tunnel
VPN, an install whose answer is lost, the keepalive probe).

## What's new in 1.9.1

- **An address on an Italian (or French, German…) keypad.** The address and Minimum iOS fields use the
  number keypad, which shows the phone's own decimal separator: a comma, with no dot. A comma typed is
  now a dot as it's typed (192,168,1,42 becomes 192.168.1.42), and siboot X takes one as a dot too.
- **Copy copies the log.** The page is in Safari and iSH behind it, where iOS keeps the clipboard from
  iSH: iSH's `/dev/clipboard` kept what was copied before (the page's address) while the page said
  Copied. The page now copies with Safari's own clipboard, in the tap; `/dev/clipboard` is the last
  resort, written from empty (a shorter text left the end of the old one).
- **Anisette servers: iLoader X's list.** Settings › Anisette server lists the servers iLoader X lists,
  with its names and in its order (SideStore's community list as iLoader X carries it, then lillq,
  StikStore, StikStore 2, iLoader and iLoader 2), each with its address and its ADI library. Auto tries
  them as iLoader X does: the server that signed in last with the rest of its library (moving to another
  library costs a new second factor), then lillq's pool, then the macOS-library servers, then the
  Windows one; servers on Apple's Android library are listed, as in iLoader X, and never tried (Apple
  refuses their token, -80046). Madeira is handed only the servers that take the identity it gets.
  The order changed in 1.10.0 ([above](#sideinstaller-270s-changes)).
- **Settings › Shortcuts** lists every command a "Run Command" action can run: `sibootx`, `refresh`
  and `refresh BUNDLE-ID`, `openjit APP` and `openjit lc APP` (with their scripts), `install IPA` and
  `install IPA --lc`, `update`, `log` and `--version`.
- **Quick refresh** (Settings › Refresh, on by default), as AltStore, SideStore and BariStore 1.5.3
  renew: an app signed with the current certificate whose App IDs all still exist gets new
  provisioning profiles only, fetched side by side (8 at a time, on iSH's one thread without waiting on each other) and installed through misagent on one
  connection, in seconds and without sending the app again. A new profile must grant everything the
  app was signed with: each app group and each `com.apple.developer.*` entitlement (a missing app group
  or Increased Memory Limit is given back to the App ID and the profile fetched again). Anything else
  (another certificate, an App ID gone, a profile that still lacks something, Quick refresh off, an
  enterprise certificate) signs the app again, as before, and the answer says why in a few words:
  "Refreshed SideStore, LiveContainer. LiveContainer was signed again: it was signed with another
  certificate. They last until 2027-01-02."
- **Full screen** (Settings › Appearance › Full screen › How): the page lives in Safari, so full screen
  is the page added to the Home Screen as a web app (Share › Add to Home Screen, Open as Web App on), then
  opened from its icon, without Safari's bars. The page's address stays the same between starts, so the
  icon keeps working.
- **Tools › Devices, steadier** (reports of it losing the other iPhone). What was wrong, line by line:
  - a search for the pairing service still running when another iPhone was selected kept the port it
    found for the iPhone selected *then*, so the next connection to that one knocked on a wrong port.
    Each search now keeps its port for the iPhone it looks for;
  - the device list was read, changed and written by the search's thread and a task at once, and both
    wrote through the same temporary file: one could lose the other's change, or fail. Writes are now
    one at a time, each through a temporary file of its own;
  - an address the Wi-Fi gave to another device: what answered there wasn't the iPhone, and opening
    the tunnel failed (or said to pair again). Now the iPhone is looked for once by its authTag and
    opened where it is;
  - an iPhone that publishes an A record for each network (Personal Hotspot, a cable) could be taken
    at an address that isn't on this Wi-Fi: the one on the Wi-Fi's subnet is used;
  - in iSH the question to the Wi-Fi went to x.x.x.255 whatever its mask: now to its own broadcast
    address;
  - Look on this Wi-Fi didn't find the iPhone next to you: this iPhone answers the question too, and
    an address of its own given to the other iPhone left that one out as this one. An iPhone's address
    is now the one it answered from when it's one of its own, else the one on this Wi-Fi, and never
    this iPhone's (the same in iLoader X);
  - Look on this Wi-Fi didn't say why it found nothing. Each search now asks this iPhone first, and
    asks every address also for its list of services, which any Apple device answers. The log has one
    line, `device: mDNS:`, with how many addresses were asked, how many questions didn't go out, and
    who answered with which services. When no other iPhone is found, the answer says why: nothing
    answered at all, only this iPhone, only devices that aren't iPhones (a Chromecast, a Matter plug:
    then the other iPhone was silent, usually because it was locked, and turning on Developer Mode
    wouldn't help), an Apple device without the pairing service, or most of the Wi-Fi held back (iOS
    holds back for about 20 seconds an address that didn't answer, so look again after 30 seconds, not
    at once). It names the addresses that answered, and points to Pair another iPhone, which works
    even when the other iPhone is silent. The other iPhone answers while it's unlocked with its screen
    on; a locked one may not.

Tests: `cargo test --features ish` and `cargo test` pass, the new ones included; clippy has no new
warnings.

## What's new in 1.9.0

As siboot X 2.10.0 for a-Shell ([details](../ashell/README.md#whats-new-in-2100)):

- **Tools › Devices**: other iPhones on the same Wi-Fi, from the same siboot X. **This iPhone** and
  **Other devices**, each with its name, model, iOS, UDID, last address, pairing file, and the apps
  siboot X installed on it with the days they have left; the one in use is what the tunnel, Install, My
  Apps and Tools work on. **Pair another iPhone** (at an address too): announced every second, and in
  iSH to every address of the Wi-Fi's subnet too, one at a time, as a broadcast may never leave the
  iPhone. Each iPhone is recognized on the network by the authTag its `_remotepairing._tcp` service
  publishes (SipHash-2-4 keyed with the altIRK it sent as it paired, over an identifier that is opaque),
  so a changed address is found again by itself; an address typed still works. In iSH the question goes
  to the Wi-Fi's broadcast address and to every address of the subnet, as iSH can't join a multicast
  group; rootshell asks the mDNS group. Another iPhone's files are in `~/.sibootx/devices/<UDID>/`.
- **Install options** for the app's Info.plist: a name, every device (UISupportedDevices left out),
  Documents in Files, a minimum iOS (since 1.10.2 all but every device are in Customize).
- **Tools › Profiles**, a new tool: the iPhone's provisioning profiles, and Remove for those that
  can go.
- **`sibootx install IPA [--lc]`** in iSH's terminal.
- **Tools › Devices' days left** go by the iPhone's profiles, as My Apps does: an app refreshed elsewhere
  no longer says "expired" there. The This iPhone card shows the name, model, iOS and UDID read from the
  iPhone when the pairing file has none.
- **Import pairing file** as a-Shell and Node.js Lab now have it: waits while siboot X is busy, takes a
  file with line breaks (up to 1 MB, as siboot 2.4.0 below); a file for another iPhone forgets the last
  one's iOS.
- **Increased Memory Limit**, checked against GetMoreRam: Madeira judged by the profile Apple issues (an
  App ID that has it goes on, a profile without it stops the install), Apple's words when it's left out,
  and Tools › Entitlements asking for every capability chosen in one request.

**Faster, and no more freezes in iSH.** siboot X runs on one thread, and in iSH a few of its waits could
hold that thread far longer than they should, some for ever; the page then stopped answering and the
tunnel to the iPhone dropped. Each is gone ([`src/rt/io.rs`](../rootshell/src/rt/io.rs),
[`src/rootshell/native.rs`](../rootshell/src/rootshell/native.rs)):

- **One `poll` for everything.** The page's listener, every socket a task reads and every socket a task
  writes to are watched by one `poll`, and a connection is taken the moment it comes. Before, siboot X
  connected to its own listener every 150–400 ms to learn whether Safari was waiting (rootshell has no
  `poll`; iSH does). Each request to the page took about 150 ms; now it takes about 8 ms (measured with the
  i586 binary, 100 requests). With nothing to do, siboot X now wakes about 8 times less often, which saves
  battery and leaves iSH's emulator alone.
- **A peer that stops reading holds up only its own connection.** iSH's sockets no longer block. A send
  that would wait gives the thread back and goes on when there is room; after 60 s without room it fails
  and the connection counts as lost. Before, a suspended Safari or an iPhone that left the Wi-Fi could
  freeze siboot X for ever in the middle of a send.
- **Waits with an end.** iSH can't put a time limit on a socket (a 32-bit timeval is not iOS's), so these
  waits now go through `poll`, and none of them can last for ever any more:
  - the TLS handshake with Apple's servers, GitHub and the anisette servers (60 s at most);
  - the last answer of a Look on this Wi-Fi search;
  - a port of the iPhone's pairing search that takes the connection and says nothing;
  - the WireGuard thread, which siboot X waits for as it quits or updates.
- **Off the main thread.** These run on threads of their own, each on one of the iPhone's cores, while
  the page and the tunnel go on:
  - connecting (the DNS lookup included) and TLS's handshake;
  - Look on this Wi-Fi's question, and the pairing ports mDNSResponder lists;
  - the 2048-bit signing key;
  - pairing another iPhone's announcement to each address of the subnet.
- **No Nagle on taken connections.** The page's head and body, and the pairing host's messages, go
  together at once, without waiting for the peer's delayed acknowledgement.
- **dlmalloc in place of musl's allocator.** musl maps and unmaps memory at many allocations, and every
  such call is emulated by iSH. With dlmalloc, 100 requests to the page made 18 such calls instead of
  about 2,900.

**siboot 2.4.0: Import pairing file, for iOS 17 to 26**, as in siboot X 2.10.0 for a-Shell
([details](../ashell/README.md#whats-new-in-2100)): siboot 2.4.0 changed only its a-Shell build, and
siboot X takes it into iSH too, from the same Rust source. iOS 17 to 26 can't pair with themselves
(Settings has no "Pair with siboot X" before iOS 27), so siboot X connects with a pairing file made on a
computer ([how](../ashell/README.md#below-ios-27-a-pairing-file-from-a-computer)):

- Below iOS 27 the Install tab shows an **Import a pairing file** card, and the install asks for the file
  only; Tools › Pairing imports, exports and forgets it, and shows its name. A file holds a RemotePairing
  record, a lockdown record or both (idevice_pair, jitterbugpair, StikDebug's or SideStore's), up to 1 MB
  ([`src/pairing/imported.rs`](../rootshell/src/pairing/imported.rs)).
- **The lockdown route** ([`src/device/lockdown.rs`](../rootshell/src/device/lockdown.rs)): lockdownd at
  10.7.0.1:62078 in TLS with the file's host certificate (rustls with RustCrypto, as the rest of siboot X
  for iSH, now in the rootshell build too), its heartbeat answered once per pairing for every tunnel,
  then CoreDeviceProxy and the same CDTunnel. Below iOS 26.4 lockdown first, from 26.4 RemotePairing
  first, the other if the first fails.
- **JIT below iOS 26.4** mounts Xcode's personalized disk image with a TSS ticket for this iPhone's
  nonce (the image mounter's manifest, else its identifiers and Apple's TSS server).
- Apps get the imported file: SideStore each record as a file of its own, with the protocol this iOS
  takes; iLoader X the file and its name.
- With Tools › Devices: the imported file is this iPhone's; another iPhone is reached by RemotePairing
  only, its file kept as its pairing, a lockdown-only file refused for it. A file refused later is dropped
  and asked for again; pairing with Settings replaces it; Forget removes it.

**Which iOS this iPhone runs.** a-Shell reads it from the Darwin kernel; iSH has none to read (its
`uname` says Linux, `/proc/ish/version` is iSH's own). So siboot X for iSH keeps the last it saw in
`~/.sibootx/this-ios`: what Safari says opening its page (`Version/18.5`, Safari being part of iOS;
`OS 18_5` without it, except iOS 26's frozen `18_6`), and what the iPhone says over its tunnel. Until
either has been seen it pairs as before; `SIBOOTX_IOS=18.5` stands in for both.

## What's new in 1.8.1

As siboot X 2.9.1 for a-Shell ([details](../ashell/README.md#whats-new-in-291)): **Tools › Certificates
and the "No room for another certificate" question list only iOS certificates**, and say how many of
Xcode's "Apple Development" ones they left out, since Apple refuses to revoke those by serial (code
7252); an imported one still signs. **ani2.iloader.app**, iLoader's second anisette server, is among
the macOS-library servers.

## What's new in 1.8.0

**JIT for an app inside LiveContainer**, in one tap, as in siboot X 2.9.0 for a-Shell
([how it works](../ashell/README.md#whats-new-in-290)). **Tools › JIT › In LiveContainer** reads
LiveContainer's apps in its own Documents through house_arrest (its hidden and locked apps, and those it
shares with LiveContainer2 and 3, left out); **Enable JIT** starts LiveContainer under the debugger with
`-selected` and the app's folder, so the app opens at once, with no LiveContainer screen in between, and
an app LiveContainer never ran gets its data container first. **`sibootx openjit lc APP [script]`**
does it from iSH's Run Command (Settings › Shortcuts lists it), with the identifier that list shows.

## What's new in 1.7.4

From the next log (1.7.3, 5G): the port was kept as it should (65068, found by mDNS on Wi-Fi, tried first
from then on), and in Airplane Mode it **refused**, 24 ms after Airplane Mode was seen. Then the search
ran on, with every other port refusing too.

- **Just after Airplane Mode comes on, the ports seen before are knocked on again**, every second for up
  to 20 s, while iOS reopens its pairing listener after the network changed. The log says how long it
  took ("answers in Airplane Mode after … s").
- **If they still refuse, no search**: every other port refuses too, so siboot X says it at once,
  "In Airplane Mode the iPhone's pairing port (10.7.0.1:…) still refused the connection after 20 s, so
  iOS doesn't take it through this loopback there. Join Wi-Fi…", instead of searching for minutes.
  With no port seen before, the search runs as before.

iOS takes the pairing port in Airplane Mode through Clash Mi's loopback: confirmed on an iPhone
(December 2026); siboot 2.2.0's Mobile Data Mode was made with LocalDevVPN. A new test with mihomo
(`--ignored`): a port that refuses for 3 s and then answers is waited for (3–6 s, no search); one that
keeps refusing ends the dial after 20 s with those words, no search.

## What's new in 1.7.3

From a log on an iPhone (1.7.2, 5G): Mobile Data Mode worked as it should (the page's load let
go, the tap offered it, Airplane Mode seen in 3.5 s), and then the dial searched every port for two
minutes. The iPhone's pairing service was on **65068**, found by mDNS twice on Wi-Fi, but importing the
pairing file forgot it, and in Airplane Mode mDNS has nothing to say: the search starts at 49153, and
65068 is near the end.

- **Importing a pairing file keeps the port** (it's the iPhone's, not the file's). Forget pairing and
  Reset still forget it.
- **The ports the service was seen on are kept** (`~/.sibootx/device-ports`, the latest 6) and tried
  after the saved one, before 49152: a port seen before answers at once, without a search.
- **The search starts next to the latest port seen**, and goes outwards, instead of from 49153.
- **The loopback check tries first the echo that answered last**: through Clash Mi (connections, not
  datagrams) it no longer waits 0.6 s for a datagram at every dial ("nothing came back from 10.7.0.1").

A new test with mihomo (`--ignored`): in Airplane Mode, no port saved, a port seen before answers in
under a second, no search, and is saved; another checks the kept ports and the search's order.

## What's new in 1.7.2

On mobile data, siboot X no longer searches 16 000 ports for minutes, stuck at 99 %, as a screen
recording on an iPhone (5G, the page's own My Apps load) showed with 1.7.1. Where siboot X
can't tell Wi-Fi from mobile data by the address (a carrier's 10.x.x.x, for one), the
search stopped at the refusal only in what you tapped; a page's own load and the commands without the
page went on searching every port, and on mobile data every port refuses. Now:

- **They stop at the refusal too**, in a second or two: the load is let go (tap it, and Mobile Data
  Mode is offered, with **This iPhone Is on Wi-Fi**), the commands say to join Wi-Fi or try Mobile Data
  Mode. Through WireGuard, which Mobile Data Mode can't use, the search runs as before.
- **"This iPhone Is on Wi-Fi" is kept** for that address after siboot X ends
  (`~/.sibootx/wifi-addresses`), so on that Wi-Fi the next loads and commands search as before.
- **The search, where it runs, ends**: its second pass (the ports that didn't answer in time) went at
  a fifth of the first one's pace under a progress bar held at 99 %; it now goes at 2/5 of it, as
  90–99 %.

A new test (with mihomo and Clash Mi's Loopback profile, `--ignored`) dials as the page's load: an
answer in 1.2 s, no port searched; 1.7.1's code searched (the test fails there).

## What's new in 1.7.1

siboot X no longer ends with **"Bad system call"** as it starts. When another app already answered
WireGuard at 127.0.0.1:51820 (SideStore, iLoader X, or a siboot X still running), siboot X's
own WireGuard server tried again every 3 s, and it waited with Rust's `std::thread::sleep`: musl sleeps
with `clock_nanosleep`, which iSH doesn't have, and the App Store's iSH ends a program that asks
for a call it doesn't have, with SIGSYS, where newer builds answer ENOSYS. The wait (and the port
search's pacing, which slept the same way) now polls with nothing to wait on, as `rootshell::nap`
already did. Checked with the port taken: 1.7.0 asked `clock_nanosleep` 80 times in 8 s, 1.7.1 never;
the only other calls it lacks left in the program are musl's 64-bit-time fallbacks, which iSH's
vDSO and 32-bit times never reach.

## What's new in 1.7.0

siboot 2.2.0's **Mobile Data Mode (beta)**, as siboot X 2.7.0 for a-Shell and Node.js Lab have it,
ported to the Rust source ([`src/app/mobile.rs`](../rootshell/src/app/mobile.rs), from
`ashell/sibootx/mobiledata.py`), with the same popups and words ([how it works in iSH](#mobile-data-mode-beta)).

- Before each new tunnel, on mobile data alone, in what you tapped: the offer, then Airplane Mode on
  (closed by itself once there's no route out and Loopback answers); before the sign-in, downloads,
  signing, a refresh's signing and JIT's disk image, Airplane Mode off (closed once there's a route
  out again). Install, refresh, the tools, updates, sources, JIT and its served apps' own tunnel.
- The route check says "on mobile data" (and through WireGuard, to join Wi-Fi); a refusal on mobile
  data doesn't search the other ports; the header says "On mobile data"; Settings › iPhone has a Mobile
  Data Mode row; "You can turn off Airplane Mode" when a task ends in it.
- JIT asks RSD again through the tunnel kept from Airplane Mode once the disk image is on
  (`Session::discover_again`), instead of opening another.
- Wi-Fi or mobile data from the address iOS sends from (`src/netlinks.rs`); where that can't tell, the
  question comes after the pairing port refused, with **This iPhone Is on Wi-Fi**.
- Pairing with Settings says it needs Wi-Fi on mobile data alone or in Airplane Mode; importing a
  pairing file doesn't.
- `sibootx refresh` and `sibootx openjit` without the page, and a tool's list read as its page opens,
  never ask. rootshell's WebAssembly build doesn't have it.

## What's new in 1.6.1

**Loopback in [Clash Mi](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi)**, as in iLoader X
and siboot X for a-Shell and Node.js Lab. Clash Mi's `loopback-address` hands connections for 10.7.0.1
back to this iPhone with the addresses swapped, TCP only: the datagram iSH's siboot X checked Loopback
with never came back through it.

- siboot X checks Loopback with the datagram first, as before (WireGuard and LocalDevVPN answer it),
  then with a TCP connection to 10.7.0.1 on the port of a listener of its own, which the connection has
  to reach, coming from 10.7.0.1 ([`src/net.rs`](../rootshell/src/net.rs), `tcp_echo`, as
  a-Shell's `tcp_echo`). Not with rootshell's connect, which has no time limit: the system's, on a
  thread of its own, with 0.8 seconds to connect, so a missing Loopback can't hold up siboot X.
- Turn on Loopback (Install, the Install tab's card, Settings › Backup connection › **Set up Loopback**) says
  Clash Mi works too, and "Loopback isn't on" names both apps.
- The address siboot X tells the pairing host by skips all of 10.7.x.x (Clash Mi's tunnel is 10.7.1.1).
- rootshell's WebAssembly build is unchanged.

## What's new in 1.6.0

[siboot 2.3.0](https://github.com/FrizzleM/siboot/commit/899a486)'s **Loopback through WireGuard**, as
in siboot X 2.8.0 for a-Shell ([how](../ashell/README.md#loopback-wireguard)). LocalDevVPN was taken
down from the App Store (December 2026); WireGuard can't hand packets back to this iPhone by itself, so
siboot X answers it: while siboot X runs (its page, and `sibootx refresh` and `sibootx openjit` without
it), it's the WireGuard server at 127.0.0.1:51820 on a thread of its own
([`src/device/wireguard.rs`](../rootshell/src/device/wireguard.rs), iLoader X 1.7.0's, with em_proxy's
keys), and sends each IPv4 packet for 10.7.0.1 back with the addresses swapped. iSH's sockets are iOS's,
so WireGuard reaches it as it reaches a-Shell's siboot X.

- **Turn on Loopback**: when Loopback doesn't answer, Install shows how (get WireGuard, **Save
  Loopback.conf**, in WireGuard tap +, then Create from file or archive, turn it on, then **Continue**),
  and so do the Install tab's card and Settings › Backup connection › **Set up Loopback**. Save Loopback.conf
  hands the file to Safari's share sheet: save it in Files. It's the same file as
  [iamgasgass.github.io/iLoaderX/loopback.html](https://iamgasgass.github.io/iLoaderX/loopback.html)'s
  and SideStore.conf's keys, so a SideStore user's tunnel works too.
- While another app holds the port (SideStore or iLoader X, in the background), siboot X can't answer
  WireGuard: it tries again every 3 seconds and, when Loopback doesn't answer, says to close that app.
- siboot X checks Loopback as before, with a datagram to 10.7.0.1 that has to come back to the port it
  left from: through WireGuard it does, as through LocalDevVPN. LocalDevVPN, where it's still
  installed, keeps working.
- It works only while siboot X runs (Location for iSH: Always keeps it running behind Safari and
  WireGuard). rootshell's WebAssembly build, which can't run in rootshell 1.0.18 anyway, has no UDP
  server and still asks for LocalDevVPN.

## What's new in 1.5.1

[siboot 2.1.1](https://github.com/FrizzleM/siboot/commit/585b32a)'s fixes (SideInstaller 2.4.2's, for
what siboot shares), as in siboot X 2.6.1 for a-Shell:

- **SideStore's certificate from SideStore builds on AltSign** (SideInstaller #130): they write
  ALTCertificate.p12 with the empty password, whatever password they send, and siboot X refused it as
  "Wrong password". It now tries the password sent, then the empty one, then this Apple ID's certificate
  IDs (machine ID and serial number), and only then says "SideStore's certificate didn't open". The
  passwords never reach the log. SideStore 0.6.4's unencrypted .p12 and OpenSSL 1.x's (Triple DES, RC2)
  already opened.
- **JIT's developer disk image falls back to jsDelivr** (SideInstaller #179: GitHub answered HTTP 504):
  each file comes from doronz88/DeveloperDiskImage on raw.githubusercontent.com, else from
  `cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main`; the log says when jsDelivr gave it, and a
  failure names each host's answer.
- My Apps' link to the refresh shortcut (the third of 2.1.1's changes) came with 1.5.0 / 2.6.0.

## What's new in 1.5.0

BariStore 1.3.4's changes, in siboot X's page:

- **My Apps › App IDs.** A second tab beside My apps lists your team's App IDs, soonest to expire first:
  each named after the app that holds it (an extension shows its name under it), "Not on this iPhone"
  when no app holds it any more, the day it frees up, and how many of the 10 a free Apple ID has left
  this week. Reload and Capabilities are under it.
- **Use main profile** (Install options and Settings › Install options, on by default): the extensions
  are signed with the app's App ID and profile, so an app takes one App ID. Turned off, each extension
  gets an App ID and a profile of its own. If iOS refuses an app for its extensions' signing, siboot X
  asks: an App ID for each extension, install without extensions, or cancel; the choice is kept for
  the app's refreshes and updates. Increased Memory Limit is now asked for the app only, never for its
  extensions.
- **Too few App IDs** says how many the app needs and how many are left, and that Use main profile
  needs only one. A custom App ID is registered under its identifier ("XC com example app"), not the
  app's name.
- **Sources:** the same source under another address (http/https, www., a trailing slash, GitHub's
  raw, blob and refs/heads forms, or one identifier) is one source: adding it again says "You have this
  source already".
- **Older .p12 files open:** SHA-1 with Triple DES or RC2, as Keychain Access, OpenSSL 1.x and
  certificate sellers write them, and PBES2 with Triple DES; no password, too. A wrong password says so.
- **Wi-Fi on any `en` interface,** not only en0 (an iPhone14,5 had its Wi-Fi on en2).
- **Settings › Help:** Report a problem and Request or suggestion open a new GitHub issue on siboot X's
  repository, with the log if you want it; your Apple ID, names and the iPhone's name are left out.
- "Uploading" is now "Sending".
- **My Apps links the refresh shortcut** under the app count (siboot's latest change): "You can automate
  the refresh with a shortcut" opens Settings › Shortcuts, where `sibootx refresh` is (siboot's own
  shortcut runs `siboot refresh`, which siboot X doesn't have).
- About › Thanks to: BariStore is "The a-Shell and rootshell engine" in both versions.

## What's new in 1.4.1

- **JIT works for LiveContainer's apps again.** LiveContainer 3.8, and the app it relaunches into,
  first makes the legacy JIT call with nothing to prepare; 1.4.0 took it as a legacy request and let
  go of the app, which then had no JIT (the log said "legacy region ready … (0 bytes)", then
  "detached"). Universal now answers it with an error, as iLoader X and StikDebug's universal script
  do, and stays attached for the universal calls that follow. A legacy app inside LiveContainer that
  names a region still gets it, and the debugger stays.
- SIGSTOP and SIGINT are resumed instead of handed back to the app; registers missing from a stop are
  read from debugserver; a region larger than 32 GB is skipped, and each region's pages are logged.
- One debugger heartbeat per tunnel (multitask windows share LiveContainer's), and when iOS closes it
  the log says the debugger stays attached without it.

## What's new in 1.4.0

Faster in iSH, and an install that no longer loses the iPhone:

- **The upload goes on where it stopped.** The tunnel is checked again just before the upload (signing
  takes minutes in iSH, and a tunnel opened before it could be gone by then). When the connection goes
  during the upload or the install, siboot X connects again (up to 4 times, "Connecting to the iPhone
  again (n/4)") and sends only what the iPhone doesn't have yet: the file's size on the iPhone is read,
  and the rest is appended. An error iOS gives (the 3-app limit, a signature it refused) is told as
  before, without trying again.
- **Faster upload:** two 1 MiB writes in flight instead of one at a time, its speed in the log.
- **A lighter tunnel cipher:** TLS-PSK with AES-128 and SHA-1 is asked for first (SHA-384, the MAC of
  the other suite, is about 6× slower on iSH's 32-bit x86: sealing went from 49 to 79 MB/s here).
  If iOS refuses it, the usual AES-256/SHA-384 suite is used, and the refusal is remembered.
- **Less work per packet:** sockets are no longer duplicated and closed for each read and write, and
  every connection is waited on at once (one `poll`) instead of one after another.
- **A lighter page:** the app catalog is sent only when it changes, not with every refresh of the page.
- **Built with full link-time optimization** (`lto = "fat"`, one codegen unit).

JIT, as iLoader X 1.6 does it:

- **Auto picks Universal for an app no list names** on an iPhone with TXM (apps written for iOS 26
  make the universal calls), Legacy when the app's code asks only for legacy. LiveContainer is known by
  its name too.
- **"Attach only" is no longer a choice.** Without TXM every app is attached and let go (the page says
  so, with no menu); with TXM it gives no JIT memory. A pick of it saved earlier reads as Auto.
- **LiveContainer's relaunches are followed.** LiveContainer ends with exit status 45 to reopen itself
  into an app; siboot X finds the new copy (every 30 ms, for up to 4 s, 8 times at most) and attaches
  to it over a debugserver connection opened beforehand, so the app opens with JIT.
- **LiveContainer's multitask windows:** while LiveContainer is served, each new LiveProcess window is
  attached to and served too.
- **Attaching:** what the app prints first is read past, and an error is tried again once, half a
  second later.

## What's new in 1.3.0

[siboot 2.1.0](https://github.com/FrizzleM/siboot/commit/8ef2e21)'s changes, as in siboot X 2.4.0 for
a-Shell:

- **`sibootx refresh <bundle ID>`** refreshes one app; `sibootx refresh` still refreshes every one,
  through the siboot X already running if one is, and answers in one line
  ([for a Shortcut](#refreshing-from-shortcuts)).
- **Pairing after a suspension:** announced again at once from new sockets, and the popup says how
  long iSH was stopped and what to check when "Pair with siboot X" doesn't show
  ([above](#pairing-in-ish)).
- **Signing leaves out an IPA's Apple Watch app** (it still names the app's old identifier, which
  installd checks, so such IPAs installed only once it was deleted by hand) and **what macOS added**
  (`__MACOSX/`, `._` AppleDouble files: Nightflix's newest IPA has one beside its app, and its
  install failed). An install says when the Watch app was left out.

## What's new in 1.2.0

Everything [siboot X for a-Shell](../ashell#readme) 2.3.0 took from BariStore 1.3.3, now in iSH too:

- **Settings:** theme (System, Light, Dark) and an OLED black background; your own anisette servers
  (added, checked, removed); storage (Clear cache, Clear stored IPAs); **Log** with **Run checks**
  (network, tunnel, anisette, a test sign-in: one block of text to share, without passwords or keys);
  **Reset siboot X**; and an install that stopped half-way (iSH closed) is said at the next start.
- **Install options** (Install tab) and **an app's own** (My apps): remove extensions, Increased
  Memory Limit off, an App ID to reuse, your own icon (My apps), LiveContainer2 / LiveContainer3 copies; **Sign
  again** applies a change.
- **Updates** (My apps): apps from your sources update over themselves (App ID, data and options
  kept), one by one or **Update all**; a beta track per app when its source has one; a newer siboot X
  is listed there too. Apps deleted on the Home Screen are forgotten.
- **LiveContainer:** **Install to LiveContainer** for a source's app (through LiveContainer's own
  Sources) or the IPA you picked (siboot X hands it over from its own address while iSH runs
  behind), and **Give it the certificate** for its JIT-less mode. iSH can't open other apps: the
  page opens LiveContainer's link, and Safari asks first.
- **Enterprise certificate** (Settings): a .p12 and its provisioning profile sign every install,
  refresh and update instead of the Apple ID. Since 1.9.2 any number are kept, and one signs, or the
  Apple ID ([above](#whats-new-in-192)).
- **Import a certificate** (.p12) another signer uses, so neither revokes the other's.
- **Switching from another version?** (Settings): the switch file another siboot X or BariStore
  (Options › Switch to a-Shell) made, with its password: pairing, Apple ID, certificate, apps and
  sources come over. siboot X lists the files saved in iSH's home (Files › iSH › root) or its
  Downloads; any other can be chosen.
- **JIT as StikDebug:** each app gets the script it needs (universal, legacy, Geode, maciOS),
  read from its code, or the one you pick; apps with TXM keep being served while they run.
- **Finding the iPhone's pairing service as BariStore 1.3.3:** after the saved port and 49152,
  mDNSResponder is asked, then every dynamic port is tried (64 at a time, the silent ones again
  slower), with no time limit and its progress shown.
- **Commands for Shortcuts** (iSH's "Run Command" action): `sibootx refresh`, `sibootx openjit APP`,
  and since 1.8.0 `sibootx openjit lc APP` ([above](#whats-new-in-180)).

## Running it

Needs iOS 27 or later, Wi-Fi (once paired, mobile data too, with Clash Mi or Clash Meta:
[Mobile Data Mode, beta](#mobile-data-mode-beta)), Developer Mode on, iSH and, for
[Loopback](#loopback-clash-mi-clash-meta-or-wireguard), [Clash Mi](https://apps.apple.com/app/id6744321968),
[Clash Meta](https://apps.apple.com/app/id6809623222) or
[WireGuard](https://apps.apple.com/app/id1441195209) from the App Store, and, the first time, pairing with Settings as in a-Shell, or a pairing file
([above](#pairing-in-ish)).

1. **Developer Mode: On** (Settings › Privacy & Security › Developer Mode,
   then Restart).
2. **Loopback:** on Wi-Fi, Connect it in Clash Mi
   ([Add to Clash Mi](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi)) or in Clash Meta
   ([the same Loopback.yaml](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmeta)), or turn it on in
   WireGuard. siboot X shows WireGuard's way when it's off (Settings › Backup connection › **Set up Loopback**
   too). LocalDevVPN, taken down from the App Store, still works where it's installed.
3. **Location for iSH: Always, with Precise Location on.** iSH asks the first time siboot X starts (tap **Allow While
   Using App**), then choose **Always** in Settings › Privacy & Security › Location Services › iSH. It's what keeps
   siboot X running while you're in Safari, Files or Settings. siboot X reads
   the location only to stay awake: nothing is kept or sent.
4. **Local Network:** tap **Allow** when iSH asks.
5. In iSH, paste this and press Return:

   ```sh
   wget -qO- https://raw.githubusercontent.com/iamgasgass/sibootX/main/ish/install.sh | sh
   ```

   Where GitHub is blocked:

   ```sh
   wget -qO- https://fastly.jsdelivr.net/gh/iamgasgass/sibootX@main/ish/install.sh | sh
   ```

The first time the terminal shows the same list; press Return. Tap **Tap
here to open siboot X** (or paste the copied address in Safari). Pick the app
on the Install tab and tap **Install**; the first time, the pairing popup asks
you to pair (**Start pairing**, or **Import pairing file**), then sign in with your Apple Account, and trust it in
Settings › General › VPN & Device Management after the first install. A free
account's apps last 7 days (**My apps** refreshes them); a paid team's last a
year.

While siboot X runs it has iSH's terminal: what you type there isn't run. Its
log is in its Settings › Log › **Show log** (**Run checks** adds network and
sign-in checks; **Copy** to share it); or quit siboot X and type `sibootx log`.

[`install.sh`](install.sh) downloads [`bin/sibootx-i586`](bin) (from jsDelivr
when GitHub doesn't answer), runs it only if it matches the SHA-256 the
script carries, keeps it at `~/.sibootx/bin/sibootx-i586` and puts the `sibootx`
command in `/usr/local/bin`.

| Command | |
|---|---|
| `sibootx` | Opens siboot X. |
| `sibootx refresh` | Refreshes every app siboot X installed (`sibootx refresh <bundle ID>`: one of them) and answers in one line. Quick refresh (Settings › Refresh) renews profiles only where it can. With siboot X running, that one refreshes; otherwise it refreshes without the page. For a Shortcut: [below](#refreshing-from-shortcuts). |
| `sibootx openjit APP` | Opens APP (its bundle ID) with JIT; a script name after it picks the script. |
| `sibootx openjit lc APP` | Opens an app inside LiveContainer with JIT at once (APP: its identifier, as Tools › JIT › In LiveContainer shows it); a script name after it picks the script. |
| `sibootx install IPA` | Signs and installs an IPA, by its https link or a file, as the Install tab's Custom with the install options kept; through the running siboot X when there is one, else without the page ([more](#whats-new-in-190)). |
| `sibootx install IPA --lc` | Hands the IPA to LiveContainer instead (a link or a file). LiveContainer opens from siboot X's page, so siboot X must be running: open it, then run this again. |
| `sibootx location PLACE` | Sets this iPhone's location: a saved place's name, an address, or coordinates; `location` alone says where it's set, `location reset` gives its own back. With no siboot X running, the command holds it until Ctrl-C. |
| `sibootx places` | The saved places; `places add NAME PLACE`, `places remove NAME`. |
| `sibootx route from PLACE to PLACE` | Moves along streets, `walk`, `cycle` or `drive` after it; `route FILE [SPEED]` goes along a GPX, KML, GeoJSON or CSV file, `route stop` stops. |
| `sibootx pairing save [FOLDER]` | Saves the pairing file; `pairing import FILE` takes one, `pairing apps` puts it into the apps that use it. |
| `sibootx devmode`, `sibootx loopback` | Shows Developer Mode in Settings; says whether Loopback is on. |
| `sibootx update` | Puts the published build in place of this one (also About › Check for updates). |
| `sibootx expiry` | Prints when the apps siboot X installed expire, soonest first; `--json` for a Shortcut. |
| `sibootx log` | Prints siboot X's log. |
| `sibootx --version` | Its version. |

siboot X runs in iSH until it's quit: Settings › **Quit siboot X**, Ctrl-C, or
ten minutes with neither the page open nor anything running.

### Refreshing from Shortcuts

A free Apple Account's apps last 7 days. `sibootx refresh` renews every app
siboot X installed, keeping its data, so a Shortcut can do it. In the
Shortcuts app:

1. **Set VPN**: Connect, Clash Mi (or Clash Meta, or Loopback, WireGuard's tunnel).
2. **Wait**: 3 seconds.
3. **Run Command** (iSH): `sibootx refresh`.

siboot X answers in one line, "Refreshed SideStore, LiveContainer.", or why
not. A refresh needs what an install needs (Wi-Fi, Loopback, the pairing).
What only you can answer (a sign-in Apple asks for again, which team signs)
stops it, and it says so: open siboot X and refresh from **My apps**. With
siboot X running already, that one refreshes, and its page shows it. To have
it run by itself: Shortcuts › Automation › New Automation, **Time of Day**,
Daily, **Run Immediately**, then **Run Shortcut** with it.

### Behind a network that inspects TLS

siboot X trusts Mozilla's root certificates and Apple's. Put any other root a
network needs, as PEM, in `~/.sibootx/extra-ca.pem`.

## Building

From `../rootshell`:

```sh
rustup target add i586-unknown-linux-musl
cargo build --release --target i586-unknown-linux-musl --no-default-features --features ish
cp target/i586-unknown-linux-musl/release/sibootx ../ish/bin/sibootx-i586
sha256sum ../ish/bin/sibootx-i586   # into install.sh's SHA256, the size into SIZE
```

Why i586 and these flags (`../rootshell/.cargo/config.toml`): iSH's CPUID
says the CPU has SSE2, and iSH emulates only part of SSE. So siboot X for iSH
is built for i586 (x87, no SSE at all), every crypto crate that would pick
SIMD or AES-NI code by CPUID is held to its portable code (`aes_force_soft`,
`polyval_force_soft`, `chacha20_force_soft`, `sha1_backend` and
`sha2_backend` soft, curve25519-dalek serial), inflating is miniz_oxide's
rather than zlib-rs's (which also picks SIMD by CPUID: the `zlib-rs` feature,
on for rootshell, off here) and TLS is rustls with RustCrypto's pure-Rust
provider, no assembly. It's a static musl binary: iSH needs no package.

`src/fast` is the exception: SHA-1, SHA-256 and GCM's hash with SSE2, in functions of their own. Every SSE2 instruction
was run in iSH and on a real processor, and iSH gets these wrong: shifts by a register's count, `shufps` and `shufpd`,
`movhlps`, `movlhps` and `movmskps`. The compiler picks some of them by itself to move words between lanes, so lanes are
taken apart in functions built without SSE2. Each kernel checks itself against RustCrypto the first time (`sound`).

`--features ish,dev` adds `sibootx dev speed`, what each calculation does in a second, and `sibootx dev sign`.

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
state); and `sibootx update` reads `ish/install.sh` and
`ish/bin/sibootx-i586`. The WebAssembly build for rootshell is unchanged: its
dependency tree is the same, its features the same.

## Tests

Rootshell's tests and iSH's own, three ways:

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
mkdir -p root/bin root/tmp && cp target/i586-unknown-linux-musl/release/deps/sibootx-<hash> root/bin/siboot-tests
cd root && ../ish/build/ish -r . /bin/sh -c '/bin/siboot-tests --test-threads=1 --skip openssl \
  --skip csr_verifies --skip signature_in_one_pass --skip redirects_chunks --skip a_lost_connection \
  --skip signs_and_packs --skip opens_ours_and_openssls'
```

## What's been tested

- **siboot X 1.10.2 for iSH** (28 December 2026): on an iPhone with iOS 27, over Direct Connection, with builds made on
  the way to this version: iLoader X signed in 33 seconds, pauses included, was sent at 3.9 MB/s and installed. iOS
  stopped iSH during the installs of the builds before that one, once for 117 seconds, and each went on from where it was;
  not in the last one, where the page lost siboot X while it signed. **Not yet run on an iPhone:** the page's answers
  while it signs, the later pauses, and Side by Side, Customize, Location, crash logs and several Apple IDs. On Linux:
  every test; the page asked every 0.6 seconds while iSH's own code signs iLoader X; in the same code, for x86 and for
  ARM64 as on an iPhone, the tests of the new calculations; the new pages in Chromium, served by the i586 binary, with
  stand-ins for the map's servers.
  The Sources page with 11,000 made-up apps in Chromium; making identities without the serial number, on a made-up Apple
  that refuses it (the real one takes it); what SideStore is set to and the library it carries, on made-up ones. None has
  run on an iPhone yet.
- **siboot X 1.10.1 for iSH** (26 December 2026): on Linux, then confirmed working on an iPhone by its owner, as said
  [above](#whats-new-in-1101).
- **siboot X 1.10.0 for iSH** (25 December 2026): confirmed working on an iPhone, Direct Connection included. On
  Linux: 219 tests with `ish`, with stand-ins for lockdownd (one whose list of services is more than TLS holds) and
  for Apple (-29004); 198 without it; the IPv6 connection on a machine with IPv6; the page in Chromium, served by the
  i586 binary.
- **siboot X 1.9.0 for iSH, speed and freezes** (17 December 2026), all on the i586 binary on Linux:
  - **Page requests:** 100 requests to the page took 150 ms each before and 7.6 ms each now.
  - **Idle:** with nothing to do, 58 system calls in 5 s instead of 446, and CPU time from 15 ticks in
    20 s to 1.
  - **Allocator:** 18 calls that map or unmap memory instead of about 2,900.
  - **New tests:** a peer that stops reading holds up only the task sending to it, while timers and
    another connection go on; ten connections taken within 500 ms; the runtime's own probe of a listener
    is never handed to the page.
  - **Test totals:** 177 tests with `ish`, natively and for i586 musl; 169 natively without it. The
    WebAssembly build checks clean.

  Not run in iSH's emulator. Confirmed working on an iPhone (18 December 2026): every change listed under this version works.
- **siboot X 1.9.0 for iSH** (17 December 2026): as a-Shell's 2.10.0, other iPhones on the same Wi-Fi
  (the list, the selection kept while its pairing is missing, each iPhone's files apart, an address typed
  and learned, Forget; a stand-in RemotePairing responder found with the browse iSH uses, a moved iPhone
  found again by its authTag (SipHash-2-4's test vector, a wrong key or identifier refused, the identifier pairing gave refused without its
  authTag, an iPhone paired before the altIRK was kept found at its last address), the subnet's
  addresses nearest first and an address nobody has left out for 15 s; the pairing peer's address), the Info.plist options, Tools ›
  Profiles, `sibootx install`, Increased Memory Limit judged by the profile and GetMoreRam's request;
  Tools › Devices' days left from the iPhone's profiles, a pairing file imported (line breaks, too big,
  another iPhone's); the page in Chromium at 390 px: Tools › Devices, both tabs, Tools › Profiles, no
  errors. And siboot 2.4.0's Import pairing file: the lockdown route in real TLS (rustls with a client
  certificate) against a stand-in lockdownd: QueryType, StartSession, the session's TLS, the heartbeat
  shared by two tunnels and answered, CoreDeviceProxy's port; a record lockdownd doesn't know, a hang-up,
  a refusal told apart; host keys in each format the tools write. Files of each kind, the routes' order
  on 18.5 and 26.4, the import replacing the pairing and Forget, what SideStore and iLoader X are given,
  the TSS request (build, rules, entries), another iPhone refusing a lockdown-only file and keeping a
  RemotePairing one, this iPhone's popup asking for a file only below 27 and keeping its name, the iOS
  read from Safari's User-Agent. 166 tests natively, 171 with `ish` natively and for i586 musl; the
  WebAssembly build builds clean (not republished). The page in Chromium as Safari on iOS 18.5: the
  Import a pairing file card, a file imported from it, Tools › Pairing, no errors. Confirmed working on an iPhone (18 December 2026): every change listed under this version works.
- **siboot X 1.8.1 for iSH** (15 December 2026): as a-Shell's 2.9.1, Xcode's certificates left out of
  the list and counted, the one made from the key marked, an imported Xcode certificate still found for
  signing, the question's words; ani2.iloader.app among the macOS-library servers. 138 tests natively,
  143 with `ish` natively and for i586 musl; the WebAssembly build checks clean. The page in Chromium at
  390 px shows the count under the list, no errors.
  Not yet run on an iPhone.
- **siboot X 1.8.0 for iSH** (13 December 2026): JIT for an app inside LiveContainer, as a-Shell's
  2.9.0. Against an AFC service in memory: LiveContainer's apps listed (hidden, locked and not apps left
  out), one found in any case and read anew when its folder moved, a data container made once; the
  launch request carries `-selected` and the folder; `sibootx openjit lc` parsed with and without a
  script, wrong ones refused. The page in Chromium at 390 px, no errors. 136 tests natively, 141 with
  `ish` natively and for i586 musl; the WebAssembly build checks clean. Not yet run on an iPhone.
- **siboot X 1.7.4 for iSH** (12 December 2026): in Airplane Mode the ports seen before knocked on
  again for up to 20 s, then said, never searched. 136 tests natively and for i586 musl, and with mihomo
  the five of the dial (`--ignored`).
- **siboot X 1.7.3 for iSH** (12 December 2026): the pairing service's ports kept (a pairing file's
  import too) and tried before any search; the search from the latest one outwards; the echo that answered
  first. 136 tests natively and for i586 musl, and with mihomo the three of the dial (`--ignored`).
- **siboot X 1.7.2 for iSH** (12 December 2026): no port search on a refusal where it may be mobile
  data, in the page's loads and the commands too; Wi-Fi answers kept. 135 tests natively and for i586
  musl, and with mihomo the two of Mobile Data Mode's dial (`--ignored`). Since confirmed on an iPhone with Clash Mi.
- **siboot X 1.7.1 for iSH** (12 December 2026): "Bad system call" as it started, seen on an iPhone
  with 1.7.0, found and gone: no `clock_nanosleep` left (traced with WireGuard's port taken). 135 tests,
  natively and built for i586 musl.
- **siboot X 1.7.0 for iSH** (12 December 2026): Mobile Data Mode (beta). 135 tests, natively and built
  for i586 musl, among them six of Mobile Data Mode's own (the offer and Airplane Mode on, closed once
  there's no route out; "This iPhone Is on Wi-Fi" kept for its address; Cancel with the action's
  words; never asked by a page's load, a command without the page or through WireGuard; Airplane Mode
  off before the internet; pairing and the header) and the addresses `netlinks` reads. Against mihomo
  with the Loopback profile's tunnel on Linux: where it can't tell, the search stops at the refusal on
  49152; on mobile data it says the port refused and turn on Airplane Mode; with no route out, the
  route check lets the dial go. The popups at 390 px in Chromium, without errors. Since confirmed on an
  iPhone with Clash Mi.
- **siboot X 1.6.1 for iSH** (12 December 2026): Loopback in Clash Mi. 127 tests, natively and built
  for i586 musl, among them `tcp_echoes` (a connection to its own port comes back from the address
  dialled; one to TEST-NET-1 doesn't, within its time limit). Against mihomo (KaringX's
  Meta-improve-v1.19.34, Clash Mi's core) with the Loopback profile's tunnel on Linux, the i586 build's
  check through 10.7.0.1: datagram no, connection yes; with mihomo stopped, both no, at once. Since
  confirmed on an iPhone with Clash Mi.
- **siboot X 1.6.0 for iSH** (10 December 2026), siboot 2.3.0 (`899a486`): Loopback through WireGuard.
  126 tests, natively and built for i586 musl as iSH runs it (soft crypto), among them the WireGuard
  server against boringtun (`WGPEER=…/ashell/tests/peers/wgpeer`) playing the WireGuard app: a packet
  back with its addresses swapped, a run of 2000, IPv6 dropped, the app turned off and on, siboot X
  started again while the app kept its keys; and the port another app holds, tried again and let go.
  Run from its source on Linux, siboot X held 127.0.0.1:51820 and let it go on Quit, its page showed
  Turn on Loopback (Install, the Install tab's card, Settings) in Chromium, and Save Loopback.conf gave
  the same file as iLoader X's site. Since confirmed on an iPhone with WireGuard, on Wi-Fi (no Mobile
  Data Mode, WireGuard's limits).
- **siboot X 1.5.1 for iSH** (7 December 2026), siboot 2.1.1 (`585b32a`): 120 tests, among them
  siboot 2.1.1's p12 fixtures (SideStore 0.6.4's unencrypted .p12, an AltSign build's with the empty
  password, OpenSSL's with a certificate ID for its password) opened by trying passwords in turn, and
  the disk image's two mirrors. Not yet run on an iPhone.
- **siboot X 1.5.0 for iSH** (5 December 2026): BariStore 1.3.4's changes. Off an iPhone: 118 tests,
  among them App IDs labelled by the app that holds them, Use main profile's App ID names, one
  source under several addresses, older .p12 files written by OpenSSL
  (RC2-40, RC2-128, 2-key and 3-key Triple DES, PBES2 with Triple DES, no password) with RFC 2268's RC2
  vectors, Wi-Fi on en2, and an issue that hides the Apple ID and cuts the log to GitHub's limit. The
  page was looked at in Chromium (My Apps › App IDs, Sources, Settings › Help). Not yet run on an
  iPhone.

- **siboot X 1.4.1 for iSH** (5 December 2026), after a log from an
  iPhone 14 Pro: 1.4.0's install resumed and the light cipher refused by
  iOS (AES-256/SHA-384 used, as planned); LiveContainer's relaunches and
  multitask windows followed, but let go at its legacy call. Off an iPhone:
  112 tests, among them a debugserver played over the userspace TCP stack
  with LiveContainer's legacy call, O packets and SIGSTOP. Not yet run on
  an iPhone.

- **siboot X 1.4.0 for iSH** (5 December 2026): the upload that goes on
  where it stopped, the light cipher with its fallback, the faster socket
  waits and iLoader X 1.6's JIT. Off an iPhone: 109 tests, all passing,
  among them an upload with two writes in flight against a userspace TCP
  peer, an upload resumed by appending, the device's errors told apart from
  a lost connection, both cipher suites against OpenSSL (and the light one
  refused cleanly), the catalog sent once per change, and the process list,
  relaunch and multitask rules. Not yet run on an iPhone: whether iOS takes
  the AES-128/SHA-1 suite (if not, siboot X falls back to the usual one),
  and the relaunch and multitask following with LiveContainer.

- **siboot X 1.3.0 for iSH** (4 December 2026), siboot 2.1.0 (`8ef2e21`)
  ported: `sibootx refresh <bundle ID>`, pairing announced again after a
  suspension with the popup saying so, an IPA's Apple Watch app and macOS's
  files left out of signing (the enterprise certificate's too). Off an
  iPhone: 103 tests, all passing, among them an IPA with a Watch app, a
  `__MACOSX/` folder and AppleDouble files read without them. Not yet run on
  an iPhone.

- **siboot X 1.1.2 for iSH** (3 December 2026), after a feature-by-feature
  comparison with siboot X 2.0.1 for a-Shell (its page's actions and state,
  its tools, its catalog, Apple's sign-in with codes by text message or
  call, the anisette servers, the hand-off to iLoader X): two things a-Shell
  had and iSH lacked, now here. A custom IPA, once installed, is kept as
  `downloads/Custom (<bundle id>).ipa` (a-Shell's `keep_custom`): before, the
  next custom IPA took `Custom.ipa`'s place, and refreshing the first one
  signed the wrong file. And pasted anywhere but iSH, the install line installs
  nothing and gives iSH's line and a-Shell's. Off an iPhone: 86 tests, all
  passing, among them the kept custom IPA.

- **siboot X 1.1.1 on an iPhone in iSH** (iOS 27, Wi-Fi, LocalDevVPN, Location
  for iSH: Always; owner, December 2026): **works**. "Pair with siboot X" shows
  in Settings › Developer Mode and pairs, and installing (sideloading) through
  the page works. This is the build the install line carries.

- **siboot X 1.1.1 for iSH** (1 December 2026): 1.1.0 didn't show "Pair with
  siboot X" on an iPhone (owner, Wi-Fi 192.168.1.x). It announced every 20
  seconds, as rootshell's multicast could, and reused its host identity; now
  every second, then every 3, TTL 120 s, a fresh identity each time, as
  a-Shell. Off an iPhone: 85 tests; `sibootx-i586` run on x86 Linux sent the
  announcement to its own address and the broadcast, port 5353, 6 datagrams a
  second (3 copies each way), the same bytes as a-Shell's.

- **siboot X 1.1.0 for iSH** (1 December 2026), off an iPhone: 85 tests natively
  with `--features ish`, all passing, among them the announcement arriving whole
  by unicast and the ways' destinations (own address, the /24's broadcast, the
  group). `sibootx-i586` run on x86 Linux: Install asks to pair with **Start
  pairing** first and **Import pairing file** beside it; Start pairing logs
  each way open and waits for Settings. Not yet run on an iPhone: whether iOS
  lets iSH's unicast reach mDNSResponder as it lets a-Shell's is still to be
  seen there.

- **On an iPhone in iSH** (iOS 27, 1 December 2026): siboot X starts, serves
  its page to Safari, and keeps running behind it (`/dev/location`: "iSH's
  location is on"); its DNS server answered the iPhone. Settings never asked
  for the pairable host in the DNS search domain, which is why pairing is a
  file now.
- **siboot 1.0.1 for iSH**, off an iPhone: 84 tests natively with `--features ish`,
  natively as the i586 binary, and 74 of them (all but the OpenSSL ones) as
  that binary inside iSH's own emulator. In that emulator: the pairing popup
  with no LocalDevVPN, **Import pairing file** through the page's file picker
  with an idevice-layout `rp_pairing_file.plist`, paired on the page (a wrong
  file refused with its reason); the tappable OSC 8 link; rustls reaching
  GitHub and Apple's sign-in server; the page (ping, page, art, state saying
  iSH; a wrong key answered 404 and another Host 403); Sources and Check for
  updates over TLS; `sibootx update` with the system's DNS not answering;
  `install.sh` under busybox: the download checked and installed, the
  `sibootx` command, the second run up to date, a missing or tampered download
  refused and never run.
- **Not yet run on an iPhone in iSH**: a file from LL Pair (its format isn't
  published; on iOS 27 a device-made pairing is a RemotePairing identity, the
  layout siboot X reads, and siboot X says so if it isn't); and everything that
  needs the paired iPhone: the tunnel through LocalDevVPN, sign-in, signing,
  installing, refreshing, JIT. Those are rootshell's code unchanged, which is
  itself not yet run on an iPhone (../rootshell#whats-been-tested).
