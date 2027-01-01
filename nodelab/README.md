# siboot X for Node.js Lab

siboot X 2.11.2 (`2.11.2-nodelab.2`) for [Node.js Lab](https://apps.apple.com/app/id1550710789),
free on the App Store: siboot X for a-Shell ([`../ashell`](../ashell#readme)) written again in
JavaScript for Node.js Lab's Node 18, module for module, with the same page (iLoader X's tabs) in
Node.js Lab's browser. Nothing from npm: one file, `sibootx.js`, and Node's own modules.

It does what the a-Shell build does, with the same words on its page: pairing, iLoader X, SideStore,
LiveContainer + SideStore, Madeira, AltStore or any IPA, My Apps and its refresh, App IDs, JIT (an app
inside LiveContainer too, in one tap: Tools › JIT › In LiveContainer, or `node sibootx.js openjit lc APP`;
[how](../ashell/README.md#whats-new-in-290)),
certificates (SideStore's, imported, enterprise, as many as you like; Xcode's left out of the list, as Apple won't let them be
revoked: [why](../ashell/README.md#whats-new-in-291)), sources, install options, anisette servers,
switching from BariStore, storage, Reset, the report for GitHub, siboot 2.2.0's Mobile Data Mode
(beta: on mobile data alone, the tunnel opened in Airplane Mode and kept; [how](../ashell/README.md#mobile-data-mode-beta)),
and siboot 2.3.0's Loopback through WireGuard (siboot X is the WireGuard server at 127.0.0.1:51820;
[how](../ashell/README.md#loopback-wireguard)), or Loopback in Clash Mi
([how](../ashell/README.md#loopback-clash-mi)) or Clash Meta
([how](../ashell/README.md#loopback-clash-meta)), Mobile Data Mode included, other iPhones on the same Wi-Fi in Tools › Devices,
install options, Customize, Side by Side, Location, Tools › Profiles, Import pairing file (as in iSH) and
`node sibootx.js install IPA [--lc]`
([how](../ashell/README.md#whats-new-in-2100)), and siboot 2.4.0's Import pairing file for
iOS 17 to 26: a RemotePairing or lockdown file made on a computer, the lockdown route through lockdownd's
heartbeat and CoreDeviceProxy (`src/device/lockdown.js`), and JIT below iOS 26.4 with Xcode's
personalized disk image ([how](../ashell/README.md#below-ios-27-a-pairing-file-from-a-computer)). What it hands iLoader X after the
install (the pairing file and the certificate) is in the [main README](../README.md#what-it-is).

## How to use it

Needs Node.js Lab and [Clash Mi](https://apps.apple.com/app/id6744321968),
[Clash Meta](https://apps.apple.com/app/id6809623222) or
[WireGuard](https://apps.apple.com/app/id1441195209) from the App Store (none of the three with
[Direct Connection](#direct-connection-no-vpn-2110-nodelab1)). Before
the first run, as for every siboot X:

1. **Developer Mode: On** (Settings › Privacy & Security › Developer Mode, then Restart). Not
   listed? It shows once siboot X is waiting to pair, so turn it on then.
2. **Loopback:** on Wi-Fi, connect Clash Mi with iLoader X's
   [Loopback.yaml](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi), or Clash Meta
   with the same Loopback.yaml
   ([how](../ashell/README.md#loopback-clash-meta); Mobile Data Mode too, in both), or turn it on in WireGuard. siboot X shows WireGuard's steps when it's off (Settings ›
   Backup connection › **Set up Loopback** too): **Save Loopback.conf** puts the tunnel in Files (On My iPhone ›
   Node.js Lab › root › sibootx); in WireGuard, tap +, then Create from file or archive, and pick
   it. LocalDevVPN, taken down from the App Store, still works where it's installed. With a **Lockdown** pairing file
   made once on a computer no VPN is needed, on Wi-Fi or with Personal Hotspot on:
   [Direct Connection](#direct-connection-no-vpn-2110-nodelab1).
3. **Local Network:** tap **Allow** when Node.js Lab asks (Settings › Privacy & Security › Local
   Network › Node.js Lab, if it was turned down).

Then:

1. Save [`bin/app.js`](bin/app.js) in Node.js Lab's root folder: the Files app's On My iPhone ›
   Node.js Lab › root, the **Local** tab in Node.js Lab.
2. Open `app.js` in Node.js Lab and run it (▶). The first time, it downloads
   [`bin/sibootx.js`](bin) from this repository's `main` (from jsDelivr where
   raw.githubusercontent.com is blocked), checks it against the SHA-256 in
   [`bin/latest.json`](bin/latest.json), and puts it beside `app.js`. A build that doesn't match is
   not kept and not run.
3. Tap Node.js Lab's browser (🌐) within 10 minutes. It opens http://127.0.0.1/, which siboot X
   answers by taking you to its page (or type **http://127.0.0.1:8790/**). After that, use the
   address the console prints (it ends with a long key), or run `app.js` again: with siboot X
   running, it says so, and the plain address leads to the page for 10 more minutes. Port 8790
   taken? siboot X picks another and prints it.

Pick the app on the Install tab and tap **Install**. The first install pairs this iPhone with
siboot X: tap **Start pairing**, open Settings › Privacy & Security › Developer Mode, scroll to the
bottom, tap **Pair with siboot X**, and enter your passcode, then the 6-digit code. Then your Apple
Account email, password and verification code; siboot X keeps the sign-in Apple gives back, never
the password. After the first install, trust your Apple Account in Settings › General › VPN &
Device Management. A free account's apps last 7 days (**My apps** refreshes them); a paid team's
last a year.

Keep Node.js Lab in front while siboot X works, or let a **Picture in Picture** keep it running:
the page starts one from your tap for pairing, SideStore's certificate and JIT, and offers it again
(**Start Picture in Picture**) when a task needs Node.js Lab running behind another app. A task iOS
cut short says so: run it again with Node.js Lab in front.

### Updates

About › **Check for updates** downloads the published build, checks it against `latest.json`'s
SHA-256, keeps it in `.sibootx/app`, and starts siboot X again into it, in the same Node.js Lab run,
at the same address. `app.js` always runs the newest build it has. `node sibootx.js update` does
the same from Node.js Lab's terminal.

### What differs from a-Shell

- Node.js Lab's Node can't open other apps or use the clipboard: the page does it. **Open**,
  LiveContainer's certificate link and SideStore's links open from the page (siboot X asks it to,
  and the page shows an **Open** button where iOS wants a tap). Settings › Help › **Report a
  problem** gives an **Open GitHub** button, and **Copy the report** when the report is too long
  for the address.
- An exported pairing file or certificate, and Loopback.conf, are saved in the Files app, On My
  iPhone › Node.js Lab › root › sibootx.
- The WireGuard server ([`src/device/wireguard.js`](src/device/wireguard.js)) runs on Node's
  `dgram`. Node's crypto has X25519 and ChaCha20-Poly1305 but not BLAKE2s with a key, so
  [`src/blake2s.js`](src/blake2s.js) is BLAKE2s (and HMAC-BLAKE2s) in plain JavaScript. As in
  a-Shell, it runs while siboot X does (its page, `refresh` and `openjit` too), and lets the port go
  when siboot X quits or starts again into an update.
- siboot X keeps its own files in `.sibootx/` beside `app.js` (hidden in Files).
- No Shortcuts action runs a command in Node.js Lab, so there's no refresh from Shortcuts:
  **My apps** refreshes, and Settings › **Running siboot X** shows the page's address and the
  commands below.
- Node.js Lab runs a script in [vm2](https://github.com/patriksimek/vm2), on a Node without ICU.
  siboot X takes what that sandbox lacks (`URL`, `TextDecoder`, `process.stdout`, a timer's
  `unref`) from Node's modules or does without, uses no `\p{…}` in a regular expression, and writes
  its console with `console.log`. Its console gets no typed input there.
- Mobile Data Mode tells Wi-Fi from mobile data without `ifconfig`. Node lists only the interfaces
  that are up and running (libuv), and iOS shows `pdp_ip0` up but not running, so mobile data
  usually isn't listed at all: then, with no Wi-Fi (no `en` interface with an IPv4 address),
  siboot X tries a connection to gsa.apple.com, the sign-in's first host. It opens on mobile data,
  not in Airplane Mode (the loopback carries only its own 10.7.0.x addresses). Through a VPN that takes
  every route, which opens it in Airplane Mode too, it asks captive.apple.com for an answer instead (since
  2.10.2). Where `pdp_ip0` is
  listed, its addresses tell it, as in a-Shell. `node sibootx.js refresh` and `openjit` with no
  siboot X running don't offer it (no page to answer on). Through WireGuard, which stops in Airplane
  Mode, it isn't offered at all: on mobile data alone, siboot X says to join Wi-Fi. Clash Mi and
  Clash Meta (since 2.10.2) keep going in Airplane Mode, so through them Mobile Data Mode is offered.

| Command, in Node.js Lab's terminal | |
|---|---|
| `node sibootx.js` | Opens siboot X (what `app.js` runs). With siboot X running, prints its page's address. |
| `node sibootx.js refresh` | Refreshes every app siboot X installed (`refresh <bundle ID>`: one of them), in the running siboot X if there is one. |
| `node sibootx.js openjit APP` | Enables JIT for an app (its bundle id, as installed or as published) and opens it; a script name after it (detach, universal, legacy, geode or macios) picks the script. |
| `node sibootx.js openjit lc APP` | Opens an app inside LiveContainer with JIT at once (APP: its identifier, as Tools › JIT › In LiveContainer shows it); a script name after it picks the script. |
| `node sibootx.js install IPA` | Signs and installs an IPA, by its https link or a file, as the Install tab's Custom with the install options kept; in the running siboot X if there is one, else without the page. |
| `node sibootx.js install IPA --lc` | Hands the IPA to LiveContainer instead (a link or a file). LiveContainer opens from siboot X's page, so siboot X must be running: open it, then type this in its console. |
| `node sibootx.js location PLACE` | Sets this iPhone's location: a saved place's name, an address, or coordinates; `location` alone says where it's set, `location reset` gives its own back. With no siboot X running, the command holds it until then. |
| `node sibootx.js places` | The saved places; `places add NAME PLACE`, `places remove NAME`. |
| `node sibootx.js route from PLACE to PLACE` | Moves along streets, `walk`, `cycle` or `drive` after it; `route FILE [SPEED]` goes along a GPX, KML, GeoJSON or CSV file, `route stop` stops. |
| `node sibootx.js pairing save [FOLDER]` | Saves the pairing file; `pairing import FILE` takes one, `pairing apps` puts it into the apps that use it. |
| `node sibootx.js devmode`, `node sibootx.js loopback` | Shows Developer Mode in Settings; says whether Loopback is on. |
| `node sibootx.js update` | Puts the published build in place of this one. |
| `node sibootx.js log` | Prints siboot X's log, to share when something goes wrong. |
| `node sibootx.js --version` | Its version. |

siboot X runs until it's quit: Settings › **Quit siboot X** closes its page's server and ends it.

## The page is yours alone

As in a-Shell: siboot X's page is served on the iPhone's loopback (127.0.0.1) under a random
128-bit key, and every request's host and origin are checked. Without the key, the address answers
only with the way to the page, and only for 10 minutes after siboot X starts (or `app.js` is run
again) and until the page is opened. Port 80 answers only with the way to siboot X's port.

## What's new in 2.11.2-nodelab.1

As siboot X 2.11.2 for a-Shell ([how each works](../ashell/README.md#whats-new-in-2112)), written again in JavaScript.
Tested on Linux only: **not run on an iPhone in Node.js Lab yet**.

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
  and a tunnel that falls silent is given up after 10 seconds, the upload going on over a new one from what the iPhone
  has. Confirmed on an iPhone in the a-Shell version.
- **Customize** (Install tab, a build › Customize): an app's name, icon, version, tweaks and what it declares, changed
  before it's signed and kept for its refreshes. The icon, the name, the identifier, the minimum iOS and the app's files
  in Files are only there now, no longer in Install options ([what moved](../ashell/README.md#install-options-and-customize)).
- **Tools › Side by Side** sets up someone else's iPhone step by step.
- **Tools › Location**: this iPhone's location on a map, saved places, and routes along streets or from a file. Keep the
  Picture in Picture open meanwhile: when iOS stops Node.js Lab, the iPhone goes back to its own location.
- **Several Apple IDs** (Settings › Apple IDs), each refreshing the apps it signed.
- **Crash logs** (Settings): those of the apps siboot X installs, read over the tunnel, to look at, save or send with a report.
- **Sounds** (Settings › Sound effects, on to begin with): played by the page, but while the Picture in Picture is open.
- **Signing**: 64-bit universal files (`fat64`) are signed, LiveContainer2 and LiveContainer3 share apps with LiveContainer,
  and [BariStore](https://github.com/barismd/BariStore) 1.7.2's fixes: a library whose signature is damaged is signed, not
  left out; a refresh signs an app again when another tool installed it since; an anisette server that doesn't answer in
  time is asked once more.
- **Downloads that go on where they stopped**, the new commands above, a log without UDIDs, Apple IDs or names, and
  **Settings › Backup connection › Device IP**.

A .deb's data comes in gzip, bzip2, xz, lzma or zstd. Node 18 opens gzip alone, so the others are read in plain JavaScript
([`src/bz2.js`](src/bz2.js), [`src/lzma.js`](src/lzma.js), [`src/zstd.js`](src/zstd.js)): a large one takes a few seconds.
Tweaks that need it get [ElleKit](../ashell/THIRD_PARTY_NOTICES.md#ellekit); the map, the search and the routes come from
[public servers](../ashell/THIRD_PARTY_NOTICES.md#the-map-in-tools--location).

## Developer portal, stores signed in, anisette on this iPhone (2.11.1-nodelab.1)

As siboot X 2.11.1 for a-Shell ([how each works](../ashell/README.md#whats-new-in-2111)): **Tools › Developer portal**;
SideStore and AltStore that open signed in (since 2.11.2 with a sign-in made for the store, which worked on an iPhone from a-Shell but hasn't been tried from Node.js Lab:
[how](../ashell/README.md#sidestore-and-altstore-open-signed-in)); anisette made on this iPhone by macOS's own ADI daemon, beside the servers
and only when chosen, with SideStore's **Client configuration** for it; **SideInstaller 2.7.1**'s sign-in, past error
-20970, with up to 100 identities on this iPhone's own engine ([why](../ashell/README.md#sideinstaller-271));
**My apps › Expiry in Calendar** and `node sibootx.js expiry [--json]`.

The daemon runs in an interpreter written in JavaScript (`src/macadi/`), which gives the same bytes as the Rust one of
iLoader X. It holds inside vm2, where Node.js Lab runs siboot X: `eval` sees nothing of a module there, and a Buffer is
a proxy. Without a JIT compiler, on a computer, the first code takes about 2 seconds and the next 0.6; an iPhone may
take longer. Tested in Node against Apple with no Apple Account, a sign-in with a made-up address included (Apple
took the seventh identity and went on to the account), then confirmed working on an iPhone (26 December 2026, its
owner's report).

## Direct Connection: no VPN (2.11.0-nodelab.1)

As siboot X 2.11.0 for a-Shell ([details](../ashell/README.md#direct-connection-no-vpn)): with a **Lockdown** pairing
file made on a computer (idevice_pair › Lockdown), siboot X reaches this iPhone without Loopback, on Wi-Fi or with
Personal Hotspot on. It goes first, and Loopback is used when it isn't available. Tools › Pairing ›
**Direct Connection** imports the file (**Import Lockdown pairing file**), checks it, says why it isn't available,
turns it off and removes its file.

One difference: Node can't bind a socket to the loopback interface, as a-Shell and iLoader X do, so here the
connection goes to `::ffff:` and the iPhone's address without that (`src/device/direct.js`).
Confirmed working on an iPhone (December 2026); on Linux, tested with a stand-in lockdownd, the IPv6 connection included.

### With the Remote pairing file, to try

On the `xtools` branch (2.11.2-nodelab.2), as
[in a-Shell](../ashell/README.md#direct-connection-with-the-remote-pairing-file-to-try): **Check Direct Connection** tries
the Remote pairing file siboot X already has too, and uses it first from then on if it opens; and **Make a Remote pairing
record** adds one to a pairing file that holds a lockdown record alone, over the tunnel that file opens. Until a check
opens it nothing changes, and the pairing siboot X made in Settings is never replaced. iOS has been seen to close that
connection before it reads the file (iOS 27.0.1, in a-Shell and iLoader X): the check says so.
`src/device/direct_remote.js` and `remote_record.js`; tested on Linux with stand-ins, **not run in Node.js Lab on an
iPhone yet**.

To run it, save `xtools`'s
[`sibootx.js`](https://raw.githubusercontent.com/iamgasgass/sibootX/xtools/nodelab/bin/sibootx.js) in Node.js Lab's root
folder, beside `app.js` and in place of the `sibootx.js` there, and run `app.js`: it runs the newest of the builds it has.

## SideInstaller 2.7.0's changes (2.11.0-nodelab.1)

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
- **Wi-Fi with IPv6 alone.** Pairing in Settings is announced and answered there too.
- **An app that needs a newer iOS** is stopped before it's signed. Sources offer as an update the newest version this
  iPhone runs, and the others say “Needs iOS …”.
- **Links in an IPA that could lead out of the app** are left out of it.
- **The log** starts with siboot X's version, where it runs and the iOS, and never holds an imported pairing file's
  name, or the user, query and fragment of a link.
- Clearer words for an Apple Account whose owner is too young for Apple's developer services, and for the limit of three
  apps. Tools › JIT has a search from eight apps on.

Tests: 300 with `node --test`, 299 passing and 1 skipped, the new ones included (`test/sideinstaller27.test.js`).

## Several certificates and steadier Mobile Data Mode (2.10.2-nodelab.1)

As siboot X 2.10.2 for a-Shell ([details](../ashell/README.md#whats-new-in-2102)):

- **Mobile Data Mode through a full-tunnel VPN.** Some mihomo (Clash Meta) apps send every route through
  their own tunnel (198.18.0.1), whatever the profile says, and still hand 10.7.0.1 back
  ([Clash Meta](../ashell/README.md#loopback-clash-meta), with Loopback.yaml). Their tunnel
  takes every connection by itself, in Airplane Mode too, so there siboot X asks captive.apple.com and needs
  an answer.
- **Mobile Data Mode waits for the pairing port.** Just after Airplane Mode comes on, iOS still refuses it
  for a moment: the known ports (lockdownd's too) are tried again every 0.3 s for up to 6 s before any
  search, and every second during one. If mobile data comes back meanwhile, siboot X asks for Airplane Mode
  again.
- **The right words on mobile data alone:** when lockdownd refused the tunnel there, siboot X gave a generic
  error (a missing `await`).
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

Tests: 273 with `node --test`, all passing, the new ones included (`test/fixes.test.js`, several
certificates, Mobile Data Mode through a full-tunnel VPN and the port that opens late).

## Quick refresh and steadier Devices (2.10.1-nodelab.1)

- **An address on an Italian (or French, German…) keypad.** The address and Minimum iOS fields use the
  number keypad, which shows the phone's own decimal separator: a comma, with no dot. A comma typed is
  now a dot as it's typed (192,168,1,42 becomes 192.168.1.42), and siboot X takes one as a dot too.
- **Anisette servers: iLoader X's list.** Settings › Anisette server lists the servers iLoader X lists,
  with its names and in its order (SideStore's community list as iLoader X carries it, then lillq,
  StikStore, StikStore 2, iLoader and iLoader 2), each with its address and its ADI library. Auto tries
  them as iLoader X does: the server that signed in last with the rest of its library (moving to another
  library costs a new second factor), then lillq's pool, then the macOS-library servers, then the
  Windows one; servers on Apple's Android library are listed, as in iLoader X, and never tried (Apple
  refuses their token, -80046). Madeira is handed only the servers that take the identity it gets.
  The order changed in 2.11.0 ([above](#sideinstaller-270s-changes-2110-nodelab1)).
- **Settings › Running siboot X** lists every command: `refresh` and `refresh BUNDLE-ID`, `openjit APP`
  and `openjit lc APP` (with their scripts), `install IPA` and `install IPA --lc`, `update`, `log` and
  `--version`.
- **Quick refresh** (Settings › Refresh, on by default), as AltStore, SideStore and BariStore 1.5.3
  renew: an app signed with the current certificate whose App IDs all still exist gets new
  provisioning profiles only, fetched side by side (8 at a time) and installed through misagent on one
  connection, in seconds and without sending the app again. A new profile must grant everything the
  app was signed with: each app group and each `com.apple.developer.*` entitlement (a missing app group
  or Increased Memory Limit is given back to the App ID and the profile fetched again). Anything else
  (another certificate, an App ID gone, a profile that still lacks something, Quick refresh off, an
  enterprise certificate) signs the app again, as before, and the answer says why in a few words:
  "Refreshed SideStore, LiveContainer. LiveContainer was signed again: it was signed with another
  certificate. They last until 2027-01-02."
- **Tools › Devices, steadier** (reports of it losing the other iPhone). What was wrong, line by line:
  - a search for the pairing service still running when another iPhone was selected kept the port it
    found for the iPhone selected *then*, so the next connection to that one knocked on a wrong port.
    Each search now keeps its port for the iPhone it looks for;
  - an address the Wi-Fi gave to another device: what answered there wasn't the iPhone, and opening
    the tunnel failed (or said to pair again). Now the iPhone is looked for once by its authTag and
    opened where it is;
  - an iPhone that publishes an A record for each network (Personal Hotspot, a cable) could be taken
    at an address that isn't on this Wi-Fi: the one on the Wi-Fi's subnet is used;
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

**Full screen** isn't offered here: Node.js Lab shows the page in its own browser, which siboot X can't
replace.

Tests: `node --test test/*.test.js` passes, the new ones included.

## Quicker answers (2.10.0-nodelab.1)

These follow siboot X for iSH 1.9.0 ([details](../ish/README.md#whats-new-in-190)). Node's event loop
never had iSH's freezes; these are what still applied:

- **The signing key is made on libuv's thread pool.** A new 2048-bit key no longer stops the page and
  the tunnel on Node's one JavaScript thread.
- **A tunnel that opens too late is closed.** When opening a tunnel took more than 45 s, siboot X moved
  on, but the tunnel could still open afterwards and stay open beside the next one. Now it's closed.
- **An idle tunnel doesn't wake up 20 times a second.** The TCP stack's ticker stops with the last
  connection.
- **`noDelay` is set explicitly** on the page's server and on port 80's.

Tests: 236 with `node --test`, the new ones included (a tunnel that opens too late is closed; the ticker
stops when no connection is open). Confirmed working on an iPhone (18 December 2026): every change listed under this version works.

## Building and testing

```sh
cd nodelab
node build.js            # bin/sibootx.js (src/ in one file, with the page, its art and the certificates) and bin/latest.json
node build.js --check    # bin/ matches src/
node --test test/*.test.js
WGPEER=../ashell/tests/peers/wgpeer/target/release/wgpeer node --test test/wireguard.test.js   # against boringtun
```

`test/wireguard.test.js` runs siboot X's WireGuard server against boringtun (Cloudflare's WireGuard,
what em_proxy runs on) playing the WireGuard app, as a-Shell's tests do; build it with `cargo build
--release` in [`../ashell/tests/peers/wgpeer`](../ashell/tests/peers/wgpeer). Without `WGPEER` those
skip.

`src/` runs as it is too: `node src/main.js`. The build is the same from the same sources. Pushing
`main` publishes it: `app.js` and **Check for updates** read `nodelab/bin/latest.json` and
`nodelab/bin/sibootx.js` from it.

## Thanks

The engine is siboot X for a-Shell's, which is [BariStore](https://github.com/barismd/BariStore)'s
for a-Shell (MIT; see [`../ashell/THIRD_PARTY_NOTICES.md`](../ashell/THIRD_PARTY_NOTICES.md)), and
the page is iLoader X's. [Node.js Lab](https://apps.apple.com/app/id1550710789) runs it.
