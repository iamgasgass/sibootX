# siboot X for a-Shell

> [!TIP]
> **The recommended siboot X**, in a-Shell or a-Shell mini. Pairing with Settings ("Pair with
> siboot X") and installing are confirmed on an iPhone in a-Shell (siboot X 2.6.1, December 2026).
> siboot X for iSH ([`../ish`](../ish#readme)) and for Node.js Lab ([`../nodelab`](../nodelab#readme))
> are confirmed too.

iLoader X, from a terminal. siboot X is a fork of
[siboot by FrizzleM](https://github.com/FrizzleM/siboot) that installs
[iLoader X](https://github.com/iamgasgass/iLoaderX) in place of SideInstaller,
and hands it its pairing file and the certificate it was signed with.
siboot X installs iLoader X, SideStore,
LiveContainer + SideStore, Madeira, AltStore or any IPA onto the iPhone it
runs on, signed with your own Apple Account, from
[a-Shell](https://apps.apple.com/app/id1473805438) or
[a-Shell mini](https://apps.apple.com/app/id1543537943) (free, App Store): no
computer, no certificate, no other app to pair with. It also has iLoader X's
tools, in iLoader X's design: sideloaded apps and their refresh,
certificates, pairing, JIT, entitlements and sources.

It's a Python program that a-Shell's own Python runs, on
[BariStore](https://github.com/barismd/BariStore)'s engine for a-Shell
([below](#how-it-runs-in-a-shell)), and it shows its app as a page in a-Shell's
own browser. The rootshell build ([`../rootshell`](../rootshell)) stopped
working when rootshell 1.0.17 took WebAssembly out; it is kept, discontinued,
and the same source also builds siboot X for iSH ([`../ish`](../ish#readme)).

## Running it

Needs iOS 27 or later (iOS 17 to 26 with a pairing file made on a computer,
[below](#below-ios-27-a-pairing-file-from-a-computer)), Wi-Fi, and, from the App Store, a-Shell (or a-Shell
mini, much smaller) and, for [Loopback](#loopback-clash-mi), [Clash
Mi](https://apps.apple.com/app/id6744321968), [Clash Meta](https://apps.apple.com/app/id6809623222)
([how](#loopback-clash-meta)) or [WireGuard](https://apps.apple.com/app/id1441195209)
([how](#loopback-wireguard)). Before the first run:

1. **Developer Mode: On** (Settings › Privacy & Security › Developer Mode, then
   Restart). Not listed? It shows once siboot X is waiting to pair, so turn it on
   then; the iPhone restarts, and the next run keeps the pairing.
2. **Loopback:** on Wi-Fi, connect Clash Mi with iLoader X's
   [Loopback.yaml](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi)
   or Clash Meta with the same Loopback.yaml
   ([how](#loopback-clash-meta); Mobile Data Mode too, in both), or turn it on in WireGuard: siboot X shows how when
   it's off (Settings › Backup connection › **Set up Loopback** too). LocalDevVPN, taken
   down from the App Store, still works where it's installed. With a **Lockdown** pairing file made once on a
   computer no VPN is needed, on Wi-Fi or with Personal Hotspot on: [Direct Connection](#direct-connection-no-vpn).
3. **Local Network:** tap **Allow** when a-Shell asks. siboot X asks before the
   first pairing; turned down, it's under Settings › Privacy & Security › Local
   Network › a-Shell.

Then paste this line into a-Shell and press Return:

```sh
curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/ashell/install.sh | sh
```

It installs siboot X and opens it; later, type `sibootx`. The first time, the
terminal shows the same list (press Return if it waits). siboot X opens its page
in a-Shell's browser ([below](#the-app)). Pick the app on the Install tab and
tap **Install**.

The first install pairs this iPhone with siboot X: tap **Start pairing**, and a
Picture in Picture appears: it keeps a-Shell running while you're in Settings,
and shows the code. Open Settings › Privacy & Security › Developer Mode, scroll
to the bottom, tap **Pair with siboot X**, and enter your passcode, then the
6-digit code. Go back to a-Shell once Settings says it's paired; siboot X keeps
the pairing and doesn't ask again. Below iOS 27 there's no "Pair with siboot X":
import a pairing file instead ([below](#below-ios-27-a-pairing-file-from-a-computer)).
Then your Apple Account email, password and
verification code, and, if the account is on more than one developer team,
which team signs. siboot X keeps the sign-in Apple gives back, never the
password, and asks again only once that runs out. After the first install,
trust your Apple Account in Settings › General › VPN & Device Management. A
free account's apps last 7 days (My apps refreshes them); a paid team's last a
year.

Keep a-Shell in front while siboot X works: iOS stops a-Shell in the background,
unless a Picture in Picture keeps it running (pairing, and SideStore's
certificate). A task iOS cut short says so: run it again with a-Shell in front.

[`install.sh`](install.sh) downloads [`bin/sibootx.zip`](bin) from this
repository (from jsDelivr where raw.githubusercontent.com is blocked), checks
it against the SHA-256 the script carries before anything in it runs, keeps it
in Documents/.sibootx/app, puts the `sibootx` command in Documents/bin, where
a-Shell finds commands, and starts it. The command runs the zip, which Python
imports from as it is. Started from the install line, siboot X gets no terminal
input (the line is a pipe): quit it from Settings › Quit siboot X or with
Ctrl-C.

| Command | |
|---|---|
| `sibootx` | Opens siboot X. Typed in another a-Shell window while siboot X runs, it opens that one's page. |
| `sibootx update` | Puts the published build in place of this one (also: About › Check for updates, which starts siboot X again into it; or the install line again). |
| `sibootx refresh` | Refreshes every app siboot X installed (`sibootx refresh <bundle ID>`: one of them) and answers in one line. Quick refresh (Settings › Refresh) renews profiles only where it can. With siboot X running, that one refreshes; otherwise it refreshes in this window, without the page. For a Shortcut: [below](#refreshing-from-shortcuts), or Settings › Shortcuts. |
| `sibootx openjit APP` | Enables JIT for an app (its bundle id, as installed or as published) and opens it; a script name after it (detach, universal, legacy, geode or macios) picks the script. |
| `sibootx openjit lc APP` | Opens an app inside LiveContainer with JIT at once (APP: its identifier, as Tools › JIT › In LiveContainer shows it); a script name after it picks the script. |
| `sibootx install IPA` | Signs and installs an IPA, by its https link or a file, as the Install tab's Custom with the install options kept; through the running siboot X when there is one, else in this window without the page ([more](#whats-new-in-2100)). |
| `sibootx install IPA --lc` | Hands the IPA to LiveContainer instead: a link LiveContainer downloads itself; a file needs siboot X running (type `sibootx` first, then this in another window). |
| `sibootx location PLACE` | Sets this iPhone's location: a saved place's name, an address, or coordinates; `sibootx location` says where it's set, `sibootx location reset` gives its own back. With no siboot X running, the command holds it until then. |
| `sibootx places` | The saved places; `places add NAME PLACE`, `places remove NAME`. |
| `sibootx route from PLACE to PLACE` | Moves along streets, `walk`, `cycle` or `drive` after it; `route FILE [SPEED]` goes along a GPX, KML, GeoJSON or CSV file, `route stop` stops. |
| `sibootx pairing save [FOLDER]` | Saves the pairing file; `pairing import FILE` takes one, `pairing apps` puts it into the apps that use it. |
| `sibootx devmode`, `sibootx loopback` | Shows Developer Mode in Settings; says whether Loopback is on. |
| `sibootx log` | Prints siboot X's log, to share when something goes wrong. |
| `sibootx --version` | Its version. |

siboot X runs in its a-Shell window until it's quit: Settings › **Quit siboot X**,
`quit` typed in that window, or Ctrl-C. `refresh` typed there refreshes your
apps, as **My apps** does.

### Refreshing from Shortcuts

A free Apple Account's apps last 7 days. `sibootx refresh` renews every app
siboot X installed, keeping its data, so a Shortcut can do it, through a-Shell's
or a-Shell mini's **Execute Command**.

**Ready-made ones**, linked as in siboot under My Apps' count, and in Settings ›
Shortcuts: the refresh shortcut, for either loopback.

- **[sibootx refresh, Clash Mi](https://www.icloud.com/shortcuts/0c3c4e84df0f4854b6ad93a4dfe4f29d)** (recommended; Settings: "Refresh shortcut
  (Clash Mi)"):
  1. **Start VPN Service** (Clash Mi): on.
  2. **Execute Command** (a-Shell): `sibootx refresh`.
  3. **Show Alert** "sibootx": what the command answered.
  4. **Start VPN Service** (Clash Mi): off.
- **[sibootx Refresh, LocalDevVPN](https://www.icloud.com/shortcuts/8dab337838e64e14a9bddce7835cddb5)** (where LocalDevVPN is still
  installed; Settings: "Refresh shortcut (LocalDevVPN)"): the same, with
  **LocalDevVPN** connect and disconnect around it.

In a-Shell mini, put a-Shell mini's **Execute Command** in place of
a-Shell's. Through WireGuard, put **Set VPN** (Connect, then Disconnect, Loopback)
in place of the two loopback actions.

To make one yourself, in the Shortcuts app:

1. **Set VPN**: Connect, Clash Mi (or Clash Meta, or Loopback, WireGuard's tunnel).
2. **Wait**: 3 seconds.
3. **Execute Command** (a-Shell): `sibootx refresh`; under Show More, **Open the
   app to execute the commands?**: **Yes** (in the background, a-Shell's
   commands get no network).

a-Shell comes to the front and siboot X answers in one line, "Refreshed
SideStore, LiveContainer.", or why not: keep a-Shell in front until then. A
refresh needs what an install needs (Wi-Fi, the pairing, and Loopback or
[Direct Connection](#direct-connection-no-vpn), which takes no VPN steps in the Shortcut; Mobile
Data Mode needs the page, so on mobile data alone it says to join Wi-Fi). Most
apps get a new profile in seconds; one signed with another certificate is
signed and installed again. What only you can answer (a sign-in Apple asks for
again, which team signs) stops it, and it says so: open siboot X and refresh
from **My apps**. With siboot X running already, that one refreshes, and its page
shows it.

To have it run by itself, get or make that Shortcut, then Shortcuts › Automation ›
New Automation: **Time of Day**, Daily (or **When Charger Is Connected**),
**Run Immediately**, then **Run Shortcut** with it. Once a day keeps 7-day apps
going.

## The app

iLoader X's tabs, drawn as iLoader X draws them (its colours, its art,
its words), with the gear for Settings at the top. The same page as the
rootshell build's ([`../rootshell/README.md`](../rootshell#the-app) has every
tab), with what a-Shell needs:

- a-Shell's browser opens no other app, so **Open**, LiveContainer's
  certificate link and the links in About go through siboot X, which hands them
  to iOS (a-Shell's `openurl`).
- It has no share sheet: an exported pairing file or certificate is saved in
  the Files app, On My iPhone › a-Shell › siboot X. **Copy** in Settings › Log
  uses a-Shell's clipboard.
- **Pairing** and **Use SideStore's certificate** start a Picture in Picture
  from your tap, which keeps a-Shell running behind Settings (or SideStore and
  Safari) and shows the code or what to do next. If iOS closes it, the pairing
  popup offers it again.
- SideStore answers its certificate request by opening siboot X's address in
  Safari: the page there says to go back to a-Shell, where siboot X asks before
  it signs with that certificate. SideStore builds on AltSign write it with
  the empty password, whatever password they send (SideInstaller #130): siboot
  X tries the one sent, then the empty one, then this Apple ID's certificate
  IDs, and reads the archives OpenSSL 1.x and LibreSSL write (Triple DES and
  RC2, which a-Shell's `cryptography` lacks).
- **Install to LiveContainer** hands a picked IPA to LiveContainer from an
  address of siboot X's own (one for that file), with a Picture in Picture
  keeping a-Shell running behind LiveContainer meanwhile.
- Back from the background, the page says **Reconnecting…** while siboot X makes
  its listener again; after an update it reloads by itself.

Each app is signed as iLoader X signs it, and handed what iLoader X
hands it ([`sibootx/install.py`](sibootx/install.py),
[`sibootx/handoff.py`](sibootx/handoff.py)), as in the rootshell build. A custom
IPA, once installed, is kept under its own name, so a later refresh that signs
it again still has it. Signing leaves out an IPA's Apple Watch app, which
still names the app's old identifier, as installd checks (IPAs with one
installed only once it was deleted by hand), and what macOS added to it,
`__MACOSX/` and `._` (AppleDouble) files: Nightflix's newest IPA has one beside
its app, and the install failed on it.

### What comes from BariStore (2.1.0 to 2.3.0)

Everything BariStore 1.3.2 has for a store that fits siboot X's tabs:

- **Settings**: Appearance (System, Light, Dark, OLED black); anisette
  servers of your own (added, checked, removed; an HTTP one only after a
  warning); **Install options**, the defaults for each install (remove app
  extensions, Increased Memory Limit); **Storage** (the cache and the stored
  IPAs, each cleared apart); **Log** (shown, copied, and **Run checks**, a
  report of what siboot X sees); **Shortcuts** (the commands to paste into a
  Shortcuts automation); **Reset siboot X**; a task iOS stopped half-way is
  told on the next start.
- **Enterprise certificate** (Settings): a `.p12` and the provisioning
  profile made for it, or the `.zip` both came in, sign every app instead of
  the Apple ID, checked first (password, made for that certificate, not
  expired, this iPhone). Since 2.10.2 any number are kept, and one signs, or
  the Apple ID ([above](#whats-new-in-2102)). Nothing needs refreshing until
  the profile ends. With a profile for one App ID,
  every app (its extensions too) is signed with that App ID, each under an
  identifier of its own, so apps stay side by side, as Feather and zsign
  sign. An app the Apple ID signed is installed anew beside its old copy
  (iOS won't take it over itself): delete the old one.
- **Connecting** (BariStore 1.3.3): when the iPhone's pairing service isn't on
  its usual port, siboot X asks mDNSResponder, then tries every dynamic port,
  showing how far; the port found is kept. If nothing answers, restart the
  iPhone.
- **Switching from another version?** (Settings): the switch file BariStore
  makes (Options › Switch to a-Shell, on Open Minis or rootshell) or another
  siboot X, opened with its password: siboot X takes over its pairing, Apple ID
  session, team, certificate, anisette identity, sources, settings and app list
  (BariStore's written again in siboot X's fields). A file saved in a-Shell's
  folder is listed and deleted once taken; otherwise choose it in Files. IPAs
  stay behind. siboot X's iSH, Minis and rootshell builds don't make this file
  yet.
- **Install options** on the Install tab, for the next install: extensions,
  Increased Memory Limit, every device, an App ID of your team to reuse, a
  LiveContainer copy (LiveContainer2, LiveContainer3…) to keep
  next to the first.
- **My Apps**: per app, Increased Memory Limit and its icon, kept for every
  later signing, and **Sign again** over itself (its data stays); **Updates**
  from your sources (one app or all), each app following the source's track
  you pick (stable or beta); a newer siboot X is listed there too, with
  **Check for updates** (the sources read again). **Give it the certificate**
  on LiveContainer (its JIT-less mode), whenever. Apps deleted on the Home
  Screen are forgotten when the list is read, so no refresh installs them
  again.
- **Tools › Certificates › Import a certificate**: a `.p12` exported where it
  signs (siboot X or BariStore on another device, iLoader X, SideStore), checked
  with Apple, then signed with, so neither revokes the other's.
- **Tools › JIT**, as StikDebug serves it (BariStore 1.3.3): without TXM the
  app is attached and let go; with TXM it's served until it lets go
  (Universal, Legacy, Geode, maciOS), on its own tunnel, the iPhone's
  heartbeat answered, and a-Shell kept running with silent audio only while
  an app is served. Auto picks as StikDebug does: its lists, LiveContainer,
  else what siboot X found in the app's code when it signed it. A script per
  app, or `sibootx openjit APP [script]`. Since 2.9.0, an app inside
  LiveContainer too ([above](#whats-new-in-290)).
- **Sources**: an app's page has **To LiveContainer** (through LiveContainer's
  own Sources when the app comes from one).

Not ported: BariStore's Featured store, which is siboot X's Install tab (its
builds) and Sources tool; its plain LiveContainer pick, whose repository is
gone (siboot X installs LiveContainer + SideStore from the mirror iLoader X
uses, and LiveContainer2/3 copies from it).

### How the page is kept to this iPhone, and to itself

([`sibootx/web.py`](sibootx/web.py))

- Every path starts with 128 random bits, kept from run to run so a page left
  open finds siboot X again. Any app on the iPhone, and any website open in
  Safari, can reach a loopback port, but none can guess them.
- The listener is on 127.0.0.1 alone, and the Host header must name the
  loopback and the port: no DNS rebinding.
- What's tapped is POSTed as JSON, from the page's own origin when the browser
  names one, so a form on another site can't send it. The one link others open
  is the one SideStore opens with its certificate: it only starts a check, and
  nothing changes until you say yes.
- The page loads no script from anywhere else, can't be framed, and sends no
  referrer: its address carries the key. Pictures may come from the sources'
  own https addresses (their apps' icons and screenshots).
- Everything it shows from sibootx is set as text, never as markup.
- An answer goes to the question that asked for it and no further: the password
  is never sent back to the page, and the log never holds an email, a password,
  a code or the page's key.

## What's new in 2.11.2

What siboot 2.6.0 has that siboot X hadn't, a sign-in Apple takes the first time, installs over Direct Connection that no
longer stop on iOS 27, and signing fixes. The [iSH version](../ish/README.md#whats-new-in-1102) (1.10.2) and the
[Node.js Lab version](../nodelab/README.md#whats-new-in-2112-nodelab1) (2.11.2) have the same. What has run on an iPhone
and what hasn't is [below](#whats-been-tested).

### Sign-in, installs and signing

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
  0.7.0 throws such settings away at its first launch; SignInCourier puts them back ([more](#sidestore-and-altstore-open-signed-in)).
- **Very large sources**: a source with thousands of apps (11,000 in SideInstaller's #280) froze the page. It now shows 60
  apps at first, with **Show more** and a search, and asks for the list only when it changed, no longer every second (ten
  megabytes each time with that source; now a few kilobytes).
- **Installs over Direct Connection on iOS 27**, which stopped with "the device did not answer in time": the whole tunnel
  fell silent after a few megabytes.
  - Each packet goes in a TLS record of its own, as idevice (iLoader X, SideInstaller) sends them. siboot X joined up to
    256 KB of packets, and TLS cut them every 16 KB, in the middle of a packet. On an iPhone with iOS 27, 28 MB were then
    sent in 0.4 seconds.
  - At most 64 KB are on their way at once, not up to a megabyte, and a lost packet goes again at once, or after 0.2
    seconds.
  - A silent tunnel is noticed after 10 seconds, not 60. The upload goes on over a new one, up to 8 times, from what the
    iPhone has, more carefully each time.
  - The message says that the connection stopped, not that iOS refused the app, and the log how the upload went.
- **Universal files with the 64-bit header** (`fat64`) in an app are signed; before, they stopped the install. Their
  32-bit slices are left out, as no iOS since 11 runs them, and a file with `armv7` code only is kept as it is.
- **From [BariStore](https://github.com/barismd/BariStore) 1.7.2**: a library whose signature is damaged is signed, not
  left out; a refresh signs an app again when another tool installed it since; an anisette server that doesn't answer in
  time is asked once more.
- **LiveContainer2 and LiveContainer3 share apps with LiveContainer.** Made under Install options, they were signed into
  an app group of their own and without LiveContainer's keychain groups, so its shared apps didn't show in them. One made
  before this version needs installing again from Install options: it keeps its data.
- **Downloads go on from where they stopped** when the connection drops, and Cancel ends one at once. A file that isn't an
  app no longer takes the last imported IPA's place.

### Stores that open signed in

SideStore 0.7.0, alone or inside LiveContainer, now opens signed in: it gets a sign-in made for it, as it can't use
siboot X's. AltStore's password is asked about before it's handed over, and the old `Account.sideconf` that had
SideStore ask for a “File Password” at every launch is deleted ([how](#sidestore-and-altstore-open-signed-in)). On an
iPhone, SideStore inside LiveContainer opened signed in on 28 December 2026; SideStore alone and AltStore not tried yet.

### New in the app

- **Customize** (Install tab, a build › Customize): another name, icon or version, tweaks (.deb, .dylib, a framework or a
  bundle), and switches for what an app declares, before it's signed. The choices are kept with the installed app, so a
  refresh, an update and Sign again use them. A tweak that hooks with Substrate gets
  [ElleKit](THIRD_PARTY_NOTICES.md#ellekit).
- **Side by Side** (Tools): sets up someone else's iPhone from yours, step by step, as iLoader X's does. It pairs with
  their iPhone on the same Wi-Fi, signs with their Apple ID or yours, installs iLoader X, SideStore, LiveContainer +
  SideStore, AltStore or an `.ipa`, hands over the pairing file, and says what's left to do on their iPhone. Tools ›
  Devices stays, for the iPhones siboot X keeps.
- **Location** (Tools › Location): sets this iPhone's location on a map, by a search or by coordinates; saves places; plans
  a route along streets through several stops, or plays a file's, at the pace you pick. It needs Developer Mode, and lasts
  while siboot X runs. The map, the search and the routes come from [public servers](THIRD_PARTY_NOTICES.md#the-map-in-tools--location), which
  see what's asked of them.
- **Several Apple IDs** (Settings › Apple IDs): each with its own sign-in, team, signing key and anisette identities.
  Installs and the tools use the one with the check mark; a refresh, an update and Sign again use the one that signed the
  app.
- **Crash logs** (Settings › Crash logs): those iOS keeps of the apps siboot X installs, read over the tunnel, to look at,
  save, or add to a problem you report. Names and addresses are left out of what's sent.
- **Sounds** (Settings › Sound effects, on to begin with): iLoader X's, for taps and when something is done or needs you.
  Silent Mode mutes them.
- **Commands** for Shortcuts and the terminal: `location`, `places`, `route`, `pairing`, `devmode` and `loopback`
  ([all of them](#running-it)).
- **The log leaves out** UDIDs, Apple IDs and the names in teams and certificates.
- **Settings › Backup connection › Device IP**, for a LocalDevVPN whose addresses were changed.

### Install options and Customize

Each choice is in one place: what's changed in the app itself is in **Customize**, kept for that app; how it's signed and
registered is in **Install options**.

- **In Customize:** the icon, the name, the identifier (until 2.11.1 Install options' App ID › Type one), the minimum iOS
  and the app's files in Files. Any minimum iOS can be typed (16.4, not only five of them), and the app's extensions are
  lowered with it; a picture with transparency goes on white, not black.
- **In Install options:** Remove extensions (all at once; Customize takes them out one by one), Use main profile,
  Increased Memory Limit, Every device, an App ID of your team to reuse, and LiveContainer's copies.
- **My Apps** shows the icon picked in Customize, and **App's own icon** takes it off again.

An app installed with one of the options that moved keeps it: every refresh and **Sign again** still apply it.

## What's new in 2.11.1

A developer portal, stores that open signed in, anisette made on this iPhone, and a sign-in that gets past Apple's
latest refusals. Confirmed working on an iPhone (26 December 2026, its owner's report).

### Developer portal

**Tools › Developer portal** shows the devices, App IDs and app groups of the team that signs, as iLoader X's does. It
registers a device (its UDID is checked before Apple sees it), creates and deletes App IDs and app groups, and saves an
App ID's **provisioning profile** as a file. Apple's own limits stay: a free Apple ID gets 10 App IDs in 7 days, a
deleted one still counts until the 7 days are over, and a registered device can't be removed here.

### SideStore and AltStore open signed in

A SideStore, LiveContainer + SideStore or AltStore that siboot X installs with your Apple ID opens signed in
(Settings › SideStore, AltStore; on by default). siboot X adds a small library to the store it signs, iLoader X's
SignInCourier, and leaves a note in the store's container; at its first opening the library moves the note into the
store's Keychain and deletes it. A note nobody opens isn't used after 7 days.

- **SideStore builds that sign in with a token**, inside LiveContainer too, get a developer-portal token, the anisette
  identity it was issued to and the signing certificate: **never the password**.
- **The token comes from a sign-in made for the store** (in 2.11.2; before, SideStore 0.7.0 still asked for the Apple
  ID). A token works only with the anisette identity it was issued to, one made on this iPhone works in no other app,
  and SideStore shows a server's identity in another form, which makes it another device to Apple. So where siboot X's
  own sign-in doesn't fit, the install asks **Sign in for SideStore?**: it takes your password, if you haven't typed
  it since siboot X opened, and one code. It's kept beside your own, so the next installs ask for nothing, and
  SideStore is set to the server it was made with. After **Not now**, or if it fails, the app is installed all the
  same and asks for the Apple ID. On an iPhone it worked for SideStore inside LiveContainer (28 December 2026);
  **SideStore alone and AltStore haven't been tried there yet.**
- **When it asks for the Apple ID itself**, a sign-in there still passes: siboot X saves a serial number in SideStore's
  settings (Settings › User Customizations), as it does the server and the kind of Mac. One you saved stays, unless
  SideStore gets a sign-in made for it, which goes with its own number; a SideStore opened before that's given nothing
  is left alone. SideStore 0.7.0 resets these settings in a clean-up at its first launch, so it carries SignInCourier
  then too, with a note that holds no account, and the library puts them back; with an enterprise certificate as well,
  and not with the setting off. A sign-out in SideStore that clears the header customizations still clears them.
  **Not yet run on an iPhone.**
- **AltStore, and older SideStore builds, take only the password.** The install asks **Open it signed in?** and checks
  the password with Apple before the store gets it; siboot X never saves it. With **Hand over the password without
  asking** on (off by default), one typed since siboot X opened goes without the question.
- **Inside LiveContainer the library wasn't loaded at all** until 28 December 2026: LiveContainer has iOS take SideStore
  for the app before it opens it, so a library in the app's folder isn't found, and nothing says so. It's now beside
  SideStore itself. SideStore also signs itself out at its first launch and in the clean-up after an update: the library
  passes over that where it can, and for half a minute puts back a sign-in that went. To see whether it ran: once
  SideStore has been opened, `signin-courier.plist` is gone from LiveContainer › SideStore › Library › Preferences in
  the Files app.
- **The “File Password” at every launch** comes from an old, plain `Account.sideconf` that newer SideStore builds can't
  import, and no password opens it: the install deletes it. One you exported from SideStore, encrypted, stays.
- Until the store is opened, the note is a file in its container. In LiveContainer that's inside Documents, which the
  Files app shows: open it right after the install.

### Anisette made on this iPhone

**Settings › Anisette server › Make anisette on this iPhone** (also in the Developer portal) is a second engine beside
the servers, used **only when chosen**; Auto never picks it. It's the one a Mac has: the daemon of macOS's CoreADI,
`adid`. siboot X downloads it **from Apple's own update servers** the first time (under 2 MB, out of a macOS update,
checked against a SHA-256 written in the source), and runs its x86-64 code in an interpreter of its own (`macadi/`):
nothing of Apple's is in this repository, and no server but Apple's is asked. The first code takes some seconds, the
next about one.

- **Each engine keeps its own sign-in**: switching puts the other's aside, and switching back finds it again.
- **Its identity works in no other app.** With it, SideStore and Madeira get
  [a sign-in of their own](#sidestore-and-altstore-open-signed-in).

### Client configuration

**Tools › Developer portal › Client configuration** (also from Settings › Anisette server) is SideStore's page of that
name: what this iPhone's own engine tells Apple it is.

- **Every value SideStore's has**: client info, user agent, device identifier, local user ID, serial number, routing info,
  locale, time zone, Xcode version. By hand (**Interactive**) or as **Raw JSON**. One left empty is siboot X's own, and
  one Apple couldn't take is refused before it's saved.
- **Import and export** in SideStore's file format, so a file goes from one to the other, and to iLoader X.
- **Save overrides** comes after the tokens and before the server, as in SideStore.
- **Fetch from the server** shows what your anisette server says it is, and can save that over your values.
- **Reset to Defaults** puts every value back, as SideStore's does; adi.pb and the sign-ins stay.
- **Reset adi.pb**, under Client configuration as in SideStore, is for the engine in use, this iPhone's or the servers':
  it signs out of the Apple ID and deletes that engine's anisette identity. The signing certificate stays, and so does
  the client configuration, unless you turn off **Keep header customizations**.
- **Another client info, device identifier or local user ID is another Mac to Apple**: it gets an identity and a sign-in
  of its own, so the next one may ask for a code. With the values of before, those of before come back.
- A server says itself what it is: **none of this reaches a sign-in made through one**.

### SideInstaller 2.7.1

- **Sign-in gets past error -20970.** Since 25 December 2026 Apple turns down, for Apple IDs that are right too and
  before the password is checked, a sign-in that doesn't say which app it comes from. siboot X now names itself.
- **Up to 20 anisette identities** on each of two servers, up from six: Apple refuses eleven in twelve new ones with
  -29004. A first sign-in can take up to two and a half minutes; the page says which one it's at.
- **Up to 100 on this iPhone's own engine**, which has no second server to go on with. On 26 December Apple took 3 of 93
  new identities, chosen at random as far as measured: no value sent with them changed its answer, and one it refused
  stays refused. So the first sign-in takes two minutes on average and seven at most, about one in 25 still fails (try
  again: it goes on with new ones), and **the identity Apple takes is kept**, so later sign-ins start at once. Keep
  siboot X in front meanwhile; the screen is kept on where WebKit allows it. Reset adi.pb throws that identity away.
- **The message for -20970** no longer says the password is wrong: look for a typo in the address, and don't keep trying.

### When the apps expire, outside siboot X

A terminal can't put a widget on the Home Screen or the Lock Screen. **My apps › Expiry in Calendar** makes a calendar
file of the dates, each with an alert a day before: opened in Calendar, its widgets show them. Make it again after a
refresh; the dates move. `sibootx expiry` prints the days left, soonest first (`--json` for a Shortcut).

### How it was tested

The interpreter against 41,944 outcomes of a real x86-64 processor (4,000 of them in `tests/x86-vectors.bin.gz`), and
Apple's daemon in it: provisioned with Apple with no Apple Account, it makes one-time passwords. The portal, the note
and the calendar with stand-ins; the client configuration too, on the page in Chromium. On an iPhone,
a-Shell's own engine downloaded Apple's code, ran it and was provisioned (26 December), 23 times, and Apple refused all
23 with -29004: hence the hundred. With it, siboot X was confirmed working on an iPhone the same day.

## What's new in 2.11.0

Two things: this iPhone reached with no VPN, and SideInstaller 2.7.0's changes.

### Direct Connection: no VPN

siboot X reaches this iPhone **without Loopback**, on Wi-Fi or with Personal Hotspot on (mobile data alone:
turn Personal Hotspot on, with Wi-Fi left on), as iLoader X's Direct Connection does. It goes first;
Loopback is used when it isn't available, and stays the way for everyone without a Lockdown file.

- **It needs a Lockdown pairing file**, made once on a computer: in
  [idevice_pair](https://github.com/jkcoxson/idevice_pair) choose **Lockdown**, **Create**, **Save to file…**, then
  Tools › Pairing › **Import Lockdown pairing file**. In Finder, iTunes or Apple Devices, **Show this iPhone when
  on Wi-Fi** must be on. iOS lets no app make one by itself. The pairing made in
  Settings (Pair with siboot X) has [a way of its own](#direct-connection-with-the-remote-pairing-file-to-try),
  which iOS has been seen to close.
- **Import Lockdown pairing file** is Direct Connection's own button, with the steps to make the file and a link to
  idevice_pair. A remote pairing file is taken there only while siboot X has none. **Replace Lockdown
  pairing file** puts another in its place. After an import siboot X looks at once whether the iPhone answers.
- **The pairing siboot X already has stays**, from iOS 26.4 on: the Lockdown file is kept beside it, for Direct
  Connection alone. Loopback and the apps siboot X hands a pairing to go on with the other one. Without a pairing
  yet, the file is this iPhone's pairing too.
- **Tools › Pairing › Direct Connection** says whether it's available and why not, checks it (**Check Direct
  Connection** opens a tunnel and closes it), turns it off, and removes its file. `sibootx doctor` has a
  `direct` line for each address.
- **How.** lockdownd (port 62078) is dialled at the iPhone's own address, from an IPv6 socket bound to the
  loopback interface, with the address written in IPv6 (`::ffff:192.168.1.5`): iOS refuses a plain
  connection to one's own address, and lockdownd hangs up on Loopback's since iOS 26.4. Then lockdownd's
  session with the file's certificate, its heartbeat and CoreDeviceProxy, every port dialled the same
  way (`device/direct.py`).
- **When it doesn't open** although the iPhone answers, siboot X goes through Loopback for 5 minutes at that
  address, so no action waits for it twice; a file this iPhone doesn't know isn't tried again until it's imported again.
- With a Lockdown file as the only pairing on iOS 26.4 or later, siboot X says what's missing instead of asking for
  Loopback, which couldn't help.
- **Reset siboot X** forgets an imported pairing file too: it used to stay.

Confirmed working on an iPhone in a-Shell (December 2026). iLoader X's own Direct Connection, whose socket this is, is
set up in the same place: its Tools › Pairing.

### Direct Connection with the Remote pairing file, to try

On the `xtools` branch, as iLoader X's `xtools` has it ([in iSH](../ish/README.md#with-the-remote-pairing-file-to-try) and
[in Node.js Lab](../nodelab/README.md#with-the-remote-pairing-file-to-try) too). Three ways to try, all in Tools › Pairing ›
Direct Connection:

1. **The Remote pairing file siboot X made** (Pair with siboot X, or a remote pairing file imported). **Check Direct
   Connection** dials this iPhone's pairing service at its own address, on the same socket as lockdownd, and goes on to
   the tunnel: pair-verify, createListener, TLS-PSK. The port is the one known, the one this iPhone advertises, or
   else looked for among them all. If it opens, it goes first from then on, until it stops opening or another pairing
   takes its place; until then nothing changes. **iOS has always been seen to close this connection at the first message, before it reads
   the file**, when it comes from the iPhone itself: the check says so, and the file works through Loopback as ever
   (`device/direct_remote.py`).
2. **The Lockdown file**, as above. A check tries both files, and says how far each one got.
3. **A Remote pairing record made from the Lockdown file** (**Make a Remote pairing record**), over the tunnel the Lockdown
   file opens, as a computer makes one over the cable. It's offered where the pairing file holds a lockdown record alone,
   and done by itself when such a file is handed to an app. The file then holds both records, and works through
   Loopback and for SideStore and StikDebug too. The pairing siboot X made in Settings is never replaced by it
   (`device/remote_record.py`).

`sibootx doctor` has `direct` lines for it. On Linux: `tests/test_direct.py`, with stand-ins for the pairing service and for the service
that makes the record. **On an iPhone15,2 with iOS 27.0.1** (owner, December 2026): the Lockdown file opens it; the Remote
pairing file is turned away, here as in iLoader X: the pairing service takes the connection and closes it at the first
message. Making a record from the Lockdown file hasn't been run on an iPhone yet.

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
- **Wi-Fi with IPv6 alone.** Pairing in Settings is announced and answered there too.
- **An app that needs a newer iOS** is stopped before it's signed. Sources offer as an update the newest version this
  iPhone runs, and the others say “Needs iOS …”.
- **Links in an IPA that could lead out of the app** are left out of it.
- **The log** starts with siboot X's version, where it runs and the iOS, and never holds an imported pairing file's
  name, or the user, query and fragment of a link.
- Clearer words for an Apple Account whose owner is too young for Apple's developer services, and for the limit of three
  apps. Tools › JIT has a search from eight apps on.

## What's new in 2.10.2

- **Mobile Data Mode through a full-tunnel VPN.** Some mihomo (Clash Meta) apps send every route through
  their own tunnel (198.18.0.1), whatever the profile says, and still hand 10.7.0.1 back
  ([Clash Meta](#loopback-clash-meta), with Loopback.yaml). Their tunnel
  takes every connection by itself, in Airplane Mode too, so a connection that opens no longer counts as the
  internet there: siboot X asks captive.apple.com and needs an answer.
- **Mobile Data Mode waits for the pairing port.** Just after Airplane Mode comes on, iOS still refuses it
  for a moment, and siboot X took that first refusal as final and searched every other port. The known ports
  (lockdownd's too) are now tried again every 0.3 s for up to 6 s before any search, and every second during
  one. If mobile data comes back meanwhile, siboot X asks for Airplane Mode again.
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
  - a download cut short is an error, not a file;
  - each file of JIT's developer disk image is checked against its manifest, so one cut short is downloaded
    again;
  - signing: every extension gets an identifier of its own, background tasks are allowed under the old and
    the new bundle ID, Java classes, object files and dSYMs aren't signed as code, and a zip's UTF-8 names
    and missing file modes are read right.

Tests: every a-Shell test file passes, the new ones included (`tests/test_fixes.py`, several certificates,
Mobile Data Mode through a full-tunnel VPN and the port that opens late).

## What's new in 2.10.1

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
  The order changed in 2.11.0 ([above](#sideinstaller-270s-changes)).
- **Settings › Shortcuts** lists every command an "Execute Command" action can run: `sibootx`,
  `refresh` and `refresh BUNDLE-ID`, `openjit APP` and `openjit lc APP` (with their scripts),
  `install IPA` and `install IPA --lc`, `update`, `log` and `--version`.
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
- **Full screen** (Settings › Appearance), as BariStore's own view: the page opens in a view of its
  own over a-Shell, with no browser bar, and a-Shell's terminal comes back when siboot X stops or the
  option is turned off. It's handed over across an update.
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

Tests: every a-Shell test file passes, the new ones included (quick refresh, the full-screen view on a
stand-in runtime, the devices list written by threads at once, ports kept per iPhone, the address given
to another device).

## What's new in 2.10.0

**Quicker answers, and no tunnel left open.** These fixes follow siboot X for iSH 1.9.0
([details](../ish/README.md#whats-new-in-190)). a-Shell runs threads, so it never had iSH's freezes;
these are what still applied:

- **The page's answers go in one write, at once.** Each answer's head and body now leave together,
  and Nagle's algorithm is off. Before, the body waited for the head's acknowledgement, which iOS
  delays. The pairing host's messages go at once too.
- **A tunnel that opens too late is closed.** When opening a tunnel took more than 45 s, siboot X moved
  on, but the tunnel could still open afterwards and stay open beside the next one, with its threads and
  socket. Now it's closed.
- **An idle tunnel doesn't wake up 20 times a second.** The TCP stack's ticker sleeps while no
  connection is open.

**siboot 2.4.0: Import pairing file, for iOS 17 to 26**, as iLoader X's Import pairing file. iOS 17
to 26 can't pair with themselves, so siboot X connects with a pairing file made on a computer
([below](#below-ios-27-a-pairing-file-from-a-computer)). Below iOS 27 the Install tab shows an
**Import a pairing file** card, and the install asks for the file (no Start pairing: Settings has
no Pair with siboot X there); Tools › Pairing imports, exports and forgets it. JIT below iOS 26.4
mounts Xcode's personalized disk image ([JIT](#jit-below-ios-264-the-personalized-disk-image)).
Apps get the imported file: SideStore each record as a file of its own, with the protocol this iOS
takes; iLoader X the file and its name. The same in Node.js Lab ([`../nodelab`](../nodelab#readme));
siboot 2.4.0 left its rootshell build as it was; siboot X takes it into iSH too (1.9.0,
[`../ish`](../ish/README.md#whats-new-in-190)).

What siboot X adds to it, for Tools › Devices (below):

- The imported file is **this iPhone's**. Another iPhone selected is reached over Wi-Fi by
  RemotePairing alone (lockdownd answers through this iPhone's loopback only): its file needs a
  RemotePairing record, kept as its own `pairing.plist`; a file with only a lockdown record is
  refused for it, with what to do instead. Another iPhone never falls back to this one's file.
- An imported file the iPhone refuses later (erased since, or its computers' trust reset) is
  dropped, and the install asks for a new one, saying why; one refused right after it was imported
  stops the install with the steps to make another.
- Pairing with Settings on iOS 27 replaces the imported file, and **Forget** removes it.
- A file is up to 1 MB (siboot 2.4.0's size), picked with its name, which Tools › Pairing and
  Settings show while siboot X connects with it.

**Other iPhones on the same Wi-Fi: Tools › Devices.** siboot X installs on another iPhone too, the
way a Mac reaches a paired iPhone over Wi-Fi, from the same app, with no second copy, file or port.
Its two tabs, **This iPhone** and **Other devices**, show each iPhone: its name, model, iOS and UDID,
the address it answered at (and how it was learned: pairing, the network or typed, and when), its
pairing file (kept, and when), when it was last reached, and the apps siboot X installed on it with
the days they have left. **Use this iPhone**, on either tab, picks what the tunnel, the Install
tab, My Apps and Tools work on, and a chip at the top of every tab says which one it is.

- **Pair another iPhone**: siboot X announces itself on the Wi-Fi, and the other iPhone shows **Pair
  with siboot X** in Settings › Privacy & Security › Developer Mode, as this one does. The iPhone that
  pairs is told apart by the address it connects from, so its pairing is kept for it, in
  `devices/<UDID>/`, and this iPhone's stays where it always was. The announcement goes every second,
  to the subnet's broadcast address and to every other address of the subnet one at a time (a
  broadcast may never leave the iPhone), because the other iPhone's mDNSResponder takes a response that
  didn't come by multicast only within 2 s of the question Developer Mode opens: already on that page?
  Go back and open it again. **Pair at an address** announces to an address typed too.
- **Found by itself.** Each iPhone publishes `_remotepairing._tcp` with an opaque identifier and an
  authTag: SipHash-2-4 keyed with the altIRK it sent as it paired, over that identifier (as
  pymobiledevice3 and jkcoxson/idevice recognize it). siboot X asks the Wi-Fi for those services (mDNS,
  as unicast answers to this app's own port, at the broadcast address and at every address of the
  subnet) and recognizes a paired iPhone by its authTag, so when its address changes it's found again
  with no one typing anything: first at its last address and port, then by its authTag, then across
  the ports its pairing service uses. An iPhone paired before siboot X kept its altIRK is recognized at
  its last address. **Look on this Wi-Fi** lists what answers, paired or not.
- **The address, typed**, still works (**Address…**: Settings › Wi-Fi › ⓘ on the other iPhone): it's
  kept and knocked on at once, to say whether it answers there.
- **Forget** takes another iPhone's pairing and lists away (its apps stay on it); **Export pairing
  file** shares the pairing file of the iPhone in use.
- What isn't an iPhone's is shared: the Apple ID, the team and its certificate, the downloads, the
  sources. My Apps and its refresh, Profiles, JIT and LiveContainer's apps work on the iPhone in use.
  An app installed on another iPhone opens there, so **Open** is left out for it; on this one, Open,
  LiveContainer and the page's Host check are as they were.

**More install options** (in Install › Install options; since [2.11.2](#install-options-and-customize) all but Every device are in
Customize),
applied to the app's Info.plist before it's signed, by siboot X's signing and an enterprise certificate's
alike:

- **A name**: CFBundleDisplayName, and each `InfoPlist.strings` that names the app (binary, XML, or
  UTF-8/UTF-16 text), so the Home Screen shows it in every language.
- **Every device**: UISupportedDevices left out, so an app made for some models installs on this one.
- **Documents in Files**: UIFileSharingEnabled and LSSupportsOpeningDocumentsInPlace, so the app's
  Documents folder shows in Files.
- **Minimum iOS**: the app's MinimumOSVersion, its extensions' lowered with it where theirs is higher.

**Tools › Profiles**, a new tool: every provisioning profile on the iPhone (misagent),
with the apps it covers, and which can go: expired, used by no app on the iPhone, or replaced by a newer
one for the same identifier with the same certificates. With a free account, the profiles of apps
deleted long ago stay on the iPhone: **Remove** takes one away, **Remove the unneeded** all of them.
A wildcard profile stays while it's valid.

**Increased Memory Limit, checked against GetMoreRam** (the same request: Xcode's JSON:API `PATCH` of the
App ID that StosSign's updateAppID sends):

- An app that needs it (Madeira) is judged by the profile Apple issues, not by Apple's answer to the
  request: an App ID that has it already goes on even when Apple answers with an error, and a profile
  that comes back without it stops the install with a word, where before Madeira was installed without it
  and nothing said so.
- When Apple leaves it out of another app's profile, the install and Sign again say why, in Apple's words.
- **Tools › Entitlements** asks for every capability chosen in one request, as GetMoreRam can, so the App ID
  ends up with all of them whether Apple adds a request's list to its capabilities or puts it in their
  place; only when Apple refuses them together are they asked one by one, to say which one it refuses.
  Only capabilities as Apple names them are sent.

**Import pairing file in a-Shell and Node.js Lab, as in iSH.** Tools › Pairing has **Import pairing file**
next to Export, and the **Pair this iPhone** popup has it under Start pairing: a pairing file (a
RemotePairing record, a lockdown record or both, [below](#below-ios-27-a-pairing-file-from-a-computer):
from idevice_pair, jitterbugpair, LL Pair: Developer Mode, SideStore, StikDebug, or siboot X itself) is
kept in place of siboot X's own and used from the next connection on. A pairing file needs no network:
the popup is shown first, and only Start pairing checks Wi-Fi and Loopback, as iSH does. Import waits
while siboot X works with the pairing it would replace.

**Tools › Devices said "expired" of apps My Apps gave days to.** It went by the expiry siboot X noted at
install, which an app refreshed since (by iLoader X, SideStore or another siboot X), or a newer profile,
leaves behind. Reading the iPhone's apps now makes siboot X's list what the iPhone's profiles say, so
Tools › Devices, the refresh and its reminders agree with My Apps; Tools › Devices reads them when it
opens. The This iPhone card shows the name, model, iOS and UDID read from the iPhone when the pairing
file has none (one imported from elsewhere), not just "Reached Through Loopback".

**`sibootx install IPA [--lc]`**: an IPA from the command line, by its https link or a file, signed and
installed as the Install tab's Custom, with the install options kept; `--lc` hands it to LiveContainer
instead (a link LiveContainer downloads itself, a file siboot X serves it). Through the running siboot X
when there is one, else without the page: a question the install asks is said in one line, as
`sibootx refresh` does. It can be typed in siboot X's own window too (quotes keep a path's spaces).

### Below iOS 27: a pairing file from a computer

Below iOS 27, Settings has no "Pair with …", so siboot X can't pair with the
iPhone it runs on. It connects with a pairing file made on a computer instead,
as iLoader X's **Import pairing file** does
([`sibootx/pairing/imported.py`](sibootx/pairing/imported.py)): the **Import a
pairing file** card on the Install tab, or Tools › Pairing, picks it in Files.
A file holds one record or both:

- **RemotePairing** (`public_key`, `private_key`, `identifier`): idevice_pair's
  "Remote pairing", or iLoader X's file. It works through Loopback from iOS 17.4,
  and it's the only kind that works there from iOS 26.4.
- **Lockdown** (`HostCertificate`, `HostID`, `SystemBUID` and the rest):
  idevice_pair's "Lockdown", jitterbugpair, pymobiledevice3, or the file
  StikDebug and SideStore use. siboot X opens a lockdown session at
  10.7.0.1:62078 in TLS with the file's host certificate, and answers
  lockdownd's heartbeat for as long as a tunnel is open. Tunnels share one
  heartbeat, since iOS keeps a single one for each pairing. Then siboot X starts
  CoreDeviceProxy, which speaks the same CDTunnel as the RemotePairing route
  ([`sibootx/device/lockdown.py`](sibootx/device/lockdown.py)). From iOS 26.4
  lockdownd hangs up on Loopback at the first request.

Below iOS 26.4 a file with both records tries lockdown first; from iOS 26.4 it
tries RemotePairing first. If the first route fails, siboot X tries the other.
siboot X gets this iPhone's iOS version from its Darwin kernel (`os.uname()`;
`SIBOOTX_IOS=18.5` overrides it, for tests). The iPhone refuses a file made for
another iPhone, or one made before it was erased or its trusted computers were
reset; siboot X then says to make a new one.

To make one: on a computer, open idevice_pair with this iPhone plugged in and
unlocked, choose "Remote pairing" (iOS 26.4 and later need it; "Lockdown" works
below), click Create, then Save to file…; put the file in Files on this iPhone
(AirDrop, iCloud Drive), and import it in Tools › Pairing.

### JIT below iOS 26.4: the personalized disk image

JIT needs the developer disk image. From iOS 26.4 that's the cryptex. On iOS
17 to 26.3 it's Xcode's personalized image (17 MB, from
doronz88/DeveloperDiskImage on GitHub or jsDelivr, kept in `~/Documents/.sibootx/ddi-personalized`),
which the image mounter takes with a ticket Apple's TSS signs for this iPhone's
nonce, as idevice and pymobiledevice3 mount it. On the lockdown route the
tunnel's own heartbeat keeps the session, so JIT starts no second one.

## What's new in 2.9.1

From siboot's latest (its ports from iLoader 2.4.4 and isideload):

- **Certificates leave out Xcode's.** Apple's list of a team's certificates has the cross-platform
  "Apple Development" ones Xcode makes too, and Apple refuses to revoke those by serial ("There is no
  'ios' certificate with serial number …", code 7252). Tools › Certificates and the "No room for another
  certificate" question now list only iOS certificates, so every Revoke they offer works, and say how
  many of Xcode's they left out. A `.p12` of Xcode's imported in Tools › Certificates still signs: only
  revoking one is refused.
- **ani2.iloader.app**, iLoader's second anisette server (Apple's macOS library), among the servers
  siboot X tries, after ani3.stikstore.app, and among those SideStore keeps when it's picked already.

## What's new in 2.9.0

**JIT for an app inside LiveContainer**, in one tap. **Tools › JIT › In LiveContainer** reads
LiveContainer's apps in its own Documents, through house_arrest, as LiveContainer lists them: each
`Documents/Applications/*.app`, its Info.plist and LCAppInfo.plist (the identifier LiveContainer gives it,
its name and version). Its hidden and locked apps are left out, since LiveContainer asks for Face ID
before it shows or opens them, and so are the apps it shares with LiveContainer2 and 3: they are in its
app group, which house_arrest doesn't open.

**Enable JIT** on one starts LiveContainer under the debugger with the launch argument `-selected` and
the app's folder, as LiveContainer's own JIT launch does: `selected` is the setting LiveContainer reads at
start to know which app to run, and a launch argument comes first in what it reads, so the app opens at
once, with no LiveContainer screen in between. LiveContainer is then served as Tools › JIT serves any
app: attached and let go without TXM; with TXM, served with Universal (what LiveContainer's apps ask
for), or the script picked for that app (kept as `lc:` and its identifier). An app LiveContainer never
ran gets its data container first, as LiveContainer's own first run makes it (LCContainerInfo.plist and
LCDataUUID): without one LiveContainer stops at "Container not found!".

**`sibootx openjit lc APP [script]`** does the same from a Shortcut (Settings › Shortcuts lists it),
with the identifier Tools › JIT › In LiveContainer shows: the running siboot X opens it, or this window
does without the page.

## What's new in 2.8.4

The two refresh shortcuts shared again with siboot's options on a-Shell's **Execute Command**
(`keepGoing`, and the window closed when it's done), as siboot's own shortcut has them:
[sibootx refresh](https://www.icloud.com/shortcuts/0c3c4e84df0f4854b6ad93a4dfe4f29d) (Clash Mi, recommended) and
[sibootx Refresh](https://www.icloud.com/shortcuts/8dab337838e64e14a9bddce7835cddb5) (LocalDevVPN). Every link to them is theirs now.

## What's new in 2.8.3

**The two refresh shortcuts, made again for a-Shell**: [sibootx refresh](https://www.icloud.com/shortcuts/0c3c4e84df0f4854b6ad93a4dfe4f29d)
(Clash Mi, recommended) and [sibootx Refresh](https://www.icloud.com/shortcuts/8dab337838e64e14a9bddce7835cddb5) (LocalDevVPN) now run
a-Shell's **Execute Command** (a-Shell mini's before); the links in My Apps, Settings, the READMEs and
iLoader X's install page are theirs. In a-Shell mini, swap that action for a-Shell mini's.

## What's new in 2.8.2

**The refresh shortcut for Clash Mi, the recommended one**: [sibootx refresh](https://www.icloud.com/shortcuts/0c3c4e84df0f4854b6ad93a4dfe4f29d) turns Clash Mi on
(its Start VPN Service), runs `sibootx refresh`, shows the answer and turns Clash Mi off. My Apps links
it first ("this shortcut (Clash Mi), or this one (LocalDevVPN)"), and Settings › Shortcuts has
**Refresh shortcut (Clash Mi)** and **Refresh shortcut (LocalDevVPN)**
([both](#refreshing-from-shortcuts)).

## What's new in 2.8.1

**The refresh shortcut**: My Apps says "You can automate the refresh with
[this shortcut](https://www.icloud.com/shortcuts/8dab337838e64e14a9bddce7835cddb5)" under its count, as siboot's My apps does, and the link opens it in Shortcuts
(before, it pointed at Settings' commands). It runs `sibootx refresh`
([what it does](#refreshing-from-shortcuts)). Settings › Shortcuts has **Get the refresh shortcut**
too, and names a-Shell's action as a-Shell does, **Execute Command** (it said "Run Command", iSH's).
`install.sh`, pasted outside a-Shell, no longer calls iSH the recommended way: a-Shell and a-Shell mini
are, as every README says.

## What's new in 2.8.0

[siboot 2.3.0](https://github.com/FrizzleM/siboot/commit/899a486)'s **Loopback through WireGuard**,
now that LocalDevVPN is gone, in siboot X; Node.js Lab's siboot X (2.8.0-nodelab.1) and iSH's
(1.6.0, [how](../ish/README.md#whats-new-in-160)) have it too.

### Loopback: WireGuard

siboot X reaches the iPhone it runs on through a VPN that hands every connection for 10.7.0.1 back to
the iPhone, source and destination swapped: its pairing service, its device tunnel and lockdownd take
them as they take a computer's. LocalDevVPN did that until it was taken down from the App Store
(December 2026), and sing-box MT is going too, so it's WireGuard now. WireGuard can't hand packets back
by itself, so siboot X answers it: while siboot X runs (its page, `sibootx refresh` and `sibootx
openjit` too), it's the WireGuard server at 127.0.0.1:51820
([`sibootx/device/wireguard.py`](sibootx/device/wireguard.py)), and sends each IPv4 packet for 10.7.0.1
back with the addresses swapped, as SideStore's em_proxy does, with em_proxy's keys (SideStore's own
WireGuard tunnel, SideStore.conf, works too). **Save Loopback.conf** puts the tunnel in Files (On My
iPhone › a-Shell › sibootx); in WireGuard, tap +, then Create from file or archive, and pick it.
[iamgasgass.github.io/iLoaderX/loopback.html](https://iamgasgass.github.io/iLoaderX/loopback.html) has
the same file, which iLoader X 1.7.0 answers too. It works only while siboot X runs, and WireGuard stops
in Airplane Mode. While another app holds the port (SideStore or iLoader X, in the background), siboot X
can't answer, and says to close that app.

siboot X checks Loopback by connecting to 10.7.0.1 at a port it listens on itself: the connection
reaches it only through the loopback. When it's off, Install and what you start show **Turn on
Loopback** (Settings › Backup connection › **Set up Loopback** too), and carry on by themselves once it answers.
LocalDevVPN, where it's still installed, keeps working as before.

### Loopback: Clash Mi

[Clash Mi](https://apps.apple.com/app/id6744321968) (mihomo, free on the App Store) hands connections
back by itself, as LocalDevVPN did, and keeps going in Airplane Mode, so Mobile Data Mode works through
it. It takes iLoader X's profile,
[`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml): on the iPhone, open
[iLoader X's Loopback page](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmi) and tap **Add
to Clash Mi**, then **Add** (or, in Clash Mi, + › Add Profile Link with that address); choose
**Loopback** and **Connect**. Only 10.7.x.x goes into it, with the default route left out, and its
tunnel is 10.7.1.1, LocalDevVPN's address; mihomo's `loopback-address` hands every TCP connection for
10.7.0.1 back to the iPhone, which is how siboot X checks Loopback here and how it reaches the device.
The rest of the internet goes on as without a VPN, and siboot X needn't stay open for it. Confirmed
working on an iPhone in siboot X, Mobile Data Mode included, as in iLoader X (December 2026). iOS connects
one VPN at a time: Clash Mi, Clash Meta or WireGuard's Loopback, not two of them.

### Loopback: Clash Meta

[Clash Meta](https://apps.apple.com/app/id6809623222) (mihomo, on the App Store) hands connections back by
itself too, with the same profile as Clash Mi,
[`Loopback.yaml`](https://iamgasgass.github.io/iLoaderX/Loopback.yaml): download it, then in Clash Meta open
**Profiles**, tap **+** and add the file: Clash Meta doesn't take it by its link
(**Add to Clash Mi** opens Clash Mi only; [Clash Meta's steps](https://iamgasgass.github.io/iLoaderX/loopback.html#clashmeta)), then activate it and, on **Home**, turn on **TUN**. mihomo's `loopback-address` hands every
TCP connection for 10.7.0.1 back to the iPhone, as in Clash Mi, and siboot X needn't stay open for it. Clash
Meta builds the VPN from its own TUN settings: every route goes through its tunnel (198.18.0.1), not only
10.7.x.x, and everything else then goes out directly, with no proxy. Mobile Data Mode works through it since
2.10.2 ([how](#whats-new-in-2102)); earlier versions work with it on Wi-Fi.

## What's new in 2.7.0

[siboot 2.2.0](https://github.com/FrizzleM/siboot/commit/c4c475c)'s **Mobile Data Mode (beta)**
(SideInstaller 2.3.0's), in siboot X; Node.js Lab's siboot X 2.7.0 has it too.

### Mobile Data Mode (beta)

On mobile data without Wi-Fi, iOS refuses every new connection the loopback carries to the iPhone's
pairing service, on every port; in Airplane Mode it takes them, and a tunnel opened then keeps working
once mobile data is back (SideInstaller's notes: iPhone 16, iOS 27.2.1). a-Shell's `ifconfig` tells
Wi-Fi (an `en` interface with an IPv4 address, en0 or not, as since 2.6.0) from mobile data (a `pdp_ip`
interface that is up with an IPv4 address or a global IPv6 one).

So when what you start (an install, a refresh, a tool) needs a new tunnel on mobile data alone,
siboot X asks whether to try Mobile Data Mode or use Wi-Fi, the stable way. Tried, a popup walks you
through Control Center to turn Airplane Mode on (it carries on by itself once mobile data is gone and
Loopback still answers, and says so when it dropped), siboot X opens the tunnel, and
another popup has Airplane Mode turned off before the sign-in, the download, Apple's signing or JIT's
disk image. Every device service goes through that one tunnel on siboot X's own TCP stack, and siboot X
keeps it while it answers, as it does on Wi-Fi; JIT asks RSD for debugserver through it once the disk
image is on, instead of opening another. siboot X's own JIT for the apps it serves (iLoader X 1.6's)
opens a second tunnel: in Mobile Data Mode that one has Airplane Mode turned on first too. A task that
ends in Airplane Mode says it can go off. A refused dial on mobile data no longer searches the other
ports (the saved one, mDNS, then all of them, which took up to 90 seconds): it says to turn on
Airplane Mode. In Airplane Mode the known ports are tried for up to 6 seconds before any search, as iOS
takes a moment to open them (since 2.10.2). The header says "On mobile data", and Settings has a Mobile Data Mode row.

It needs a loopback that keeps running in Airplane Mode: Clash Mi with Loopback.yaml
([how](#loopback-clash-mi)), Clash Meta with the same Loopback.yaml ([how](#loopback-clash-meta), since 2.10.2),
or LocalDevVPN where it's still installed. Another mihomo app does too when it hands 10.7.0.1 back, even one
that takes every route (since 2.10.2). WireGuard stops there, so
through WireGuard it isn't offered (since 2.8.0): on mobile data alone, siboot X says to join Wi-Fi.

What it doesn't cover: pairing (siboot X shows itself to Settings at the Wi-Fi address, so pairing
needs Wi-Fi once, and says so), a tool's list read as its page opens (skipped on mobile data alone
until you tap), and `sibootx refresh` or `sibootx openjit` with no siboot X running (no page to answer
on: they say to join Wi-Fi). Every step is logged under "Mobile Data Mode:". Like SideInstaller's, it
hasn't been tried feature by feature on an iPhone yet: whether a kept tunnel lasts through a sign-in
with a code, and whether `pdp_ip`'s IPv6 addresses linger in Airplane Mode, are unknowns.

## What's new in 2.6.1

[siboot 2.1.1](https://github.com/FrizzleM/siboot/commit/585b32a)'s fixes (SideInstaller 2.4.2's, for
what siboot shares), as in siboot X 1.5.1 for iSH:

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

## What's new in 2.6.0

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

## How it runs in a-Shell

a-Shell runs WebAssembly (`wasm`, `wasm3`, `wasmkit`) with no sockets, so the
rootshell build's `sibootx.wasm` can't run there; of a-Shell's runtimes only
Python and Node have BSD sockets. So this is siboot X in Python, on BariStore's
engine for a-Shell, which BariStore ported from the same Rust core siboot X's
rootshell build runs on ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md),
MIT): HTTP (`http.py`), the pairing host and its announcement
(`sibootx/pairing`), the tunnel, TCP stack and device services, JIT included
(`sibootx/device`), Apple sign-in and the developer portal (`sibootx/apple`),
and code signing (`sibootx/sign`). siboot X's own are the rootshell build's Rust
written again in Python: the app (`app.py`: its state, the install's steps,
the tools), what iLoader X does for each app (`catalog.py` downloads,
`install.py` signs, `handoff.py` hands over), sources (`sources.py`), the page
(`web.py`, `web.html`, iLoader X's art in `sibootx/assets`), the update
(`update.py`) and the commands (`main.py`, `command.py`). It needs nothing but
Python's standard library and `cryptography`, both of which a-Shell ships
(`cryptography` 3.4.8, built without Rust: only what that version has is
used).

What siboot X relies on in a-Shell, as BariStore found it (in a-Shell's source,
and on its owner's iPhone):

- `sh` without `-c` is dash, so the piped install line runs; it has no `exit`
  or `cd` (they'd act on the window) and no `python3 -c`. `$HOME` can't be
  written; Documents can. A file in Documents/bin that starts with
  `#!/usr/bin/env python3` is a command.
- Python runs a-Shell's commands through `subprocess`: `internalbrowser` (the
  window's own browser, where the page lives), `openurl`, `pbcopy`, `ifconfig`.
- a-Shell runs in the background only while it plays media: a Picture in
  Picture of a canvas, requested on the paused video before it plays, inside
  the tap (a-Shell's browser would play it full screen otherwise).
- iOS takes a suspended app's sockets: siboot X asks its own address every 3 s
  and makes the listener again when it stops answering. Pairing makes its
  sockets again after a suspension, and when they stop working.
- a-Shell mini is built from the same Swift: `TERM_PROGRAM=a-Shell`, the
  same commands and browser, and Python with `cryptography` (it lacks only
  Pillow, which siboot X doesn't use). siboot X names the app as the iPhone does
  (`APPNAME`, `ashell.app_name()`), in Files, Local Network and its texts.
- Pasted anywhere but a-Shell or a-Shell mini, the install line installs
  nothing and says where siboot X runs, with iSH's line too.
- `shutil.rmtree` hung the whole program in a-Shell: siboot X deletes files one
  by one.

### Pairing in a-Shell

iOS 27 lists a host under Settings › Privacy & Security › Developer Mode ›
"Pair with …" when it advertises `_remotepairing-pairable-host._tcp`, and then
dials it to pair. a-Shell has no multicast entitlement and declares no Bonjour
services, so the rootshell build's multicast announcement is refused. What gets
through, as BariStore found on an iPhone 14 with iOS 27.2.1: the same
announcement sent as unicast datagrams to port 5353 of this iPhone's own Wi-Fi
address, of the Wi-Fi subnet's broadcast address and of its IPv6 addresses.
mDNSResponder takes them while it has a question open, which Settings'
Developer Mode page has, so siboot X sends them every second while it waits,
with a new host identity for each pairing, and withdraws them afterwards. The
code is made when Settings asks for it and shown on the page and in the
Picture in Picture (a-Shell can't post a notification); a mistyped code means
a new one at the next try, five tries in all.

Closing the Picture in Picture lets iOS stop a-Shell, and Settings then has
nothing to show: "Pair with siboot X" doesn't appear, or a tap on it goes
nowhere. Back in a-Shell, siboot X announces itself again from new sockets (iOS
takes a stopped app's), and the pairing popup says how long a-Shell was
stopped, with the Picture in Picture's button. It also lists what to check when
the entry doesn't show: Developer Mode's page opened again, Wi-Fi, a-Shell's
Local Network access, and a restart.

### Where GitHub is blocked

iOS runs one VPN at a time, and from the first step on it has to be
Loopback. Where GitHub is blocked (mainland China, Iran), it's reached only
through another VPN. So while Loopback isn't on yet, Install gets the app
first, over whatever VPN is on, then asks to turn on Loopback. siboot X keeps
each download: when GitHub can't be reached, it installs the copy it kept. A
custom IPA from Files needs no download at all, and the install line itself
falls back to jsDelivr. So does JIT's developer disk image, which comes from
doronz88/DeveloperDiskImage on raw.githubusercontent.com (SideInstaller #179:
GitHub answered HTTP 504).

## Building

```sh
python3 ashell/build.py
```

writes `bin/sibootx.zip` (the same bytes from the same files) and puts its
SHA-256 and version into `install.sh`. The version is `VERSION` in
`sibootx/__init__.py`.

Pushing main publishes it: `install.sh` and `bin/sibootx.zip` are read from it
(`BRANCH`), by the install line and by `sibootx update`. raw.githubusercontent.com
caches each file for about 5 minutes and jsDelivr for 12 hours, so after a
push, purge both on jsDelivr
(`https://purge.jsdelivr.net/gh/iamgasgass/sibootX@main/ashell/install.sh` and
`…/ashell/bin/sibootx.zip`). A copy that doesn't match install.sh's SHA-256 is
passed over for the next host.

## Tests

```sh
cd ashell
for t in tests/test_*.py; do python3 -I "$t"; done
```

`MACOS_ADI=<adid's x86-64 slice>` also starts Apple's daemon in `tests/test_tools.py`.

They want Python 3.13 or later (the stand-in iPhone's TLS-PSK uses `ssl`'s PSK
callbacks; the rest also runs on 3.12), `cryptography` (a-Shell's 3.4.8 is
what they're run with), and OpenSSL 3 and `dash` on the PATH. With these three
set, the Python is checked against Rust, else those tests skip:

```sh
# SRP, SipHash and OPACK against the rootshell build's own code
mkdir -p tests/peers/oracle/main-src
for f in srp.rs siphash.rs pairing/opack.rs; do cp ../rootshell/src/$f tests/peers/oracle/main-src/; done
(cd tests/peers/oracle && cargo build --release)    # ORACLE=tests/peers/oracle/target/release/oracle
(cd tests/peers/smolpeer && cargo build --release)  # SMOLPEER=…/smolpeer: the TCP stack against smoltcp
(cd tests/peers/wgpeer && cargo build --release)    # WGPEER=…/wgpeer: the WireGuard server against boringtun
(cd ../rootshell && cargo build)                    # SIBOOTX_RUST=../rootshell/target/debug/siboot: signatures
```

`SIBOOTX_HOME` moves Documents/.sibootx, and `SIBOOTX_DEVICE=host:port` points
siboot X at a stand-in iPhone (it passes the Wi-Fi and Loopback check, and
siboot X starts no WireGuard server).
siboot X runs from its source too, its page at the address it prints:

```sh
cd ashell && python3 -c "import sys; sys.path.insert(0, '.'); from sibootx import launcher; sys.exit(launcher.run([]))"
```

## What's been tested

- **siboot X 2.11.2** (28 December 2026): on an iPhone with iOS 27, builds made on the way to this version start, sign in
  and sign, and iLoader X went over Direct Connection, 28 MB in 0.4 seconds; the first of them still stopped there.
  LiveContainer + SideStore was installed with the pairing file, which an earlier build couldn't hand over, and SideStore
  opened in it signed in. On Linux: every test; the new pages in Chromium, Side by Side among them, with stand-ins for the iPhone and for the map's
  servers, which couldn't be reached from there; LiveContainer2 made from LiveContainer's own IPAs; the new sign-in up to
  the password, against Apple, with made-up accounts. **Not yet run on an iPhone:** Side by Side, Customize, Location,
  crash logs, several Apple IDs, LiveContainer's copies, and SideStore alone or AltStore opened signed in.
  The Sources page with 11,000 made-up apps in Chromium; making identities without the serial number, on a made-up Apple
  that refuses it (the real one takes it); what SideStore is set to and the library it carries, read back from a signed
  IPA and a made-up container. None has run on an iPhone yet.
- **siboot X 2.11.1** (26 December 2026): on Linux, every test, and the page in Chromium. With this iPhone's own
  anisette, a sign-in against Apple with a made-up address: Apple took the 37th identity and went on to the account, in
  two minutes. Then confirmed working on an iPhone by its owner ([more](#how-it-was-tested)).
- **siboot X 2.11.0** (25 December 2026): confirmed working on an iPhone. On Linux: every test, with `tests/test_sideinstaller27.py` for what's new
  (-29004 with a stand-in for Apple, the servers' order, the log, links in an IPA, the iOS an app needs, a Wi-Fi with
  IPv6 alone, the VPN switch, a connection lost and back), and the page in Chromium.
- **siboot X 2.11.0, Direct Connection** (24 December 2026): confirmed on an iPhone in a-Shell. On Linux: `tests/test_direct.py`, with a stand-in
  lockdownd (TLS, heartbeat, CoreDeviceProxy) at the address SIBOOTX_DIRECT names: Wi-Fi's and the hotspot's
  addresses picked among the others, the tunnel opened with every port dialled the same, a file kept beside the
  pairing in use, one the iPhone doesn't know, a locked iPhone, a tunnel that doesn't open, nobody
  answering, turned off, another iPhone selected. The IPv6 socket on a machine with IPv6.
- **siboot X 2.10.0, quicker answers** (17 December 2026): with strace, three requests to the page made
  three writes with TCP_NODELAY on, where they made six before. New tests: a tunnel that opens too late
  is closed, and the ticker doesn't tick while no connection is open. 321 tests, one file at a time;
  the TCP stack against smoltcp too. Confirmed working on an iPhone (18 December 2026): every change listed under this version works.
- **siboot X 2.10.0** (17 December 2026): other iPhones on the same Wi-Fi. The list and the selection (a
  UDID that isn't listed, or has no pairing, refused; the iPhone in use kept while its pairing is
  missing, so an install never falls back to this one), each iPhone's files apart, an address typed and
  learned (the saved port dropped when it changes), Forget; a stand-in RemotePairing responder on
  127.0.0.1 found among others, the knock at the saved port first, a moved iPhone found again by its
  authTag (SipHash-2-4's test vector; a wrong key, identifier or tag refused; the identifier pairing gave
  refused without its authTag; one paired before the altIRK was kept found at its last address); an
  iPhone nobody knew the address of asked at the subnet's addresses (nearest first, an address nobody
  has left out for 15 s), the announcement every second; the pairing peer told apart by its address and its record placed for it. The
  Info.plist options on a built IPA (the name in binary, XML and UTF-16 `InfoPlist.strings`,
  UISupportedDevices, Files, MinimumOSVersion with an extension's); the profiles that can go (expired,
  unused, replaced; a wildcard kept), Tools › Profiles as a tool of its own; `sibootx install` with a
  link, a file and `--lc`. Increased Memory Limit: GetMoreRam's request, attribute for attribute; Madeira
  with a profile that has it, refused, an App ID that had it, a profile without it; Apple's words in the
  note; Tools › Entitlements in one request, one by one when refused together. Import pairing file: a
  record, a bare host (binary plist too), what isn't one, too big; from the popup with no network
  checked, Start pairing checking Wi-Fi first, the page action and while busy. Tools › Devices' days left
  from the iPhone's profiles. The page in Chromium at 390 px: Tools › Devices, both tabs, the chip, the
  days left before and after, Tools › Profiles, Tools › Pairing, the popup's Import pairing file with a
  file picked, no errors. siboot 2.4.0's Import pairing file, for iOS 17 to 26: its tests, ported (a
  stand-in lockdownd with TLS on the file's host certificate, the heartbeat, two tunnels under one, a
  file it doesn't know, the hang-up of iOS 26.4; a stand-in image mounter and the TSS request; the
  routes' order and fallback; what SideStore and iLoader X are handed), and siboot X's own: another
  iPhone selected (no lockdown route, a lockdown-only file refused, a RemotePairing file kept as its
  pairing, no fall back to this iPhone's file), the popup below iOS 27 taking a file only, a refused file
  asked for again, Settings' pairing replacing an imported file. 305 tests passed (11 skipped), and the
  PNG check, on Python 3 with `cryptography` 50 (the SHA-1 fixture signed with the openssl command);
  Node.js Lab's 232 pass. The page in Chromium at 390 px as iOS 18.5 (`SIBOOTX_IOS`): the Import a
  pairing file card, a file picked and imported, the card gone. Confirmed working on an iPhone (18 December 2026): every change listed under this version works.
- **siboot X 2.9.1** (15 December 2026): Xcode's certificates left out. A team's list with iOS ones
  (by `certificatePlatform` and by `certificateType`'s platform), an "Apple Development" one, a Mac one
  and one that says nothing: the iOS ones and the last listed, 2 counted as left out, the one made from
  the key marked; an imported Xcode certificate still found for signing; the no-room question says
  "Not listed: an Apple Development certificate…" and offers only what it can revoke; Tools ›
  Certificates shows the count. ani2.iloader.app among the macOS-library servers and those SideStore
  keeps. 242 tests. Not yet run on an iPhone.
- **siboot X 2.9.0** (13 December 2026): JIT for an app inside LiveContainer. LiveContainer's
  container in memory, as house_arrest vends it: its apps listed by name with the identifier LiveContainer
  gives them (its own one where it renames an app), hidden and locked apps and folders that aren't apps
  left out; an app found in any case, read anew when its folder moved; a data container made once for an
  app never run (its LCContainerInfo.plist and LCDataUUID), a first one made the default. Enable JIT
  asks to launch LiveContainer with `-selected` and the app's folder, with Universal, the script picked for
  `lc:` and the app, or the command's; the launch request carries those arguments. `sibootx openjit lc`:
  its usage, wrong scripts refused, the name as last read. The page in Chromium at 390 px: Tools › JIT ›
  In LiveContainer sends `lc_apps`, Enable JIT `jit` with `lc`, the script pick `lc:`; Settings ›
  Shortcuts lists the command; no errors. 237 tests, all passing (11 skipped). Not yet run on an iPhone.
- **siboot X 2.8.4** (12 December 2026): the refresh shortcuts' new links, each read from iCloud: the
  loopback on, a-Shell's Execute Command `sibootx refresh` with keepGoing and the window closed (as
  siboot's), Show Alert "sibootx" with its output, the loopback off. Checked in Chromium: links and
  buttons send open_url with the new addresses, no errors. 229 tests, all passing (11 skipped).
- **siboot X 2.8.3** (12 December 2026): the two refresh shortcuts' new links, each read from iCloud:
  Start VPN Service on (Clash Mi) or LocalDevVPN connect, a-Shell's Execute Command `sibootx refresh`, Show
  Alert "sibootx" with that command's output, then off. Checked in Chromium: My Apps' links and Settings'
  buttons send open_url with the new addresses, no errors. 229 tests, all passing (11 skipped).
- **siboot X 2.8.2** (12 December 2026): the Clash Mi refresh shortcut, read from iCloud (Clash Mi's
  Start VPN Service on, a-Shell mini's Execute Command `sibootx refresh`, Show Alert, Start VPN Service
  off), linked first. Checked in Chromium: My Apps' two links and Settings' two buttons each send
  open_url with their shortcut's address, no errors. 229 tests, all passing (11 skipped).
- **siboot X 2.8.1** (12 December 2026): the refresh shortcut linked as in siboot. The shortcut read
  from iCloud: siboot's own (`c4c9b41…`) with `sibootx refresh` and the alert titled "sibootx", its
  four actions as listed above. The page checked in Chromium: the link under My Apps' count and Settings'
  **Get the refresh shortcut** each ask siboot X to open that address (`open_url`, which takes https
  links), no errors. 229 tests, all passing (11 skipped: the Rust oracles, smolpeer, and what needs
  hosts this machine can't reach).
- **siboot X 2.8.0** (10 December 2026), siboot 2.3.0 merged (`899a486`): Loopback through WireGuard
  ([how](#loopback-wireguard)). 235 tests, all passing (5 skipped: the Rust oracles and smolpeer, not
  built here), among them siboot 2.3.0's: the WireGuard server against boringtun (Cloudflare's
  WireGuard, what em_proxy runs on; `tests/peers/wgpeer`) playing the WireGuard app with
  SideStore.conf's keys: packets back swapped, 3,000 of 1,420 bytes whole, IPv6 dropped, the tunnel
  back at once after siboot X or the app started again, or after the socket was taken; the port
  another app holds; the loopback told apart by the tunnel's address; Turn on Loopback through an
  install, cancelled and answered; and Mobile Data Mode not offered through WireGuard. Run from its
  source, siboot X held 127.0.0.1:51820, its page showed Turn on Loopback in a browser, and Save
  Loopback.conf wrote the same file as iLoader X's site. Since confirmed on an iPhone with WireGuard,
  on Wi-Fi (no Mobile Data Mode, WireGuard's limits).

- **siboot X 2.7.0** (9 December 2026), siboot 2.2.0 merged (`c4c475c`): Mobile Data Mode (beta)
  ([how](#mobile-data-mode-beta)). 217 tests, all passing (5 skipped: the Rust oracles and
  smolpeer, not built here), among them siboot 2.2.0's: a stand-in network (ifconfig's text for Wi-Fi,
  mobile data and Airplane Mode) and iPhone through whole installs and tasks and their popups,
  declining, the kept tunnel, the page's own loads, `sibootx refresh` without the page, pairing on
  mobile data, a dial refused as mobile data came back, and RSD asked again through the kept tunnel;
  and siboot X's own: Wi-Fi at en2 with mobile data on, the served app's own tunnel through Airplane
  Mode, and the refused dial with siboot X's port search. The page was clicked through in a browser
  (the offer, Airplane Mode on, connecting, the note). Since confirmed on an iPhone with Clash Mi.

- **siboot X 2.6.1 on an iPhone in a-Shell** (iOS 27, Wi-Fi, LocalDevVPN; owner, December 2026):
  **works**. The install line opens siboot X in a-Shell's browser, "Pair with siboot X" shows in
  Settings › Developer Mode and pairs, and installing (sideloading) through the page works, with its
  tools. This is the build the install line carries, and the recommended way to run siboot X.

- **siboot X 2.6.1** (7 December 2026), siboot 2.1.1 merged (`585b32a`): 206 tests, all passing (5
  skipped: the Rust oracles and smolpeer, not built here), among them siboot 2.1.1's p12 fixtures
  (AltSign's, OpenSSL 1.x's Triple DES and RC2, SideStore 0.6.4's unencrypted one), SideStore's
  certificate opened with the empty password and with another certificate's ID, and a stand-in
  GitHub answering 504 with jsDelivr giving the disk image. Then run on an iPhone: works (above).
- **siboot X 2.6.0** (5 December 2026): BariStore 1.3.4's changes (the same as iSH 1.5.0). Off an
  iPhone: 195 tests, all passing, among them the older .p12 encryptions written by OpenSSL, RC2's
  vectors, Wi-Fi on en2, sources under several addresses, the main profile refused
  and its two ways out, and the GitHub issue. Not yet run on an iPhone.

- **siboot X 2.5.1** (5 December 2026): JIT for LiveContainer's apps.
  LiveContainer 3.8 first makes the legacy call with nothing to prepare;
  2.5.0 let go there. Universal now answers it with an error, as iLoader X
  does, and stays attached; a legacy app's real request still gets its
  region. SIGSTOP and SIGINT resumed, registers read when a stop lacks them,
  one heartbeat per tunnel. Off an iPhone: 182 tests, all passing (5
  skipped). Not yet run on an iPhone.

- **siboot X 2.5.0** (5 December 2026), iLoader X 1.6's JIT: Auto picks
  Universal for an app no list names on an iPhone with TXM (Legacy when its
  code asks only for that), LiveContainer known by name too; "Attach only"
  no longer a choice (without TXM every app is attached and let go, and the
  page says so); LiveContainer's relaunches (exit status 45) followed over a
  spare debugserver connection, and its multitask windows served; the attach
  reads past what the app prints and tries an error again once. Off an
  iPhone: 181 tests, all passing (5 skipped without the Rust peers), among
  them the O packets read past, the attach retried, a relaunch followed and
  the multitask rules. Not yet run on an iPhone.

- **siboot X 2.4.0** (4 December 2026), siboot 2.1.0 merged (`8ef2e21`):
  `sibootx refresh <bundle ID>` and `refresh` typed in siboot X's window;
  pairing that makes its sockets again after iOS stopped a-Shell (the Picture
  in Picture closed), says so in its popup, and lists what to check when
  "Pair with siboot X" doesn't show; an IPA's Apple Watch app and what macOS
  added to it (`__MACOSX/`, `._` files: Nightflix's newest IPA) left out of
  signing, with the enterprise certificate too. Off an iPhone, with Python
  3.13 and `cryptography` 50: 177 tests, all passing (5 skipped without the Rust
  peers), among them `sibootx refresh` with and without a siboot X running
  and typed in its window, pairing announced again after a suspension, and
  IPAs with a Watch app and AppleDouble files. Not yet run on an iPhone.

- **siboot X 2.3.0** (3 December 2026), BariStore 1.3.3 (`c0b19f9`) merged:
  the pairing service looked for (saved port, 49152, mDNS, every dynamic
  port), JIT served as StikDebug serves it, one-App-ID enterprise apps side
  by side. Off an iPhone, with Python 3.13 and `cryptography` 50: 169
  tests, all passing (5 skipped without the Rust peers), among them
  BariStore's device tests (the search, the heartbeat, the scripts) and its
  icon and PNG tests. Not yet run on an iPhone.

- **siboot X 2.2.0** (3 December 2026): the rest of BariStore 1.3.2 (switching
  from another version, LiveContainer's certificate whenever, deleted apps
  forgotten, siboot X in Updates). Off an iPhone, with Python 3.13 and
  `cryptography` 50: 145 tests, all passing (5 skipped without the Rust
  peers), among them a BariStore switch file taken over (wrong password,
  not a switch file, a path outside a-Shell's folder refused) and its route
  on the page's server. The page checked in a headless browser. Not yet run
  on an iPhone.

- **siboot X 2.1.0** (3 December 2026), BariStore 1.3.2's features (above).
  Off an iPhone, with Python 3.13 and `cryptography` 50: 139 tests, all passing
  (5 skipped without the Rust peers), among them the settings, the anisette
  servers, the storage and Reset, `sibootx refresh` through a running siboot X,
  the certificate import, install options and an app's own, updates following
  their track, Install to LiveContainer and the enterprise certificate (an
  install through all eight steps without the Apple ID, refreshes and Sign
  again). The page checked in a headless browser. Not yet run on an iPhone.

- **siboot X 2.0.1** (2 December 2026), siboot 2.0.1 merged (`057802a`):
  a code Apple sends by text message or call signs in again (2.0.0's HTTP
  client failed every such request with "'Headers' object is not iterable"),
  a-Shell mini named as the iPhone names it, and the install line outside
  a-Shell says where siboot X runs (iSH's line included). Off an iPhone, with
  Python 3.13 and `cryptography` 50: 114 tests, all passing (5 skipped without
  the Rust peers), among them BariStore's test of Apple's text-message and call
  endpoints over the real client. Not yet run in a-Shell mini.

- **siboot X 2.0.0** (1 December 2026), off an iPhone, with Python 3.13 and
  `cryptography` 50: 109 tests, all passing (5 skipped without the Rust
  peers), among them iLoader X recognized by its bundle id and handed its
  pairing file and certificate (`handoff_certificate.p12`, its password beside
  it and in its preferences) as iLoader X 1.4.0 reads them. The install line
  installs `sibootx.zip` and the `sibootx` command; run from its source, the
  page shows iLoader X first on the Install tab, in iLoader X's garnet design.
  Not yet run on an iPhone.

The entries below are siboot's, which siboot X is built from:

- **2.1.0** (December 2026), from what people reported on Discord:
  `siboot refresh` (and `refresh` typed in siboot's window) for a Shortcut, as
  BariStore's `baristore refresh` does it; pairing that makes its sockets again
  after iOS stopped a-Shell (the Picture in Picture closed), says so in its
  popup, and lists what to check when "Pair with siboot" doesn't show; an
  IPA's Apple Watch app and what macOS added to it (`__MACOSX/`, `._` files:
  Nightflix's newest IPA) left out of signing. On a Mac with Python 3.15 and
  `cryptography` 3.4.8 and 51: 121 tests pass, 5 skipped (the Rust oracles
  and smolpeer, not built here). `Page.test_actions` failed in the whole run
  on 2.0.1, its first install ending before the second asked; that install
  now waits. Not yet run on an iPhone.
- **2.0.1** (December 2026), BariStore 1.3.0 and 1.3.1's fixes for what siboot
  shares: a code Apple sends by text message or call signs in (2.0.0's HTTP
  client failed every such request with "'Headers' object is not iterable";
  BariStore's test of Apple's endpoints over the real client now runs here
  too, and failed on 2.0.0), a-Shell mini named as the iPhone names it, and
  the install lines outside a-Shell. 113 tests pass on a Mac. Not yet run in
  a-Shell mini.
- **2.0.0** (December 2026), on a Mac, with Python 3.15 and 3.12 and
  `cryptography` 3.4.8: 108 tests, none skipped. BariStore's engine tests:
  sign-in against a scripted GrandSlam, the tunnel and TLS-PSK against a
  stand-in iPhone and OpenSSL, JIT serving, the TCP stack against smoltcp,
  code signing against OpenSSL and page for page against the rootshell
  build's Rust signer, SRP, SipHash and OPACK against the rootshell build's
  Rust, and a whole pairing: the announcement to a stand-in mDNSResponder, a
  mock iPhone tapping it and typing the code. siboot X's: the rootshell build's
  Rust tests, ported; each app signed with a stand-in developer portal
  (SideStore's group and `ALTCertificate.p12`, AltStore's sealed pairing,
  LiveContainer's SideStore inside, Madeira's Increased Memory Limit, a free
  team out of App IDs); every hand-over written into a stand-in container;
  downloads checked and kept; sources; the page's server (its key, Host and
  Origin checks, uploads, actions); installs through all eight steps
  (SideStore, the IPA got before Loopback where GitHub is blocked and a
  download there that broke off, a custom IPA and its App ID question, Cancel
  while a popup waits); My apps' refresh,
  SideStore's certificate, the pairing written into apps; and the install line
  piped into dash against a local server (a bad copy passed over, siboot X
  started at its end and quit from its page), the command it leaves,
  `sibootx update`, and siboot X run from that command, found again
  from a second one, and quit. The page in a browser at iPhone size, on
  siboot X's Python server: every tab, the install up to the pairing popup and
  its Cancel; Tools › Pairing with a stand-in for the pairing (no
  announcement): the code on the page and on the Picture in Picture's canvas,
  its Show Picture in Picture button, Cancel; SideStore's certificate off
  a-Shell; Settings, its log and Quit.
- **On an iPhone** (the test line, 1 December 2026): the install line, after
  its heredoc was taken out (a-Shell's `cat` read the terminal and the line
  hung), and siboot X running after it.
- **Not yet run in a-Shell on an iPhone** then (2.6.1 has been since: [above](#whats-been-tested)):
  the install line opening siboot X,
  `internalbrowser`,
  `openurl`, the Picture in Picture during pairing, signing and installing,
  the hand-overs, refreshes, JIT, and SideStore's certificate through Safari.
  BariStore runs the same engine in a-Shell (the install line, its page in
  a-Shell's browser, pairing with the Picture in Picture, sign-in, signing and
  installing, a refresh from a Shortcut, seen working on its owner's iPhone);
  the zip siboot X imports from is new to it.
