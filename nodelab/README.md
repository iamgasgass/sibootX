# siboot X for Node.js Lab

siboot X 2.6.1 (`2.6.1-nodelab.3`) for Node.js Lab on
iOS: the a-Shell build ([`../ashell`](../ashell#readme)) written again in
JavaScript for Node.js Lab's Node 18, with the same page (iLoader X's tabs) in
Node.js Lab's browser. Nothing to install from npm: one file, Node's own modules.

## How to use it

Before the first run, as for every siboot X: **Developer Mode: On**, and
**LocalDevVPN** connected on Wi-Fi ([`../ashell`](../ashell#readme) has the steps).

1. Save [`bin/app.js`](bin/app.js) in Node.js Lab's root folder (Files app,
   On My iPhone › Node.js Lab › root).
2. Run `app.js` in Node.js Lab. The first time, it downloads
   [`bin/sibootx.js`](bin) from this branch (from jsDelivr where
   raw.githubusercontent.com is blocked), checks it against the SHA-256 in
   [`bin/latest.json`](bin/latest.json) before it runs, and keeps it in
   `.sibootx/app`.
3. Tap Node.js Lab's browser (🌐) within 10 minutes: it opens
   http://127.0.0.1/, which siboot X answers by taking you to its page (or
   type **http://127.0.0.1:8790/**). After that, use the address the console
   prints (it carries a key), or run `app.js` again: the plain address leads
   to the page for 10 more minutes. Port 8790 taken? siboot X picks another
   and prints it.


Pick the app on the Install tab and tap **Install**: pairing, your Apple
Account, the trust in Settings › General › VPN & Device Management go as in
a-Shell.

Keep Node.js Lab in front while siboot X works, or let a **Picture in Picture**
keep it running: the page starts one for pairing, SideStore's certificate and
JIT, and offers it again (**Start Picture in Picture**) when a task needs
Node.js Lab running behind another app. A task iOS cut short says so: run it
again with Node.js Lab in front.

### What differs from a-Shell

- Node.js Lab can't open other apps or use the clipboard: the page does it.
  **Open**, LiveContainer's certificate link and SideStore's links open from
  the page (siboot X asks it to, and the page shows an **Open** button if iOS
  wants a tap). **Report an issue** opens GitHub and offers **Copy the report**.
- An exported pairing file or certificate is saved in the Files app, On My
  iPhone › Node.js Lab › root › sibootx.
- Node.js Lab runs scripts in [vm2](https://github.com/patriksimek/vm2), on a
  Node without ICU: siboot X takes what that sandbox lacks (`URL`,
  `process.stdout`, a timer's `unref`, `\p{…}` in a regular expression) from
  Node's modules or does without, and writes to the console with
  `console.log`.
- No Shortcuts action runs a command in Node.js Lab: Settings › **Running
  siboot X** shows the page's address and the commands below.

| Command | |
|---|---|
| `node sibootx.js` | Opens siboot X (what `app.js` runs). With siboot X running, prints its page's address. |
| `node sibootx.js refresh` | Refreshes every app siboot X installed (`refresh <bundle ID>`: one of them), in the running siboot X if there is one. |
| `node sibootx.js openjit APP` | Enables JIT for an app (its name or bundle id) and opens it. |
| `node sibootx.js update` | Puts the published build in place of this one (also About › Check for updates, which starts siboot X again into it). |
| `node sibootx.js log` | Prints siboot X's log. |
| `node sibootx.js --version` | Its version. |

siboot X runs until it's quit: Settings › **Quit siboot X**, or `quit` typed
in its console (`refresh` there refreshes your apps). Quitting closes its
server and timers and lets Node end on its own.

## Building and testing

```sh
cd nodelab
node build.js            # bin/sibootx.js (src/ in one file, the page, art and certificates in it) and bin/latest.json
node build.js --check    # bin/ matches src/
node --test test/*.test.js
```

`src/` runs as it is too: `node src/main.js`. Pushing `nodelab` publishes the
build: `app.js` and **Check for updates** read `bin/latest.json` and
`bin/sibootx.js` from it.

## Thanks

The engine is siboot X for a-Shell's, which is
[BariStore](https://github.com/barismd/BariStore)'s for a-Shell (MIT; see
[`../ashell/THIRD_PARTY_NOTICES.md`](../ashell/THIRD_PARTY_NOTICES.md)), and the
page is iLoader X's.
