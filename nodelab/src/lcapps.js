'use strict';
// LiveContainer's apps (Tools › JIT › In LiveContainer, `sibootx openjit lc
// APP`), read on the iPhone through house_arrest as LiveContainer lists them
// (LiveContainerSwiftUIApp.swift, LCAppInfo.m; LiveContainer/LiveContainer):
// each folder Documents/Applications/*.app, its Info.plist and
// LCAppInfo.plist. Its hidden and locked apps are left out (LiveContainer asks
// for Face ID before it shows or opens them), and so are the apps it shares
// with LiveContainer2 and 3: they are in its app group, which house_arrest
// doesn't open.
//
// An app runs with JIT as LiveContainer's own JIT launch does: LiveContainer
// started under the debugger with the app's folder as its `selected` setting,
// which LiveContainerMain (LCBootstrap.m) reads before anything else; here the
// launch argument `-selected FOLDER` (NSUserDefaults reads its arguments
// first), so the app opens at once, with no LiveContainer screen in between.
// An app LiveContainer never ran gets its data container first, as
// LiveContainer's own run does (`giveContainer`). siboot X for a-Shell's
// lcapps.py, function for function.

const fs = require('fs');
const nodeCrypto = require('crypto');
const plist = require('./plist');
const state = require('./state');
const { line: log } = require('./log');

const APPS = '/Documents/Applications';
const DATA = '/Documents/Data/Application';
const KEYCHAIN_GROUPS = 128;   // LiveContainer's SharedModel.keychainAccessGroupCount
const MOST = 4 << 20;
const SAVED = 'lc-apps.json';
const PREFIX = 'lc:';          // an app inside LiveContainer in Tools › JIT's saved scripts: "lc:" and its identifier

const isDict = v => v !== null && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v);
const str = (d, k) => (typeof d[k] === 'string' ? d[k] : '');
const byName = (x, y) => { const a = x.toLowerCase(), b = y.toLowerCase(); return a < b ? -1 : a > b ? 1 : 0; };

async function readPlist(afc, path) {
  const services = require('./device/services');
  let data;
  try { data = await afc.readFile(path, MOST); } catch (e) {
    if (e instanceof services.ServiceError) return null;
    throw e;
  }
  try {
    const d = plist.loads(data);
    return isDict(d) ? d : null;
  } catch (e) {
    log(`livecontainer: ${path} not read: ${e.message}`);
    return null;
  }
}

/** An app as the page gets it, from its Info.plist and LCAppInfo.plist
 *  (LCAppInfo.m's bundleIdentifier, displayName, version). */
function entry(folder, info, lc) {
  const bundleId = (lc.doUseLCBundleId === true ? str(lc, 'LCOrignalBundleIdentifier') : '') || str(info, 'CFBundleIdentifier');
  return { folder, bundle_id: bundleId,
    name: str(info, 'CFBundleDisplayName') || str(info, 'CFBundleName') || str(info, 'CFBundleExecutable') || folder,
    version: str(info, 'CFBundleShortVersionString') || str(info, 'CFBundleVersion'),
    jit: lc.isJITNeeded === true };
}

function shown(lc) { return lc.isHidden !== true && lc.isLocked !== true; }

/** The app in `folder`, when it's shown, has an identifier and (with `want`) is that one. */
async function one(afc, folder, want = null) {
  const base = `${APPS}/${folder}`;
  const info = await readPlist(afc, base + '/Info.plist');
  if (!info) return null;
  const lc = (await readPlist(afc, base + '/LCAppInfo.plist')) || {};
  if (!shown(lc)) return null;
  const a = entry(folder, info, lc);
  if (!a.bundle_id || (want !== null && a.bundle_id.toLowerCase() !== want)) return null;
  return a;
}

/** The apps in LiveContainer's own Documents (`afc` rooted in its container), by name. */
async function read(afc) {
  const services = require('./device/services');
  let folders;
  try { folders = await afc.readDir(APPS); } catch (e) {
    if (e instanceof services.ServiceError) return [];
    throw e;
  }
  const out = [];
  for (const folder of [...folders].sort(byName)) {
    if (!folder.endsWith('.app')) continue;
    const a = await one(afc, folder);
    if (a) out.push(a);
  }
  return out.sort((x, y) => byName(x.name, y.name));
}

/** The app with `bundleId` (as LiveContainer names it, in any case), read
 *  anew: its folder as last seen first, else every folder; null when
 *  LiveContainer doesn't have it (or hides or locks it). */
async function find(afc, bundleId, before = []) {
  const want = bundleId.trim().toLowerCase();
  for (const a of before) {
    if ((a.bundle_id || '').toLowerCase() !== want) continue;
    const found = await one(afc, a.folder, want);
    if (found) return found;
  }
  return (await read(afc)).find(a => a.bundle_id.toLowerCase() === want) || null;
}

/** A data container for an app LiveContainer never ran, made as its runApp
 *  makes one before the first run (LCAppModel.swift, LCContainer.swift):
 *  Data/Application/<UUID> with LCContainerInfo.plist, named in the app's
 *  LCAppInfo.plist (LCContainers, LCDataUUID). Launched without one,
 *  LiveContainer stops at "Container not found!" (LCBootstrap.m). An app
 *  with containers but no default one gets its first as the default.
 *  Whether one was made. */
async function giveContainer(afc, folder, bundleId) {
  const services = require('./device/services');
  const path = `${APPS}/${folder}/LCAppInfo.plist`;
  const lc = (await readPlist(afc, path)) || {};
  if (typeof lc.LCDataUUID === 'string' && lc.LCDataUUID) return false;
  const names = (Array.isArray(lc.LCContainers) ? lc.LCContainers : []).filter(isDict)
    .map(c => c.folderName).filter(n => typeof n === 'string' && n);
  if (names.length) {
    lc.LCDataUUID = names[0];
  } else {
    const name = nodeCrypto.randomUUID().toUpperCase();
    for (const d of ['/Documents/Data', DATA, DATA + '/' + name]) {
      try { await afc.mkdir(d); } catch (e) { if (!(e instanceof services.ServiceError)) throw e; }
    }
    const info = { appIdentifier: bundleId, name, keychainGroupId: nodeCrypto.randomInt(KEYCHAIN_GROUPS),
      isolateAppGroup: false, spoofIdentifierForVendor: false };
    await afc.writeBytes(`${DATA}/${name}/LCContainerInfo.plist`, plist.dumpsBinary(info));
    lc.LCContainers = [{ folderName: name, name }];
    lc.LCDataUUID = name;
  }
  await afc.writeBytes(path, plist.dumpsBinary(lc));
  log(`livecontainer: ${bundleId} had no data container: ${lc.LCDataUUID}`);
  return true;
}

// --- kept between runs -------------------------------------------------------------------

/** LiveContainer's apps as last read: {lc, apps, at}, or null. */
function saved() {
  let d;
  try { d = JSON.parse(fs.readFileSync(require('./devices').path(SAVED), 'utf8')); } catch (e) { return null; }
  if (!isDict(d) || !Array.isArray(d.apps)) return null;
  d.apps = d.apps.filter(a => isDict(a) && typeof a.bundle_id === 'string' && typeof a.folder === 'string'
    && typeof a.name === 'string');
  return d;
}

function save(lc, apps) {
  const d = { lc, apps, at: Math.floor(Date.now() / 1000) };
  state.writePrivate(require('./devices').path(SAVED), JSON.stringify(d));
  return d;
}

/** An app's name as LiveContainer's apps were last read, else its id. */
function nameOf(bundleId) {
  const want = bundleId.trim().toLowerCase();
  const a = ((saved() || { apps: [] }).apps).find(x => x.bundle_id.toLowerCase() === want);
  return a ? a.name : bundleId.trim();
}

module.exports = { APPS, DATA, KEYCHAIN_GROUPS, SAVED, PREFIX, entry, shown, read, find, giveContainer, saved, save,
  nameOf };
