'use strict';
// Node.js Lab runs a script in vm2 (a NodeVM, whose modules are required in
// its sandbox), on a Node built without ICU. The sandbox has the language's
// globals, Buffer and the timers, but not Node's others (URL, TextDecoder,
// performance…), and its process has no stdin, stdout, exit, execArgv or
// hrtime.bigint; its timers have no unref. What siboot X uses of those comes
// from Node's modules here, once, before anything else of siboot X loads; a
// plain Node keeps its own.

const g = typeof globalThis !== 'undefined' ? globalThis : global;

function fill(name, get) {
  if (typeof g[name] !== 'undefined') return;
  try {
    const value = get();
    if (value !== undefined) g[name] = value;
  } catch (e) { /* a Node without it */ }
}

fill('URL', () => require('url').URL);
fill('URLSearchParams', () => require('url').URLSearchParams);
fill('TextEncoder', () => require('util').TextEncoder);
fill('TextDecoder', () => require('util').TextDecoder);
fill('performance', () => require('perf_hooks').performance);
fill('queueMicrotask', () => f => { Promise.resolve().then(f); });

/** Whether siboot X runs in a sandbox like Node.js Lab's (no process.stdout: vm2's process). */
const sandboxed = () => !process.stdout;

module.exports = { fill, sandboxed };
