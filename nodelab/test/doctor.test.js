'use strict';
// An issue hides what is private (ashell/tests/test_siboot.py, Sources.test_an_issue_hides_what_is_private).
require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const doctor = require('../src/doctor');

test('an issue hides what is private, and fits GitHub’s address', async () => {
  const words = ['me@example.com', 'Dev'];
  assert.strictEqual(doctor.redact('Dev of me@example.com, Developer', words), '[hidden] of [hidden], Developer');
  // Words in any script, without ICU (Node.js Lab's Node has no \\p{L}): a letter next to it keeps it.
  assert.strictEqual(doctor.redact('éDev Devé Dev_ (Dev) Dev2 日本Dev 😀Dev😀 Dev', ['Dev']),
    'éDev Devé Dev_ ([hidden]) Dev2 日本Dev 😀[hidden]😀 [hidden]');
  assert.strictEqual(doctor.redact('Rossi Rossi', ['Rossi', '']), '[hidden] [hidden]');
  const log = 'siboot X log\n--- last log lines ---\n' + Array.from({ length: 2000 }, (_, n) => `line ${n} by me@example.com\n`).join('');
  const real = doctor.report;
  doctor.report = async () => log;
  try {
    let [url, whole, cut] = await doctor.issue(null, 'bug', '', 'It broke  badly', true, words);
    assert.ok(url.startsWith('https://github.com/iamgasgass/sibootX/issues/new?title=%5BBug%5D%20It%20broke%20badly'), url.slice(0, 120));
    assert.ok(url.length <= doctor.URL_LIMIT && cut);
    assert.ok(url.includes('line%201999'));
    assert.ok(!whole.includes('me@example.com'));
    [url, , cut] = await doctor.issue(null, 'idea', 'More', 'Please', true, words);
    assert.ok(url.includes('labels=enhancement'));
    assert.ok(!(cut || url.includes('line')));
  } finally { doctor.report = real; }
});

test('the report holds no secrets and runs without a device', async () => {
  const text = await doctor.report(null, false);
  assert.match(text, /^siboot X .* log\n/);
  assert.match(text, /pairing {5}none yet/);
  assert.match(text, /--- last log lines ---/);
});
