'use strict';
// Tools › Entitlements and the install's Increased Memory Limit, as GetMoreRam asks for them (the a-Shell build's
// tests/test_siboot.py, Capabilities): Xcode's JSON:API PATCH, every capability in one request, one by one only when
// Apple refuses them together, and only capabilities as Apple names them.
const test = require('node:test');
const assert = require('assert');

require('./helpers');   // a scratch SIBOOTX_HOME
const portal = require('../src/apple/portal');
const http = require('../src/http');
const { App, Failure } = require('../src/app');

class FakePortal {
  constructor({ refuseTogether = false, refuse = [] } = {}) {
    this.calls = []; this.refuseTogether = refuseTogether; this.refuse = new Set(refuse);
    this.app = new portal.AppId('ID1', 'com.example.a.TEAM123456', 'A', {}, 0);
  }
  async appIds() { return [this.app]; }
  async addCapabilities(team, app, caps) {
    this.calls.push([...caps]);
    if (this.refuseTogether || caps.some(c => this.refuse.has(c))) {
      throw new portal.PortalError(`Apple refused ${caps.join(', ')} (HTTP 409): no`);
    }
  }
  async addCapability(team, app, cap) { return this.addCapabilities(team, app, [cap]); }
}

function runWith(fake, caps) {
  const siboot = new App();
  siboot.apple = async () => null;
  siboot.team = async () => new portal.Team('TEAM123456', 'Test', '', true);
  siboot.portal = () => fake;
  return siboot.addCapabilities('ID1', caps);
}

test('every capability in one request', async () => {
  const fake = new FakePortal();
  const msg = await runWith(fake, ['INCREASED_MEMORY_LIMIT', 'EXTENDED_VIRTUAL_ADDRESSING', 'INCREASED_MEMORY_LIMIT']);
  assert.deepStrictEqual(fake.calls, [['INCREASED_MEMORY_LIMIT', 'EXTENDED_VIRTUAL_ADDRESSING']]);
  assert.match(msg, /INCREASED_MEMORY_LIMIT, EXTENDED_VIRTUAL_ADDRESSING on for com\.example\.a\.TEAM123456/);
});

test('one by one when Apple refuses them together', async () => {
  const fake = new FakePortal({ refuse: ['GAME_CENTER'] });
  const msg = await runWith(fake, ['INCREASED_MEMORY_LIMIT', 'GAME_CENTER']);
  assert.deepStrictEqual(fake.calls, [['INCREASED_MEMORY_LIMIT', 'GAME_CENTER'], ['INCREASED_MEMORY_LIMIT'], ['GAME_CENTER']]);
  assert.match(msg, /INCREASED_MEMORY_LIMIT on for/);
  assert.match(msg, /Apple refused GAME_CENTER/);
  await assert.rejects(runWith(new FakePortal({ refuseTogether: true }), ['INCREASED_MEMORY_LIMIT']),
    e => e instanceof Failure && /Apple refused INCREASED_MEMORY_LIMIT/.test(e.message));
});

test('only capabilities as Apple names them', async () => {
  const fake = new FakePortal();
  await assert.rejects(runWith(fake, ['', 'lower', 'A B', 7, 'X'.repeat(65)]),
    e => e instanceof Failure && e.message === 'Choose the capabilities to add.');
  assert.deepStrictEqual(fake.calls, []);
});

test("the request is Xcode's, as GetMoreRam's", async () => {
  const sent = [];
  const gs = {
    http: { async patch(url, o) { sent.push([url, o.headers, JSON.parse(o.body)]); return { ok: true, status: 200, read: async () => Buffer.from('{"data":{}}') }; } },
    async portalHeaders() { return { pairs: () => [['X-Apple-I-MD', 'otp']] }; },
    baseHeaders() { return new http.Headers([['Content-Type', 'text/x-xml-plist'], ['User-Agent', 'Xcode']]); },
  };
  const p = new portal.Portal(gs, { xcodeToken: 'tok', adsid: 'dsid' });
  await p.addCapabilities('TEAM123456', new portal.AppId('ID1', 'com.example.a.TEAM123456', 'A', {}, 0),
    ['INCREASED_MEMORY_LIMIT', 'EXTENDED_VIRTUAL_ADDRESSING']);
  const [url, headers, body] = sent[0];
  assert.strictEqual(url, 'https://developerservices2.apple.com/services/v1/bundleIds/ID1');
  assert.strictEqual(headers.get('content-type'), 'application/vnd.api+json');
  assert.strictEqual(headers.pairs.filter(([k]) => k.toLowerCase() === 'content-type').length, 1);
  assert.deepStrictEqual([headers.get('X-Apple-GS-Token'), headers.get('X-Apple-I-Identity-Id')], ['tok', 'dsid']);
  assert.deepStrictEqual(body.data.attributes, { hasExclusiveManagedCapabilities: false, teamId: 'TEAM123456',
    bundleType: 'bundle', identifier: 'com.example.a.TEAM123456', seedId: 'TEAM123456', name: 'A' });
  const caps = body.data.relationships.bundleIdCapabilities.data;
  assert.deepStrictEqual(caps.map(c => c.relationships.capability.data),
    [{ id: 'INCREASED_MEMORY_LIMIT', type: 'capabilities' }, { id: 'EXTENDED_VIRTUAL_ADDRESSING', type: 'capabilities' }]);
  assert.ok(caps.every(c => c.attributes.enabled === true && Array.isArray(c.attributes.settings) && !c.attributes.settings.length));
});
