'use strict';
// Icons and screenshots (ashell/tests/test_icons.py, the a-Shell mini path:
// no picture library, Apple's CgBI icons made plain).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const icons = require('../src/icons');
const png = require('../src/png');
const store = require('../src/sources');

/** An Xcode-style CgBI PNG of RGBA pixels: rows with red and blue swapped, deflated without zlib's wrapper. */
function crush(width, height, rgba) {
  const rows = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const s = (y * width + x) * 4, d = y * (width * 4 + 1) + 1 + x * 4;
      rows[d] = rgba[s + 2]; rows[d + 1] = rgba[s + 1]; rows[d + 2] = rgba[s]; rows[d + 3] = rgba[s + 3];
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([png.SIGNATURE, png.chunk('CgBI', Buffer.from([0x50, 0, 0x20, 2])), png.chunk('IHDR', ihdr),
    png.chunk('IDAT', zlib.deflateRawSync(rows)), png.chunk('IEND', Buffer.alloc(0))]);
}

test("Apple's crushed icons are made plain; other pictures stay as they are", () => {
  const w = 180, hgt = 180, rgba = Buffer.alloc(w * hgt * 4), rgb = Buffer.alloc(w * hgt * 3);
  for (let y = 0; y < hgt; y++) for (let x = 0; x < w; x++) {
    const v = [(x * 7) % 256, (y * 3) % 256, (x ^ y) % 256];
    rgba.set([...v, 255], (y * w + x) * 4); rgb.set(v, (y * w + x) * 3);
  }
  const crushed = crush(w, hgt, rgba);
  assert.ok(icons.crushed(crushed));
  assert.throws(() => png.decode(crushed));
  const [result, small] = icons.shrink(crushed, icons.ICON);
  assert.strictEqual(result, 'smaller');
  const [dw, dh, back] = png.decode(small);
  assert.deepStrictEqual([dw, dh], [w, hgt]);
  assert.ok(back.equals(rgb));
  assert.strictEqual(icons.shrink(png.encode(4, 4, Buffer.alloc(48)), icons.ICON)[0], 'fits');
  assert.strictEqual(icons.shrink(Buffer.from('\x89PNG\r\n\x1a\n....CgBI....', 'latin1'), icons.ICON)[0], 'unreadable');
  assert.strictEqual(icons.kind(Buffer.from('RIFF....WEBP', 'latin1')), 'image/webp');
  assert.strictEqual(icons.kind(Buffer.from('<?xml?><svg/>')), 'image/svg+xml');
});

test("the user's icons", () => {
  const picture = png.encode(512, 300, Buffer.alloc(512 * 300 * 3, 7));
  const name = icons.saveCustomIcon(picture);
  assert.strictEqual(name.length, 28);
  assert.ok(icons.customIcon(name));
  assert.strictEqual(icons.customIcon('../x.png'), null);
  assert.throws(() => icons.saveCustomIcon(Buffer.from('<svg>')), icons.PictureError);
  const made = icons.iconFiles(picture, [120, 180]);
  assert.deepStrictEqual(made.map(m => png.sizeOf(m)), [[120, 120], [180, 180]]);
});

test('a picture that cannot be had is asked for once; a busy host is left alone', async () => {
  const icon = png.encode(64, 64, Buffer.alloc(64 * 64 * 3, 9));
  const s = await h.server({ '/gone.png': [404, {}, ''], '/page.png': [200, {}, '<!DOCTYPE html><html></html>'],
    '/icon.png': [200, {}, icon], '/gone2.png': [404, {}, ''], '/busy1.png': [429, { 'Retry-After': '120' }, ''] });
  const c = store.client();
  const get = p => icons.get(c, s.url + p, icons.ICON);
  const count = p => s.hits.filter(x => x === p).length;
  try {
    for (const [p, why] of [['/gone.png', 'HTTP 404'], ['/page.png', 'not an image']]) {
      for (let i = 0; i < 3; i++) await assert.rejects(get(p), { message: why });
      assert.strictEqual(count(p), 1);
    }
    const all = await Promise.allSettled(Array.from({ length: 8 }, () => get('/gone2.png')));
    assert.deepStrictEqual(all.map(r => r.reason.message), Array(8).fill('HTTP 404'));
    assert.strictEqual(count('/gone2.png'), 1);
    assert.ok((await get('/icon.png')).equals(icon));
    assert.ok((await get('/icon.png')).equals(icon));
    assert.strictEqual(count('/icon.png'), 1);
    await assert.rejects(get('/busy1.png'), { message: 'HTTP 429' });
    await assert.rejects(get('/busy2.png'), { message: '127.0.0.1 is busy (HTTP 429)' });
    assert.deepStrictEqual([count('/busy1.png'), count('/busy2.png')], [1, 0]);
  } finally { c.close(); await s.close(); }
});
