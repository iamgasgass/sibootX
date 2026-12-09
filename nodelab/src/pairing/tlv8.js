'use strict';
// TLV8 as Apple's pair-setup uses it: one byte type, one byte length, values
// over 255 bytes split into fragments of the same type (joined when decoding).

const T = { METHOD: 0, IDENTIFIER: 1, SALT: 2, PUBLIC_KEY: 3, PROOF: 4, ENCRYPTED_DATA: 5, STATE: 6, ERROR: 7,
  SIGNATURE: 10, INFO: 17 };

/** `entries`: [[kind, Buffer], ...]. */
function encode(entries) {
  const out = [];
  for (const [kind, raw] of entries) {
    const value = Buffer.from(raw);
    if (!value.length) { out.push(Buffer.from([kind, 0])); continue; }
    for (let i = 0; i < value.length; i += 255) {
      const chunk = value.subarray(i, i + 255);
      out.push(Buffer.from([kind, chunk.length]), chunk);
    }
  }
  return Buffer.concat(out);
}

/** {kind: Buffer}. */
function decode(data) {
  const out = {};
  let pos = 0;
  while (pos + 2 <= data.length) {
    const kind = data[pos], len = data[pos + 1], end = pos + 2 + len;
    if (end > data.length) throw new Error('truncated TLV8');
    out[kind] = Buffer.concat([out[kind] || Buffer.alloc(0), data.subarray(pos + 2, end)]);
    pos = end;
  }
  if (pos !== data.length) throw new Error('trailing byte in TLV8');
  return out;
}

module.exports = Object.assign({ encode, decode }, T);
