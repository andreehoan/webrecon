// MurmurHash3 x86_32 + the Shodan favicon-hash recipe. Split out of pivot.mjs so it can be
// unit-tested against the documented mmh3 vectors. Uses Math.imul (native, correct 32-bit
// multiply) rather than a hand-rolled mul — the standard, verifiable JS implementation.
export function mmh3_x86_32(key, seed = 0) {
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  const rotl = (x, r) => (x << r) | (x >>> (32 - r));
  let h1 = seed | 0;
  const blocks = key.length & ~3;
  let i = 0;
  for (; i < blocks; i += 4) {
    let k1 = key[i] | (key[i + 1] << 8) | (key[i + 2] << 16) | (key[i + 3] << 24);
    k1 = Math.imul(k1, c1); k1 = rotl(k1, 15); k1 = Math.imul(k1, c2);
    h1 ^= k1; h1 = rotl(h1, 13); h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }
  let k1 = 0;
  const rem = key.length & 3;
  if (rem === 3) k1 ^= key[i + 2] << 16;
  if (rem >= 2) k1 ^= key[i + 1] << 8;
  if (rem >= 1) { k1 ^= key[i]; k1 = Math.imul(k1, c1); k1 = rotl(k1, 15); k1 = Math.imul(k1, c2); h1 ^= k1; }
  h1 ^= key.length;
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b); h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35); h1 ^= h1 >>> 16;
  return h1 | 0;                                    // signed 32-bit, as Python mmh3.hash returns
}

// Shodan's http.favicon.hash = mmh3.hash(codecs.encode(bytes,'base64')) — i.e. base64 with a
// newline every 76 chars AND a trailing newline (Python's base64.encodebytes format).
export function faviconHash(buf) {
  const b = Buffer.from(buf).toString('base64');
  let s = '';
  for (let i = 0; i < b.length; i += 76) s += b.slice(i, i + 76) + '\n';
  return mmh3_x86_32(Buffer.from(s, 'ascii'));
}
