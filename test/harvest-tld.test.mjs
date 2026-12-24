import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveRef } from '../harvest.mjs';
import { registrableDomain } from '../lib/tld.mjs';

// ── harvest: the subpath URL-resolution bug (once made it download 0 assets) ──
test('resolveRef does real relative resolution under a subpath', () => {
  assert.equal(resolveRef('./studio.js', 'https://app.example/studio/'), 'https://app.example/studio/studio.js',
    'a subpath page ./x.js must resolve under /studio/, NOT /x.js');
  assert.equal(resolveRef('/api/launch', 'https://app.example/studio/'), 'https://app.example/api/launch', 'root-absolute');
  assert.equal(resolveRef('https://cdn.other.com/a.js', 'https://app.example/'), 'https://cdn.other.com/a.js', 'absolute kept');
  assert.equal(resolveRef('::::bad', 'not a url'), null, 'garbage → null, not a throw');
});

// ── tld: registrable domain (strips subdomains, keeps the apex) ──
test('registrableDomain strips subdomains, keeps the apex', () => {
  assert.equal(registrableDomain('rpc.api.example.com'), 'example.com');
  assert.equal(registrableDomain('example.io'), 'example.io');
  assert.equal(registrableDomain('app.foo.co.uk'), 'foo.co.uk', 'multi-part TLD');
});
