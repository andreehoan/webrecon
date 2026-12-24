// wr lock / wr drift — pin a target's rebuild-survivable identity, then report what MOVED.
//
// The failure this exists to kill: a pinned volatile token (an x.com GraphQL queryId, a
// build-hashed chunk path) rotates, and the caller does not error -- it gets a 200 with an
// empty body and reads it as "no data". Our own x-scraper outage was exactly this, twice.
// Locking on the STABLE name and diffing the volatile value turns a silent break into
// "UserTweets moved: HeWHY26… -> <new>", which is a one-line fix instead of an afternoon.
import fs from 'fs';
import { harvest } from './harvest.mjs';
import { noiseFloor, drift, driftIsEmpty } from './lib/identity.mjs';

// Two identical runs first. Whatever differs between them is the target's own churn --
// cache-busters, per-request nonces, build ids -- and must be subtracted before anything
// is called a change. A drift report that cries wolf is a drift report nobody reads.
export async function measureNoise(url, opts = {}) {
  const a = await harvest(url, { ...opts, withCorpus: true });
  if (a.error) return { error: a.error };
  const b = await harvest(url, { ...opts, withCorpus: true });
  if (b.error) return { error: b.error };
  return { identity: a.identity, noisy: noiseFloor(a.identity, b.identity), a, b };
}

export async function lock(url, { out, runs = 2, ...opts } = {}) {
  const m = runs >= 2 ? await measureNoise(url, opts) : null;
  if (m && m.error) return { error: m.error };
  const h = m ? m.a : await harvest(url, { ...opts, withCorpus: true });
  if (h.error) return { error: h.error };
  const rec = {
    url,
    locked_at: new Date().toISOString(),
    // Recorded so a later drift run knows which entries were already unstable HERE and
    // does not re-report them as news.
    noisy: m ? [...m.noisy].sort() : [],
    assets: h.bundlesDownloaded,
    identity: h.identity,
  };
  if (out) fs.writeFileSync(out, JSON.stringify(rec, null, 1));
  return rec;
}

export async function checkDrift(lockPath, url, opts = {}) {
  const rec = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const target = url || rec.url;
  const m = await measureNoise(target, opts);
  if (m.error) return { error: m.error };
  // Union the noise seen at lock time with the noise seen now: an entry unstable in
  // either measurement cannot carry a change signal.
  const noisy = new Set([...(rec.noisy || []), ...m.noisy]);
  const d = drift(rec.identity, m.identity, noisy);
  return {
    url: target, lockedAt: rec.locked_at, checkedAt: new Date().toISOString(),
    clean: driftIsEmpty(d), suppressedAsNoise: noisy.size, drift: d, identity: m.identity,
  };
}

export function renderDrift(r) {
  const L = [];
  L.push(`# ${r.url}`);
  L.push(`# locked ${r.lockedAt}  checked ${r.checkedAt}  (${r.suppressedAsNoise} entries suppressed as noise)`);
  if (r.clean) { L.push('\nno drift — every locked identity still resolves to the same value'); return L.join('\n'); }
  const d = r.drift;
  if (d.moved.length) {
    L.push(`\n## MOVED (${d.moved.length}) — same operation, new token. Re-pin these:`);
    d.moved.forEach(m => L.push(`   ${m.op}\n      ${m.from}  ->  ${m.to}`));
  }
  if (d.added.length) { L.push(`\n## new operations (${d.added.length})`); d.added.forEach(a => L.push(`   ${a.op}  ${a.queryId}`)); }
  if (d.removed.length) { L.push(`\n## operations GONE (${d.removed.length})`); d.removed.forEach(a => L.push(`   ${a.op}  ${a.queryId}`)); }
  if (d.transport.added.length) { L.push(`\n## new transports (${d.transport.added.length})`); d.transport.added.forEach(t => L.push('   + ' + t)); }
  if (d.transport.removed.length) { L.push(`\n## transports gone (${d.transport.removed.length})`); d.transport.removed.forEach(t => L.push('   - ' + t)); }
  return L.join('\n');
}
