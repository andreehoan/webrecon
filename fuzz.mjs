// wr fuzz <base> — content brute-force with soft-404 calibration. GET base+/<word> for
// every wordlist entry, keep the interesting statuses, and auto-subtract the target's
// soft-404 (a random path is requested first; if the app answers 200 with a fixed body for
// nonexistent paths, that status+length pair is treated as "not found" and filtered out).
import fs from 'fs';
import { get, header } from './lib/http.mjs';
import { pool } from './lib/pool.mjs';

const INTERESTING = new Set([200,201,202,204,301,302,307,308,401,403,405,500,501,503]);
const DEFAULT_WL = new URL('./wordlists/content-discovery.txt', import.meta.url);

export async function fuzz(base, { wordlist, extensions, concurrency = 25, fc = [], fs: filterSize = [] } = {}) {
  const src = wordlist || DEFAULT_WL;
  let raw = '';
  try { raw = fs.readFileSync(src, 'utf8'); } catch (e) { return { base, error: 'wordlist not readable: ' + src }; }
  let words = raw.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
  if (extensions) { const exts = extensions.split(','); words = words.flatMap(w => [w, ...exts.map(e => `${w}.${e.replace(/^\./,'')}`)]); }
  words = [...new Set(words)];
  const root = base.replace(/\/$/, '');

  // Calibrate soft-404 from two random paths — a stable {status,len} for both = wildcard.
  const cal = await pool([`/wr${Date.now().toString(36)}zz1`, `/wr${Date.now().toString(36)}zz2xyz`],
    p => get(root + p, { followRedirects: false }), 2);
  let soft = null;
  if (cal[0] && cal[1] && cal[0].status === cal[1].status && cal[0].status !== 404
      && Math.abs(cal[0].body.length - cal[1].body.length) < 48)
    soft = { status: cal[0].status, len: cal[0].body.length };

  const rows = await pool(words, async (w) => {
    const p = w.startsWith('/') ? w : '/' + w;
    const r = await get(root + p, { followRedirects: false });
    if (!r.ok) return null;
    if (!INTERESTING.has(r.status)) return null;
    if (fc.includes(r.status)) return null;
    if (filterSize.includes(r.body.length)) return null;
    if (soft && r.status === soft.status && Math.abs(r.body.length - soft.len) < 48) return null;
    const loc = header(r, 'location');
    return { path: p, status: r.status, len: r.body.length, ct: header(r, 'content-type').split(';')[0], loc };
  }, concurrency);

  const hits = rows.filter(Boolean).sort((a, b) => a.status - b.status || a.path.localeCompare(b.path));
  return { base: root, tested: words.length, soft404: soft, count: hits.length, hits };
}
