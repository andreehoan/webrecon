// wr params <url> — hidden GET-parameter discovery by reflection + response-delta. Send a
// unique canary as each candidate param and keep the ones the server (a) reflects into the
// body or (b) reacts to (status or length shifts materially vs the untouched baseline).
// Finds undocumented ?debug=/?admin=/?id= switches. NOTE: this hits the TARGET — on a
// bot-hunting target, run it from a throwaway identity/proxy, not a session you need clean.
import fs from 'fs';
import { get } from './lib/http.mjs';
import { pool } from './lib/pool.mjs';

const DEFAULT = ['debug','test','admin','id','user','uid','account','role','page','view','preview',
  'redirect','url','next','return','callback','file','path','include','template','lang','locale',
  'format','output','type','mode','action','cmd','exec','query','q','search','filter','sort','order',
  'limit','offset','key','apikey','api_key','token','access_token','auth','session','sid','env',
  'source','ref','from','to','enable','disable','feature','flag','beta','internal','raw','json','xml'];

const canaryFor = w => `wrcry${(w.length * 2654435761 >>> 0).toString(36)}zz`;

export async function params(url, { wordlist, concurrency = 15 } = {}) {
  const list = [...DEFAULT];
  if (wordlist) for (const l of fs.readFileSync(wordlist, 'utf8').split('\n')) { const p = l.trim(); if (p && !p.startsWith('#')) list.push(p); }
  const words = [...new Set(list)];

  const base = await get(url, { followRedirects: false });
  if (!base.ok) return { url, error: base.err || ('status ' + base.status) };
  const baseLen = base.body.length, baseStatus = base.status;
  const sep = url.includes('?') ? '&' : '?';

  const rows = await pool(words, async (w) => {
    const canary = canaryFor(w);
    const r = await get(`${url}${sep}${encodeURIComponent(w)}=${canary}`, { followRedirects: false });
    if (!r.ok) return null;
    const reflected = r.text.includes(canary);
    const dLen = Math.abs(r.body.length - baseLen);
    const statusChanged = r.status !== baseStatus;
    // Reflection is a strong signal; a length shift must clear the canary's own byte-count
    // plus slack so a param merely echoed in a Set-Cookie/length-of-value doesn't count.
    const material = reflected || statusChanged || dLen > canary.length + 24;
    return material ? { param: w, reflected, status: r.status, len: r.body.length, dLen: r.body.length - baseLen } : null;
  }, concurrency);

  const hits = rows.filter(Boolean);
  return { url, tested: words.length, baseline: { status: baseStatus, len: baseLen }, count: hits.length,
    hits: hits.sort((a, b) => (b.reflected - a.reflected) || Math.abs(b.dLen) - Math.abs(a.dLen)) };
}
