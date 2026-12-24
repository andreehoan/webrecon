// wr resolve <host...>|--wordlist f — mass DNS resolution. Turns a big candidate list into
// the few that actually exist and where they point (A / CNAME). The cheap filter you run
// between "generate 10k guesses" and "probe the live ones over HTTP".
import fs from 'fs';
import { lookup } from './lib/dns.mjs';
import { pool } from './lib/pool.mjs';

export async function resolve(hosts, { wordlist, concurrency = 40 } = {}) {
  const list = [...hosts];
  if (wordlist) for (const l of fs.readFileSync(wordlist, 'utf8').split('\n')) { const h = l.trim(); if (h && !h.startsWith('#')) list.push(h); }
  const uniq = [...new Set(list.map(h => h.trim().toLowerCase()).filter(Boolean))];
  const recs = await pool(uniq, h => lookup(h), concurrency);
  const live = recs.filter(r => r && r.resolves).map(r => ({ host: r.host, a: r.a, cname: r.cname[0] || null }));
  return { tested: uniq.length, live: live.length, hosts: live.sort((a, b) => a.host.localeCompare(b.host)) };
}
