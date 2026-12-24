// wr permute <apex> [seed...] — generate subdomain candidates by mutating known names, then
// resolve them. The dev/staging sibling of a host you already found is where the soft
// targets live; alteration finds api-dev from api, admin2 from admin, etc.
import { lookup } from './lib/dns.mjs';
import { pool } from './lib/pool.mjs';

const WORDS = ['dev','development','staging','stage','stg','test','testing','qa','uat','sandbox','sbx',
  'prod','production','preprod','demo','beta','alpha','internal','int','corp','admin','api','api2','apiv2',
  'app','apps','web','www','www2','portal','dashboard','panel','console','gateway','gw','edge','origin',
  'cdn','static','assets','media','img','files','download','uploads','store','shop','pay','payment','checkout',
  'auth','sso','login','account','accounts','id','identity','secure','vpn','mail','smtp','ns','ns1','ns2',
  'db','sql','redis','cache','queue','mq','ops','ci','build','jenkins','git','gitlab','registry','docker',
  'k8s','cluster','node','proxy','lb','mint','drop','claim','presale','allowlist','wl','snapshot','v1','v2','v3','new','old','legacy','backup','bak'];

// From each seed's label set, build: bare words under the apex, word-prefixed and
// word-suffixed variants of each seed label, and number bumps (api -> api2/api3).
function candidates(apex, seeds) {
  const out = new Set();
  for (const w of WORDS) out.add(`${w}.${apex}`);
  const labels = new Set();
  for (const s of seeds) { const left = s.replace(new RegExp(`\.?${apex.replace(/\./g,'\.')}$`), ''); if (left) left.split('.').forEach(l => labels.add(l)); }
  for (const l of labels) {
    for (const w of WORDS) { out.add(`${w}-${l}.${apex}`); out.add(`${l}-${w}.${apex}`); out.add(`${w}.${l}.${apex}`); }
    const m = l.match(/^(.*?)(\d+)$/);
    for (let n = 1; n <= 4; n++) { out.add(`${l}${n}.${apex}`); if (m) out.add(`${m[1]}${Number(m[2]) + n}.${apex}`); }
  }
  return [...out].filter(h => h.endsWith(apex));
}

export async function permute(apex, seeds = [], { concurrency = 40 } = {}) {
  const cands = candidates(apex, seeds);
  const recs = await pool(cands, h => lookup(h), concurrency);
  const seed = new Set(seeds.map(s => s.toLowerCase()));
  const live = recs.filter(r => r && r.resolves && !seed.has(r.host)).map(r => ({ host: r.host, a: r.a, cname: r.cname[0] || null }));
  return { apex, generated: cands.length, live: live.length, hosts: live.sort((a, b) => a.host.localeCompare(b.host)) };
}
