// Alt-ingress detector: hit the SAME path across N hostnames and compare the
// response bodies (sha1). Distinct hostnames returning byte-identical bodies front
// the SAME backend — an alternate ingress. Operationally: if the primary host gets
// a bot-gate/WAF at go-time, an alt-ingress may expose the same API un-fronted.
import crypto from 'crypto';
import { get, header } from './lib/http.mjs';

export async function ingress(reqPath, hosts) {
  const out = [];
  for (const host of hosts) {
    const base = host.startsWith('http') ? host : 'https://' + host;
    const r = await get(base.replace(/\/$/, '') + reqPath);
    out.push({
      host,
      status: r.status,
      len: r.body.length,
      sha1: crypto.createHash('sha1').update(r.body).digest('hex').slice(0, 12),
      server: header(r, 'server'),
      snip: r.text.slice(0, 90).replace(/\s+/g, ' '),
    });
  }
  // group hosts by identical body hash
  const groups = {};
  for (const row of out) { (groups[row.sha1] ||= []).push(row.host); }
  const shared = Object.values(groups).filter(g => g.length > 1);
  return { path: reqPath, results: out, sharedBackends: shared };
}
