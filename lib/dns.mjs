// Minimal DNS layer over Node's built-in resolver (no new dep). The toolkit is otherwise
// transport-only; resolve/permute/takeover are the three verbs that genuinely need name
// resolution, so it lives in one small shared module rather than leaking dns imports out.
import dns from 'node:dns/promises';

// One host -> {cname[], a[], nxdomain, resolves}. Never throws: a name that doesn't exist
// is data (nxdomain:true), not an exception, so a sweep of 10k guesses doesn't need a
// try/catch per name.
export async function lookup(host) {
  const r = { host, cname: [], a: [], nxdomain: false, resolves: false };
  try { r.cname = await dns.resolveCname(host); } catch (_) { /* not a CNAME record */ }
  try { r.a = await dns.resolve4(host); }
  catch (e) { if (e && e.code === 'ENOTFOUND') r.nxdomain = true; }
  r.resolves = r.a.length > 0 || r.cname.length > 0;
  return r;
}

// CNAME target host only (first hop), lowercased — what takeover detection matches against.
export function cnameTarget(rec) {
  return (rec.cname && rec.cname[0] || '').toLowerCase().replace(/\.$/, '');
}
