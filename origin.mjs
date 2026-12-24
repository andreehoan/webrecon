// origin — Cloudflare/CDN origin unmasking + fingerprint-faithful validation.
//
// The edge: a CDN (Cloudflare) fronts the API and enforces the bot-defenses
// (captcha / rate-limit / managed challenge). If the real origin is reachable and
// NOT firewalled to CDN IPs, you can talk to it directly and skip the edge layer.
//
// Pipeline (passive until --scan):
//   1. enumerate subdomains, resolve, classify CF vs direct, read health-bodies
//   2. candidates = non-CF subdomains that share the target's backend signature
//      + (opt-in) an SNI-spoof scan of a provider CIDR for boxes serving the target host
//   3. validate each candidate: TLS cert match (lib/tls-probe — does it name the apex?) + an
//      HTTP read via a blind fwd-proxy (lib/origin-connect) that pins the request to the
//      chosen IP while keeping the public Host/SNI, plus an optional WRITE path to see if it
//      is still gated. The --scan pre-filters on the cheap TLS handshake before any HTTP.
//
// NOTE ON FIDELITY: the forward proxy pipes raw TCP, so whatever TLS client lib/http.mjs is
// configured with reaches the origin UNCHANGED. With Node's plain fetch you get reads + the
// cert match (enough to confirm an origin). A route that is JA3-GATED (blocks on the TLS
// fingerprint, not just headers) will only respond correctly when you have wired a real
// browser-TLS client via WR_HTTP_ADAPTER — see README "Bring your own TLS".
import { get } from './lib/http.mjs';
import { enumerate } from './subdomains.mjs';
import { lookup } from './lib/dns.mjs';
import { startForwardProxy } from './lib/origin-connect.mjs';
import { tlsProbe, certMatches, certNames } from './lib/tls-probe.mjs';

// Cloudflare published IPv4 ranges — classify a resolved A record as edge vs direct.
const CF4 = ['173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22','141.101.64.0/18','108.162.192.0/18','190.93.240.0/20','188.114.96.0/20','197.234.240.0/22','198.41.128.0/17','162.158.0.0/15','104.16.0.0/13','104.24.0.0/14','172.64.0.0/13','131.0.72.0/22'];
const ip2n = ip => ip.split('.').reduce((a, o) => (a * 256) + (+o), 0) >>> 0;
const inCidr = (ip, c) => { const [n, b] = c.split('/'); const m = (~(((2 ** (32 - +b)) - 1))) >>> 0; return (ip2n(ip) & m) === (ip2n(n) & m); };
export const isCloudflare = ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && CF4.some(c => inCidr(ip, c));

function* cidrHosts(cidr) {
  const [base, bits] = cidr.split('/');
  const n = ip2n(base), count = 2 ** (32 - +bits);
  for (let i = 0; i < count; i++) { const v = (n + i) >>> 0; yield [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.'); }
}
function backendSig(text) { try { const j = JSON.parse(text); if (j && (j.name || j.status)) return `${j.name || ''} ${j.status || ''}`.trim(); } catch (_) {} return ''; }
const isChallenge = t => /Attention Required|cf-browser-verification|just a moment|have been blocked|cf-chl/i.test(t);

// bounded-concurrency map
async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const idx = i++; out[idx] = await fn(items[idx], idx); }
  }));
  return out;
}

// One request to `host` but forced onto `ip`, via a blind fwd-proxy that keeps the handshake.
async function originProbe(host, ip, path, method = 'GET') {
  const fp = await startForwardProxy({ [host]: ip });
  try {
    const r = await get('https://' + host + path, {
      proxy: fp.proxyUrl, method, accept: 'application/json',
      followRedirects: false, timeout: 8000,
      ...(method !== 'GET' ? { body: '{}' } : {}),
    });
    return { reach: r.ok && r.status !== 0, status: r.status, sig: backendSig(r.text), challenge: isChallenge(r.text), len: (r.text || '').length };
  } catch (_) { return { reach: false, status: 0, sig: '', challenge: false, len: 0 }; }
  finally { await fp.close(); }
}

export async function origin(apex, opts = {}) {
  const readPath = opts.path || '/';
  const writePath = opts.write || null;
  const scanCidr = opts.scan || null;
  const conc = opts.concurrency || 16;

  // 1. passive discovery + resolve/classify
  const en = await enumerate(apex, { probe: true });
  const rows = [];
  for (const p of (en.probed || [])) {
    const rec = await lookup(p.host);
    rows.push({ host: p.host, a: rec.a, server: p.server, backend: p.backend, status: p.status,
      cf: /cloudflare/i.test(p.server || '') || rec.a.some(isCloudflare) });
  }
  // target host to unmask: --host, else the CF-fronted host with a backend sig (prefer api*/prod*)
  const target = opts.host
    || rows.filter(r => r.cf && r.backend).sort((a, b) => (/(^|\.)(api|prod)/.test(b.host) ? 1 : 0) - (/(^|\.)(api|prod)/.test(a.host) ? 1 : 0))[0]?.host
    || rows.find(r => r.cf)?.host || apex;
  const targetRow = rows.find(r => r.host === target);
  const sig = opts.health || (targetRow && targetRow.backend ? targetRow.backend.split(' ')[0] : '');

  // 2. candidate origin IPs
  const cand = new Map(); // ip -> from
  for (const r of rows) if (!r.cf && r.backend && (!sig || r.backend.includes(sig))) for (const ip of r.a) cand.set(ip, r.host);
  let scanned = 0;
  if (scanCidr) {
    const ips = [...cidrHosts(scanCidr)];
    scanned = ips.length;
    // cheap TLS-handshake pre-filter: most boxes reject the spoofed SNI. accept on a cert that
    // NAMES the apex; else fall back to a read for the backend body signature.
    const res = await pool(ips, conc, async ip => {
      const tp = await tlsProbe(ip, target);
      if (!tp.accepted) return null;
      if (certMatches(tp, apex)) return { ip, from: 'scan:cert' };
      const r = await originProbe(target, ip, readPath);
      if (r.reach && (!sig || (r.sig && r.sig.includes(sig)))) return { ip, from: 'scan:body' };
      return null;
    });
    for (const r of res) if (r) cand.set(r.ip, r.from);
  }

  // 3. validation of each candidate (read, and optional write)
  const candidates = [];
  for (const [ip, from] of cand) {
    const cert = await tlsProbe(ip, target);
    const read = await originProbe(target, ip, readPath);
    const write = writePath ? await originProbe(target, ip, writePath, 'POST') : null;
    candidates.push({
      ip, from, cf: isCloudflare(ip),
      cert: { accepted: cert.accepted, matches: certMatches(cert, apex), names: certNames(cert), issuer: cert.issuer || '' },
      read: { status: read.status, sig: read.sig, serves: !!read.sig && (!sig || read.sig.includes(sig)), challenge: read.challenge },
      write: write && { status: write.status, challenge: write.challenge, reachesApp: !write.challenge && write.status !== 0 },
    });
  }
  return { apex, target, cfFronted: !!(targetRow && targetRow.cf), backendSig: sig, scanned, candidates, subdomains: rows };
}
