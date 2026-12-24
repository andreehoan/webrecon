// Raw TLS handshake probe — the cheapest, strongest origin signal.
//
// Point it at an IP with a spoofed `servername` (SNI). Two things fall out before any
// HTTP body is read:
//   1. ACCEPTANCE — most boxes reject an unknown SNI (handshake fails). One that completes
//      the handshake for the target host is already a strong hit, and it's far cheaper than
//      a full HTTP request, so it's the right pre-filter for a range scan.
//   2. THE CERTIFICATE — the box hands over its cert. If the CN/SAN names the target's apex,
//      that CONFIRMS the origin no matter what (or whether) the health body says. This is the
//      method cert-search engines (Censys/Shodan) are built on, done one IP at a time.
// Plain Node `tls` — no special client needed just to read a cert, and no external service.
import tls from 'node:tls';

export function tlsProbe(ip, servername, { port = 443, timeout = 5000 } = {}) {
  return new Promise(resolve => {
    let settled = false;
    const fin = v => { if (!settled) { settled = true; resolve(v); } };
    let sock;
    try {
      sock = tls.connect({ host: ip, port, servername, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] }, () => {
        const c = sock.getPeerCertificate() || {};
        const sans = String(c.subjectaltname || '').split(',').map(s => s.replace(/^\s*DNS:/i, '').trim()).filter(Boolean);
        fin({ accepted: true, cn: (c.subject && c.subject.CN) || '', sans, issuer: (c.issuer && (c.issuer.O || c.issuer.CN)) || '', alpn: sock.alpnProtocol || '' });
        sock.destroy();
      });
    } catch (e) { return fin({ accepted: false, reason: String(e.message).slice(0, 40) }); }
    sock.setTimeout(timeout, () => { sock.destroy(); fin({ accepted: false, reason: 'timeout' }); });
    sock.on('error', e => fin({ accepted: false, reason: String(e.code || e.message).slice(0, 40) }));
  });
}

// Every name a cert vouches for (CN + SANs), de-duped.
export function certNames(probe) { return [...new Set([probe && probe.cn, ...((probe && probe.sans) || [])].filter(Boolean))]; }

// Does the cert name the apex (exactly, as a subdomain, or via a wildcard)? That's the
// "this cert is for the target's domain" confirmation.
export function certMatches(probe, apex) {
  if (!probe || !probe.accepted) return false;
  const a = String(apex || '').toLowerCase();
  if (!a) return false;
  return certNames(probe).some(n => { n = n.toLowerCase().replace(/^\*\./, ''); return n === a || n.endsWith('.' + a); });
}
