// Passive subdomain discovery via Certificate Transparency logs + passive-DNS + archives.
// PASSIVE: hits third-party aggregators, sends ZERO traffic to the target apex, so it
// never trips the target's own bot-defense. Use it FIRST, before probing.
//
// Keyless sources run always. Key-gated sources (VirusTotal / Chaos / SecurityTrails) turn
// on only when their env key is set, so the default run needs no credentials.
import { get, header } from './lib/http.mjs';

// A candidate must be a real DNS name (labels of a-z0-9/_/-, dot-separated) AND sit on a
// label boundary under the apex — so HTML scraps like "td>example.com" or a look-alike
// like "notexample.com" never enter the set. HTML-parsing sources (rapiddns) leak both.
const HOST_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))*$/;
const underApex = (x, apex) => x === apex || x.endsWith('.' + apex);

function buildSources(apex) {
  const S = [
    { name: 'crt.name',         url: `https://crt.name/v1/search?apex=${apex}`,
      parse: t => JSON.parse(t).map(x => x.sub) },
    { name: 'crt.sh',           url: `https://crt.sh/?q=%25.${apex}&output=json`,
      parse: t => JSON.parse(t).flatMap(x => String(x.name_value || '').split('\n')) },
    { name: 'certspotter',      url: `https://api.certspotter.com/v1/issuances?domain=${apex}&include_subdomains=true&expand=dns_names`,
      parse: t => JSON.parse(t).flatMap(x => x.dns_names || []) },
    { name: 'subdomain.center', url: `https://api.subdomain.center/?domain=${apex}`,
      parse: t => JSON.parse(t) },
    { name: 'hackertarget',     url: `https://api.hackertarget.com/hostsearch/?q=${apex}`,
      parse: t => (/error|API count/i.test(t) ? [] : t.split('\n').map(l => l.split(',')[0])) },
    // --- added sources ---
    { name: 'otx',              url: `https://otx.alienvault.com/api/v1/indicators/domain/${apex}/passive_dns`,
      parse: t => (JSON.parse(t).passive_dns || []).map(x => x.hostname) },
    { name: 'anubis',           url: `https://jonlu.ca/anubis/subdomains/${apex}`,
      parse: t => JSON.parse(t) },
    { name: 'rapiddns',         url: `https://rapiddns.io/subdomain/${apex}?full=1`,
      // HTML table — pull anything hostname-shaped ending in the apex out of the markup.
      parse: t => (t.match(new RegExp(`[a-z0-9_.-]+\.${apex.replace(/\./g, '\.')}`, 'gi')) || []) },
    { name: 'wayback',          url: `http://web.archive.org/cdx/search/cdx?url=*.${apex}&output=json&fl=original&collapse=urlkey&limit=20000`,
      parse: t => JSON.parse(t).slice(1).map(r => { try { return new URL(r[0]).hostname; } catch (_) { return ''; } }) },
  ];
  if (process.env.WR_VT_KEY) S.push({ name: 'virustotal',
    url: `https://www.virustotal.com/api/v3/domains/${apex}/subdomains?limit=1000`, headers: { 'x-apikey': process.env.WR_VT_KEY },
    parse: t => (JSON.parse(t).data || []).map(x => x.id) });
  if (process.env.WR_CHAOS_KEY) S.push({ name: 'chaos',
    url: `https://dns.projectdiscovery.io/dns/${apex}/subdomains`, headers: { Authorization: process.env.WR_CHAOS_KEY },
    parse: t => (JSON.parse(t).subdomains || []).map(p => `${p}.${apex}`) });
  if (process.env.WR_ST_KEY) S.push({ name: 'securitytrails',
    url: `https://api.securitytrails.com/v1/domain/${apex}/subdomains`, headers: { APIKEY: process.env.WR_ST_KEY },
    parse: t => (JSON.parse(t).subdomains || []).map(p => `${p}.${apex}`) });
  return S;
}

export async function enumerate(apex, { probe = false } = {}) {
  const names = new Set();
  const sources = [];
  for (const s of buildSources(apex)) {
    const r = await get(s.url, { accept: 'application/json', headers: s.headers });
    let added = 0;
    if (r.status === 200) {
      try {
        for (let x of s.parse(r.text)) {
          x = String(x || '').trim().toLowerCase().replace(/^\*\./, '');
          if (x && underApex(x, apex) && HOST_RE.test(x)) { if (!names.has(x)) added++; names.add(x); }
        }
      } catch (_) { /* source returned non-JSON / rotated schema */ }
    }
    sources.push(`${s.name}:${r.status}${added ? ('+' + added) : ''}`);
  }
  const subdomains = [...names].sort();

  let probed = null;
  if (probe) {
    probed = [];
    for (const host of subdomains) {
      const r = await get(`https://${host}/`, { followRedirects: false });
      // Cheap backend-fingerprint: JSON health bodies like {"name":"x","status":"up"}
      // reveal which distinct hosts front the SAME backend (alt-ingress discovery).
      let backend = '';
      try { const j = JSON.parse(r.text); if (j && (j.name || j.status)) backend = `${j.name || ''} ${j.status || ''}`.trim(); } catch (_) {}
      probed.push({
        host, status: r.status, len: r.body.length,
        server: header(r, 'server'),
        location: header(r, 'location'),
        backend,
      });
    }
  }
  return { apex, sources, count: subdomains.length, subdomains, probed };
}
