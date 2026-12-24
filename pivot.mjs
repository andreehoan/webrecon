// wr pivot <url> — compute the fingerprints that let you find OTHER hosts the same org
// runs: the Shodan-style mmh3 favicon hash and reused analytics/verification IDs. Prints
// the ready-to-paste Shodan/FOFA query; if WR_SHODAN_KEY is set, runs the pivot for you.
import { get } from './lib/http.mjs';
import { faviconHash } from './lib/mmh3.mjs';   // Shodan mmh3, verified against mmh3 README vectors

const uniq = (t, re, g = 0) => [...new Set([...t.matchAll(re)].map(m => m[g]))];

export async function pivot(url, {} = {}) {
  const page = await get(url);
  if (!page.ok) return { url, error: page.err };
  const html = page.text, origin = new URL(url).origin;

  // favicon: honor <link rel="icon"> if present, else /favicon.ico
  let icoPath = (html.match(/<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*href=["']([^"']+)["']/i) || [])[1] || '/favicon.ico';
  const icoUrl = new URL(icoPath, origin).href;
  const ico = await get(icoUrl);
  const favicon = ico.status === 200 && ico.body.length ? { url: icoUrl, hash: faviconHash(ico.body), bytes: ico.body.length } : null;

  const analytics = {
    ga:       uniq(html, /\bUA-\d{4,10}-\d{1,4}\b/g),
    ga4:      uniq(html, /\bG-[A-Z0-9]{6,12}\b/g),
    gtm:      uniq(html, /\bGTM-[A-Z0-9]{4,8}\b/g),
    fbPixel:  uniq(html, /fbq\(\s*['"]init['"]\s*,\s*['"](\d{6,})['"]/g, 1),
    gVerify:  uniq(html, /google-site-verification["'\s:=]+content=["']([\w-]{40,})["']/gi, 1),
    hotjar:   uniq(html, /hjid\s*[:=]\s*(\d{5,})/g, 1),
    segment:  uniq(html, /analytics\.load\(\s*["']([A-Za-z0-9]{10,})["']/g, 1),
  };
  for (const k of Object.keys(analytics)) if (!analytics[k].length) delete analytics[k];

  const out = { url, favicon, analytics };
  if (favicon) out.shodanQuery = `http.favicon.hash:${favicon.hash}`;

  if (favicon && process.env.WR_SHODAN_KEY) {
    const r = await get(`https://api.shodan.io/shodan/host/search?key=${process.env.WR_SHODAN_KEY}&query=${encodeURIComponent('http.favicon.hash:' + favicon.hash)}`, { accept: 'application/json' });
    let j = null; try { j = JSON.parse(r.text); } catch (_) {}
    if (j && j.matches) out.shodan = { total: j.total, hosts: j.matches.map(m => ({ ip: m.ip_str, port: m.port, hostnames: m.hostnames, domains: m.domains })).slice(0, 100) };
    else out.shodan = { error: (j && j.error) || ('status ' + r.status) };
  }
  return out;
}
