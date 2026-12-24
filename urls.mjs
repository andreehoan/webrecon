// wr urls <apex> — historical URL mining. Queries public archives for every URL of the
// target anyone ever recorded, INCLUDING now-deleted/unlinked pages, then dedupes by
// path-shape and gf-style-classifies query params that map to a bug class. Hits the
// ARCHIVES, not the target, so it is quiet — safe to run before touching a live drop.
import { get } from './lib/http.mjs';
import { pool } from './lib/pool.mjs';
import { pathShape } from './lib/identity.mjs';

// gf-style parameter smell tests: a param NAME that commonly carries an injectable value.
// Curated from tomnomnom/gf + the assetnote param lists. A hit is a candidate, not a bug.
const GF = {
  redirect: /^(url|redirect|redirect_uri|redir|return|returnto|return_to|return_url|next|dest|destination|continue|goto|go|out|target|rurl|forward|view|to|checkout_url|r|u)$/i,
  ssrf:     /^(url|uri|dest|redirect|proxy|fetch|site|host|port|path|callback|webhook|feed|api|endpoint|target|open|src|source|imageurl|img|load|domain)$/i,
  lfi:      /^(file|filename|path|page|include|inc|doc|document|folder|root|dir|pg|template|style|view|content|node|download|read|load|cat)$/i,
  sqli:     /^(id|uid|pid|cid|select|report|role|update|query|user|username|name|sort|where|search|q|process|row|view|table|from|order|order_by|category|filter|catid|item|number)$/i,
  xss:      /^(q|s|search|query|keyword|kw|id|page|lang|name|message|msg|comment|redirect|url|return|view|title|content|callback|jsonp|ref|referrer|utm_source|feedback)$/i,
  ssti:     /^(template|preview|id|view|activity|name|content|redirect|page|tpl|theme|layout)$/i,
};

function classifyParams(qs) {
  const out = {};
  for (const [k] of qs) for (const [cls, re] of Object.entries(GF)) if (re.test(k)) (out[cls] ||= new Set()).add(k);
  return out;
}

// ---- archive sources (keyless) --------------------------------------------------------
async function wayback(apex) {
  // CDX API: collapse=urlkey dedupes at the source; fl=original returns just the URL.
  const u = `http://web.archive.org/cdx/search/cdx?url=*.${apex}/*&output=json&collapse=urlkey&fl=original&limit=50000`;
  const r = await get(u, { accept: 'application/json' });
  if (r.status !== 200) return { name: 'wayback', status: r.status, urls: [] };
  let rows = []; try { rows = JSON.parse(r.text); } catch (_) {}
  return { name: 'wayback', status: r.status, urls: rows.slice(1).map(x => x[0]).filter(Boolean) };
}
async function otx(apex) {
  const urls = [];
  for (let page = 1; page <= 5; page++) {
    const r = await get(`https://otx.alienvault.com/api/v1/indicators/domain/${apex}/url_list?limit=500&page=${page}`, { accept: 'application/json' });
    if (r.status !== 200) return { name: 'otx', status: r.status, urls };
    let j = null; try { j = JSON.parse(r.text); } catch (_) { break; }
    for (const it of (j.url_list || [])) if (it.url) urls.push(it.url);
    if (!j.has_next) break;
  }
  return { name: 'otx', status: 200, urls };
}
async function urlscan(apex) {
  const r = await get(`https://urlscan.io/api/v1/search/?q=domain:${apex}&size=1000`, { accept: 'application/json' });
  if (r.status !== 200) return { name: 'urlscan', status: r.status, urls: [] };
  let j = null; try { j = JSON.parse(r.text); } catch (_) {}
  return { name: 'urlscan', status: r.status, urls: (j?.results || []).map(x => x?.page?.url).filter(Boolean) };
}
async function commoncrawl(apex) {
  // CC needs an index-id first; collinfo lists them newest-first. Best-effort: one index.
  const ci = await get('https://index.commoncrawl.org/collinfo.json', { accept: 'application/json' });
  let idx = null; try { idx = JSON.parse(ci.text)[0]?.['cdx-api']; } catch (_) {}
  if (!idx) return { name: 'commoncrawl', status: ci.status, urls: [] };
  const r = await get(`${idx}?url=*.${apex}&output=json&limit=10000`, { accept: 'application/json' });
  if (r.status !== 200) return { name: 'commoncrawl', status: r.status, urls: [] };
  const urls = [];
  for (const line of r.text.split('\n')) { try { const j = JSON.parse(line); if (j.url) urls.push(j.url); } catch (_) {} }
  return { name: 'commoncrawl', status: 200, urls };
}

export async function urls(apex, { extensions = false } = {}) {
  const results = await pool([wayback, otx, urlscan, commoncrawl], fn => fn(apex), 4);
  const sources = [], all = [];
  for (const s of results) { if (!s || s.error) continue; sources.push(`${s.name}:${s.status}(${s.urls.length})`); all.push(...s.urls); }

  // Dedup by host+path-shape so /user/123/x and /user/456/x collapse to ONE identity;
  // keep the first concrete URL seen for each shape so it stays clickable/probeable.
  const seen = new Map();            // host + shape -> concrete url
  const interesting = [];
  const seenInteresting = new Set(); // collapse /img?url=a and /img?url=b to ONE candidate
  const extCount = {};
  for (const raw of all) {
    let U; try { U = new URL(raw); } catch (_) { continue; }
    if (!(U.hostname === apex || U.hostname.endsWith('.' + apex))) continue;
    const key = U.hostname + pathShape(U.pathname);
    if (!seen.has(key)) seen.set(key, U.origin + U.pathname + (U.search || ''));
    const ext = (U.pathname.match(/\.([a-z0-9]{1,6})$/i) || [])[1];
    if (ext) extCount[ext.toLowerCase()] = (extCount[ext.toLowerCase()] || 0) + 1;
    if (U.search) {
      const cls = classifyParams(U.searchParams);
      // Key on shape + the SET of param names, so the bug-class surface (one endpoint,
      // one param) is reported once no matter how many archived values it had.
      const ikey = key + '?' + [...U.searchParams.keys()].sort().join(',');
      if (Object.keys(cls).length && !seenInteresting.has(ikey)) {
        seenInteresting.add(ikey);
        interesting.push({ url: U.origin + U.pathname + U.search, classes: Object.fromEntries(Object.entries(cls).map(([k, v]) => [k, [...v]])) });
      }
    }
  }
  const unique = [...seen.values()].sort();
  return {
    apex, sources, total: all.length, unique: unique.length,
    urls: unique,
    interesting,
    ...(extensions ? { extensions: Object.fromEntries(Object.entries(extCount).sort((a, b) => b[1] - a[1])) } : {}),
  };
}
