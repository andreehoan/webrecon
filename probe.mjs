// Endpoint prober: GET a list of paths against a base and report
// status / length / content-type / redirect / short-body preview.
// Feed it the endpoints harvest.mjs found, or a wordlist for discovery.
//
// JSON-retry + SPA-shell detection: a plain GET to an API route on an SPA gets the
// catch-all index.html (200, text/html) — which reads as "alive but boring" and hides the
// real API. Plenty of SPAs do exactly this: GET /api/state returns the SPA shell, but
// GET /api/state with an app header returns 401 {"error":"No saved session."}. So when a
// path returns the HTML shell, probe RE-REQUESTS it asking for JSON (and with any app
// headers) and reports the more informative of the two responses, flagged shell:true.
import fs from 'fs';
import { get, header } from './lib/http.mjs';

const JSON_ACCEPT = 'application/json, text/plain, */*';

// Cheap "is this the SPA index shell?" test: HTML content-type, or a body that is clearly a
// document rather than an API payload. Used to decide whether a JSON retry is worth it.
function looksLikeShell(r, ct) {
  if (/text\/html/i.test(ct)) return true;
  const t = (r.text || '').slice(0, 400).toLowerCase();
  return /<!doctype html|<html|<head|<div id="root"|<div id="app"/.test(t);
}
function looksLikeApi(r, ct) {
  if (/application\/json|application\/problem\+json/i.test(ct)) return true;
  const t = (r.text || '').trimStart()[0];
  return t === '{' || t === '[';
}

export async function probe(base, paths, { headers, wordlist, jsonRetry = true } = {}) {
  const list = [...paths];
  if (wordlist) {
    for (const line of fs.readFileSync(wordlist, 'utf8').split('\n')) {
      const p = line.trim();
      if (p && !p.startsWith('#')) list.push(p.startsWith('/') ? p : '/' + p);
    }
  }
  const rows = [];
  for (const p of list) {
    const url = p.startsWith('http') ? p : base.replace(/\/$/, '') + p;
    const r = await get(url, { followRedirects: false, headers });
    let ct = header(r, 'content-type').split(';')[0];
    let status = r.status, len = r.body.length, body = r, shell = false, jsonProbed = false;

    // If a 2xx path handed back the SPA shell, ask again for JSON. An API hiding behind the
    // catch-all answers differently (401/403/400/JSON), which is the finding that matters.
    if (jsonRetry && r.status >= 200 && r.status < 300 && looksLikeShell(r, ct) && !looksLikeApi(r, ct)) {
      shell = true;
      const r2 = await get(url, { followRedirects: false, headers: { accept: JSON_ACCEPT, ...(headers || {}) } });
      jsonProbed = true;
      const ct2 = header(r2, 'content-type').split(';')[0];
      // The retry is more informative if it stopped returning the shell: a non-2xx status,
      // or a JSON-shaped body. Prefer it when so.
      const informative = (r2.status < 200 || r2.status >= 300) || looksLikeApi(r2, ct2);
      if (informative && !(r2.status >= 200 && r2.status < 300 && looksLikeShell(r2, ct2))) {
        body = r2; status = r2.status; len = r2.body.length; ct = ct2;
      }
    }

    const loc = header(body, 'location');
    let snip = '';
    if (looksLikeApi(body, ct) && body.body.length < 4000) snip = body.text.slice(0, 240).replace(/\s+/g, ' ');
    else if (status >= 200 && status < 300 && body.body.length && body.body.length < 2500) snip = body.text.slice(0, 200).replace(/\s+/g, ' ');
    else if (loc) snip = '-> ' + loc;
    else if (body.err) snip = body.err;

    rows.push({ path: p, status, len, ct, shell, jsonProbed, snip });
  }
  return rows;
}
