// Reference HTTP adapter: node-tls-client (wraps bogdanfinn/tls-client).
//
// This gives web-re-toolkit a REAL browser TLS/HTTP-2 fingerprint, so it gets past
// Cloudflare/Vercel/DataDome/PX filters that block Node's plain `fetch`.
//
// ── Enable it ──────────────────────────────────────────────────────────────────────────
//   1. npm i node-tls-client          (pulls a per-platform native binary, ~30 MB)
//   2. copy this file to e.g. adapters/node-tls-client.mjs  (drop the `.example`)
//   3. export WR_HTTP_ADAPTER="$PWD/adapters/node-tls-client.mjs"
//   4. run any verb as normal — the handshake now looks like Chrome.
//
// ── The contract (see lib/http.mjs) ─────────────────────────────────────────────────────
//   export async function request({ url, method, headers, body, proxy, timeout, followRedirects })
//     -> { status, headers: { [lowercaseName]: string|string[] }, body: Buffer, url }
//   Throw ONLY on a transport failure; an HTTP 4xx/5xx is a normal result to return.
//
// ── Known caveat ─────────────────────────────────────────────────────────────────────────
//   This example reads the body as text. That is correct for every verb except `pivot`'s
//   favicon mmh3 hash, which needs exact raw bytes. If you use `pivot`, either accept that
//   its favicon hash may differ, or swap to bogdanfinn's HTTP-API server variant (which can
//   return base64 bytes) and decode them in this adapter.

import { Session } from 'node-tls-client';

// Reuse one Session per process (connection pool + warm clients). Pick a clientIdentifier
// that matches the Chrome major you set in WR_UA (see node-tls-client docs for the list:
// chrome_131, chrome_124, firefox_123, safari_16_0, …).
const CLIENT_ID = process.env.WR_TLS_CLIENT || 'chrome_131';
let sessionPromise = null;
function getSession() {
  if (!sessionPromise) {
    sessionPromise = (async () => new Session({ clientIdentifier: CLIENT_ID, timeout: 30 }))();
  }
  return sessionPromise;
}

export async function request({ url, method = 'GET', headers = {}, body, proxy, timeout, followRedirects = true }) {
  const session = await getSession();
  const opts = {
    headers,
    followRedirects,
    ...(proxy ? { proxy } : {}),
    ...(timeout ? { timeout: Math.ceil(timeout / 1000) } : {}),
    ...(body != null ? { body: Buffer.isBuffer(body) ? body.toString('utf8') : String(body) } : {}),
  };
  const m = method.toLowerCase();
  const res = m === 'get' || m === 'head'
    ? await session.get(url, opts)
    : await session[m](url, opts);
  const text = await res.text();
  // Normalise header names to lowercase; values may be scalar or array.
  const hobj = {};
  for (const [k, v] of Object.entries(res.headers || {})) hobj[String(k).toLowerCase()] = v;
  return { status: res.status, headers: hobj, body: Buffer.from(text, 'utf8'), url: res.url || url };
}

// Optional: let a long-running process close the session cleanly on exit.
process.on('exit', () => { if (sessionPromise) sessionPromise.then(s => s.close && s.close()).catch(() => {}); });
