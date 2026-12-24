// Shared HTTP layer for web-re-toolkit.
//
// By default this uses Node's built-in `fetch` (Node 18+) — zero native deps, runs
// anywhere. That is enough for most recon targets (archives, passive aggregators, plain
// SPAs, public JSON APIs).
//
// BUT: a growing number of sites fingerprint the TLS/HTTP-2 handshake, not just the
// User-Agent (JA3/JA4/Akamai H2 fingerprinting). Against a Cloudflare/Vercel/DataDome/PX
// -fronted target, Node's `fetch` carries a non-browser TLS fingerprint that these filters
// can block regardless of headers. To get past that you want a client that reproduces a
// real browser's handshake. This toolkit deliberately does NOT bundle one — pick your own:
//
//   • bogdanfinn/tls-client   https://github.com/bogdanfinn/tls-client   (Go; shared lib + HTTP API server)
//   • node-tls-client         https://github.com/Sahil1337/node-tls-client  (Node wrapper over the above)
//   • wreq / rnet             https://github.com/0x676e67/rnet            (Rust-backed Python client)
//   • curl-impersonate        https://github.com/lwthiker/curl-impersonate
//
// Wire one in through the ADAPTER SEAM below — set WR_HTTP_ADAPTER to a module that
// exports `request()`. See adapters/node-tls-client.example.mjs for a complete reference,
// and README "Bring your own TLS" for the 5-line contract.

import { createRequire } from 'module';
const require = createRequire(import.meta.url);

// ── Adapter seam ──────────────────────────────────────────────────────────────────────
// WR_HTTP_ADAPTER = path to an ESM/CJS module exporting:
//   export async function request({ url, method, headers, body, proxy, timeout, followRedirects })
//     -> { status: number, headers: { [lowercaseName]: string | string[] }, body: Buffer, url: string }
// It should NEVER throw for an HTTP error (a 403 is a normal result); throw only on a
// transport failure. Everything else in the toolkit is unchanged — only the handshake swaps.
let adapterPromise = null;
function loadAdapter() {
  const p = process.env.WR_HTTP_ADAPTER;
  if (!p) return null;
  if (!adapterPromise) {
    adapterPromise = import(/* webpackIgnore: true */ p).catch(() => {
      try { return require(p); } catch (e) {
        throw new Error(`WR_HTTP_ADAPTER could not be loaded: ${p} — ${e.message}`);
      }
    });
  }
  return adapterPromise;
}

// Desktop Chrome UA. Override with WR_UA. Keep this roughly in step with a current stable
// Chrome; the exact number matters far less than the TLS handshake your adapter sends.
export const UA = process.env.WR_UA
  || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const SEC_CH_UA = '"Google Chrome";v="131", "Chromium";v="131", "Not)A;Brand";v="24"';

// A real Chrome sends a specific header SET and ORDER. A handshake that looks like Chrome
// but carries bare `user-agent + accept: */*` headers is itself a mismatch a filter can key
// on, so every request gets Chrome's header shape, in one of two forms:
//   navigate — a top-level page load (accept text/html…)
//   fetch    — a same-origin XHR/fetch from the page (anything else)
// Low-entropy client hints only (Chrome sends high-entropy ones only after an Accept-CH
// opt-in). WR_CHROME=0 restores bare headers.
function chromeHeaders(url, accept, kind, method) {
  let origin = ''; try { origin = new URL(url).origin; } catch (_) {}
  if (kind === 'navigate') return {
    'sec-ch-ua': SEC_CH_UA, 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Windows"',
    'upgrade-insecure-requests': '1', 'user-agent': UA,
    'accept': accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-user': '?1', 'sec-fetch-dest': 'document',
    'accept-language': 'en-US,en;q=0.9', 'priority': 'u=0, i',
  };
  return {
    'sec-ch-ua-platform': '"Windows"', 'user-agent': UA, 'sec-ch-ua': SEC_CH_UA,
    ...(method && method !== 'GET' ? { 'content-type': 'application/json' } : {}),
    'sec-ch-ua-mobile': '?0', 'accept': accept || '*/*',
    ...(origin && method && method !== 'GET' ? { 'origin': origin } : {}),
    'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty',
    ...(origin ? { 'referer': origin + '/' } : {}),
    'accept-language': 'en-US,en;q=0.9', 'priority': 'u=1, i',
  };
}

// Parse WR_HEADERS as JSON ({"k":"v"}) or as "k:v;k2:v2". Lets any verb run authenticated
// (Cookie / Authorization / x-csrf-token) without threading a header through every module —
// same env-injection trick WR_PROXY uses. Explicit opts.headers still win.
function envHeaders() {
  const h = {};
  if (process.env.WR_COOKIE) h.cookie = process.env.WR_COOKIE;
  const raw = process.env.WR_HEADERS;
  if (raw) {
    try { Object.assign(h, JSON.parse(raw)); }
    catch (_) { for (const pair of raw.split(';')) { const i = pair.indexOf(':'); if (i > 0) h[pair.slice(0, i).trim()] = pair.slice(i + 1).trim(); } }
  }
  return h;
}

// Build the final header object with Chrome's order preserved: caller/env headers override
// values IN PLACE; unknown ones append.
function buildHeaders(url, opts, method) {
  const kind = opts.profile || (method === 'GET' && (!opts.accept || /text\/html/.test(opts.accept)) && !/\.(js|mjs|css|json|xml|txt|png|jpe?g|webp|svg|mp4|ico)(\?|$)/i.test(url) && !/\/api\//.test(url) ? 'navigate' : 'fetch');
  // Some endpoints reject a browser Origin/Referer (e.g. Discord/Slack webhooks return 400).
  // opts.profile:'bare' forces minimal headers anywhere.
  const bare = opts.profile === 'bare' || /^https:\/\/(?:\w+\.)?(?:discord(?:app)?|slack)\.com\/api\/webhooks\//.test(url);
  const base = process.env.WR_CHROME === '0' || bare
    ? { 'user-agent': UA, 'accept': opts.accept || '*/*', 'accept-language': 'en-US,en;q=0.9',
        ...(method !== 'GET' ? { 'content-type': 'application/json' } : {}) }
    : chromeHeaders(url, opts.accept, kind, method);
  const extra = {
    // opts.noEnv skips WR_COOKIE/WR_HEADERS injection — e.g. authz needs a genuinely anon row
    // even when a session env is set globally.
    ...(opts.noEnv ? {} : envHeaders()),
    ...(opts.headers || {}),
  };
  const headers = { ...base };
  for (const [k, v] of Object.entries(extra)) headers[k.toLowerCase()] = v;
  return headers;
}

const normBody = b => b ? (Buffer.isBuffer(b) ? b : Buffer.from(String(b), 'utf8')) : undefined;

// Native-fetch backend. Takes the same single request object as a WR_HTTP_ADAPTER and
// returns the same shape, so the two paths are interchangeable.
async function nativeFetch({ url, method, headers, body, proxy, timeout, followRedirects }) {
  if (proxy) {
    // Node's global fetch has no built-in proxy support. Rather than fail silently (which
    // would send your real IP to a target you meant to proxy), make it loud: use an adapter
    // that supports proxies, or a Node dispatcher. See README "Proxies".
    throw new Error('native fetch cannot use a proxy — set WR_HTTP_ADAPTER to a proxy-capable client, or drop --proxy/WR_PROXY');
  }
  const r = await fetch(url, {
    method, headers, body: normBody(body),
    redirect: followRedirects === false ? 'manual' : 'follow',
    signal: AbortSignal.timeout(timeout || 15000),
  });
  const buf = Buffer.from(await r.arrayBuffer());
  const hobj = {}; r.headers.forEach((v, k) => { hobj[k.toLowerCase()] = v; });
  return { status: r.status, headers: hobj, body: buf, url: r.url };
}

// Single request wrapper. NEVER throws — returns {ok:false,status:0,err} on transport
// failure so callers can sweep many targets without try/catch at each site.
export async function get(url, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = buildHeaders(url, opts, method);
  const req = {
    url, method, headers,
    body: opts.body != null ? opts.body : undefined,
    proxy: opts.proxy || process.env.WR_PROXY || null,
    timeout: opts.timeout || 15000,
    followRedirects: opts.followRedirects !== false,
  };
  try {
    const adapter = await loadAdapter();
    const backend = adapter ? (adapter.request || adapter.default) : nativeFetch;
    const r = await backend(req);
    const body = Buffer.isBuffer(r.body) ? r.body : Buffer.from(r.body || '');
    return { ok: true, status: r.status, body, text: body.toString('utf8'), headers: r.headers || {}, url: r.url || url };
  } catch (e) {
    return { ok: false, status: 0, body: Buffer.alloc(0), text: '', headers: {}, err: String(e && e.message || e).slice(0, 160) };
  }
}

// Header values can come back as arrays from some clients — collapse to a scalar string.
export function header(res, name) {
  const h = res.headers && res.headers[name.toLowerCase()];
  return Array.isArray(h) ? h.join(',') : (h || '');
}
