// Endpoint harvesting: fetch a page, pull every same-origin JS/CSS chunk, then regex the
// whole corpus for API endpoints, external hosts, and build-time env vars. This is the
// "map a Next.js/Vite SPA's backend from its bundles" technique — the client bundle names
// every endpoint the app can reach, gated or not.
//
// harvest++ additions: (1) source-map reconstruction — when a bundle ships (or leaks) its
// .map, we pull the ORIGINAL source back out (real names, comments, folder layout); (2)
// call-site capture — fetch()/axios()/.open() first-args, not just bare /api/ paths.
import fs from 'fs';
import path from 'path';
import { get } from './lib/http.mjs';
import { extract } from './lib/identity.mjs';
import { registrableDomain } from './lib/tld.mjs';

// ---- source maps ---------------------------------------------------------------------
// A .map is JSON: { sources:[paths], sourcesContent:[originalText] }. If sourcesContent is
// present we have the original source verbatim. Written under <outDir>/_src/ mirroring the
// declared source paths (path-traversal segments stripped).
async function reconstructMap(assetUrl, jsText, outDir) {
  let mapRef = (jsText.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/) || [])[1];
  let mapText = null;
  if (mapRef && mapRef.startsWith('data:')) {
    const b64 = mapRef.split(',')[1] || '';
    try { mapText = Buffer.from(b64, 'base64').toString('utf8'); } catch (_) {}
  } else {
    const mapUrl = mapRef
      ? new URL(mapRef, assetUrl).href
      : assetUrl.replace(/\?.*$/, '') + '.map';
    const r = await get(mapUrl);
    if (r.status === 200 && r.text.includes('"sources"')) mapText = r.text;
  }
  if (!mapText) return null;
  let map = null; try { map = JSON.parse(mapText); } catch (_) { return null; }
  const srcs = map.sources || [], content = map.sourcesContent || [];
  const files = [];
  for (let i = 0; i < srcs.length; i++) {
    if (typeof content[i] !== 'string') continue;
    const clean = String(srcs[i]).replace(/^webpack:\/\//, '').replace(/[?#].*$/, '')
      .split('/').filter(s => s && s !== '..' && s !== '.').join('/') || `source_${i}.js`;
    files.push(clean);
    if (outDir) {
      const dest = path.join(outDir, '_src', clean);
      try { fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.writeFileSync(dest, content[i]); } catch (_) {}
    }
  }
  return files.length ? { asset: assetUrl.split('/').pop(), sources: files.length, files } : null;
}

// ---- chunk graph ---------------------------------------------------------------------
// A Vite/webpack SPA names only its ENTRY bundle in the HTML, then pulls the real app in
// via dynamic import() from inside that bundle. Scanning HTML alone therefore returns a
// confident, clean ZERO on exactly the apps most worth mapping — a SPA can report
// "endpoints (0), assets 2" while hundreds of KB of app code sit one import() away, holding
// the backend routes and the whole config. So: BFS the chunk graph.
const DYNAMIC_IMPORT_RE = /\bimport\(\s*["'`]([^"'`]+?\.js)["'`]\s*\)/g;
const CHUNK_REF_RES = [
  DYNAMIC_IMPORT_RE,
  // conventional bundler output dirs, absolute or relative
  /["'`]((?:\.{1,2}\/|\/)?(?:assets|_next\/static|static|chunks|js)\/[^"'`\s)]+?\.(?:js|css))["'`]/g,
  // a hashed sibling chunk named bare, e.g. "LegacyApp-QpfTS2aE.js" in a vite mapDeps array
  /["'`]((?:\.{1,2}\/)?[A-Za-z0-9_.]+-[A-Za-z0-9_-]{6,}\.(?:js|css))["'`]/g,
];

// Resolve every chunk reference in `text` against the asset it came from. Same-origin only —
// a bundle naming cdn.example.com/x.js is a third-party dep, not this app's code.
function collectChunkRefs(text, fromUrl, origin) {
  const out = new Set();
  for (const re of CHUNK_REF_RES) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      const raw = (m[1] || '').replace(/\?.*$/, '').trim();
      if (!raw || raw.length > 200) continue;
      let abs;
      try { abs = new URL(raw, fromUrl).href; } catch (_) { continue; }
      if (!abs.startsWith(origin + '/')) continue;
      out.add(abs);
    }
  }
  return out;
}

// Resolve a ref against a base URL (real relative resolution — a subpath page's `./x.js` → /sub/x.js, not
// /x.js). Module-scope + exported so the subpath regression is TESTED (it once made harvest download 0 assets).
export const resolveRef = (ref, base) => { try { return new URL(ref, base).href; } catch (_) { return null; } };

export async function harvest(target, {
  outDir, maxAssets = 120, withCorpus = false, sourcemaps = false,
  followChunks = true, maxChunkDepth = 3,
} = {}) {
  const page = await get(target);
  if (!page.ok) return { target, error: page.err };
  const html = page.text;
  const origin = new URL(target).origin;

  const set = new Set();
  for (const m of html.matchAll(/["'(]([^"')\s]+?\.(?:js|css))(?:\?[^"')\s]*)?["')]/g)) set.add(m[1].replace(/\?.*$/, ''));
  for (const m of html.matchAll(/\/(?:_next\/static|assets)\/[^"'\s)]+?\.(?:js|css)/g)) set.add(m[0].replace(/\?.*$/, ''));
  const dpl = (html.match(/dpl_[A-Za-z0-9]+/) || [])[0];

  const fromHtml = [...set];
  if (outDir) fs.mkdirSync(outDir, { recursive: true });
  const bundles = [];
  const jsAssets = [];               // {url, text} kept for source-map reconstruction
  let downloaded = 0;
  const failed = [];                 // {url, why} — a non-200 chunk is DATA LOSS, not nothing. Report it.

  // Resolve a chunk ref correctly. `origin + '/' + ref` breaks any site served under a
  // SUBPATH: app.example/studio/ names `./studio.js`, which must resolve to
  // /studio/studio.js, not /studio.js — else harvest reports "8 assets, downloaded 0" while
  // studio.js (full of /api/* routes) sits one correct resolution away. `new URL(ref, base)`
  // does real relative resolution.
  // BFS worklist. depth 0 = named in the HTML, resolved against the PAGE url (not origin).
  const queue = fromHtml.map(a => ({ ref: resolveRef(a, target), depth: 0 })).filter(x => x.ref);
  const seen = new Set();
  const assets = [];                 // every URL we actually attempted, in order
  let discoveredFromJs = 0, dynamicImportRefs = 0, skippedAtCap = 0, deepestReached = 0;

  while (queue.length) {
    const { ref, depth } = queue.shift();
    const abs = ref.replace(/\?.*$/, '');
    if (seen.has(abs)) continue;
    seen.add(abs);
    if (assets.length >= maxAssets) { skippedAtCap++; continue; }
    assets.push(abs);
    if (depth > deepestReached) deepestReached = depth;

    const url = abs + (dpl && abs.includes('/_next/') ? ('?dpl=' + dpl) : '');
    const r = await get(url);
    if (r.status !== 200) { failed.push({ url: abs, why: r.err || ('HTTP ' + r.status) }); continue; }
    downloaded++;
    bundles.push(r.text);
    if (/\.js$/.test(abs)) {
      jsAssets.push({ url, text: r.text });
      // count dynamic imports even when not following, so the report can WARN instead of
      // reporting a silent zero.
      DYNAMIC_IMPORT_RE.lastIndex = 0;
      dynamicImportRefs += [...r.text.matchAll(DYNAMIC_IMPORT_RE)].length;
      if (followChunks && depth < maxChunkDepth) {
        for (const child of collectChunkRefs(r.text, url, origin)) {
          if (seen.has(child.replace(/\?.*$/, ''))) continue;
          discoveredFromJs++;
          queue.push({ ref: child, depth: depth + 1 });
        }
      }
    }
    if (outDir) { try { fs.writeFileSync(path.join(outDir, abs.split('/').pop()), r.body); } catch (_) {} }
  }

  const corpus = html + '\n' + bundles.join('\n');
  const uniq = re => [...new Set([...corpus.matchAll(re)].map(m => (m[1] || m[0]).trim()))].filter(Boolean).sort();
  // Bare /api/ paths PLUS call-site first-args (fetch/axios/xhr) that name a path or URL.
  const apiPaths = uniq(/\/api\/[a-zA-Z0-9_/{}$:.\-]{2,80}/g);
  const callSites = uniq(/(?:fetch|axios(?:\.\w+)?|\.open)\s*\(\s*["'`]([^"'`\s)]{2,120})["'`]/g)
    .filter(s => /^(?:https?:\/\/|\/)/.test(s) && !/\.(?:js|css|png|jpg|svg|woff2?)$/.test(s));
  // Strip template-literal tails so /api/x/${e} shows once as /api/x/ rather than as noise.
  const endpoints = [...new Set([...apiPaths, ...callSites].map(e => e.replace(/\$\{.*$/, '')))]
    .filter(e => e.length > 4).sort();
  const hosts = uniq(/https?:\/\/[a-zA-Z0-9.\-]+\.[a-z]{2,}/g)
    .filter(h => !/w3\.org|schema\.org|googleapis|gstatic/.test(h));
  const env = uniq(/(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]+/g);

  const markers = {
    turnstile: /turnstile|challenges\.cloudflare/i.test(corpus),
    hcaptcha: /\bhcaptcha\b/i.test(corpus),
    recaptcha: /recaptcha/i.test(corpus),
    datadome: /datadome/i.test(corpus),
    arkose: /funcaptcha|arkoselabs/i.test(corpus),
    perimeterx: /perimeterx|px-cloud/i.test(corpus),
    // Vercel Attack Challenge Mode — a JS interstitial a request-based client can't solve.
    // When it arms, harvest gets the challenge page (no /api paths), so `watch` sees endpoints
    // vanish AND this marker appear — the "bot-defense went live" transition on a Vercel target.
    vercelCheckpoint: /Vercel Security Checkpoint|\/_vercel\/security\//i.test(corpus),
  };

  const identity = extract(corpus);

  // First-party split. Many SPAs bundle large third-party SDKs (analytics, payment, and —
  // on web3 apps — viem/wagmi, which ship thousands of RPC/wss URLs for every chain) that
  // swamp the target's own infra in `hosts`/transports. Key on the target's own registrable
  // domain so api.<apex> surfaces instead of drowning.
  const apex = (() => { try { return registrableDomain(new URL(target).hostname); } catch (_) { return ''; } })();
  const isFirstParty = h => { try { const n = new URL(h).hostname; return !!apex && (n === apex || n.endsWith('.' + apex)); } catch (_) { return false; } };
  const firstPartyHosts = hosts.filter(isFirstParty);
  const firstPartyTransports = ((identity.websocket && identity.websocket.literals) || []).filter(isFirstParty);

  // ── RUNTIME-URL RECONSTRUCTION (static) ────────────────────────────────────────────────
  // An app that does `fetch(API_BASE + "/api/x")` leaves the BASE and the PATH as separate literals — the
  // finished URL is never a string, so the endpoint regex missed it and we'd warn "builds URLs at runtime".
  // But we HAVE both halves: the base is a first-party host or an env value ending URL/API/BASE, and the
  // path is one of the /api fragments. Cross them to synthesise the likely full endpoints — most of what a
  // headless browser would capture, at zero weight, and it runs anywhere. Candidates, not proof.
  const envBaseUrls = uniq(/(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:URL|API|ENDPOINT|HOST|BASE|RPC)[A-Z0-9_]*\s*[:=]\s*["'`](https?:\/\/[^"'`\s]+)["'`]/g);
  const reconBases = [...new Set([...firstPartyHosts, ...envBaseUrls.map(u => { try { return new URL(u).origin; } catch (_) { return ''; } })])].filter(Boolean);
  const reconRelPaths = endpoints.filter(e => e.startsWith('/') && e.length > 4);
  const reconstructed = (reconBases.length && reconRelPaths.length)
    ? [...new Set(reconBases.flatMap(b => reconRelPaths.map(p => b.replace(/\/+$/, '') + p)))].sort().slice(0, 200)
    : [];

  // Source-map reconstruction is opt-in (it doubles requests) — off in the watch hot path.
  let maps = null;
  if (sourcemaps && jsAssets.length) {
    maps = [];
    for (const { url, text } of jsAssets) { const m = await reconstructMap(url, text, outDir); if (m) maps.push(m); }
  }

  // Never report a silent zero. If the entry bundle names chunks we did not follow, say so —
  // "0 endpoints" and "0 endpoints, but 2 dynamic imports were not followed" are completely
  // different findings, and only one of them means "nothing here".
  const warnings = [];
  if (dynamicImportRefs && !followChunks) {
    warnings.push(`${dynamicImportRefs} dynamic import() reference(s) found but NOT followed (followChunks=false) — endpoints/hosts/env below are from the entry bundle only and may be badly incomplete`);
  }
  if (skippedAtCap) {
    warnings.push(`${skippedAtCap} chunk(s) skipped: maxAssets=${maxAssets} reached — raise --max-assets for full coverage`);
  }
  if (followChunks && deepestReached >= maxChunkDepth && discoveredFromJs) {
    warnings.push(`chunk graph reached maxChunkDepth=${maxChunkDepth}; deeper chunks (if any) were not followed`);
  }
  if (!endpoints.length && !dynamicImportRefs && downloaded > 0) {
    warnings.push('0 endpoints and no dynamic imports — this app genuinely makes no literal API calls from its bundles, OR it builds URLs at runtime (template/variable). Confirm with a header-aware probe before concluding "no backend".');
  }
  // A chunk that failed to download is DATA LOSS, not absence — surface it, loudest when NOTHING downloaded.
  if (failed.length) {
    warnings.push(`${failed.length} asset(s) failed to download${downloaded === 0 ? ' — NOTHING was read, so every finding below is empty for a transport reason, not because the site is bare' : ''}: ${failed.slice(0, 4).map(f => f.url.split('/').pop() + ' (' + f.why + ')').join(', ')}${failed.length > 4 ? '…' : ''}`);
  }
  if (reconstructed.length) {
    warnings.push(`reconstructed ${reconstructed.length} candidate full URL(s) from base×path — see out.reconstructed (these are GUESSES for runtime-built URLs; probe before trusting)`);
  }

  const out = { target, origin, dpl: dpl || null, assetsFound: assets.length,
                bundlesDownloaded: downloaded, downloadFailed: failed.length, endpoints, reconstructed,
                chunkGraph: { fromHtml: fromHtml.length, discoveredFromJs, followed: followChunks,
                              dynamicImportRefs, depthReached: deepestReached, maxChunkDepth,
                              skippedAtCap, failed: failed.slice(0, 20) },
                warnings,
                firstPartyHosts, thirdPartyHostCount: hosts.length - firstPartyHosts.length, hosts,
                firstPartyTransports, env, markers, identity };
  if (maps) out.sourcemaps = { reconstructed: maps.length, totalSources: maps.reduce((n, m) => n + m.sources, 0), assets: maps };
  if (withCorpus) out.corpus = corpus;
  return out;
}
