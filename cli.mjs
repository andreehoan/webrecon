#!/usr/bin/env node
// web-re-toolkit — request-based website recon (passive-first).
//   DISCOVER   subs · origin · urls · resolve · permute · pivot   (find hosts + URLs)
//   READ       harvest · secrets · params · fuzz                  (read what the app exposes)
//   SIGNAL     takeover · checks · expose · tech · authz · ratelimit  (flag what's exploitable)
//   PROBE      probe · ingress                                    (classify / diff)
//   MONITOR    watch · snapshot · lock · drift                    (change detection over time)
import fs from 'fs';
import { get, header } from './lib/http.mjs';
import { enumerate } from './subdomains.mjs';
import { harvest } from './harvest.mjs';
import { probe } from './probe.mjs';
import { snapshot } from './snapshot.mjs';
import { ingress } from './ingress.mjs';
import { runOnce } from './watch.mjs';
import { lock, checkDrift, renderDrift } from './lock.mjs';
import { urls } from './urls.mjs';
import { secrets } from './secrets.mjs';
import { params } from './params.mjs';
import { fuzz } from './fuzz.mjs';
import { resolve } from './resolve.mjs';
import { permute } from './permute.mjs';
import { pivot } from './pivot.mjs';
import { takeover } from './takeover.mjs';
import { checks } from './checks.mjs';
import { expose } from './expose.mjs';
import { tech } from './tech.mjs';
import { authz } from './authz.mjs';
import { ratelimit } from './ratelimit.mjs';
import { origin } from './origin.mjs';

function parse(argv) {
  const positional = [], flags = {};
  const valued = new Set(['out', 'wordlist', 'proxy', 'state', 'webhook', 'runs', 'ext', 'fc', 'fs', 'cookie', 'header', 'cookie-a', 'cookie-b', 'swap', 'method', 'body', 'count', 'concurrency', 'depth', 'max-assets', 'host', 'scan', 'write', 'health', 'path']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) { const k = a.slice(2); flags[k] = valued.has(k) ? argv[++i] : true; }
    else positional.push(a);
  }
  return { positional, flags };
}
const numList = s => String(s || '').split(',').map(x => parseInt(x, 10)).filter(n => !isNaN(n));

const pad = (s, n) => String(s).padEnd(n);
const rpad = (s, n) => String(s).padStart(n);
const J = x => console.log(JSON.stringify(x, null, 2));

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { positional, flags } = parse(rest);
  if (flags.proxy) process.env.WR_PROXY = flags.proxy;
  if (flags.cookie) process.env.WR_COOKIE = flags.cookie;   // authenticated recon: bring your own session cookie
  if (flags.header) process.env.WR_HEADERS = flags.header;  // "k:v;k2:v2" or JSON, e.g. x-csrf-token

  if (cmd === 'subs') {
    const apex = positional[0]; if (!apex) return usage();
    const r = await enumerate(apex, { probe: !!flags.probe });
    if (flags.json) return J(r);
    console.error(`# sources: ${r.sources.join('  ')}`);
    console.log(`# ${r.count} subdomains for ${apex}`);
    if (r.probed) for (const p of r.probed)
      console.log(`${rpad(p.status, 3)}  ${pad(p.server || '-', 18)}  ${pad(p.backend || '', 28)}  ${p.host}${p.location ? '  -> ' + p.location : ''}`);
    else r.subdomains.forEach(s => console.log(s));
    return;
  }

  if (cmd === 'origin') {
    const apex = positional[0]; if (!apex) return usage();
    const r = await origin(apex, { host: flags.host, path: flags.path, write: flags.write, scan: flags.scan, health: flags.health, concurrency: Number(flags.concurrency) || undefined });
    if (flags.json) return J(r);
    console.log(`# origin unmask: ${r.apex}  target=${r.target}${r.cfFronted ? ' [CF-fronted]' : ''}  backend="${r.backendSig || '?'}"${r.scanned ? `  scanned ${r.scanned}` : ''}`);
    console.log(`# ${r.candidates.length} candidate origin IP(s)${r.candidates.length ? '' : ' — add --scan <cidr> to hunt the provider range (e.g. the /24 of a non-CF subdomain)'}:`);
    for (const c of r.candidates) {
      const ct = c.cert.matches ? `cert✓(${c.cert.names[0] || 'match'})` : (c.cert.accepted ? 'cert:generic' : 'cert:reject');
      const rd = c.read.serves ? `read:SERVES[${c.read.status}]` : (c.read.challenge ? 'read:CF-CHALLENGE' : `read:no[${c.read.status}]`);
      const wr = c.write ? (c.write.challenge ? '  write:CF-CHALLENGE' : (c.write.reachesApp ? `  write:APP[${c.write.status}]` : `  write:[${c.write.status}]`)) : '';
      console.log(`  ${pad(c.ip, 16)} ${pad('(' + c.from + ')', 18)} ${pad(c.cf ? 'cloudflare' : 'DIRECT', 8)} ${pad(ct, 24)} ${rd}${wr}`);
    }
    return;
  }

  if (cmd === 'harvest') {
    const url = positional[0]; if (!url) return usage();
    const r = await harvest(url, {
      outDir: flags.out, sourcemaps: !!flags.maps,
      followChunks: !flags['no-chunks'],
      ...(flags['max-assets'] ? { maxAssets: Number(flags['max-assets']) } : {}),
      ...(flags.depth ? { maxChunkDepth: Number(flags.depth) } : {}),
    });
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    console.log(`# ${r.target}  (assets ${r.assetsFound}, downloaded ${r.bundlesDownloaded}${r.dpl ? ', dpl ' + r.dpl : ''})`);
    const cg = r.chunkGraph;
    if (cg) console.log(`# chunks: ${cg.fromHtml} from html + ${cg.discoveredFromJs} via import()/refs`
      + `  depth ${cg.depthReached}/${cg.maxChunkDepth}${cg.followed ? '' : '  [NOT FOLLOWED]'}`);
    (r.warnings || []).forEach(w => console.log('! ' + w));
    const on = Object.entries(r.markers || {}).filter(([, v]) => v).map(([k]) => k);
    if (on.length) console.log(`# bot-defense markers: ${on.join(', ')}`);
    console.log(`\n## endpoints (${r.endpoints.length})`); r.endpoints.forEach(e => console.log('  ' + e));
    if (r.reconstructed && r.reconstructed.length) { console.log(`\n## reconstructed full URLs (${r.reconstructed.length}) — base×path guesses, probe before trusting`); r.reconstructed.slice(0, 40).forEach(e => console.log('  ' + e)); }
    const fp = r.firstPartyHosts || [];
    console.log(`\n## first-party hosts (${fp.length})${r.thirdPartyHostCount ? `  [+${r.thirdPartyHostCount} third-party — --json for all]` : ''}`);
    fp.forEach(h => console.log('  ' + h));
    console.log(`\n## env (${r.env.length})`); r.env.forEach(e => console.log('  ' + e));
    if (r.sourcemaps) {
      console.log(`\n## source maps reconstructed: ${r.sourcemaps.reconstructed} bundles, ${r.sourcemaps.totalSources} original sources`);
      r.sourcemaps.assets.forEach(a => console.log(`  ${pad(a.asset, 30)} ${a.sources} sources`));
    }
    const id = r.identity || {};
    const ops = Object.entries(id.graphql || {});
    if (ops.length) { console.log(`\n## graphql operations (${ops.length})`); ops.forEach(([name, v]) => console.log(`  ${pad(name, 34)} ${v.queryId}`)); }
    const wsAll = (id.websocket && id.websocket.literals) || [], ws = r.firstPartyTransports || [];
    const wsc = (id.websocket && id.websocket.constructors) || [];
    const sse = (id.sse && id.sse.constructors) || [];
    if (wsAll.length || wsc.length || sse.length || (id.streamPaths || []).length) {
      console.log(`\n## real-time transports${wsAll.length > ws.length ? `  [+${wsAll.length - ws.length} third-party wss hidden — --json for all]` : ''}`);
      ws.forEach(x => console.log('  wss      ' + x)); wsc.forEach(x => console.log('  new WS   ' + x));
      sse.forEach(x => console.log('  new SSE  ' + x)); (id.streamPaths || []).forEach(x => console.log('  path     ' + x));
    }
    return;
  }

  if (cmd === 'urls') {
    const apex = positional[0]; if (!apex) return usage();
    const r = await urls(apex, { extensions: !!flags.ext });
    if (flags.json) return J(r);
    console.error(`# sources: ${r.sources.join('  ')}`);
    console.log(`# ${r.unique} unique paths, ${r.interesting.length} interesting (${r.total} raw)`);
    if (r.interesting.length) {
      console.log(`\n## interesting (param smells)`);
      for (const it of r.interesting.slice(0, 200))
        console.log(`  ${pad(Object.keys(it.classes).join(','), 24)}  ${it.url}`);
    }
    console.log(`\n## unique paths${r.urls.length > 500 ? ' (first 500; --json for all)' : ''}`);
    r.urls.slice(0, 500).forEach(u => console.log('  ' + u));
    return;
  }

  if (cmd === 'secrets') {
    const url = positional[0]; if (!url) return usage();
    const r = await secrets(url);
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    console.log(`# ${r.count} secret candidate(s) in ${r.url}`);
    for (const f of r.findings) console.log(`  ${pad(f.rule, 24)} ${pad(f.value, 16)} ${f.entropy != null ? '(H=' + f.entropy + ') ' : ''}| ${f.context}`);
    if (!r.count) console.log('  (none)');
    return;
  }

  if (cmd === 'params') {
    const url = positional[0]; if (!url) return usage();
    const r = await params(url, { wordlist: flags.wordlist });
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    console.log(`# ${r.count} param(s) found (tested ${r.tested}; baseline ${r.baseline.status}/${r.baseline.len}b)`);
    for (const h of r.hits) console.log(`  ${h.reflected ? 'REFLECTED' : 'delta    '}  ${rpad(h.status, 3)}  ${rpad((h.dLen >= 0 ? '+' : '') + h.dLen, 7)}b  ${h.param}`);
    return;
  }

  if (cmd === 'fuzz') {
    const base = positional[0]; if (!base) return usage();
    const r = await fuzz(base, { wordlist: flags.wordlist, extensions: flags.ext, fc: numList(flags.fc), fs: numList(flags.fs) });
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    console.error(`# ${r.base}  tested ${r.tested}${r.soft404 ? `  (soft-404 = ${r.soft404.status}/${r.soft404.len}b, filtered)` : ''}`);
    console.log(`# ${r.count} hits`);
    for (const h of r.hits) console.log(`${rpad(h.status, 3)}  ${rpad(h.len, 7)}  ${pad(h.ct || '', 22)}  ${pad(h.path, 40)}  ${h.loc ? '-> ' + h.loc : ''}`);
    return;
  }

  if (cmd === 'resolve') {
    if (!positional.length && !flags.wordlist) return usage();
    const r = await resolve(positional, { wordlist: flags.wordlist });
    if (flags.json) return J(r);
    console.log(`# ${r.live}/${r.tested} resolve`);
    for (const h of r.hosts) console.log(`  ${pad(h.host, 40)} ${pad(h.cname ? 'CNAME ' + h.cname : h.a.join(','), 40)}`);
    return;
  }

  if (cmd === 'permute') {
    const apex = positional[0]; if (!apex) return usage();
    const r = await permute(apex, positional.slice(1));
    if (flags.json) return J(r);
    console.log(`# ${r.live} live of ${r.generated} generated for ${apex}`);
    for (const h of r.hosts) console.log(`  ${pad(h.host, 40)} ${pad(h.cname ? 'CNAME ' + h.cname : h.a.join(','), 40)}`);
    return;
  }

  if (cmd === 'pivot') {
    const url = positional[0]; if (!url) return usage();
    const r = await pivot(url);
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    if (r.favicon) console.log(`# favicon mmh3: ${r.favicon.hash}  (${r.favicon.bytes}b)  ->  shodan: ${r.shodanQuery}`);
    else console.log('# no favicon found');
    for (const [k, v] of Object.entries(r.analytics || {})) console.log(`  ${pad(k, 10)} ${v.join(', ')}`);
    if (r.shodan && r.shodan.hosts) { console.log(`\n## shodan favicon matches (${r.shodan.total})`); r.shodan.hosts.forEach(h => console.log(`  ${pad(h.ip + ':' + h.port, 24)} ${(h.hostnames || []).join(', ')}`)); }
    else if (r.shodan && r.shodan.error) console.log(`  shodan: ${r.shodan.error}`);
    else if (r.favicon) console.log('  (set WR_SHODAN_KEY to auto-pivot on the favicon hash)');
    return;
  }

  if (cmd === 'takeover') {
    if (!positional.length) return usage();
    const r = await takeover(positional);
    if (flags.json) return J(r);
    if (r.vulnerable.length) { console.log(`# ${r.vulnerable.length} VULNERABLE`); r.vulnerable.forEach(v => console.log(`  ${pad(v.host, 40)} ${v.provider}  (cname ${v.cname})`)); }
    console.log(`# ${r.tested} checked`);
    for (const v of r.all) console.log(`  ${pad(v.status, 34)} ${pad(v.host, 40)} ${v.provider ? v.provider + ' ' : ''}${v.cname || ''}`);
    return;
  }

  if (cmd === 'checks') {
    const url = positional[0]; if (!url) return usage();
    const r = await checks(url);
    if (flags.json) return J(r);
    console.log(`# ${r.count} finding(s) on ${r.url}`);
    for (const f of r.findings) console.log(`  [${pad(f.severity, 6)}] ${pad(f.type, 14)} ${f.detail}`);
    if (!r.count) console.log('  (none)');
    return;
  }

  if (cmd === 'expose') {
    const base = positional[0]; if (!base) return usage();
    const r = await expose(base);
    if (flags.json) return J(r);
    console.log(`# ${r.count} exposed of ${r.tested} checked  (${r.base})`);
    for (const e of r.exposed) console.log(`  ${rpad(e.status, 3)}  ${rpad(e.len, 8)}  ${pad(e.ct || '', 22)}  ${e.path}`);
    if (!r.count) console.log('  (none)');
    return;
  }

  if (cmd === 'tech') {
    const url = positional[0]; if (!url) return usage();
    const r = await tech(url);
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    console.log(`# ${r.url}  [${r.status}]  server: ${r.server || '-'}${r.poweredBy ? '  x-powered-by: ' + r.poweredBy : ''}`);
    const line = (label, arr) => { if (arr && arr.length) console.log(`  ${pad(label, 12)} ${arr.join(', ')}`); };
    line('tech', r.tech); line('cdn', r.cdn); line('waf', r.waf); line('bot-defense', r.botDefense); line('libs', r.libs);
    return;
  }

  if (cmd === 'authz') {
    const url = positional[0]; if (!url) return usage();
    const r = await authz(url, { cookieA: flags['cookie-a'], cookieB: flags['cookie-b'], swap: flags.swap, method: flags.method, body: flags.body });
    if (flags.json) return J(r);
    console.log(`# authz ${r.method} ${r.url}`);
    console.log(`# matrix — identity @ object → status/len/sha1`);
    console.log(`  ${pad('', 6)}${r.objects.map(o => pad(o, 26)).join('')}`);
    for (const id of r.identities)
      console.log(`  ${pad(id, 6)}${r.objects.map(o => { const x = r.cells[id + '@' + o]; return pad(`${x.status}/${x.len}/${x.sha1}`, 26); }).join('')}`);
    console.log(`# ${r.findings.length} finding(s)`);
    for (const f of r.findings) console.log(`  [${pad(f.severity, 6)}] ${pad(f.type, 13)} ${f.detail}`);
    if (!r.findings.length) console.log('  (no authz issue flagged — looks scoped; read the matrix to confirm)');
    return;
  }

  if (cmd === 'ratelimit') {
    const url = positional[0]; if (!url) return usage();
    const r = await ratelimit(url, { count: Number(flags.count) || undefined, concurrency: Number(flags.concurrency) || undefined, method: flags.method, body: flags.body });
    if (flags.json) return J(r);
    console.log(`# ratelimit ${r.method} ${r.url}  (${r.sent} reqs, ${r.concurrency}-wide)`);
    console.log(`  ${r.verdict}`);
    console.log(`  ok=${r.ok}  blocked=${r.blocked}${r.failed ? '  failed=' + r.failed : ''}  statuses=${JSON.stringify(r.statusHistogram)}`);
    return;
  }

  if (cmd === 'probe') {
    const base = positional[0]; if (!base) return usage();
    const rows = await probe(base, positional.slice(1), { wordlist: flags.wordlist, jsonRetry: !flags['no-json-retry'] });
    for (const x of rows) {
      const tag = x.shell ? (x.jsonProbed && !/text\/html/.test(x.ct) ? ' [json-retry hit]' : ' [SPA-shell]') : '';
      console.log(`${rpad(x.status, 3)}  ${rpad(x.len, 7)}  ${pad(x.ct || '', 22)}  ${pad(x.path, 40)}  ${x.snip || ''}${tag}`);
    }
    return;
  }

  if (cmd === 'snapshot' || cmd === 'snap') {
    const url = positional[0]; if (!url) return usage();
    const r = await snapshot(url, { state: flags.state,
      ...(flags.depth ? { maxChunkDepth: Number(flags.depth) } : {}) });
    if (flags.json) return J(r);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    const s = r.snapshot;
    if (r.first) {
      console.log(`# baseline recorded for ${url}${flags.state ? ' -> ' + flags.state : ''}`);
      console.log(`  deploy ${s.deployId || '-'} · ${s.chunkCount} chunks · ${s.endpoints.length} endpoints · ${s.markers.length} bot-defense marker(s) · ${s.socials.length} socials`);
      (s.warnings || []).forEach(w => console.log('  ! ' + w));
      return;
    }
    if (!r.changes.length) { console.log(`# no change on ${url} (baseline ${r.prevAt})`); return; }
    const icon = sev => sev === 'critical' ? '***' : (sev === 'warn' ? ' ! ' : '   ');
    console.log(`# ${r.changes.length} change(s) on ${url} since ${r.prevAt}:`);
    for (const c of r.changes) {
      if (c.kind === 'changed') console.log(`${icon(c.severity)} ${c.field} changed${c.from !== undefined ? ` (${c.from} -> ${c.to})` : ''}`);
      else console.log(`${icon(c.severity)} ${c.field} ${c.kind}: ${(c.values || []).join(', ')}`);
    }
    return;
  }

  if (cmd === 'ingress') {
    const reqPath = positional[0], hosts = positional.slice(1);
    if (!reqPath || hosts.length < 2) return usage();
    const r = await ingress(reqPath, hosts);
    for (const x of r.results) console.log(`${rpad(x.status, 3)}  ${rpad(x.len, 7)}  ${pad(x.sha1, 14)}  ${pad(x.host, 28)}  ${x.snip}`);
    if (r.sharedBackends.length) console.log('\n# shared backend (identical bodies): ' + r.sharedBackends.map(g => g.join(' == ')).join('  |  '));
    else console.log('\n# no shared backends detected');
    return;
  }

  if (cmd === 'lock') {
    const url = positional[0]; if (!url) return usage();
    const out = flags.out || 'lock.json';
    const r = await lock(url, { out, runs: Number(flags.runs || 2) });
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    const n = Object.keys(r.identity.graphql || {}).length;
    console.log(`# locked ${url} -> ${out}`);
    console.log(`  ${n} graphql operations, ${r.assets} bundles`);
    console.log(`  ${r.noisy.length} entries measured as NOISE and excluded from future drift`);
    return;
  }

  if (cmd === 'drift') {
    const lockPath = positional[0]; if (!lockPath) return usage();
    const r = await checkDrift(lockPath, positional[1]);
    if (r.error) { console.error('error:', r.error); process.exit(1); }
    console.log(renderDrift(r));
    if (!r.clean) process.exit(2);
    return;
  }

  if (cmd === 'watch') {
    const cfgPath = positional[0]; if (!cfgPath) return usage();
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    const statePath = flags.state || cfgPath.replace(/\.json$/, '') + '.state.json';
    const webhook = flags.webhook || process.env.WR_WEBHOOK || cfg.webhook;
    const changes = await runOnce(cfg, statePath, webhook);
    if (!changes.length) process.stderr.write(`# no changes (${cfg.name})\n`);
    return;
  }

  if (cmd === 'get') {
    const url = positional[0]; if (!url) return usage();
    const r = await get(url, flags.json ? { accept: 'application/json' } : {});
    if (flags.head) { J({ status: r.status, url: r.url, contentType: header(r, 'content-type'), len: (r.text || '').length }); return; }
    process.stdout.write(r.text || '');
    return;
  }

  // unknown verb — suggest the nearest (edit distance) instead of dumping the whole manual
  const VERBS = ['subs', 'origin', 'harvest', 'get', 'urls', 'secrets', 'params', 'fuzz', 'resolve', 'permute', 'pivot', 'takeover', 'checks', 'expose', 'tech', 'authz', 'ratelimit', 'probe', 'snapshot', 'snap', 'ingress', 'watch', 'lock', 'drift'];
  if (cmd && !VERBS.includes(cmd)) {
    const dist = (a, b) => {
      const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
      for (let j = 0; j <= b.length; j++) d[0][j] = j;
      for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      return d[a.length][b.length];
    };
    const near = VERBS.map(v => [v, dist(cmd, v)]).filter(([, n]) => n <= 3).sort((a, b) => a[1] - b[1]).slice(0, 3).map(([v]) => v);
    console.error(`unknown verb '${cmd}'` + (near.length ? ` — did you mean: ${near.join(', ')}?` : '') + `\nrun 'wr' with no args for the full list.`);
    process.exit(1);
  }
  usage();
}

function usage() {
  console.log(`web-re-toolkit — request-based website recon (passive-first)

DISCOVER (find hosts + URLs)
  wr subs <apex> [--probe] [--json]        passive subdomain discovery (start here)
  wr origin <apex> [--host h] [--scan cidr] [--write path] [--health sig] [--json]
                                           unmask the CDN origin: non-CF pivot + (opt-in) SNI-spoof
                                           scan, then validate each candidate IP (reads vs writes)
                                           — finds the edge-bypass path *
  wr urls <apex> [--ext] [--json]          historical URLs from archives (wayback/otx/urlscan/cc)
  wr resolve <host...> [--wordlist f]      mass DNS resolution
  wr permute <apex> [seed...]              generate + resolve subdomain permutations
  wr pivot <url> [--json]                  favicon mmh3 + analytics IDs (-> Shodan pivot)

READ (what the app exposes)
  wr harvest <url> [--out dir] [--maps] [--no-chunks] [--depth N] [--max-assets N]
                                           page + JS bundles -> endpoints/hosts/env.
                                           follows dynamic import() chunks by default (--no-chunks
                                           for entry-only); --maps reconstructs source from .js.map
  wr secrets <url> [--json]                scan the JS corpus for leaked keys/tokens
  wr params <url> [--wordlist f]           reflection-based hidden GET-param discovery *
  wr fuzz <base> [--wordlist f] [--ext a,b] [--fc 404] [--fs N]   content brute-force *

SIGNAL (what's exploitable)
  wr takeover <host...>                    dangling-CNAME subdomain takeover
  wr checks <url>                          CORS / open-redirect / host-header / CRLF *
  wr expose <base>                         content-validated sensitive-file sweep *
  wr tech <url>                            stack + CDN + WAF + bot-defense fingerprint
  wr authz <url> --cookie-a C [--cookie-b C] [--swap from=to]   authN/BOLA matrix (anon vs A vs B) *
  wr ratelimit <url> [--count 40] [--concurrency 6]             throttle-threshold burst *

PROBE / MONITOR
  wr probe <base> [paths...] [--wordlist f] [--no-json-retry]
                                                   GET paths -> status/len/ct/redirect. on an SPA
                                                   catch-all it re-asks for JSON so a header-gated
                                                   API (401/JSON) surfaces instead of the shell *
  wr snapshot <url> --state f.json [--depth N]
                                                   harvest + DIFF vs saved state: prints only new
                                                   endpoints / a redeploy / bot-defense appearing.
                                                   run in a loop.
  wr ingress <path> <host...>                      same path across hosts -> shared-backend diff *
  wr watch <config.json> [--state f] [--webhook u] config-driven snapshot+diff (run in a loop)
  wr lock <url> [--out f] [--runs 2]               pin rebuild-survivable identity
  wr drift <lock.json> [url]                       report what MOVED; exit 2 if it did

  * sends real traffic to the target — use --proxy on a sensitive target
  flags: --proxy http://user:pass@host:port  (or WR_PROXY)   --json where noted
  auth:  --cookie "<session>" (or WR_COOKIE)   --header "x-csrf-token:..;k:v" (or WR_HEADERS)
         → threaded into EVERY verb's requests, so probe/harvest/checks run authenticated
  keys (optional): WR_VT_KEY WR_CHAOS_KEY WR_ST_KEY (subs)   WR_SHODAN_KEY (pivot)
  TLS:   native fetch by default; set WR_HTTP_ADAPTER for a real-browser TLS client (see README)`);
  process.exit(1);
}

main().catch(e => { console.error(e); process.exit(1); });
