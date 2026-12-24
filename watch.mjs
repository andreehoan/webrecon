// Change-detection watcher: snapshot a target's surface, diff vs the last snapshot,
// emit only the meaningful changes. Config-driven so it works for any target.
//
// Watches: subdomains (new backend appearing), per-page deploy id + endpoint set
// (a redeploy that adds/removes an /api/* route), tracked JSON fields (phaseState,
// startTime, mode flips test->live, ...), per-array-item fields (e.g. a status moving
// off 0), host status + Cloudflare state (bot-gate going live), and whole-response
// content hashes (a static SPA redeploy with no backend flag).
//
// Cost control: normal ticks only fetch each page's HTML to read its deploy id; the
// full bundle download + endpoint extraction runs ONLY when the deploy id changed.
import fs from 'fs';
import crypto from 'crypto';
import { get, header } from './lib/http.mjs';
import { enumerate } from './subdomains.mjs';
import { harvest } from './harvest.mjs';

const getPath = (o, p) => p.split('.').reduce((a, k) => (a == null ? undefined : a[k]), o);

export async function snapshot(cfg, old) {
  const snap = { subdomains: [], pages: {}, json: {}, arrays: {}, hosts: {}, hash: {} };

  // Every probe CARRIES FORWARD the old value on transport/parse failure, so a
  // transient outage never fabricates a "value -> undefined" change alert.
  //
  // Subdomains are a MONOTONIC UNION: CT logs are append-only and individual sources
  // flake constantly, so a name dropping out of one enumeration is source noise, never
  // a real decommission. Only genuinely NEW names alert; removals are ignored here.
  // (Host liveness — "did api.<apex> go down" — is covered by the `hosts` probe.)
  if (cfg.apex) {
    const fresh = (await enumerate(cfg.apex)).subdomains;
    snap.subdomains = [...new Set([...(old?.subdomains || []), ...fresh])].sort();
  }

  for (const url of (cfg.harvest || [])) {
    const page = await get(url);
    const oldPage = old?.pages?.[url];
    if (!page.ok || !page.text) { snap.pages[url] = oldPage || { deployId: null, endpoints: [] }; continue; }
    const dpl = (page.text.match(/dpl_[A-Za-z0-9]+/) || [])[0] || null;
    if (oldPage && oldPage.deployId === dpl && (oldPage.endpoints || []).length) {
      snap.pages[url] = { deployId: dpl, endpoints: oldPage.endpoints, markers: oldPage.markers || {} }; // unchanged — skip bundle DL
    } else {
      const h = await harvest(url);
      // harvest failed (0 endpoints) but the page is up — keep old endpoints, record new deploy id
      const endpoints = (h.endpoints && h.endpoints.length) ? h.endpoints : (oldPage?.endpoints || []);
      snap.pages[url] = { deployId: h.dpl || dpl, endpoints, markers: h.markers || oldPage?.markers || {} };
    }
  }

  for (const j of (cfg.json || [])) {
    const r = await get(j.url, { accept: 'application/json' });
    let data = null; try { data = JSON.parse(r.text); } catch (_) {}
    if (data == null) { // fetch/parse failed — carry old
      if (j.array) snap.arrays[j.label] = old?.arrays?.[j.label] || {};
      else snap.json[j.label] = old?.json?.[j.label] || {};
      continue;
    }
    if (j.array) {
      const arr = j.arrayKey ? getPath(data, j.arrayKey) : data;
      if (!Array.isArray(arr)) { snap.arrays[j.label] = old?.arrays?.[j.label] || {}; continue; }
      const m = {};
      for (const it of arr) {
        const id = it[j.id];
        if (id != null) { const rec = {}; for (const f of j.track) rec[f] = it[f]; m[id] = rec; }
      }
      snap.arrays[j.label] = m;
    } else {
      const rec = {}; for (const f of j.fields) rec[f] = getPath(data, f);
      snap.json[j.label] = rec;
    }
  }

  for (const h of (cfg.hosts || [])) {
    const r = await get(h.url, { followRedirects: false });
    if (r.status === 0 && old?.hosts?.[h.label]) { snap.hosts[h.label] = old.hosts[h.label]; continue; }
    const server = header(r, 'server');
    snap.hosts[h.label] = { status: r.status, server, cf: /cloudflare/i.test(server) || !!header(r, 'cf-ray') };
  }

  // Content hash of a whole response — the right signal for a static SPA with no backend
  // flag/countdown: any redeploy (e.g. coming-soon -> open) flips the hash.
  for (const h of (cfg.hash || [])) {
    const r = await get(h.url, { followRedirects: true });
    if (r.status === 0 && old?.hash?.[h.label]) { snap.hash[h.label] = old.hash[h.label]; continue; } // carry old on failure
    snap.hash[h.label] = { status: r.status, len: r.body.length, sha1: crypto.createHash('sha1').update(r.body).digest('hex').slice(0, 16) };
  }

  return snap;
}

export function diff(o, n) {
  if (!o) return [];
  const ch = [];
  const same = (x, y) => JSON.stringify(x) === JSON.stringify(y);
  const os = new Set(o.subdomains || []), ns = new Set(n.subdomains || []);
  for (const s of ns) if (!os.has(s)) ch.push(`+ subdomain: ${s}`);
  for (const s of os) if (!ns.has(s)) ch.push(`- subdomain: ${s}`);

  for (const url of Object.keys(n.pages || {})) {
    const a = (o.pages || {})[url], b = n.pages[url]; if (!a) continue;
    if (a.deployId !== b.deployId) ch.push(`~ redeploy ${url}: ${a.deployId} -> ${b.deployId}`);
    const ae = new Set(a.endpoints || []), be = new Set(b.endpoints || []);
    for (const e of be) if (!ae.has(e)) ch.push(`+ endpoint: ${e}`);
    for (const e of ae) if (!be.has(e)) ch.push(`- endpoint: ${e}`);
    const am = a.markers || {}, bm = b.markers || {};
    for (const k of Object.keys(bm)) if (bm[k] && !am[k]) ch.push(`⚠ BOT-DEFENSE appeared on ${url}: ${k}`);
  }

  for (const label of Object.keys(n.json || {})) {
    const a = (o.json || {})[label] || {}, b = n.json[label];
    for (const f of Object.keys(b)) if (!same(a[f], b[f])) ch.push(`~ ${label}.${f}: ${a[f]} -> ${b[f]}`);
  }

  for (const label of Object.keys(n.arrays || {})) {
    const a = (o.arrays || {})[label] || {}, b = n.arrays[label];
    for (const id of Object.keys(b)) {
      if (!(id in a)) { ch.push(`+ ${label}: ${id} ${JSON.stringify(b[id])}`); continue; }
      for (const f of Object.keys(b[id])) if (!same(a[id][f], b[id][f])) ch.push(`~ ${label}[${id}].${f}: ${a[id][f]} -> ${b[id][f]}`);
    }
    for (const id of Object.keys(a)) if (!(id in b)) ch.push(`- ${label}: ${id}`);
  }

  for (const label of Object.keys(n.hosts || {})) {
    const a = (o.hosts || {})[label] || {}, b = n.hosts[label];
    if (a.status !== b.status) ch.push(`~ host ${label} status: ${a.status} -> ${b.status}`);
    if (a.cf !== b.cf) ch.push(`~ host ${label} cloudflare: ${a.cf} -> ${b.cf}`);
    if (a.server !== b.server) ch.push(`~ host ${label} server: ${a.server} -> ${b.server}`);
  }

  for (const label of Object.keys(n.hash || {})) {
    const a = (o.hash || {})[label] || {}, b = n.hash[label];
    if (a.sha1 && b.sha1 && a.sha1 !== b.sha1) ch.push(`~ CONTENT CHANGED: ${label} (len ${a.len} -> ${b.len}) — likely a redeploy; investigate`);
    if (a.status != null && a.status !== b.status) ch.push(`~ ${label} status: ${a.status} -> ${b.status}`);
  }

  return ch;
}

export async function runOnce(cfg, statePath, webhook) {
  const now = new Date().toISOString();
  let old = null; try { old = JSON.parse(fs.readFileSync(statePath, 'utf8')); } catch (_) {}
  const snap = await snapshot(cfg, old);
  const changes = diff(old, snap);
  fs.writeFileSync(statePath, JSON.stringify(snap, null, 1));
  if (!old) { process.stderr.write(`# baseline written for ${cfg.name} (${now})\n`); return []; }
  for (const c of changes) console.log(`[${now}] ${c}`);
  if (changes.length && webhook) {
    const content = `**${cfg.name} changed** (${now})\n` + changes.map(c => '`' + c + '`').join('\n');
    try { await get(webhook, { method: 'POST', profile: 'bare', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ content: content.slice(0, 1900) }) }); } catch (_) {}
  }
  return changes;
}
