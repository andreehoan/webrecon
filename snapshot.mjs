// snapshot / diff — one verb to replace bespoke per-site watchers.
//
// `snapshot <url> --state f.json` harvests the target and records the signal-bearing
// fields: deploy id, chunk count, endpoints, bot-defense markers, and the socials/handles
// on the page. On the next run it DIFFS against the saved state and prints only what
// changed — a new endpoint, a redeploy, bot-defense appearing, a new social link.
//
// Point a loop (or `watch`) at it and it answers "did anything I care about change?"
// without re-deriving a watcher each time.
import fs from 'fs';
import { get } from './lib/http.mjs';
import { harvest } from './harvest.mjs';

const SOCIAL_RE = /https?:\/\/(?:www\.)?(?:x\.com|twitter\.com|t\.me|discord\.(?:gg|com))\/[^\s"'<>)\\]{1,60}/g;

function hashStr(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return String(h >>> 0); }

// Build the signal object from a harvest result + the raw HTML (for socials on the page).
async function capture(url, { maxChunkDepth = 3 } = {}) {
  const page = await get(url);
  const html = page.ok ? page.text : '';
  const h = await harvest(url, { maxChunkDepth });
  if (h.error) return { url, at: new Date().toISOString(), error: h.error };

  const socials = [...new Set([...html.matchAll(SOCIAL_RE)].map(m => m[0]))].sort();
  return {
    url,
    at: new Date().toISOString(),
    deployId: h.dpl || null,
    htmlHash: hashStr(html),
    chunkCount: (h.chunkGraph && (h.chunkGraph.fromHtml + h.chunkGraph.discoveredFromJs)) || h.assetsFound,
    endpoints: h.endpoints || [],
    markers: Object.entries(h.markers || {}).filter(([, v]) => v).map(([k]) => k).sort(),
    socials,
    warnings: h.warnings || [],
  };
}

function diff(prev, cur) {
  if (!prev) return { first: true, changes: [] };
  const ch = [];
  const setDiff = (label, a, b, sev = 'info') => {
    const added = b.filter(x => !a.includes(x));
    const removed = a.filter(x => !b.includes(x));
    if (added.length) ch.push({ field: label, kind: 'added', values: added, severity: sev });
    if (removed.length) ch.push({ field: label, kind: 'removed', values: removed, severity: sev === 'critical' ? 'warn' : 'info' });
  };
  if (prev.deployId !== cur.deployId) ch.push({ field: 'deployId', kind: 'changed', from: prev.deployId, to: cur.deployId, severity: 'warn' });
  else if (prev.htmlHash !== cur.htmlHash) ch.push({ field: 'html', kind: 'changed', severity: 'warn' });
  setDiff('endpoints', prev.endpoints, cur.endpoints, 'warn');
  setDiff('markers', prev.markers, cur.markers, 'warn');
  setDiff('socials', prev.socials, cur.socials, 'info');
  return { first: false, changes: ch };
}

export async function snapshot(url, { state, maxChunkDepth = 3 } = {}) {
  let prev = null;
  if (state && fs.existsSync(state)) { try { prev = JSON.parse(fs.readFileSync(state, 'utf8')); } catch (_) {} }
  const cur = await capture(url, { maxChunkDepth });
  if (cur.error) return { url, error: cur.error, prev };
  const d = diff(prev, cur);
  if (state) fs.writeFileSync(state, JSON.stringify(cur, null, 2));
  return { url, first: d.first, changes: d.changes, snapshot: cur, prevAt: prev && prev.at };
}
