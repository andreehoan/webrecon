// wr ratelimit <url> — find the throttle threshold. Fires a controlled burst and reports
// where the target starts blocking (429 / 403 / 503 / a JS bot-challenge), how many requests
// got through first, and whether the block is sticky. Go-time contention intel: how hard can
// you hit an endpoint before it fights back, and does one IP survive it.
//
// This is the NOISIEST verb by design. Only run it against a target you're authorized to
// stress, and on a live op point it through a throwaway proxy (WR_PROXY) — not your clean IP.
import { get } from './lib/http.mjs';
import { pool } from './lib/pool.mjs';

const CHALLENGE = /Vercel Security Checkpoint|Just a moment|challenge-platform|cf-chl|Attention Required|too many requests|rate ?limit(?:ed)?/i;

function classify(r) {
  if (r.status === 429) return '429';
  if (CHALLENGE.test(r.text.slice(0, 3000))) return 'challenge';
  if (r.status === 403) return '403';
  if (r.status === 503) return '503';
  return null;                                   // not a block
}

export async function ratelimit(url, { count = 40, concurrency = 6, method = 'GET', headers, body } = {}) {
  count = Math.min(Math.max(1, count | 0), 500); // probe, not a DoS cannon
  const t0 = Date.now();
  const recs = await pool([...Array(count).keys()], async (i) => {
    const r = await get(url, { method, headers, body, followRedirects: false });
    const kind = classify(r);
    return { i, status: r.status, len: r.body.length, kind, block: !!kind, doneMs: Date.now() - t0 };
  }, concurrency);

  const rows = recs.filter(Boolean).sort((a, b) => a.doneMs - b.doneMs);
  const blocked = rows.filter(x => x.block);
  const first = blocked[0] || null;
  const before = first ? rows.filter(x => !x.block && x.doneMs < first.doneMs).length : rows.filter(x => !x.block).length;
  const sticky = first ? rows.filter(x => x.doneMs >= first.doneMs).every(x => x.block) : false;
  const failed = rows.filter(x => x.status === 0).length;   // transport failures, not blocks
  const hist = {}; for (const x of rows) hist[x.status] = (hist[x.status] || 0) + 1;

  return {
    url, method, sent: count, concurrency,
    ok: rows.length - blocked.length - failed, blocked: blocked.length, failed,
    firstBlock: first ? { afterRequests: before, status: first.status, kind: first.kind, atMs: first.doneMs } : null,
    sticky, statusHistogram: hist,
    verdict: failed > count / 2
      ? `${failed}/${count} requests failed at the transport (status 0) — target unreachable / connection-capped, not a clean rate-limit read`
      : first
      ? `blocked after ~${before} requests → ${first.kind} (${first.status}) at ${first.doneMs}ms, ${sticky ? 'sticky (stayed blocked)' : 'intermittent'}`
      : `no blocking across ${count} requests (${concurrency}-wide) — threshold not reached, push count/concurrency higher`,
  };
}
