// Identity extraction: pull records out of a JS corpus keyed on the part that SURVIVES
// a rebuild, with the volatile part carried as the value.
//
// The principle: never match the text of one build. Match the thing's IDENTITY, and report
// what MOVED between builds.
//
// Concrete example — x.com's GraphQL queryIds rotate. If a client pins one as a string
// constant (`USER_TWEETS_QID = "HeWHY26ItCfUmm1e6ITjeA/UserTweets"`), then when X rotates it
// the call does not error -- it returns 200 with an empty timeline. A silent break that
// reads as "the account has no tweets". Keying on operationName (stable) with queryId as the
// value (volatile) turns that into "UserTweets moved: <old> -> <new>".

// X ships its operation table inline, roughly:
//   {queryId:"HeWHY26ItCfUmm1e6ITjeA",operationName:"UserTweets",operationType:"query",
//    metadata:{featureSwitches:[...],fieldToggles:[...]}}
// Field order varies between builds, so match the pair in either order rather than
// assuming a layout -- that assumption is exactly the kind that breaks on a rebuild.
const GQL_A = /queryId\s*:\s*["']([A-Za-z0-9_-]{16,})["']\s*,\s*operationName\s*:\s*["']([A-Za-z0-9_]+)["']/g;
const GQL_B = /operationName\s*:\s*["']([A-Za-z0-9_]+)["']\s*,\s*queryId\s*:\s*["']([A-Za-z0-9_-]{16,})["']/g;
// and the plain URL form, which appears in hand-written call sites
const GQL_URL = /\/graphql\/([A-Za-z0-9_-]{16,})\/([A-Za-z0-9_]+)/g;

// The full record, including the per-operation feature set. This matters as much as the
// queryId: X validates `features` per operation, and sending the wrong set is rejected as
// a Strato deserialization error that looks nothing like "your feature list is stale".
// Capturing it means a request can be BUILT from the bundle rather than hand-maintained,
// and a feature-set change is caught by drift like any other move.
const GQL_FULL = /queryId\s*:\s*["']([A-Za-z0-9_-]{16,})["']\s*,\s*operationName\s*:\s*["']([A-Za-z0-9_]+)["']\s*,\s*operationType\s*:\s*["'](\w+)["']\s*,\s*metadata\s*:\s*\{\s*featureSwitches\s*:\s*\[([^\]]*)\]\s*,\s*fieldToggles\s*:\s*\[([^\]]*)\]/g;
const strList = s => (s.match(/["']([A-Za-z0-9_]+)["']/g) || []).map(x => x.slice(1, -1));

// Real-time transports. These are the point of the whole exercise for the X hunt:
// a WebSocket or SSE endpoint that carries timeline events would end the polling.
const WS_URL = /wss:\/\/[a-zA-Z0-9._\-/]+/g;
const WS_CTOR = /new\s+WebSocket\s*\(\s*([^)]{0,120})\)/g;
const SSE_CTOR = /new\s+EventSource\s*\(\s*([^)]{0,120})\)/g;
const STREAMY = /\/(?:live_pipeline|subscriptions?|stream|streaming|events|sse|realtime|firehose|pipeline)\/[a-zA-Z0-9_\-/{}$.]{0,60}/g;

const uniq = a => [...new Set(a)].sort();

// A path with its volatile segments blanked, so /api/user/12345/feed and
// /api/user/67890/feed are ONE identity rather than two arrivals and two departures.
export function pathShape(p) {
  return p
    .replace(/\/[0-9]{4,}(?=\/|$)/g, '/{id}')
    .replace(/\/[0-9a-f]{16,}(?=\/|$)/gi, '/{hash}')
    .replace(/\/[A-Za-z0-9_-]{22,}(?=\/|$)/g, '/{token}');
}

export function extract(corpus) {
  const gql = new Map();   // operationName -> { queryId, sources:Set }
  const addOp = (name, qid, src) => {
    if (!name || !qid) return;
    const cur = gql.get(name) || { queryId: qid, sources: new Set() };
    cur.queryId = qid;
    cur.sources.add(src);
    gql.set(name, cur);
  };
  for (const m of corpus.matchAll(GQL_A)) addOp(m[2], m[1], 'table');
  for (const m of corpus.matchAll(GQL_B)) addOp(m[1], m[2], 'table');
  for (const m of corpus.matchAll(GQL_URL)) addOp(m[2], m[1], 'url');
  // Second pass for the richer record; overlays type + feature set onto the same key.
  for (const m of corpus.matchAll(GQL_FULL)) {
    const cur = gql.get(m[2]) || { queryId: m[1], sources: new Set(['table']) };
    cur.queryId = m[1];
    cur.type = m[3];
    cur.featureSwitches = strList(m[4]);
    cur.fieldToggles = strList(m[5]);
    gql.set(m[2], cur);
  }

  const wsLiterals = uniq([...corpus.matchAll(WS_URL)].map(m => m[0]));
  // A constructor arg that is not a literal (a variable, a template) still tells you a
  // socket EXISTS even when the host is assembled at runtime -- record the expression.
  const wsCtors = uniq([...corpus.matchAll(WS_CTOR)].map(m => m[1].trim().slice(0, 100)));
  const sseCtors = uniq([...corpus.matchAll(SSE_CTOR)].map(m => m[1].trim().slice(0, 100)));
  const streamPaths = uniq([...corpus.matchAll(STREAMY)].map(m => m[0]));

  return {
    graphql: Object.fromEntries([...gql.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([name, v]) => [name, {
        queryId: v.queryId,
        ...(v.type ? { type: v.type } : {}),
        ...(v.featureSwitches ? { featureSwitches: v.featureSwitches } : {}),
        ...(v.fieldToggles ? { fieldToggles: v.fieldToggles } : {}),
        sources: [...v.sources].sort(),
      }])),
    websocket: { literals: wsLiterals, constructors: wsCtors },
    sse: { constructors: sseCtors },
    streamPaths,
  };
}

// ---- noise floor -----------------------------------------------------------------
// Borrowed rule: run the baseline TWICE and treat anything that differs between two
// IDENTICAL runs as noise. Build hashes, cache-busters and per-request nonces all move
// on their own; without subtracting them every drift report cries wolf and stops
// being read, which is worse than not having one.
export function noiseFloor(a, b) {
  const noisy = new Set();
  const ga = a.graphql || {}, gb = b.graphql || {};
  for (const name of new Set([...Object.keys(ga), ...Object.keys(gb)]))
    if ((ga[name] && ga[name].queryId) !== (gb[name] && gb[name].queryId)) noisy.add('graphql:' + name);
  const cmp = (xs, ys, tag) => {
    const sa = new Set(xs || []), sb = new Set(ys || []);
    for (const v of new Set([...sa, ...sb])) if (sa.has(v) !== sb.has(v)) noisy.add(tag + ':' + v);
  };
  cmp(a.websocket?.literals, b.websocket?.literals, 'ws');
  cmp(a.websocket?.constructors, b.websocket?.constructors, 'wsctor');
  cmp(a.sse?.constructors, b.sse?.constructors, 'sse');
  cmp(a.streamPaths, b.streamPaths, 'stream');
  return noisy;
}

// ---- drift -----------------------------------------------------------------------
// Reports what MOVED, not merely that something changed. `noisy` entries are suppressed.
export function drift(lockIdent, nowIdent, noisy = new Set()) {
  const out = { moved: [], added: [], removed: [], featuresChanged: [], transport: { added: [], removed: [] } };
  const lo = lockIdent.graphql || {}, no = nowIdent.graphql || {};
  const setEq = (a, b) => JSON.stringify([...(a || [])].sort()) === JSON.stringify([...(b || [])].sort());
  for (const name of Object.keys(no)) {
    if (noisy.has('graphql:' + name)) continue;
    if (!lo[name]) { out.added.push({ op: name, queryId: no[name].queryId }); continue; }
    if (lo[name].queryId !== no[name].queryId)
      out.moved.push({ op: name, from: lo[name].queryId, to: no[name].queryId });
    // A changed feature set is just as breaking as a changed id, and fails even more
    // opaquely: X rejects it as a Strato deserialization error, which reads like a
    // malformed request rather than "your feature list is out of date".
    if (lo[name].featureSwitches && no[name].featureSwitches &&
        !setEq(lo[name].featureSwitches, no[name].featureSwitches)) {
      const was = new Set(lo[name].featureSwitches), now = new Set(no[name].featureSwitches);
      out.featuresChanged.push({
        op: name,
        added: [...now].filter(x => !was.has(x)),
        removed: [...was].filter(x => !now.has(x)),
      });
    }
  }
  for (const name of Object.keys(lo)) if (!no[name]) out.removed.push({ op: name, queryId: lo[name].queryId });

  const setDiff = (was, now, tag) => {
    const a = new Set(was || []), b = new Set(now || []);
    for (const v of b) if (!a.has(v) && !noisy.has(tag + ':' + v)) out.transport.added.push(tag + ' ' + v);
    for (const v of a) if (!b.has(v) && !noisy.has(tag + ':' + v)) out.transport.removed.push(tag + ' ' + v);
  };
  setDiff(lockIdent.websocket?.literals, nowIdent.websocket?.literals, 'ws');
  setDiff(lockIdent.websocket?.constructors, nowIdent.websocket?.constructors, 'wsctor');
  setDiff(lockIdent.sse?.constructors, nowIdent.sse?.constructors, 'sse');
  setDiff(lockIdent.streamPaths, nowIdent.streamPaths, 'stream');
  return out;
}

export function driftIsEmpty(d) {
  return !d.moved.length && !d.added.length && !d.removed.length
      && !(d.featuresChanged || []).length
      && !d.transport.added.length && !d.transport.removed.length;
}

// Build the `features` object X expects for one operation, straight from the bundle's own
// metadata. Hand-maintained feature lists are the second-most-common silent break here
// (the first is a rotated queryId), and both are avoidable by reading them from source.
// verified_phone_label_enabled is the one switch X ships false; everything else is on.
export function featuresFor(op, { falseSwitches = ['verified_phone_label_enabled'] } = {}) {
  if (!op || !op.featureSwitches) return null;
  const f = {};
  for (const s of op.featureSwitches) f[s] = !falseSwitches.includes(s);
  return f;
}

export function fieldTogglesFor(op) {
  if (!op || !op.fieldToggles) return null;
  const t = {};
  for (const s of op.fieldToggles) t[s] = false;
  return t;
}
