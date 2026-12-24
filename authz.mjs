// wr authz <url> — authorization / BOLA matrix. Replays ONE request as multiple identities
// (anon, session A, session B) and optionally against a swapped object, then diffs the
// responses. Answers the two questions that matter: is auth actually enforced, and can one
// user read another user's object? Prints the full grid (you can read it) and auto-flags the
// clear cases. GET by default. NOTE: hits the target — throwaway/proxy on a live op.
//
// Model: the URL references identity A's object (e.g. ?wallet=<A's addr>). --cookie-a is A
// (the owner), --cookie-b is B (a different user you also control). Then:
//   NO_AUTH — anon gets the same body A gets  => authentication not enforced
//   BOLA    — B gets the same body A gets     => no object-level authorization
// --swap "from=to" adds A's-object-vs-B's-object as a second column, which both proves the
// endpoint is object-sensitive and shows the properly-scoped contrast.
import crypto from 'crypto';
import { get } from './lib/http.mjs';

const sha1 = b => crypto.createHash('sha1').update(b).digest('hex').slice(0, 12);

export async function authz(url, { cookieA, cookieB, swap, method = 'GET', body, headers = {} } = {}) {
  const identities = [{ name: 'anon', cookie: '' }];
  if (cookieA) identities.push({ name: 'A', cookie: cookieA });
  if (cookieB) identities.push({ name: 'B', cookie: cookieB });

  const objects = [{ name: 'objA', url, body }];
  if (swap && swap.includes('=')) {
    const i = swap.indexOf('='); const from = swap.slice(0, i), to = swap.slice(i + 1);
    objects.push({ name: 'objB', url: url.split(from).join(to), body: body ? body.split(from).join(to) : body });
  }

  const cells = {};
  for (const id of identities) for (const ob of objects) {
    const h = { ...headers }; if (id.cookie) h.cookie = id.cookie;
    const r = await get(ob.url, { method, headers: h, body: ob.body, followRedirects: false, noEnv: true });
    cells[`${id.name}@${ob.name}`] = { status: r.status, len: r.body.length, sha1: sha1(r.body), snip: r.text.slice(0, 80).replace(/\s+/g, ' ') };
  }

  const c = k => cells[k];
  const isData = x => x && x.status >= 200 && x.status < 300 && x.len > 0;
  const near = (a, b) => a && b && Math.abs(a.len - b.len) <= Math.max(8, Math.round(b.len * 0.05));
  const owner = cookieA ? 'A' : (cookieB ? 'B' : null);
  const findings = [];

  for (const ob of objects) {
    const on = ob.name;
    const oc = owner ? c(`${owner}@${on}`) : null, an = c(`anon@${on}`);
    // authentication: does logged-out get the owner's protected data?
    if (isData(oc) && isData(an) && an.sha1 === oc.sha1)
      findings.push({ type: 'NO_AUTH', severity: 'high', detail: `anon == ${owner} on ${on} (${an.status}, ${an.len}b) — auth not enforced` });
    // BOLA: B reads A's object. Only meaningful when there's an auth boundary to cross — if
    // anon already gets the data it's public (NO_AUTH covers it), not broken object-level authz.
    if (owner === 'A' && cookieB) {
      const bc = c(`B@${on}`);
      const anonDenied = an && an.status >= 400;
      // strong only when the endpoint is object-sensitive (A's two objects differ) or single-object
      const sensitive = objects.length < 2 || c('A@objA').sha1 !== c('A@objB').sha1;
      if (anonDenied && isData(oc) && isData(bc) && bc.sha1 === oc.sha1 && sensitive)
        findings.push({ type: 'BOLA', severity: 'high', detail: `B reads A's ${on} — identical body (${bc.status}, ${bc.len}b), no object-level authz` });
      else if (anonDenied && isData(oc) && isData(bc) && near(bc, oc) && sensitive)
        findings.push({ type: 'BOLA?', severity: 'medium', detail: `B's ${on} ~= A's (len ${bc.len} vs ${oc.len}) while anon is ${an.status} — likely reads A's object, verify` });
    }
  }
  if (objects.length === 2 && owner && c(`${owner}@objA`).sha1 === c(`${owner}@objB`).sha1)
    findings.push({ type: 'PARAM_IGNORED', severity: 'info', detail: `swapped object returned an identical body for ${owner} — the id is ignored (not object-scoped)` });

  return { url, method, identities: identities.map(i => i.name), objects: objects.map(o => o.name), cells, findings };
}
