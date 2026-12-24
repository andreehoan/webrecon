// wr secrets <url> — scan a target's own JS/HTML corpus for leaked credentials. Devs
// routinely hardcode a key into frontend code by mistake; this catches it. Two tiers:
// named-vendor rules (high confidence, always reported) and a generic high-entropy rule
// that only fires next to a key-ish identifier (api_key/secret/token/...) to keep minified
// base64 noise out of the results.
import { harvest } from './harvest.mjs';

// Named-vendor patterns — each match is a real, recognizable credential format.
const RULES = [
  ['aws-access-key-id',   /\b(AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['aws-secret-key',      /\baws_secret_access_key["'\s:=]+([A-Za-z0-9/+]{40})\b/gi],
  ['google-api-key',      /\bAIza[0-9A-Za-z_\-]{35}\b/g],
  ['google-oauth-id',     /\b[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com\b/gi],
  ['firebase-db',         /\bhttps:\/\/[a-z0-9-]+\.firebaseio\.com\b/gi],
  ['stripe-live-secret',  /\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b/g],
  ['stripe-live-pub',     /\bpk_live_[0-9a-zA-Z]{20,}\b/g],
  ['github-token',        /\b(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b/g],
  ['github-pat',          /\bgithub_pat_[0-9A-Za-z_]{60,}\b/g],
  ['slack-token',         /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g],
  ['slack-webhook',       /\bhooks\.slack\.com\/services\/[A-Za-z0-9_/]+/g],
  ['jwt',                 /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
  ['private-key',         /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g],
  ['mapbox-token',        /\bpk\.eyJ[A-Za-z0-9_-]{20,}\b/g],
  ['sendgrid-key',        /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g],
  ['twilio-sid',          /\bAC[0-9a-fA-F]{32}\b/g],
  ['npm-token',           /\bnpm_[0-9A-Za-z]{36}\b/g],
  ['algolia-key',         /\b(?:algolia[^A-Za-z0-9]{0,15})([a-f0-9]{32})\b/gi],
];

// Generic: a key-ish name assigned a long opaque value. Guarded by BOTH a keyword and an
// entropy floor so `var config = "aaaaaaaaaaaa"` and minified identifiers don't trip it.
const GENERIC = /\b(api[_-]?key|secret|token|passwd|password|pwd|auth|access[_-]?token|client[_-]?secret|private[_-]?key|apikey)["'\s]{0,3}[:=]["'\s]{0,3}["']([A-Za-z0-9_\-./+=]{16,80})["']/gi;

function shannon(s) {
  const f = {}; for (const c of s) f[c] = (f[c] || 0) + 1;
  let h = 0; for (const c in f) { const p = f[c] / s.length; h -= p * Math.log2(p); }
  return h;
}
const redact = s => s.length <= 12 ? s.slice(0, 4) + '…' : s.slice(0, 6) + '…' + s.slice(-4);
const ctx = (corpus, idx) => corpus.slice(Math.max(0, idx - 30), idx + 40).replace(/\s+/g, ' ').trim();

export async function secrets(url, { corpus } = {}) {
  if (!corpus) { const h = await harvest(url, { withCorpus: true }); if (h.error) return { url, error: h.error }; corpus = h.corpus; }
  const found = [], seen = new Set();
  const add = (rule, value, idx, entropy) => {
    const k = rule + ':' + value; if (seen.has(k)) return; seen.add(k);
    found.push({ rule, value: redact(value), entropy: entropy != null ? Number(entropy.toFixed(2)) : undefined, context: ctx(corpus, idx) });
  };
  for (const [rule, re] of RULES) for (const m of corpus.matchAll(re)) add(rule, m[1] || m[0], m.index);
  for (const m of corpus.matchAll(GENERIC)) {
    const val = m[2], e = shannon(val);
    if (e >= 3.2 && !/^(?:function|return|undefined|null|true|false)/.test(val)) add(`generic:${m[1].toLowerCase()}`, val, m.index, e);
  }
  return { url, count: found.length, findings: found.sort((a, b) => a.rule.localeCompare(b.rule)) };
}
