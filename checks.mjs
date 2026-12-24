// wr checks <url> — request-based misconfiguration probes. All GET, all reading the reply:
// CORS trust, open-redirect, host-header reflection, CRLF injection. Candidates, not proof
// — each finding is "worth a manual look". NOTE: these hit the TARGET; run behind a
// throwaway identity on a bot-hunting target.
import { get, header } from './lib/http.mjs';

const EVIL = 'wrevil.example';
const REDIR_PARAMS = ['redirect','redirect_uri','url','next','return','return_url','returnTo','dest','destination','continue','goto','r','u','target','out','forward'];

export async function checks(url, {} = {}) {
  const findings = [];
  const U = new URL(url);
  const sep = url.includes('?') ? '&' : '?';

  // --- CORS: does the API reflect an arbitrary Origin (and trust its credentials)? ---
  const cors = await get(url, { headers: { origin: `https://${EVIL}` }, followRedirects: false });
  const acao = header(cors, 'access-control-allow-origin');
  const acac = header(cors, 'access-control-allow-credentials');
  if (acao === `https://${EVIL}` || acao === '*')
    findings.push({ type: 'cors', severity: acao === '*' ? 'low' : (acac === 'true' ? 'high' : 'medium'),
      detail: `Access-Control-Allow-Origin: ${acao}${acac === 'true' ? ' + Allow-Credentials: true' : ''}` });

  // --- open redirect: param-based + protocol-relative path payload ---
  for (const p of REDIR_PARAMS) {
    const r = await get(`${url}${sep}${p}=https://${EVIL}/`, { followRedirects: false });
    const loc = header(r, 'location');
    if (/^30[1278]$/.test(String(r.status)) && loc) { try { if (new URL(loc, url).hostname === EVIL) { findings.push({ type: 'open-redirect', severity: 'medium', detail: `?${p}= -> ${loc}` }); break; } } catch (_) {} }
  }

  // --- host-header reflection (cache-poisoning / password-reset poisoning candidate) ---
  const hh = await get(url, { headers: { 'x-forwarded-host': EVIL }, followRedirects: false });
  const hhLoc = header(hh, 'location');
  if ((hhLoc && hhLoc.includes(EVIL)) || (hh.body.length < 200000 && hh.text.includes(EVIL)))
    findings.push({ type: 'host-header', severity: 'medium', detail: `X-Forwarded-Host reflected${hhLoc ? ' in Location' : ' in body'}` });

  // --- CRLF injection: can a header be smuggled through the path/param? ---
  const crlf = await get(`${U.origin}${U.pathname}${sep}wr=1%0d%0aWrinj%3a1`, { followRedirects: false });
  if (header(crlf, 'wrinj')) findings.push({ type: 'crlf', severity: 'high', detail: 'injected Wrinj header reflected in response' });

  return { url, count: findings.length, findings };
}
