// wr takeover <host...> — subdomain-takeover detector. A host whose CNAME points at a
// third-party service that's been de-provisioned (deleted Heroku app, unclaimed S3 bucket,
// dead GitHub Pages) can be re-claimed by anyone — and then served from the target's own
// domain. Two signals combined: the CNAME points at a known-fingerprintable provider, AND
// the live response carries that provider's "unclaimed" page (or the CNAME is NXDOMAIN).
import { get } from './lib/http.mjs';
import { lookup, cnameTarget } from './lib/dns.mjs';
import { pool } from './lib/pool.mjs';

// Curated from can-i-take-over-xyz. `nxdomain:true` = vulnerable when the CNAME target
// itself no longer resolves; otherwise a body-fingerprint match is required.
const FP = [
  { name: 'github-pages', cname: /\.github\.io$/,            body: /There isn't a GitHub Pages site here|404.*not.*found/i },
  { name: 'heroku',       cname: /\.herok(?:uapp|dns)\.com$/, body: /No such app|herokucdn\.com\/error-pages\/no-such-app/i },
  { name: 'aws-s3',       cname: /s3[.-].*amazonaws\.com$/,   body: /NoSuchBucket|The specified bucket does not exist/i },
  { name: 'azure',        cname: /\.(?:azurewebsites\.net|cloudapp\.net|trafficmanager\.net|blob\.core\.windows\.net)$/, body: /404 Web Site not found|The specified blob does not exist/i, nxdomain: true },
  { name: 'shopify',      cname: /\.myshopify\.com$/,         body: /Sorry, this shop is currently unavailable/i },
  { name: 'fastly',       cname: /\.fastly\.net$/,            body: /Fastly error: unknown domain/i },
  { name: 'pantheon',     cname: /\.pantheonsite\.io$/,       body: /The gods are wise, but do not know of the site/i },
  { name: 'surge',        cname: /\.surge\.sh$/,              body: /project not found/i },
  { name: 'bitbucket',    cname: /\.bitbucket\.io$/,          body: /Repository not found/i },
  { name: 'netlify',      cname: /\.netlify\.(?:app|com)$/,   body: /Not Found - Request ID|no such (?:app|site)/i, nxdomain: true },
  { name: 'wordpress',    cname: /\.wordpress\.com$/,         body: /Do you want to register/i },
  { name: 'ghost',        cname: /\.ghost\.io$/,              body: /Site unavailable|Failed to resolve/i, nxdomain: true },
  { name: 'zendesk',      cname: /\.zendesk\.com$/,           body: /Help Center Closed/i },
  { name: 'readthedocs',  cname: /\.readthedocs\.io$/,        body: /404.*not.*found|Maze/i, nxdomain: true },
  { name: 'unbounce',     cname: /\.unbouncepages\.com$/,     body: /The requested URL was not found on this server/i },
  { name: 'tumblr',       cname: /\.domains\.tumblr\.com$/,   body: /Whatever you were looking for doesn't currently exist/i },
  { name: 'wix',          cname: /\.wixdns\.net$/,            body: /Error ?ConnectingTo ?Backend|Looks Like This Domain Isn't Connected/i },
  { name: 'aws-cloudfront', cname: /\.cloudfront\.net$/,      body: /Bad request|ERROR: The request could not be satisfied/i, nxdomain: true },
];

export async function takeover(hosts, { concurrency = 20 } = {}) {
  const results = await pool([...new Set(hosts.map(h => h.trim().toLowerCase()).filter(Boolean))], async (host) => {
    const rec = await lookup(host);
    const tgt = cnameTarget(rec);
    if (!tgt) return { host, status: 'no-cname' };
    const fp = FP.find(f => f.cname.test(tgt));
    if (!fp) return { host, cname: tgt, status: 'cname-not-fingerprinted' };
    // Does the CNAME target still resolve? (dangling = the pointed-at resource is gone)
    const tgtRec = await lookup(tgt);
    const page = await get(`https://${host}/`, { followRedirects: true });
    const bodyMatch = fp.body.test(page.text);
    const vulnerable = bodyMatch || (fp.nxdomain && tgtRec.nxdomain);
    return { host, cname: tgt, provider: fp.name, httpStatus: page.status,
      cnameResolves: tgtRec.resolves, bodyFingerprint: bodyMatch,
      status: vulnerable ? 'VULNERABLE' : 'points-to-provider-but-claimed' };
  }, concurrency);
  const rows = results.filter(Boolean);
  return { tested: rows.length, vulnerable: rows.filter(r => r.status === 'VULNERABLE'), all: rows };
}
