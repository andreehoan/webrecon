// wr tech <url> — identify the stack: framework, server, CDN, WAF, bot-defense, and JS libs
// (with versions where the filename leaks them). A real Wappalyzer ships thousands of
// signatures; this is a curated set covering the common web/crypto-drop stack, extensible
// by adding a row. "They're on Next.js 13 + an outdated lib" tells you what to test.
import { get, header } from './lib/http.mjs';

const uniq = a => [...new Set(a)];

export async function tech(url, {} = {}) {
  const r = await get(url);
  if (!r.ok) return { url, error: r.err };
  const b = r.text, h = r.headers || {};
  const hv = n => header(r, n);
  const setCookie = [].concat(h['set-cookie'] || []).join(' ; ');

  const tech = [], waf = [], bot = [], cdn = [];
  const add = (arr, cond, name) => { if (cond) arr.push(name); };

  // --- framework / app layer (body + headers) ---
  add(tech, /\/_next\/|__NEXT_DATA__|next\/dist/.test(b) || /_next/.test(setCookie), 'Next.js');
  const nextVer = (b.match(/"buildId"|next\/dist\/[^"']*?([0-9]+\.[0-9]+\.[0-9]+)/) && (b.match(/next[@/ ]([0-9]+\.[0-9]+\.[0-9]+)/) || [])[1]);
  add(tech, /__NUXT__|_nuxt\//.test(b), 'Nuxt');
  add(tech, /ng-version="([\d.]+)"/.test(b), 'Angular' + ((b.match(/ng-version="([\d.]+)"/) || [])[1] ? ' ' + b.match(/ng-version="([\d.]+)"/)[1] : ''));
  add(tech, /data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js|__REACT/.test(b), 'React');
  add(tech, /\/@vite\/client|__vite|data-v-[0-9a-f]{8}/.test(b), 'Vue/Vite');
  add(tech, /svelte-[0-9a-z]{6}/.test(b), 'Svelte');
  add(tech, /gatsby|___gatsby/.test(b), 'Gatsby');
  add(tech, /wp-content|wp-includes|wp-json/.test(b), 'WordPress');
  add(tech, /cdn\.shopify\.com|Shopify\./.test(b), 'Shopify');
  add(tech, /X-Powered-By/i.test(JSON.stringify(h)) && /express/i.test(hv('x-powered-by')), 'Express');
  add(tech, /laravel_session/.test(setCookie), 'Laravel');
  add(tech, /csrftoken|django/.test(setCookie), 'Django');
  add(tech, /JSESSIONID/.test(setCookie), 'Java/JSP');
  add(tech, /rails|_session_id/.test(setCookie), 'Ruby on Rails');
  if (nextVer) tech.push('Next.js ' + nextVer);

  // --- server / CDN / hosting (headers) ---
  const server = hv('server');
  add(cdn, /cloudflare/i.test(server) || hv('cf-ray'), 'Cloudflare');
  add(cdn, /vercel/i.test(server) || hv('x-vercel-id') || hv('x-vercel-cache'), 'Vercel');
  add(cdn, /AmazonS3|CloudFront/i.test(server) || hv('x-amz-cf-id'), 'AWS CloudFront/S3');
  add(cdn, /\bAkamai/i.test(server) || hv('x-akamai-transformed'), 'Akamai');
  add(cdn, /Netlify/i.test(server) || hv('x-nf-request-id'), 'Netlify');
  add(cdn, /Fastly/i.test(server) || hv('x-served-by') && /cache/.test(hv('x-served-by')), 'Fastly');

  // --- WAF ---
  add(waf, hv('cf-ray') || /__cf_bm/.test(setCookie), 'Cloudflare WAF');
  add(waf, /AkamaiGHost/i.test(server) || hv('x-akamai-request-id'), 'Akamai Kona');
  add(waf, hv('x-sucuri-id') || hv('x-sucuri-cache'), 'Sucuri');
  add(waf, hv('x-iinfo') || /visid_incap|incap_ses/.test(setCookie), 'Imperva/Incapsula');
  add(waf, /\bBIGipServer/.test(setCookie) || /^TS[0-9a-f]{6,}=/.test(setCookie), 'F5 BIG-IP');
  add(waf, hv('x-amzn-requestid') && /awselb|aws-waf/i.test(setCookie), 'AWS WAF');
  add(waf, hv('x-wallarm'), 'Wallarm');

  // --- bot-defense (same markers harvest uses, extended with header/cookie tells) ---
  add(bot, /datadome/i.test(b) || hv('x-datadome') || /datadome=/.test(setCookie), 'DataDome');
  add(bot, /perimeterx|px-cloud|_px[0-9]?=/.test(b + setCookie), 'PerimeterX/HUMAN');
  add(bot, /turnstile|challenges\.cloudflare/i.test(b), 'Cloudflare Turnstile');
  add(bot, /funcaptcha|arkoselabs/i.test(b), 'Arkose');
  add(bot, /\bhcaptcha\b/i.test(b), 'hCaptcha');
  add(bot, /recaptcha\/(?:api|enterprise)/i.test(b), 'reCAPTCHA');
  add(bot, /kasada|kpsdk/i.test(b), 'Kasada');
  add(bot, /Vercel Security Checkpoint|\/_vercel\/security\/|__vercel_challenge/i.test(b), 'Vercel Security Checkpoint');

  // --- JS libs w/ versions from filenames ---
  const libs = uniq([...b.matchAll(/\/([a-z][a-z0-9.\-]+?)[-.@]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/gi)]
    .map(m => `${m[1]}@${m[2]}`)).filter(x => !/^(?:main|index|app|chunk|bundle|vendor|runtime|polyfill|webpack|page|layout|framework)@/i.test(x)).slice(0, 25);

  return { url, status: r.status, server: server || null, poweredBy: hv('x-powered-by') || null,
    tech: uniq(tech), cdn: uniq(cdn), waf: uniq(waf), botDefense: uniq(bot), libs };
}
