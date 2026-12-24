# web-re-toolkit

Request-based **website** reconnaissance. One small, dependency-light Node CLI that maps a
site's attack surface from the outside — **transport-only: no browser, no headless Chrome,
no CDP.** Find the hosts, read what the app's own JS bundles expose, and flag what's worth a
closer look.

It's the kind of thing you'd otherwise stitch together from a dozen tools
(subfinder + httpx + a bundle scraper + gf + a takeover checker + a change monitor). Here
it's ~20 composable verbs over one never-throwing HTTP layer, so you can also `import` any
module into a scratch script for a bespoke sweep.

> ⚠️ **Authorized use only.** Several verbs send real traffic to the target (they're marked
> `*`). Only run those against systems you own or are explicitly authorized to test (your own
> sites, a bug-bounty program within its stated scope, a pentest with a signed SOW). The
> passive verbs (`subs`/`urls`/`tech`/`harvest`/`secrets`/`pivot`) touch only third-party
> archives/aggregators, not the target — but you're still responsible for how you use what
> they surface.

## Install

```bash
git clone <this-repo> web-re-toolkit && cd web-re-toolkit
node cli.mjs <command> ...        # Node 18+ (uses built-in fetch)
# optional: npm link   ->   wr <command> ...
```

No install step and no runtime dependencies for the core — it runs on a stock Node 18+.
(An optional TLS backend has its own install; see below.)

## Bring your own TLS  ← read this

By default the toolkit uses Node's built-in `fetch`. That's fine for archives, passive
aggregators, plain SPAs and public JSON APIs.

**But many sites now fingerprint the TLS/HTTP-2 handshake itself (JA3/JA4, Akamai H2
fingerprinting), not just the User-Agent.** Against a Cloudflare / Vercel / DataDome /
PerimeterX-fronted target, Node's `fetch` carries a non-browser handshake that these filters
can block no matter what headers you send. To get past that you need a client that reproduces
a *real browser's* handshake.

This toolkit deliberately **does not bundle one** — you pick and wire in your own through a
tiny adapter seam. Good options:

| Client | Lang | Notes |
|---|---|---|
| [bogdanfinn/tls-client](https://github.com/bogdanfinn/tls-client) | Go | The reference impl. Ships a shared library + a standalone HTTP-API server you can call from anything. |
| [node-tls-client](https://github.com/Sahil1337/node-tls-client) | Node | A `fetch`-like wrapper over bogdanfinn's shared lib. Easiest if you want to stay in Node. |
| [wreq / rnet](https://github.com/0x676e67/rnet) | Python | Rust-backed browser impersonation; call it via the HTTP-API pattern or a small shim. |
| [curl-impersonate](https://github.com/lwthiker/curl-impersonate) | C | Patched curl/libcurl with browser JA3s; shell out to it from an adapter. |

### The adapter contract

Set `WR_HTTP_ADAPTER` to a module that exports one function:

```js
// myadapter.mjs
export async function request({ url, method, headers, body, proxy, timeout, followRedirects }) {
  // ... do the request with your TLS client ...
  return {
    status,                         // number
    headers,                        // { [lowercaseName]: string | string[] }
    body,                           // Buffer
    url,                            // final URL after redirects
  };
  // Throw ONLY on a transport failure. An HTTP 403/429/5xx is a normal result — return it.
}
```

```bash
export WR_HTTP_ADAPTER="$PWD/adapters/myadapter.mjs"
node cli.mjs harvest https://target.example/   # now with a real-browser handshake
```

A complete, working reference for node-tls-client is in
[`adapters/node-tls-client.example.mjs`](adapters/node-tls-client.example.mjs) — copy it, drop
the `.example`, `npm i node-tls-client`, point `WR_HTTP_ADAPTER` at it, done.

Everything else in the toolkit is unchanged — only the handshake swaps. `WR_UA` overrides the
User-Agent; `WR_CHROME=0` sends bare headers instead of the full Chrome header set/order.

## Commands

Grouped by recon phase — `find hosts → read what they expose → flag what's exploitable`.

### DISCOVER — find hosts + URLs
| Command | What it does |
|---|---|
| `wr subs <apex> [--probe] [--json]` | **Passive** subdomain discovery via CT logs + passive-DNS + archives (crt.sh, certspotter, subdomain.center, hackertarget, OTX, RapidDNS, Anubis, Wayback; VirusTotal/Chaos/SecurityTrails when keyed). `--probe` classifies each live host + fingerprints shared backends. |
| `wr origin <apex> [--host h] [--scan cidr] [--write path] [--health sig] [--json]` | **CDN origin unmasking.** A non-CF subdomain pivot + (opt-in) SNI-spoof scan of a provider range, then validate each candidate IP: TLS-cert match (does it name the apex?) + an HTTP read pinned to that IP via a blind CONNECT forward-proxy that keeps the public Host/SNI. Finds a Cloudflare edge-bypass path. `--scan` is active/noisy. |
| `wr urls <apex> [--ext] [--json]` | Historical URL mining from Wayback + Common Crawl + OTX + urlscan.io. Dedupes by path-shape, classifies query params (redirect/ssrf/lfi/sqli/xss/ssti candidates). Hits the archives, not the target. |
| `wr resolve <host...> [--wordlist f]` | Mass DNS resolution (A/CNAME) — turn a big candidate list into the few that exist. |
| `wr permute <apex> [seed...]` | Generate subdomain permutations from known names (`api`→`api-dev`/`api2`) + resolve them. |
| `wr pivot <url> [--json]` | Shodan-style mmh3 favicon hash + reused analytics/verification IDs → find the org's other hosts. Auto-pivots if `WR_SHODAN_KEY` is set. |

### READ — what the app exposes
| Command | What it does |
|---|---|
| `wr harvest <url> [--out dir] [--maps] [--no-chunks] [--depth N] [--max-assets N] [--json]` | Fetch page + every same-origin JS/CSS chunk, regex the corpus for `/api/*` endpoints + fetch/axios call-sites, hosts, `NEXT_PUBLIC_/VITE_/REACT_APP_` env vars, GraphQL ops, real-time transports, and bot-vendor markers. **Follows dynamic `import()` chunks by default** (BFS the chunk graph) — a Vite/webpack SPA names only its entry bundle in HTML and pulls the real app in via `import()`, so entry-only scanning returns a false zero; `--no-chunks` restores entry-only, `--depth`/`--max-assets` bound the walk. Never a silent zero: `warnings[]` distinguishes "nothing here" from "N imports not followed" from "URLs built at runtime". Splits **first-party** hosts from bundled third-party noise. `--maps` reconstructs original source from leaked `.js.map` files. |
| `wr secrets <url> [--json]` | Scan the harvested JS corpus for leaked credentials — named-vendor rules (AWS/GCP/Stripe/GitHub/Slack/JWT/private-key/…) + a generic entropy rule guarded by a key-ish identifier. |
| `wr params <url> [--wordlist f]` | Hidden GET-parameter discovery by reflection + response-delta vs a clean baseline. |
| `wr fuzz <base> [--wordlist f] [--ext a,b] [--fc N] [--fs N]` | Content brute-force with soft-404 calibration (auto-subtracts the target's wildcard/challenge response). |

### SIGNAL — what's exploitable
| Command | What it does |
|---|---|
| `wr takeover <host...>` | Dangling-CNAME subdomain-takeover detection (CNAME → known de-provisioned provider + fingerprint-body / NXDOMAIN match). |
| `wr checks <url>` | CORS / open-redirect / host-header-reflection / CRLF probes — all GET, reading the reply. |
| `wr expose <base>` | Content-validated sensitive-file sweep (`.git`, `.env`, backups, source maps, actuator, …) — validates body so a SPA's catch-all 200 isn't a false hit. |
| `wr tech <url>` | Stack + CDN + WAF + bot-defense fingerprint (Next/Nuxt/React/Vue…, Cloudflare/Akamai/Imperva/F5…, DataDome/PX/Turnstile/Vercel-Checkpoint, JS libs w/ versions). |
| `wr authz <url> --cookie-a C [--cookie-b C] [--swap from=to]` | **AuthN / BOLA matrix.** Replays one request as anon vs session A vs session B (and an optional swapped object), diffs the responses. Flags auth-not-enforced (anon gets protected data) and BOLA (B reads A's object). |
| `wr ratelimit <url> [--count N] [--concurrency N]` | **Throttle-threshold burst.** Fires a controlled burst and reports where the target starts blocking (429 / 403 / 503 / JS challenge), how many got through first, and whether it's sticky. Noisiest verb — proxy it. |

### Authenticated recon

Bring a session cookie (grab it from your browser's devtools) and carry it into **any** verb:

```bash
export WR_COOKIE='session=…'
wr probe https://api.target.example --wordlist gated.txt   # 401 -> 200 on gated routes
```

`--cookie "<session>"` / `WR_COOKIE` and `--header "x-csrf-token:…"` / `WR_HEADERS` are
env-injected in `lib/http.mjs`, so `harvest`, `probe`, `checks`, etc. all run authenticated
with zero per-module changes.

### PROBE / MONITOR
| Command | What it does |
|---|---|
| `wr probe <base> [paths...] [--wordlist f] [--no-json-retry]` | GET each path, report status/len/content-type/redirect/short-body. On an SPA catch-all (a route that 200s with the index shell), it **re-requests asking for JSON** so a header-gated API surfaces its real reply (`401`/`403`/JSON) instead of the shell — rows tagged `[SPA-shell]` / `[json-retry hit]`. |
| `wr snapshot <url> --state f.json [--depth N]` | Harvest and **diff against the saved state**: prints only what changed — a new endpoint, a redeploy, bot-defense appearing, a new social link. First run records the baseline. The reusable core of a per-site watcher — point a loop at it. |
| `wr ingress <path> <host...>` | Same path across N hostnames, diff bodies by sha1 → identical = shared backend behind different ingress (WAF-bypass candidate). |
| `wr watch <config.json> [--state f] [--webhook u]` | Config-driven snapshot+diff of a target (subdomains, deploy-id/endpoint set, tracked JSON fields, per-array-item fields, host+CF state, content hash). Run in a loop; alerts on change + **bot-defense appearing**. Optional `--webhook` posts a Discord/Slack-style `{content}` payload. |
| `wr lock <url> [--out f] [--runs 2]` | Pin a rebuild-survivable identity (GraphQL ops keyed on operationName, transports) with a measured noise floor. |
| `wr drift <lock.json> [url]` | Report what MOVED since the lock (rotated queryId, changed feature-set, transport add/remove); exit 2 if anything did. |

`wr get <url> [--head] [--json]` is a raw one-shot fetch through the configured HTTP layer — handy for testing an adapter.

Optional API keys: `WR_VT_KEY` / `WR_CHAOS_KEY` / `WR_ST_KEY` (subs), `WR_SHODAN_KEY` (pivot).

## Recommended flow (least-noisy first)

1. `wr subs target.example --probe` + `wr urls target.example` — **passive**, no/low traffic to the target. Real hosts, shared backends, forgotten endpoints.
2. `wr harvest https://target.example/ --out ./dump` — pull the bundles, read every endpoint the app can call (gated or not); `--maps` if source maps leak.
3. `wr tech` + `wr expose` + `wr takeover` — cheap signal: stack/WAF, exposed files, dangling subdomains.
4. `wr probe` / `wr params` / `wr fuzz` / `wr checks` / `wr authz` — targeted active probing on the endpoints worth it.
5. `wr ingress /api/health <hosts...>` — alternate ingress to the same backend.

## Design notes

- **Passive-first.** `subs`/`urls` touch only third-party aggregators/archives — they never
  tip off the target's bot-defense. Do them before anything that hits the target directly.
- **Never throws per-request.** `lib/http.get` returns `{ok:false,status:0}` on transport
  failure so you can sweep hundreds of targets without babysitting try/catch.
- **First-party over noise.** `harvest` separates the target's own infra from bundled
  third-party SDKs (analytics, and on web3 apps the viem/wagmi chain-list) that swamp `hosts`.
- **Modules are importable.** Each `*.mjs` exports one async fn over `lib/http.mjs` —
  compose them in a scratch script for a bespoke sweep.

## Gotchas

- **The `*` verbs send real traffic to the target** (`origin --scan`/`probe`/`params`/`fuzz`/
  `checks`/`ingress`/`expose`/`authz`/`ratelimit`). On a bot-defended target, route them
  through a proxy (`--proxy` / `WR_PROXY`) rather than the IP you need clean — a full-volume
  audit can arm a JS interstitial (e.g. Vercel's Security Checkpoint) that a request-based
  client can't solve, against your origin IP. `subs`/`urls`/`tech`/`harvest`/`secrets`/`pivot`
  are read-only/passive and safe.
- **Proxies + native fetch.** Node's built-in `fetch` has no proxy support, so `--proxy` with
  the default backend throws loudly rather than silently leaking your real IP. Use a
  proxy-capable `WR_HTTP_ADAPTER` (node-tls-client and bogdanfinn both support proxies) when
  you need to proxy.
- **JA3-gated routes need a real TLS backend.** `origin`'s write-path validation and any
  target that blocks on the handshake only behave correctly once you've wired `WR_HTTP_ADAPTER`
  (see *Bring your own TLS*). Reads + cert matching work on plain fetch.
- **Windows Git Bash mangles leading-slash args** (`/robots.txt` → `C:/Program Files/Git/…`).
  Pass full URLs, or prefix the command with `MSYS_NO_PATHCONV=1`. PowerShell is unaffected.

## License

MIT — see [LICENSE](LICENSE).
