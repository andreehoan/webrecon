// wr expose <base> — sweep for files that should never be public, and CONTENT-VALIDATE each
// hit so a SPA's catch-all 200 doesn't read as a finding. A live .git/.env is the highest
// payoff check in the whole toolkit — a leaked repo or secret file is game over.
import { get, header } from './lib/http.mjs';
import { pool } from './lib/pool.mjs';

// path -> validator(body,res): true only when the response really is the sensitive artifact.
const TARGETS = [
  ['/.git/config',            b => /\[core\]|\[remote|\[branch/.test(b)],
  ['/.git/HEAD',              b => /^ref:\s+refs\//.test(b.trim())],
  ['/.git/logs/HEAD',         b => /[0-9a-f]{40}/.test(b)],
  ['/.env',                   b => /^[A-Z0-9_]+=.*/m.test(b) && !/<html/i.test(b)],
  ['/.env.local',             b => /^[A-Z0-9_]+=.*/m.test(b) && !/<html/i.test(b)],
  ['/.env.production',        b => /^[A-Z0-9_]+=.*/m.test(b) && !/<html/i.test(b)],
  ['/config.json',            b => { try { const j = JSON.parse(b); return j && typeof j === 'object'; } catch (_) { return false; } }],
  ['/.aws/credentials',       b => /aws_access_key_id/i.test(b)],
  ['/.DS_Store',              (b, r) => /application\/octet-stream/.test(header(r, 'content-type')) && b.slice(0, 4) === '\x00\x00\x00\x01'],
  ['/.svn/wc.db',             b => /SQLite format 3/.test(b)],
  ['/.hg/requires',           b => /revlogv1|dotencode|store/.test(b)],
  ['/backup.zip',             (b, r) => /application\/zip/.test(header(r, 'content-type')) || b.slice(0, 2) === 'PK'],
  ['/backup.sql',             b => /CREATE TABLE|INSERT INTO|DROP TABLE/i.test(b)],
  ['/dump.sql',               b => /CREATE TABLE|INSERT INTO/i.test(b)],
  ['/.htpasswd',              b => /^[^:\s]+:\$?(?:apr1|2y|1)?\$/m.test(b)],
  ['/phpinfo.php',            b => /<title>PHP Version|phpinfo\(\)/.test(b)],
  ['/server-status',          b => /Apache Server Status|Server uptime/.test(b)],
  ['/actuator/env',           b => { try { const j = JSON.parse(b); return !!(j.propertySources || j.activeProfiles); } catch (_) { return false; } }],
  ['/actuator/health',        b => { try { return !!JSON.parse(b).status; } catch (_) { return false; } }],
  ['/.well-known/security.txt', b => /Contact:/i.test(b)],
  ['/wp-config.php.bak',      b => /DB_PASSWORD|DB_NAME/.test(b)],
  ['/.npmrc',                 b => /_authToken|registry=/.test(b)],
  ['/.dockercfg',             b => /auth"?\s*:/.test(b)],
  ['/docker-compose.yml',     b => /services:|image:/.test(b)],
  ['/.vscode/sftp.json',      b => /"password"|"privateKeyPath"/.test(b)],
];

export async function expose(base, { concurrency = 15 } = {}) {
  const root = base.replace(/\/$/, '');
  const rows = await pool(TARGETS, async ([path, valid]) => {
    const r = await get(root + path, { followRedirects: false });
    if (r.status !== 200 || !r.body.length) return null;
    let ok = false; try { ok = valid(r.text, r); } catch (_) {}
    return ok ? { path, status: r.status, len: r.body.length, ct: header(r, 'content-type').split(';')[0] } : null;
  }, concurrency);
  const hits = rows.filter(Boolean);
  return { base: root, tested: TARGETS.length, count: hits.length, exposed: hits };
}
