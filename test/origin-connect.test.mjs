// The blind-pipe forward-proxy must (a) redirect a CONNECT for a MAPPED host to the
// mapped IP, (b) relay bytes untouched (never terminate TLS — that byte-fidelity is what
// preserves the client's real JA3), and (c) pass an UNmapped host through to its own DNS.
// Offline: local echo/responder servers stand in for origins, so no network is needed.
// Runs standalone (`node test/origin-connect.test.mjs`) and self-exits so a stray socket
// can't hang a CI drain.
import net from 'node:net';
import assert from 'node:assert';
import { startForwardProxy } from '../lib/origin-connect.mjs';

const hardStop = setTimeout(() => { console.error('FAIL: timeout'); process.exit(1); }, 8000);

function connectThrough(proxyPort, connectTo, send) {
  return new Promise((resolve, reject) => {
    const c = net.connect(proxyPort, '127.0.0.1', () => c.write(`CONNECT ${connectTo} HTTP/1.1\r\nHost: ${connectTo}\r\n\r\n`));
    let established = false, pre = '';
    const done = body => { resolve(body); c.destroy(); };
    c.on('data', d => {
      if (established) return done(d.toString());
      pre += d.toString();
      const i = pre.indexOf('\r\n\r\n');
      if (i < 0) return;                                  // CONNECT response not complete yet
      assert.match(pre.slice(0, i), /200 Connection Established/);
      established = true;
      const rest = pre.slice(i + 4);                      // bytes that rode in WITH the 200
      if (send) c.write(send);
      if (rest) done(rest);                               // unsolicited body already arrived
    });
    c.on('error', reject);
  });
}

async function run() {
  // (a)+(b) mapped host -> mapped IP, bytes verbatim
  const echo = net.createServer(s => s.pipe(s));
  await new Promise(r => echo.listen(0, '127.0.0.1', r));
  const fp1 = await startForwardProxy({ 'api.example.test': '127.0.0.1' });
  const rt = await connectThrough(fp1.port, `api.example.test:${echo.address().port}`, 'PING-123');
  assert.strictEqual(rt, 'PING-123');
  await fp1.close(); await new Promise(r => echo.close(r));

  // (c) unmapped host passes through to its real target
  const dest = net.createServer(s => s.end('OTHER'));
  await new Promise(r => dest.listen(0, '127.0.0.1', r));
  const fp2 = await startForwardProxy({ 'mapped.test': '10.255.255.1' });
  const body = await connectThrough(fp2.port, `127.0.0.1:${dest.address().port}`, null);
  assert.ok(body.includes('OTHER'));
  await fp2.close(); await new Promise(r => dest.close(r));

  clearTimeout(hardStop);
  console.log('PASS: origin-connect — mapped redirect + byte-fidelity + pass-through');
  process.exit(0);
}
run().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
