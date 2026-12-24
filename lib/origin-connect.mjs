// Fingerprint-preserving origin connector.
//
// Problem: most HTTP clients resolve by HOSTNAME (-> the CDN edge) and have no `--resolve`
// / IP override, so you cannot point a real-browser JA3 at a specific origin IP.
// curl CAN target an IP, but its TLS fingerprint is curl's — which a JA3-gated WAF
// blocks on the sensitive routes (so curl "works" on reads, fails on writes).
//
// Fix: a local HTTP CONNECT proxy that BLIND-PIPES raw TCP. It never terminates or
// re-originates TLS, so your client's genuine ClientHello (JA3/JA4) reaches the chosen
// origin UNCHANGED, while the SNI/Host stay the public name. Point the HTTP layer at it
// via `get(url, { proxy })` and you are talking to the origin IP with your real handshake.
//
// Only hosts present in `hostMap` are redirected; every other CONNECT passes through
// to its real DNS, so the proxy is safe to leave set as WR_PROXY for a mixed run.
import http from 'node:http';
import net from 'node:net';

export async function startForwardProxy(hostMap = {}, { port = 0, host = '127.0.0.1' } = {}) {
  const srv = http.createServer((_req, res) => { res.writeHead(405); res.end('CONNECT only'); });
  srv.on('connect', (req, clientSock, head) => {
    const [h, p] = String(req.url).split(':');
    const dialHost = hostMap[h] || h;
    const dialPort = parseInt(p, 10) || 443;
    const upstream = net.connect(dialPort, dialHost, () => {
      clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) upstream.write(head);
      upstream.pipe(clientSock);
      clientSock.pipe(upstream);
    });
    upstream.on('error', () => clientSock.destroy());
    clientSock.on('error', () => upstream.destroy());
    upstream.on('close', () => clientSock.destroy());   // tear down the pair together —
    clientSock.on('close', () => upstream.destroy());   // no leaked half-open tunnels
  });
  srv.on('clientError', (_e, sock) => { try { sock.destroy(); } catch (_) {} });
  await new Promise((resolve, reject) => { srv.once('error', reject); srv.listen(port, host, resolve); });
  const { port: boundPort } = srv.address();
  return {
    proxyUrl: `http://${host}:${boundPort}`,
    port: boundPort,
    close: () => new Promise(r => srv.close(() => r())),
  };
}

// Convenience: run `fn(proxyUrl)` with a fwd-proxy mapping `host -> ip`, always closing it.
export async function withOrigin(host, ip, fn) {
  const fp = await startForwardProxy({ [host]: ip });
  try { return await fn(fp.proxyUrl); } finally { await fp.close(); }
}
