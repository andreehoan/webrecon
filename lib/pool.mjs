// Bounded-concurrency async map. Recon sweeps hit hundreds of hosts; without a cap you
// either open 500 sockets at once (the client chokes, the target rate-limits you) or go fully
// serial (slow). A worker that throws is captured as {error} in that slot — the whole
// sweep never rejects, matching lib/http.mjs's never-throw contract.
export async function pool(items, worker, concurrency = 20) {
  const results = new Array(items.length);
  let next = 0;
  const runner = async () => {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      try { results[i] = await worker(items[i], i); }
      catch (e) { results[i] = { error: String(e).slice(0, 120) }; }
    }
  };
  await Promise.all(
    Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, runner)
  );
  return results;
}
