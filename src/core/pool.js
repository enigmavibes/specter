/**
 * Run async tasks over a list of items with a concurrency cap and an optional
 * global rate limit (max requests per second). Returns results in input order.
 * Keeps intrusive modules polite by default.
 */
export async function pool(items, worker, { concurrency = 10, rate = 0, onProgress } = {}) {
  const results = new Array(items.length);
  let next = 0;
  let done = 0;
  const minGap = rate > 0 ? 1000 / rate : 0;
  let lastStart = 0;

  const gate = async () => {
    if (!minGap) return;
    const now = Date.now();
    const wait = lastStart + minGap - now;
    lastStart = Math.max(now, lastStart + minGap);
    if (wait > 0) await sleep(wait);
  };

  async function runner() {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      await gate();
      try {
        results[i] = { ok: true, value: await worker(items[i], i) };
      } catch (err) {
        results[i] = { ok: false, error: err };
      }
      done++;
      if (onProgress) onProgress(done, items.length);
    }
  }

  const n = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(Array.from({ length: n }, runner));
  return results;
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
