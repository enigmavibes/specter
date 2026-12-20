import { request } from '../core/http.js';
import { pool } from '../core/pool.js';
import { URL } from 'node:url';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

export default {
  name: 'spider',
  summary: 'Crawl same-origin links to map a site (depth-limited)',
  usage: 'specter spider <url> [--depth 2] [--concurrency 10]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const start = normalize(target);
    const origin = new URL(start).origin;
    const maxDepth = opts.depth || 2;
    const cap = 600;
    log.step(`Spidering ${c.bold(origin)} ${c.dim(`(depth ${maxDepth})`)}`);

    const seen = new Set([start]);
    let frontier = [start];
    const pages = [];

    for (let depth = 0; depth <= maxDepth && frontier.length; depth++) {
      const results = await pool(frontier, async (url) => {
        try {
          const res = await request(url, { timeout: opts.timeout || 10000, maxBytes: 2_000_000 });
          const links = [];
          for (const m of res.body.matchAll(/(?:href|src)=["']([^"'#]+)["']/gi)) {
            try { const u = new URL(m[1], url); u.hash = ''; if (u.origin === origin) links.push(u.toString()); } catch { /* skip */ }
          }
          return { url, status: res.status, type: (res.headers['content-type'] || '').split(';')[0], links };
        } catch { return { url, status: 'ERR', type: '', links: [] }; }
      }, { concurrency: opts.concurrency || 10, rate: opts.rate || 0, onProgress: (d, t) => log.status(`depth ${depth}: ${d}/${t}…`) });
      log.clearStatus();

      const nextSet = new Set();
      for (const r of results) {
        const page = r.value; if (!page) continue;
        pages.push({ url: page.url, status: page.status, type: page.type });
        log.find(`${String(page.status).padEnd(4)} ${c.gray(page.url.replace(origin, '') || '/')}`);
        for (const l of page.links) if (!seen.has(l) && seen.size < cap) { seen.add(l); nextSet.add(l); }
      }
      frontier = [...nextSet];
    }

    log.plain(''); log.ok(`${pages.length} pages crawled, ${seen.size} unique URLs found`);
    return { sections: [{ title: `Spider — ${origin}`, summary: `${pages.length} pages`, rows: pages, columns: ['status', 'type', 'url'] }] };
  },
};
