import { request } from '../core/http.js';

function base(t) {
  let u = /^https?:\/\//i.test(t) ? t : 'https://' + t;
  return u.replace(/\/+$/, '');
}

export default {
  name: 'robots',
  summary: 'Read robots.txt and sitemap.xml to surface hidden paths (passive)',
  usage: 'specter robots <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const root = base(target);
    log.step(`robots.txt & sitemap — ${c.bold(root)}`);
    const timeout = opts.timeout || 10000;

    const disallow = [];
    const sitemaps = [];
    try {
      const r = await request(`${root}/robots.txt`, { timeout, maxBytes: 200_000 });
      if (r.status === 200 && /disallow|allow|sitemap|user-agent/i.test(r.body)) {
        for (const line of r.body.split(/\r?\n/)) {
          const d = line.match(/^\s*Disallow:\s*(\S+)/i);
          const s = line.match(/^\s*Sitemap:\s*(\S+)/i);
          if (d && d[1] !== '/') disallow.push(d[1]);
          if (s) sitemaps.push(s[1]);
        }
        log.ok(`robots.txt: ${disallow.length} Disallow entries, ${sitemaps.length} sitemaps`);
        [...new Set(disallow)].slice(0, 40).forEach((p) => log.find(c.gray(p)));
      } else { log.info('No robots.txt (or empty).'); }
    } catch (e) { log.warn(`robots.txt failed: ${e.message}`); }

    // fall back to the default sitemap location
    if (!sitemaps.length) sitemaps.push(`${root}/sitemap.xml`);
    const urls = [];
    for (const sm of sitemaps.slice(0, 3)) {
      try {
        const r = await request(sm, { timeout, maxBytes: 2_000_000 });
        if (r.status === 200) for (const m of r.body.matchAll(/<loc>([^<]+)<\/loc>/gi)) urls.push(m[1].trim());
      } catch { /* ignore */ }
    }
    const uniq = [...new Set(urls)];
    if (uniq.length) { log.ok(`sitemap: ${uniq.length} URLs`); uniq.slice(0, 20).forEach((u) => log.item(c.gray(u))); }

    return { sections: [
      { title: `robots.txt — ${root}`, summary: `${disallow.length} Disallow`, items: [...new Set(disallow)].slice(0, 200) },
      ...(uniq.length ? [{ title: `Sitemap URLs — ${root}`, summary: `${uniq.length} URLs`, items: uniq.slice(0, 200) }] : []),
    ] };
  },
};
