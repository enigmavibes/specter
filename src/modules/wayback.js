import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

export default {
  name: 'wayback',
  summary: 'List historical URLs for a domain from the Wayback Machine (CDX)',
  usage: 'specter wayback <domain> [--limit 500]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const domain = hostOf(target);
    const limit = opts.limit ? +opts.limit : 500;
    log.step(`Wayback Machine URLs for ${c.bold(domain)}`);
    log.status('querying web.archive.org…');

    const api = `http://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}/*&output=json&fl=original&collapse=urlkey&limit=${limit}`;
    let res;
    try { res = await request(api, { timeout: opts.timeout || 25000, maxBytes: 20_000_000 }); }
    catch (e) { log.clearStatus(); log.err(`request failed: ${e.message}`); return { sections: [{ title: `Wayback — ${domain}`, summary: 'lookup failed' }] }; }
    log.clearStatus();

    let rows = [];
    try { rows = JSON.parse(res.body); } catch { rows = []; }
    const urls = rows.slice(1).map((r) => r[0]).filter(Boolean);
    const uniq = [...new Set(urls)];

    // Surface interesting URLs first (params, admin, api, backups, config…)
    const interesting = uniq.filter((u) => /[?=]|admin|api|login|config|backup|\.(json|xml|sql|bak|env|zip|log|txt)(\?|$)/i.test(u));
    log.ok(`${uniq.length} unique URLs (${interesting.length} interesting)`);
    interesting.slice(0, 40).forEach((u) => log.find(c.gray(u)));

    return { sections: [
      { title: `Wayback interesting — ${domain}`, summary: `${interesting.length} of ${uniq.length}`, items: interesting.slice(0, 200) },
    ] };
  },
};
