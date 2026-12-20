import { request } from '../core/http.js';
import { pool } from '../core/pool.js';
import { loadWordlist } from '../core/wordlists.js';
import { hostOf } from '../core/scope.js';

function baseUrl(t) {
  if (/^https?:\/\//i.test(t)) return t.replace(/\/+$/, '');
  return 'http://' + t.replace(/\/+$/, '');
}

export default {
  name: 'vhost',
  summary: 'Discover virtual hosts by brute-forcing the Host header',
  usage: 'specter vhost <url|ip> --domain example.com [--wordlist file]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = baseUrl(target);
    const domain = opts.domain || hostOf(target);
    const words = loadWordlist(opts.wordlist, 'subdomains.txt');
    log.step(`Virtual host discovery on ${c.bold(url)} ${c.dim(`for *.${domain}`)}`);

    // Baseline with a host that almost certainly doesn't exist.
    let baseLen = -1, baseStatus = -1;
    try {
      const b = await request(url, { headers: { host: `specter-nope-${Date.now()}.${domain}` }, timeout: opts.timeout || 8000, maxRedirects: 0 });
      baseLen = b.body.length; baseStatus = b.status;
      log.info(`Baseline: HTTP ${baseStatus}, ${baseLen} bytes`);
    } catch (e) { log.warn(`no baseline: ${e.message}`); }

    const hits = [];
    await pool(words, async (w) => {
      const host = `${w}.${domain}`;
      try {
        const res = await request(url, { headers: { host }, timeout: opts.timeout || 8000, maxRedirects: 0 });
        const diff = res.status !== baseStatus || Math.abs(res.body.length - baseLen) > 48;
        if (diff) { hits.push({ vhost: host, status: res.status, size: res.bytes }); log.find(`${host.padEnd(34)} ${c.gray(`HTTP ${res.status}, ${res.bytes}b`)}`); }
      } catch { /* ignore */ }
    }, { concurrency: opts.concurrency || 30, rate: opts.rate || 0, onProgress: (d, t) => log.status(`tried ${d}/${t}…`) });

    log.clearStatus();
    if (!hits.length) log.warn('No distinct virtual hosts found.');
    else log.ok(`${hits.length} candidate vhost(s)`);
    return { sections: [{ title: `Virtual hosts — ${url}`, summary: `${hits.length} found`, rows: hits, columns: ['vhost', 'status', 'size'] }] };
  },
};
