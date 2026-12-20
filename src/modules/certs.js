import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

export default {
  name: 'certs',
  summary: 'Enumerate subdomains from Certificate Transparency logs (crt.sh)',
  usage: 'specter certs <domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const domain = hostOf(target);
    log.step(`Certificate Transparency for ${c.bold(domain)} ${c.dim('(crt.sh)')}`);
    log.status('querying crt.sh…');

    let res;
    try {
      res = await request(`https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`, { timeout: opts.timeout || 20000, maxBytes: 20_000_000 });
    } catch (e) {
      log.clearStatus();
      log.err(`crt.sh request failed: ${e.message}`);
      return { sections: [{ title: `Certificates — ${domain}`, summary: 'lookup failed' }] };
    }
    log.clearStatus();

    let entries;
    try { entries = JSON.parse(res.body); } catch { entries = []; }
    const set = new Set();
    for (const e of entries) {
      for (const name of String(e.name_value || '').split('\n')) {
        const n = name.trim().toLowerCase().replace(/^\*\./, '');
        if (n && n.endsWith(domain)) set.add(n);
      }
    }
    const subs = [...set].sort();
    if (!subs.length) { log.warn('No certificates found.'); }
    else { log.ok(`${subs.length} unique names found`); subs.forEach((s) => log.item(c.gray(s))); }

    return { sections: [{ title: `Certificate Transparency — ${domain}`, summary: `${subs.length} unique names`, items: subs }] };
  },
};
