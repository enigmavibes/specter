import { Resolver } from 'node:dns/promises';
import { pool } from '../core/pool.js';
import { loadWordlist } from '../core/wordlists.js';
import { hostOf } from '../core/scope.js';

export default {
  name: 'subs',
  summary: 'Brute-force subdomains via DNS resolution against a wordlist',
  usage: 'specter subs <domain> [--wordlist file] [--concurrency 50] [--resolver 1.1.1.1]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const domain = hostOf(target);
    const words = loadWordlist(opts.wordlist, 'subdomains.txt');
    log.step(`Subdomain brute of ${c.bold(domain)} ${c.dim(`(${words.length} words)`)}`);

    const resolver = new Resolver({ timeout: opts.timeout || 4000, tries: 1 });
    if (opts.resolver) resolver.setServers(opts.resolver.split(','));

    const found = [];
    await pool(words, async (w) => {
      const fqdn = `${w}.${domain}`;
      try {
        const a = await resolver.resolve4(fqdn);
        if (a.length) {
          found.push({ subdomain: fqdn, ip: a.join(', ') });
          log.find(`${fqdn.padEnd(34)} ${c.gray(a.join(', '))}`);
        }
      } catch { /* NXDOMAIN */ }
    }, { concurrency: opts.concurrency || 50, rate: opts.rate || 0, onProgress: (d, t) => log.status(`tried ${d}/${t}…`) });

    log.clearStatus();
    found.sort((a, b) => a.subdomain.localeCompare(b.subdomain));
    if (!found.length) log.warn('No subdomains resolved from this wordlist.');
    else log.ok(`${found.length} subdomain${found.length > 1 ? 's' : ''} found`);

    return { sections: [{ title: `Subdomains — ${domain}`, summary: `${found.length} found`, rows: found, columns: ['subdomain', 'ip'] }] };
  },
};
