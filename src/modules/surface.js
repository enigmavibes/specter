import { Resolver } from 'node:dns/promises';
import { request } from '../core/http.js';
import { pool } from '../core/pool.js';
import { loadWordlist } from '../core/wordlists.js';
import { hostOf } from '../core/scope.js';

const TECH = [
  ['WordPress', (h, b) => /wp-content|wp-includes/i.test(b)],
  ['Next.js', (h) => 'x-nextjs-cache' in h],
  ['React', (h, b) => /data-reactroot|__NEXT_DATA__/i.test(b)],
  ['Cloudflare', (h) => 'cf-ray' in h || /cloudflare/i.test(h.server || '')],
  ['nginx', (h) => /nginx/i.test(h.server || '')],
  ['Apache', (h) => /apache/i.test(h.server || '')],
  ['PHP', (h) => /php/i.test(h['x-powered-by'] || '')],
  ['Vercel', (h) => 'x-vercel-id' in h],
];

async function probe(host, timeout) {
  for (const scheme of ['https://', 'http://']) {
    try {
      const res = await request(scheme + host, { timeout, maxBytes: 300_000 });
      const title = (res.body.match(/<title[^>]*>([^<]*)<\/title>/i) || [, ''])[1].trim().slice(0, 60);
      const tech = TECH.filter(([, t]) => { try { return t(res.headers, res.body); } catch { return false; } }).map(([n]) => n);
      return { scheme: scheme.replace('://', ''), status: res.status, title, server: res.headers.server || '', tech: tech.join(', ') };
    } catch { /* try next scheme */ }
  }
  return null;
}

export default {
  name: 'surface',
  summary: 'Map a domain\'s attack surface: subdomains → resolve → live web hosts → tech',
  usage: 'specter surface <domain> [--brute] [--concurrency 40]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const domain = hostOf(target);
    log.step(`Attack surface — ${c.bold(domain)}`);

    // 1. Subdomains from Certificate Transparency (passive), + optional DNS brute
    const subs = new Set([domain]);
    log.status('gathering subdomains from crt.sh…');
    try {
      const res = await request(`https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`, { timeout: opts.timeout || 20000, maxBytes: 20_000_000 });
      for (const e of JSON.parse(res.body)) for (const n of String(e.name_value || '').split('\n')) {
        const h = n.trim().toLowerCase().replace(/^\*\./, '');
        if (h.endsWith(domain)) subs.add(h);
      }
    } catch { /* crt.sh unavailable */ }
    log.clearStatus();
    log.ok(`${subs.size} candidate subdomains from certificates`);

    if (opts.brute) {
      const words = loadWordlist(opts.wordlist, 'subdomains.txt');
      words.forEach((w) => subs.add(`${w}.${domain}`));
      log.info(`+ ${words.length} from brute wordlist`);
    }

    // 2. Resolve
    const resolver = new Resolver({ timeout: opts.timeout || 4000, tries: 1 });
    if (opts.resolver) resolver.setServers(opts.resolver.split(','));
    const live = [];
    log.step(`Resolving ${subs.size} hosts`);
    await pool([...subs], async (h) => {
      try { const a = await resolver.resolve4(h); if (a.length) live.push({ host: h, ip: a[0] }); } catch { /* nxdomain */ }
    }, { concurrency: opts.concurrency || 40, rate: opts.rate || 0, onProgress: (d, t) => log.status(`resolved ${d}/${t}…`) });
    log.clearStatus();
    log.ok(`${live.length} resolve to an IP`);

    // 3. Probe web
    log.step(`Probing ${live.length} hosts over HTTP(S)`);
    const rows = [];
    await pool(live, async (e) => {
      const p = await probe(e.host, opts.timeout || 8000);
      const row = { subdomain: e.host, ip: e.ip, web: p ? `${p.scheme} ${p.status}` : '—', title: p?.title || '', server: p?.server || '', tech: p?.tech || '' };
      rows.push(row);
      if (p) log.find(`${e.host.padEnd(34)} ${c.gray(e.ip.padEnd(16))} ${c.cyan(p.scheme + ' ' + p.status)} ${c.dim(p.tech || p.server || '')}`);
    }, { concurrency: opts.concurrency || 40, rate: opts.rate || 0, onProgress: (d, t) => log.status(`probed ${d}/${t}…`) });
    log.clearStatus();

    rows.sort((a, b) => a.subdomain.localeCompare(b.subdomain));
    const webCount = rows.filter((r) => r.web !== '—').length;
    const ips = new Set(rows.map((r) => r.ip));
    log.plain('');
    log.ok(`Surface: ${subs.size} candidates · ${live.length} resolving · ${webCount} live web · ${ips.size} unique IPs`);

    return {
      sections: [{
        title: `Attack surface — ${domain}`,
        summary: `${live.length} hosts resolve, ${webCount} serve web, across ${ips.size} IPs`,
        rows, columns: ['subdomain', 'ip', 'web', 'title', 'server', 'tech'],
      }],
      graph: { domain, hosts: rows.filter((r) => r.ip).map((r) => ({ host: r.subdomain, ip: r.ip })) },
    };
  },
};
