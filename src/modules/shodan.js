import { Resolver } from 'node:dns/promises';
import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

// Uses Shodan's free InternetDB API (no key, cached data): open ports, CPEs, vulns, hostnames.
export default {
  name: 'shodan',
  summary: 'Open ports, CVEs and hostnames for an IP via Shodan InternetDB (no key)',
  usage: 'specter shodan <ip|domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    let ip = hostOf(target);
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      try { ip = (await new Resolver({ timeout: opts.timeout || 5000 }).resolve4(ip))[0]; log.info(`${hostOf(target)} → ${c.cyan(ip)}`); }
      catch { log.err('could not resolve domain to an IPv4 address'); return { sections: [{ title: `Shodan — ${target}`, summary: 'DNS failed' }] }; }
    }
    log.step(`Shodan InternetDB — ${c.bold(ip)}`);

    let res;
    try { res = await request(`https://internetdb.shodan.io/${ip}`, { timeout: opts.timeout || 12000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Shodan — ${ip}`, summary: 'lookup failed' }] }; }
    if (res.status === 404) { log.info('No data in InternetDB for this IP.'); return { sections: [{ title: `Shodan — ${ip}`, summary: 'no data' }] }; }

    let d = {};
    try { d = JSON.parse(res.body); } catch { /* */ }
    const ports = d.ports || [], vulns = d.vulns || [], hostnames = d.hostnames || [], cpes = d.cpes || [], tags = d.tags || [];

    if (ports.length) log.find(`Ports: ${c.cyan(ports.join(', '))}`);
    if (hostnames.length) log.find(`Hostnames: ${c.gray(hostnames.join(', '))}`);
    if (cpes.length) log.find(`CPEs: ${c.gray(cpes.slice(0, 8).join(', '))}`);
    if (tags.length) log.find(`Tags: ${c.gray(tags.join(', '))}`);
    if (vulns.length) { log.warn(`${vulns.length} known CVE(s):`); vulns.slice(0, 20).forEach((v) => log.item(c.red(v))); }
    else log.ok('No CVEs listed.');

    return { sections: [{ title: `Shodan InternetDB — ${ip}`, severity: vulns.length ? 'high' : 'low',
      summary: `${ports.length} ports, ${vulns.length} CVEs`,
      kv: { IP: ip, Ports: ports.join(', ') || '—', Hostnames: hostnames.join(', ') || '—', CPEs: cpes.join(', ') || '—', Tags: tags.join(', ') || '—', CVEs: vulns.join(', ') || 'none' } }] };
  },
};
