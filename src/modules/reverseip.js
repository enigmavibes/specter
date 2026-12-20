import { Resolver } from 'node:dns/promises';
import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

// Find other domains hosted on the same IP (shared hosting / attack surface).
// Uses HackerTarget's free reverse-IP API (no key, rate-limited).
export default {
  name: 'reverseip',
  summary: 'Find other domains sharing the same IP (reverse IP lookup)',
  usage: 'specter reverseip <ip|domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    let ip = hostOf(target);
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      try { ip = (await new Resolver({ timeout: opts.timeout || 5000 }).resolve4(ip))[0]; log.info(`${hostOf(target)} → ${c.cyan(ip)}`); }
      catch { log.err('could not resolve to an IPv4 address'); return { sections: [{ title: `Reverse IP — ${target}`, summary: 'DNS failed' }] }; }
    }
    log.step(`Reverse IP — ${c.bold(ip)}`);
    log.status('querying…');

    let body;
    try { body = (await request(`https://api.hackertarget.com/reverseiplookup/?q=${ip}`, { timeout: opts.timeout || 15000, maxBytes: 2_000_000 })).body; }
    catch (e) { log.clearStatus(); log.err(`lookup failed: ${e.message}`); return { sections: [{ title: `Reverse IP — ${ip}`, summary: 'lookup failed' }] }; }
    log.clearStatus();

    if (/error|API count exceeded|no records/i.test(body)) {
      log.warn(body.trim().split('\n')[0] || 'no records');
      return { sections: [{ title: `Reverse IP — ${ip}`, summary: 'no records / rate-limited' }] };
    }
    const domains = [...new Set(body.split(/\r?\n/).map((l) => l.trim()).filter(Boolean))].sort();
    log.ok(`${domains.length} domain(s) on ${ip}`);
    domains.slice(0, 50).forEach((d) => log.find(c.gray(d)));
    return { sections: [{ title: `Reverse IP — ${ip}`, summary: `${domains.length} domains`, items: domains.slice(0, 500) }] };
  },
};
