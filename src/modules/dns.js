import { Resolver } from 'node:dns/promises';
import { hostOf } from '../core/scope.js';

const TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA'];

export default {
  name: 'dns',
  summary: 'Resolve DNS records (A, AAAA, MX, NS, TXT, SOA, CAA) for a domain',
  usage: 'specter dns <domain> [--resolver 1.1.1.1]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const host = hostOf(target);
    const resolver = new Resolver({ timeout: opts.timeout || 5000, tries: 2 });
    if (opts.resolver) resolver.setServers(opts.resolver.split(','));

    log.step(`DNS records for ${c.bold(host)}`);
    const sections = [];
    const rows = [];

    for (const type of TYPES) {
      try {
        const res = await resolver.resolve(host, type);
        const values = flatten(type, res);
        if (!values.length) continue;
        log.find(`${type.padEnd(6)} ${c.dim('→')} ${values.length} record${values.length > 1 ? 's' : ''}`);
        for (const v of values) { log.item(c.gray(v)); rows.push({ type, value: v }); }
      } catch { /* NODATA / NXDOMAIN per type */ }
    }

    // Reverse DNS for the first A record
    const firstA = rows.find((r) => r.type === 'A');
    if (firstA) {
      try {
        const ptr = await resolver.reverse(firstA.value);
        if (ptr.length) { log.find(`PTR    ${c.dim('→')} ${ptr.join(', ')}`); ptr.forEach((p) => rows.push({ type: 'PTR', value: p })); }
      } catch { /* no PTR */ }
    }

    if (!rows.length) log.warn('No records found (NXDOMAIN or no permission to resolve).');
    sections.push({ title: `DNS — ${host}`, summary: `${rows.length} records`, rows, columns: ['type', 'value'] });
    return { sections };
  },
};

function flatten(type, res) {
  if (type === 'MX') return res.map((r) => `${r.priority} ${r.exchange}`);
  if (type === 'SOA') return [`${res.nsname} ${res.hostmaster} serial=${res.serial}`];
  if (type === 'TXT') return res.map((r) => (Array.isArray(r) ? r.join('') : r));
  if (type === 'CAA') return res.map((r) => JSON.stringify(r));
  return Array.isArray(res) ? res.map(String) : [String(res)];
}
