import { Resolver } from 'node:dns/promises';
import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

// ASN → owner and announced IP prefixes (attack-surface expansion), via RIPEstat (free, no key).
async function ripe(path, timeout) {
  const res = await request('https://stat.ripe.net/data/' + path, { timeout, maxBytes: 10_000_000 });
  try { return JSON.parse(res.body); } catch { return null; }
}

export default {
  name: 'asn',
  summary: 'Map an ASN (or IP/domain) to its owner and announced IP prefixes',
  usage: 'specter asn <AS15169|ip|domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const timeout = opts.timeout || 15000;
    const t = String(target).trim();
    let asn = null;

    if (/^(as)?\d+$/i.test(t)) asn = t.replace(/^as/i, '');
    else {
      let ip = hostOf(t);
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
        try { ip = (await new Resolver({ timeout: 5000 }).resolve4(ip))[0]; log.info(`${hostOf(t)} → ${c.cyan(ip)}`); }
        catch { log.err('could not resolve to an IPv4 address'); return { sections: [{ title: `ASN — ${target}`, summary: 'DNS failed' }] }; }
      }
      const ni = await ripe(`network-info/data.json?resource=${ip}`, timeout);
      asn = ni?.data?.asns?.[0];
      if (!asn) { log.warn('No ASN found for this IP.'); return { sections: [{ title: `ASN — ${ip}`, summary: 'no ASN' }] }; }
      log.info(`${ip} is announced by ${c.cyan('AS' + asn)}`);
    }

    log.step(`ASN AS${asn}`);
    log.status('querying RIPEstat…');
    const overview = await ripe(`as-overview/data.json?resource=AS${asn}`, timeout);
    const prefixesData = await ripe(`announced-prefixes/data.json?resource=AS${asn}`, timeout);
    log.clearStatus();
    if (!overview?.data) { log.err('ASN not found.'); return { sections: [{ title: `AS${asn}`, summary: 'not found' }] }; }

    const holder = overview.data.holder || '—';
    const all = (prefixesData?.data?.prefixes || []).map((p) => p.prefix);
    const v4 = [...new Set(all.filter((p) => p.includes('.')))];
    const v6 = [...new Set(all.filter((p) => p.includes(':')))];

    log.find(`Holder:  ${c.gray(holder)}`);
    log.find(`Announced: ${c.bold(v4.length)} IPv4 + ${c.bold(v6.length)} IPv6 prefixes`);
    v4.slice(0, 40).forEach((p) => log.item(c.gray(p)));

    return { sections: [{ title: `AS${asn} — ${holder}`,
      kv: { ASN: 'AS' + asn, Holder: holder, 'IPv4 prefixes': v4.length, 'IPv6 prefixes': v6.length },
      }, ...(v4.length ? [{ title: `Announced IPv4 prefixes (AS${asn})`, summary: `${v4.length}`, items: v4.slice(0, 500) }] : [])] };
  },
};
