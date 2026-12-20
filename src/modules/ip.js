import { Resolver } from 'node:dns/promises';
import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

// GeoIP + ASN + org via ipwho.is (free, no key).
export default {
  name: 'ip',
  summary: 'Geolocation, ASN and network owner for an IP or domain (no key)',
  usage: 'specter ip <ip|domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    let ip = hostOf(target);
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      try { ip = (await new Resolver({ timeout: opts.timeout || 5000 }).resolve4(ip))[0]; log.info(`${hostOf(target)} → ${c.cyan(ip)}`); }
      catch { log.err('could not resolve to an IPv4 address'); return { sections: [{ title: `IP — ${target}`, summary: 'DNS failed' }] }; }
    }
    log.step(`IP intelligence — ${c.bold(ip)}`);

    let d;
    try { d = JSON.parse((await request(`https://ipwho.is/${ip}`, { timeout: opts.timeout || 10000 })).body); }
    catch (e) { log.err(`lookup failed: ${e.message}`); return { sections: [{ title: `IP — ${ip}`, summary: 'lookup failed' }] }; }
    if (d.success === false) { log.err(d.message || 'lookup failed'); return { sections: [{ title: `IP — ${ip}`, summary: 'no data' }] }; }

    const conn = d.connection || {};
    const kv = {
      IP: ip,
      Location: [d.city, d.region, d.country].filter(Boolean).join(', '),
      Coordinates: d.latitude != null ? `${d.latitude}, ${d.longitude}` : '—',
      Timezone: d.timezone?.id || '—',
      ASN: conn.asn ? `AS${conn.asn}` : '—',
      Org: conn.org || '—',
      ISP: conn.isp || '—',
      Domain: conn.domain || '—',
    };
    for (const [k, v] of Object.entries(kv)) if (v && v !== '—') log.find(`${k.padEnd(11)} ${c.gray(v)}`);
    return { sections: [{ title: `IP intelligence — ${ip}`, kv }] };
  },
};
