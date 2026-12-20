import net from 'node:net';
import { hostOf } from '../core/scope.js';

function ask(server, query, timeout = 8000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(43, server);
    let data = '';
    sock.setTimeout(timeout);
    sock.on('connect', () => sock.write(query + '\r\n'));
    sock.on('data', (d) => { data += d.toString('utf8'); });
    sock.on('end', () => resolve(data));
    sock.on('timeout', () => { sock.destroy(); reject(new Error('whois timeout')); });
    sock.on('error', reject);
  });
}

const FIELDS = [
  ['Registrar', /Registrar:\s*(.+)/i],
  ['Registered', /(?:Creation Date|created|Registered on):\s*(.+)/i],
  ['Expires', /(?:Registry Expiry Date|Expiry date|paid-till|Expiration):\s*(.+)/i],
  ['Updated', /(?:Updated Date|last-update|Last Modified):\s*(.+)/i],
  ['Status', /(?:Domain Status|status):\s*(.+)/i],
  ['Name servers', /Name Server:\s*(.+)/ig],
  ['Org', /(?:Registrant Organization|org-name|OrgName):\s*(.+)/i],
  ['Country', /(?:Registrant Country|country):\s*(.+)/i],
];

export default {
  name: 'whois',
  summary: 'WHOIS registration data for a domain or IP (via IANA referral)',
  usage: 'specter whois <domain|ip> [--raw]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const host = hostOf(target);
    log.step(`WHOIS for ${c.bold(host)}`);

    // Find the authoritative whois server through IANA, then query it.
    let server = 'whois.iana.org';
    let raw = '';
    try {
      const iana = await ask('whois.iana.org', host);
      const refer = iana.match(/refer:\s*(\S+)/i);
      if (refer) {
        server = refer[1];
        raw = await ask(server, host);
      } else {
        raw = iana;
      }
    } catch (e) {
      log.err(`WHOIS failed: ${e.message}`);
      return { sections: [{ title: `WHOIS — ${host}`, summary: 'lookup failed' }] };
    }

    log.ok(`Answered by ${c.dim(server)}`);
    if (opts.raw) { log.plain(''); log.plain(raw.trim()); }

    const kv = {};
    const ns = [];
    for (const [label, re] of FIELDS) {
      if (re.flags.includes('g')) {
        let m; const vals = [];
        while ((m = re.exec(raw))) vals.push(m[1].trim());
        if (vals.length) { kv[label] = vals.join(', '); ns.push(...vals); }
      } else {
        const m = raw.match(re);
        if (m) kv[label] = m[1].trim();
      }
    }
    if (!opts.raw) {
      for (const [k, v] of Object.entries(kv)) log.find(`${k}: ${c.gray(v)}`);
      if (!Object.keys(kv).length) log.warn('No structured fields parsed — try --raw for the full record.');
    }
    return { sections: [{ title: `WHOIS — ${host}`, kv: { Server: server, ...kv } }] };
  },
};
