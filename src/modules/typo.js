import { Resolver } from 'node:dns/promises';
import { pool } from '../core/pool.js';
import { hostOf } from '../core/scope.js';

const KEYB = { a: 'qsz', b: 'vgn', c: 'xdv', d: 'sfe', e: 'wrd', f: 'dgr', g: 'fht', h: 'gjy', i: 'uok', j: 'hkn', k: 'jlm', l: 'ko', m: 'nk', n: 'bm', o: 'ip', p: 'ol', q: 'wa', r: 'et', s: 'ad', t: 'ry', u: 'yi', v: 'cb', w: 'qe', x: 'zc', y: 'tu', z: 'xs' };
const HOMO = { o: '0', l: '1', i: '1', e: '3', a: '4', s: '5' };
const TLDS = ['com', 'net', 'org', 'co', 'io', 'info', 'app', 'xyz', 'online', 'site'];

function variants(domain) {
  const dot = domain.lastIndexOf('.');
  const name = dot > 0 ? domain.slice(0, dot) : domain;
  const tld = dot > 0 ? domain.slice(dot + 1) : 'com';
  const out = new Set();
  const add = (n, t = tld) => { if (n && n !== name) out.add(`${n}.${t}`); };

  for (let i = 0; i < name.length; i++) {
    add(name.slice(0, i) + name.slice(i + 1)); // omission
    add(name.slice(0, i) + name[i] + name.slice(i)); // duplication
    if (i < name.length - 1) add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2)); // transposition
    const sub = KEYB[name[i]];
    if (sub) for (const ch of sub) add(name.slice(0, i) + ch + name.slice(i + 1)); // adjacent key
    if (HOMO[name[i]]) add(name.slice(0, i) + HOMO[name[i]] + name.slice(i + 1)); // homoglyph
    add(name.slice(0, i) + '-' + name.slice(i)); // hyphenation
  }
  for (const t of TLDS) if (t !== tld) out.add(`${name}.${t}`); // TLD swap
  return [...out].slice(0, 300);
}

export default {
  name: 'typo',
  summary: 'Typosquatting: generate domain look-alikes and find which are registered',
  usage: 'specter typo <domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const domain = hostOf(target);
    const cand = variants(domain);
    log.step(`Typosquatting — ${c.bold(domain)} ${c.dim(`(${cand.length} look-alikes)`)}`);
    const resolver = new Resolver({ timeout: opts.timeout || 4000, tries: 1 });
    if (opts.resolver) resolver.setServers(opts.resolver.split(','));

    const found = [];
    await pool(cand, async (d) => {
      try { const a = await resolver.resolve4(d); if (a.length) { found.push({ domain: d, ip: a[0] }); log.find(`${d.padEnd(32)} ${c.gray(a[0])}`); } }
      catch { /* unregistered / no A */ }
    }, { concurrency: opts.concurrency || 40, rate: opts.rate || 0, onProgress: (d, t) => log.status(`checked ${d}/${t}…`) });

    log.clearStatus();
    found.sort((a, b) => a.domain.localeCompare(b.domain));
    if (!found.length) log.ok('No registered look-alike domains resolved.');
    else log.warn(`${found.length} registered look-alike(s) — possible typosquatting/phishing.`);

    return { sections: [{ title: `Typosquatting — ${domain}`, severity: found.length ? 'medium' : 'low', summary: `${found.length} registered of ${cand.length} look-alikes`, rows: found, columns: ['domain', 'ip'] }] };
  },
};
