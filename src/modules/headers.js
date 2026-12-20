import { request } from '../core/http.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

// name → { why, check(value) => true if acceptable }
const EXPECTED = [
  ['strict-transport-security', 'Enforces HTTPS (HSTS)', (v) => /max-age=\d+/.test(v)],
  ['content-security-policy', 'Mitigates XSS / injection', (v) => v.length > 0],
  ['x-frame-options', 'Prevents clickjacking', (v) => /deny|sameorigin/i.test(v)],
  ['x-content-type-options', 'Stops MIME sniffing', (v) => /nosniff/i.test(v)],
  ['referrer-policy', 'Controls referrer leakage', (v) => v.length > 0],
  ['permissions-policy', 'Restricts browser features', (v) => v.length > 0],
  ['cross-origin-opener-policy', 'Isolates browsing context', (v) => v.length > 0],
];
const LEAKY = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'];

export default {
  name: 'headers',
  summary: 'Audit HTTP security headers of a site and grade them (defensive)',
  usage: 'specter headers <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    log.step(`Security headers audit — ${c.bold(url)}`);

    let res;
    try { res = await request(url, { timeout: opts.timeout || 10000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Headers — ${url}`, summary: 'request failed' }] }; }

    const h = res.headers;
    const rows = [];
    let score = 0;
    for (const [name, why, ok] of EXPECTED) {
      const val = h[name];
      const present = val != null && ok(val);
      if (present) score++;
      const mark = present ? c.green('✓') : c.red('✗');
      log.plain(`      ${mark} ${name.padEnd(30)} ${present ? c.gray((val || '').slice(0, 50)) : c.dim(why)}`);
      rows.push({ header: name, status: present ? 'present' : 'missing', value: val || '', purpose: why });
    }

    const leaks = LEAKY.filter((n) => h[n]).map((n) => `${n}: ${h[n]}`);
    log.plain('');
    if (leaks.length) { log.warn('Information disclosure:'); leaks.forEach((l) => log.item(c.yellow(l))); }

    const pct = Math.round((score / EXPECTED.length) * 100);
    const grade = pct >= 85 ? 'A' : pct >= 70 ? 'B' : pct >= 50 ? 'C' : pct >= 30 ? 'D' : 'F';
    const gc = grade === 'A' ? c.green : grade >= 'C' ? c.yellow : c.red;
    log.plain('');
    log.ok(`Score: ${gc(grade)} ${c.dim(`(${score}/${EXPECTED.length} headers, ${pct}%)`)}`);

    const sev = pct >= 70 ? 'low' : pct >= 40 ? 'medium' : 'high';
    return { sections: [
      { title: `Security headers — ${url}`, summary: `Grade ${grade} (${score}/${EXPECTED.length})`, severity: sev, rows, columns: ['header', 'status', 'purpose', 'value'] },
      ...(leaks.length ? [{ title: 'Information disclosure', items: leaks, severity: 'low' }] : []),
    ] };
  },
};
