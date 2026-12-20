import { request } from '../core/http.js';
import { pool } from '../core/pool.js';
import { URL } from 'node:url';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

const PATTERNS = [
  ['AWS Access Key', /AKIA[0-9A-Z]{16}/g],
  ['AWS Secret Key', /(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])(?=.*aws)/gi],
  ['Google API Key', /AIza[0-9A-Za-z_\-]{35}/g],
  ['Slack Token', /xox[baprs]-[0-9A-Za-z-]{10,}/g],
  ['Slack Webhook', /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g],
  ['Stripe Live Key', /sk_live_[0-9a-zA-Z]{24,}/g],
  ['GitHub Token', /gh[pousr]_[0-9A-Za-z]{36,}/g],
  ['Google OAuth', /[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com/g],
  ['JWT', /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g],
  ['Private Key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g],
  ['Generic API key', /(?:api[_-]?key|apikey|secret|token|password)["'`]?\s*[:=]\s*["'`][A-Za-z0-9_\-]{12,}["'`]/gi],
  ['Firebase URL', /[a-z0-9.-]+\.firebaseio\.com/g],
];

export default {
  name: 'secrets',
  summary: 'Scan a page and its linked JS for exposed keys, tokens and secrets',
  usage: 'specter secrets <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    log.step(`Secret scan — ${c.bold(url)}`);

    let main;
    try { main = await request(url, { timeout: opts.timeout || 12000, maxBytes: 4_000_000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Secrets — ${url}`, summary: 'request failed' }] }; }

    // collect same-origin script URLs
    const origin = new URL(url).origin;
    const scripts = [...main.body.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => {
      try { return new URL(m[1], url).toString(); } catch { return null; }
    }).filter((u) => u && u.startsWith(origin)).slice(0, 25);
    log.info(`Scanning page + ${scripts.length} same-origin scripts`);

    const sources = [['(page)', main.body]];
    const fetched = await pool(scripts, async (s) => {
      try { return { url: s, body: (await request(s, { timeout: opts.timeout || 10000, maxBytes: 4_000_000 })).body }; } catch { return null; }
    }, { concurrency: opts.concurrency || 8 });
    for (const r of fetched) if (r.value) sources.push([r.value.url, r.value.body]);

    const findings = [];
    const seen = new Set();
    for (const [src, body] of sources) {
      for (const [name, re] of PATTERNS) {
        for (const m of body.matchAll(re)) {
          const val = m[0];
          const key = name + '|' + val;
          if (seen.has(key)) continue; seen.add(key);
          findings.push({ type: name, match: val.length > 60 ? val.slice(0, 57) + '…' : val, source: src.replace(origin, '') || '/' });
        }
      }
    }

    if (!findings.length) log.ok('No obvious secrets found.');
    else { log.warn(`${findings.length} potential secret(s) found — verify manually:`); findings.forEach((f) => log.find(`${c.red(f.type)}  ${c.gray(f.match)}  ${c.dim(f.source)}`)); }

    return { sections: [{ title: `Secret scan — ${url}`, severity: findings.length ? 'high' : 'low', summary: `${findings.length} potential secrets`, rows: findings, columns: ['type', 'match', 'source'] }] };
  },
};
