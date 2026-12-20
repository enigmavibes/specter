import { request } from '../core/http.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

// header/cookie/body signatures → WAF or CDN name
const SIGS = [
  ['Cloudflare', (h) => /cloudflare/i.test(h.server || '') || 'cf-ray' in h || /__cf_bm/i.test(h['set-cookie'] || '')],
  ['Akamai', (h) => /akamai/i.test(h.server || '') || 'x-akamai-transformed' in h],
  ['Sucuri', (h) => /sucuri/i.test(h.server || '') || 'x-sucuri-id' in h],
  ['Imperva/Incapsula', (h) => 'x-iinfo' in h || /incap_ses|visid_incap/i.test(h['set-cookie'] || '')],
  ['AWS WAF / CloudFront', (h) => /cloudfront/i.test(h.via || h.server || '') || 'x-amz-cf-id' in h],
  ['F5 BIG-IP', (h) => /big-?ip|tmm/i.test(h.server || '') || /BIGipServer/i.test(h['set-cookie'] || '')],
  ['Fastly', (h) => /fastly/i.test(h.via || h['x-served-by'] || '')],
  ['Barracuda', (h) => /barra_counter_session/i.test(h['set-cookie'] || '')],
  ['Wordfence', (h, b) => /wordfence/i.test(b)],
  ['DDoS-Guard', (h) => /ddos-guard/i.test(h.server || '')],
];

export default {
  name: 'waf',
  summary: 'Detect a WAF / CDN in front of a site (passive + one benign probe)',
  usage: 'specter waf <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    log.step(`WAF / CDN detection — ${c.bold(url)}`);

    let base, probe;
    try {
      base = await request(url, { timeout: opts.timeout || 10000 });
      // a harmless, obviously-suspicious query string many WAFs block
      probe = await request(url + (url.includes('?') ? '&' : '?') + "specter=1'\"<x>", { timeout: opts.timeout || 10000, maxRedirects: 0 }).catch(() => null);
    } catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `WAF — ${url}`, summary: 'request failed' }] }; }

    const detected = SIGS.filter(([, t]) => { try { return t(base.headers, base.body); } catch { return false; } }).map(([n]) => n);
    const blocked = probe && (probe.status === 403 || probe.status === 406 || probe.status === 501 || (probe.status === 200 && /blocked|forbidden|request rejected|attack/i.test(probe.body.slice(0, 2000))));

    if (detected.length) log.find(`Detected: ${c.cyan(detected.join(', '))}`);
    else log.info('No known WAF/CDN signature in headers.');
    if (blocked) log.find(`Benign attack-like probe was ${c.yellow('blocked')} (HTTP ${probe.status}) — a WAF is active.`);

    const summary = detected.length ? `Detected: ${detected.join(', ')}` : blocked ? 'Unknown WAF active (probe blocked)' : 'No WAF/CDN detected';
    return { sections: [{ title: `WAF / CDN — ${url}`, summary, kv: { Detected: detected.join(', ') || '—', 'Probe blocked': blocked ? `yes (HTTP ${probe.status})` : 'no', Server: base.headers.server || '—' } }] };
  },
};
