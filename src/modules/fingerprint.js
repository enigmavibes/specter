import { request } from '../core/http.js';

function normalize(t) {
  return /^https?:\/\//i.test(t) ? t : 'https://' + t;
}

const TECH = [
  ['WordPress', (h, b) => /wp-content|wp-includes/i.test(b) || /wordpress/i.test(h['x-powered-by'] || '')],
  ['Drupal', (h, b) => /Drupal/i.test(h['x-generator'] || '') || /sites\/default\/files/i.test(b)],
  ['Joomla', (h, b) => /joomla/i.test(b)],
  ['Next.js', (h, b) => '__next' in {} || /\/_next\//.test(b) || 'x-nextjs-cache' in h],
  ['React', (h, b) => /data-reactroot|react(?:-dom)?/i.test(b)],
  ['Vue.js', (h, b) => /data-v-[0-9a-f]{8}|__vue__/i.test(b)],
  ['Angular', (h, b) => /ng-version|ng-app/i.test(b)],
  ['Laravel', (h) => /laravel_session/i.test(h['set-cookie'] || '')],
  ['Django', (h, b) => /csrftoken/i.test(h['set-cookie'] || '') || /__admin_media_prefix__/.test(b)],
  ['Express', (h) => /express/i.test(h['x-powered-by'] || '')],
  ['PHP', (h) => /php/i.test(h['x-powered-by'] || '') || /PHPSESSID/i.test(h['set-cookie'] || '')],
  ['ASP.NET', (h) => 'x-aspnet-version' in h || /asp\.net/i.test(h['x-powered-by'] || '')],
  ['Cloudflare', (h) => /cloudflare/i.test(h.server || '') || 'cf-ray' in h],
  ['nginx', (h) => /nginx/i.test(h.server || '')],
  ['Apache', (h) => /apache/i.test(h.server || '')],
  ['Caddy', (h) => /caddy/i.test(h.server || '')],
  ['Shopify', (h) => /shopify/i.test(h['x-shopify-stage'] || h.server || '')],
  ['Cloudfront', (h) => /cloudfront/i.test(h.via || h.server || '')],
  ['Vercel', (h) => /vercel/i.test(h.server || '') || 'x-vercel-id' in h],
  ['Netlify', (h) => /netlify/i.test(h.server || '')],
];

export default {
  name: 'fingerprint',
  summary: 'Fingerprint a web server: status, title, headers and detected tech',
  usage: 'specter fingerprint <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    log.step(`Fingerprinting ${c.bold(url)}`);

    let res;
    try { res = await request(url, { timeout: opts.timeout || 10000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Fingerprint — ${url}`, summary: 'request failed' }] }; }

    const h = res.headers;
    const title = (res.body.match(/<title[^>]*>([^<]*)<\/title>/i) || [, ''])[1].trim();
    const detected = TECH.filter(([, test]) => { try { return test(h, res.body); } catch { return false; } }).map(([n]) => n);

    log.find(`HTTP ${res.status}${res.redirectedFrom ? c.dim(' (redirected)') : ''}`);
    if (title) log.find(`Title: ${c.gray(title)}`);
    if (h.server) log.find(`Server: ${c.gray(h.server)}`);
    if (h['x-powered-by']) log.find(`X-Powered-By: ${c.gray(h['x-powered-by'])}`);
    if (detected.length) log.find(`Tech: ${c.cyan(detected.join(', '))}`);

    const interesting = ['server', 'x-powered-by', 'x-generator', 'via', 'x-aspnet-version', 'content-type', 'location'];
    const kv = { Status: res.status, Title: title || '—', Tech: detected.join(', ') || '—' };
    for (const k of interesting) if (h[k]) kv[k] = h[k];

    return { sections: [{ title: `Fingerprint — ${res.url}`, kv }] };
  },
};
