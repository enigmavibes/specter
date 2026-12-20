import { request } from '../core/http.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

export default {
  name: 'cors',
  summary: 'Test a site for permissive / reflected CORS misconfiguration',
  usage: 'specter cors <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    const evil = 'https://specter-cors-probe.example';
    log.step(`CORS check — ${c.bold(url)}`);

    let res;
    try { res = await request(url, { headers: { origin: evil }, timeout: opts.timeout || 10000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `CORS — ${url}`, summary: 'request failed' }] }; }

    const acao = res.headers['access-control-allow-origin'];
    const acac = res.headers['access-control-allow-credentials'];
    let severity = 'low', verdict = 'No permissive CORS detected.';
    if (acao === evil && String(acac).toLowerCase() === 'true') { severity = 'high'; verdict = 'Reflects arbitrary Origin AND allows credentials — exploitable CORS.'; }
    else if (acao === evil) { severity = 'medium'; verdict = 'Reflects arbitrary Origin (no credentials).'; }
    else if (acao === '*' && String(acac).toLowerCase() === 'true') { severity = 'high'; verdict = 'Wildcard origin with credentials.'; }
    else if (acao === '*') { severity = 'low'; verdict = 'Wildcard origin (read-only, no credentials).'; }

    log.find(`Access-Control-Allow-Origin: ${c.gray(acao || '—')}`);
    log.find(`Access-Control-Allow-Credentials: ${c.gray(acac || '—')}`);
    (severity === 'high' ? log.warn : log.ok)(verdict);

    return { sections: [{ title: `CORS — ${url}`, severity, summary: verdict, kv: { 'Allow-Origin': acao || '—', 'Allow-Credentials': acac || '—', 'Probe Origin': evil } }] };
  },
};
