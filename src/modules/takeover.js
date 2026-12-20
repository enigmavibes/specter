import { Resolver } from 'node:dns/promises';
import { request } from '../core/http.js';
import { hostOf } from '../core/scope.js';

// service CNAME pattern → fingerprint that means "unclaimed / takeover possible"
const SERVICES = [
  ['GitHub Pages', /github\.io$/i, /There isn't a GitHub Pages site here|404 - File not found/i],
  ['Heroku', /herokudns\.com$|herokuapp\.com$/i, /No such app|herokucdn\.com\/error/i],
  ['AWS S3', /s3[.-].*amazonaws\.com$/i, /NoSuchBucket|The specified bucket does not exist/i],
  ['Azure', /azurewebsites\.net$|cloudapp\.net$|trafficmanager\.net$/i, /404 Web Site not found|This azure/i],
  ['Fastly', /fastly\.net$/i, /Fastly error: unknown domain/i],
  ['Shopify', /myshopify\.com$/i, /Sorry, this shop is currently unavailable/i],
  ['Surge.sh', /surge\.sh$/i, /project not found/i],
  ['Netlify', /netlify\.app$|netlify\.com$/i, /Not Found - Request ID/i],
  ['Readthedocs', /readthedocs\.io$/i, /unknown to Read the Docs/i],
  ['Pantheon', /pantheonsite\.io$/i, /The gods are wise/i],
];

export default {
  name: 'takeover',
  summary: 'Check a hostname for a dangling CNAME / subdomain-takeover risk',
  usage: 'specter takeover <host>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const host = hostOf(target);
    log.step(`Subdomain takeover check — ${c.bold(host)}`);
    const resolver = new Resolver({ timeout: opts.timeout || 5000 });

    let cname = null;
    try { const r = await resolver.resolveCname(host); cname = r[0]; } catch { /* no cname */ }
    if (!cname) {
      log.info('No CNAME record — takeover via dangling CNAME unlikely.');
      return { sections: [{ title: `Takeover — ${host}`, summary: 'no CNAME', severity: 'low' }] };
    }
    log.find(`CNAME → ${c.gray(cname)}`);

    const svc = SERVICES.find(([, re]) => re.test(cname));
    if (!svc) {
      log.ok(`CNAME points to ${cname} (not a known takeover-prone service).`);
      return { sections: [{ title: `Takeover — ${host}`, summary: `CNAME → ${cname}`, kv: { CNAME: cname, Service: 'unknown', Risk: 'low' } }] };
    }

    let body = '';
    try { body = (await request('http://' + host, { timeout: opts.timeout || 10000 })).body; } catch { /* unreachable */ }
    const vulnerable = svc[2].test(body);
    if (vulnerable) log.warn(`Possible takeover: ${svc[0]} target appears UNCLAIMED.`);
    else log.ok(`${svc[0]} target seems claimed (no takeover fingerprint).`);

    return { sections: [{ title: `Takeover — ${host}`, severity: vulnerable ? 'high' : 'low',
      summary: vulnerable ? `Possible ${svc[0]} takeover` : `${svc[0]} target claimed`,
      kv: { CNAME: cname, Service: svc[0], 'Takeover fingerprint': vulnerable ? 'YES — investigate' : 'no' } }] };
  },
};
