import { request } from '../core/http.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

const RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
// common obfuscations: name [at] domain [dot] com, name(at)domain
const OBF = /([a-z0-9._%+-]+)\s*(?:\[at\]|\(at\)|\s+at\s+)\s*([a-z0-9.-]+)\s*(?:\[dot\]|\(dot\)|\s+dot\s+)\s*([a-z]{2,})/gi;

export default {
  name: 'emails',
  summary: 'Harvest e-mail addresses from a web page (incl. obfuscated ones)',
  usage: 'specter emails <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    log.step(`Harvesting e-mails from ${c.bold(url)}`);

    let res;
    try { res = await request(url, { timeout: opts.timeout || 10000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `E-mails — ${url}`, summary: 'request failed' }] }; }

    const found = new Set();
    for (const m of res.body.matchAll(RE)) found.add(m[0].toLowerCase());
    for (const m of res.body.matchAll(OBF)) found.add(`${m[1]}@${m[2]}.${m[3]}`.toLowerCase());
    // drop obvious asset filenames caught by the regex
    const emails = [...found].filter((e) => !/\.(png|jpe?g|gif|svg|webp|css|js)$/i.test(e)).sort();

    if (!emails.length) log.warn('No e-mail addresses found.');
    else { log.ok(`${emails.length} address${emails.length > 1 ? 'es' : ''} found`); emails.forEach((e) => log.find(c.gray(e))); }

    return { sections: [{ title: `E-mails — ${url}`, summary: `${emails.length} found`, items: emails }] };
  },
};
