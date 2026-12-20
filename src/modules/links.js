// OSINT resource launcher: given a target, print curated links to the
// specialised OSINT sites/tools where you can dig further. It only builds URLs
// (nothing is fetched) — the human opens the ones relevant to an authorized case.

const g = (q) => 'https://www.google.com/search?q=' + encodeURIComponent(q);

const BY_TYPE = {
  domain: (t) => [
    ['crt.sh (certs/subdomains)', `https://crt.sh/?q=%25.${t}`],
    ['DNSDumpster', `https://dnsdumpster.com/?q=${t}`],
    ['SecurityTrails', `https://securitytrails.com/domain/${t}/dns`],
    ['Shodan', `https://www.shodan.io/search?query=hostname:${t}`],
    ['Censys', `https://search.censys.io/search?resource=hosts&q=${t}`],
    ['VirusTotal', `https://www.virustotal.com/gui/domain/${t}`],
    ['URLScan', `https://urlscan.io/domain/${t}`],
    ['Wayback Machine', `https://web.archive.org/web/*/${t}/*`],
    ['BuiltWith', `https://builtwith.com/${t}`],
    ['Google dork (subdomains)', g(`site:*.${t} -www`)],
  ],
  ip: (t) => [
    ['Shodan', `https://www.shodan.io/host/${t}`],
    ['Censys', `https://search.censys.io/hosts/${t}`],
    ['VirusTotal', `https://www.virustotal.com/gui/ip-address/${t}`],
    ['AbuseIPDB', `https://www.abuseipdb.com/check/${t}`],
    ['GreyNoise', `https://viz.greynoise.io/ip/${t}`],
    ['ipinfo', `https://ipinfo.io/${t}`],
    ['BGP.he.net', `https://bgp.he.net/ip/${t}`],
    ['Shodan InternetDB', `https://internetdb.shodan.io/${t}`],
  ],
  email: (t) => [
    ['Have I Been Pwned', `https://haveibeenpwned.com/account/${encodeURIComponent(t)}`],
    ['Hunter.io', `https://hunter.io/email-verifier/${encodeURIComponent(t)}`],
    ['EmailRep', `https://emailrep.io/${encodeURIComponent(t)}`],
    ['Gravatar', `https://gravatar.com/${t.split('@')[0]}`],
    ['IntelX', `https://intelx.io/?s=${encodeURIComponent(t)}`],
    ['Google dork', g(`"${t}"`)],
  ],
  username: (t) => [
    ['WhatsMyName', `https://whatsmyname.app/?q=${encodeURIComponent(t)}`],
    ['Namechk', `https://namechk.com/`],
    ['Sherlock (tool)', `https://github.com/sherlock-project/sherlock`],
    ['GitHub search', `https://github.com/search?q=${encodeURIComponent(t)}&type=users`],
    ['Google dork', g(`"${t}" (profile OR account OR @${t})`)],
    ['↳ or run:', `specter user ${t}`],
  ],
  phone: (t) => [
    ['Google dork', g(`"${t}"`)],
    ['Reputation (who-called)', g(`${t} who called site:whocalld.com OR site:shouldianswer.com`)],
    ['Truecaller (manual)', `https://www.truecaller.com/search/`],
    ['↳ or run:', `specter phone ${t}`],
  ],
};

function classify(t) {
  if (t.includes('@')) return 'email';
  if (/^\+?\d[\d\s().-]{5,}$/.test(t)) return 'phone';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return 'ip';
  if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(t)) return 'domain';
  return 'username';
}

export default {
  name: 'links',
  summary: 'OSINT resource launcher: curated links to specialised OSINT sites by target',
  usage: 'specter links <domain|ip|email|username|phone> [--type <t>]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const t = String(target).trim();
    const type = opts.type || classify(t);
    log.step(`OSINT resources for ${c.bold(t)} ${c.dim(`(${type})`)}`);
    const list = (BY_TYPE[type] || BY_TYPE.domain)(t);
    const rows = [];
    for (const [name, url] of list) { log.find(name); log.item(c.gray(url)); rows.push({ resource: name, url }); }
    log.plain(''); log.info('Open the links relevant to your authorized investigation.');
    return { sections: [{ title: `OSINT resources — ${t} (${type})`, summary: `${rows.length} links`, rows, columns: ['resource', 'url'] }] };
  },
};
