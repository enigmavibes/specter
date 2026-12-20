import { hostOf } from '../core/scope.js';

// Offline OSINT helper: build Google/Bing dork URLs for a domain. Makes no requests.
const DORKS = [
  ['Indexed pages', (d) => `site:${d}`],
  ['Subdomains', (d) => `site:*.${d}`],
  ['Login / admin', (d) => `site:${d} (inurl:login OR inurl:admin OR inurl:signin)`],
  ['Exposed documents', (d) => `site:${d} (filetype:pdf OR filetype:docx OR filetype:xlsx)`],
  ['Config / backups', (d) => `site:${d} (ext:env OR ext:bak OR ext:sql OR ext:log OR ext:ini OR ext:conf)`],
  ['Directory listings', (d) => `site:${d} intitle:"index of"`],
  ['Exposed git', (d) => `site:${d} inurl:.git`],
  ['API endpoints', (d) => `site:${d} (inurl:api OR inurl:graphql OR inurl:swagger)`],
  ['Credentials in text', (d) => `site:${d} (intext:password OR intext:apikey OR intext:"secret")`],
  ['Dev / staging', (d) => `site:${d} (inurl:dev OR inurl:staging OR inurl:test)`],
  ['Open redirects', (d) => `site:${d} (inurl:redirect OR inurl:url= OR inurl:next=)`],
  ['Public S3 buckets', (d) => `site:s3.amazonaws.com ${d}`],
  ['Pastebin leaks', (d) => `site:pastebin.com ${d}`],
  ['Code on GitHub', (d) => `site:github.com ${d}`],
];

export default {
  name: 'dorks',
  summary: 'Generate Google/Bing OSINT dork URLs for a domain (offline, no requests)',
  usage: 'specter dorks <domain>',
  intrusive: false,
  needsTarget: true,

  async run({ target, log, c }) {
    const d = hostOf(target);
    log.step(`OSINT dorks for ${c.bold(d)} ${c.dim('(open in a browser)')}`);
    const rows = [];
    for (const [label, make] of DORKS) {
      const q = make(d);
      const url = 'https://www.google.com/search?q=' + encodeURIComponent(q);
      log.find(`${label}`); log.item(c.gray(url));
      rows.push({ category: label, query: q, url });
    }
    log.plain(''); log.ok(`${rows.length} dorks generated.`);
    return { sections: [{ title: `OSINT dorks — ${d}`, summary: `${rows.length} queries`, rows, columns: ['category', 'query', 'url'] }] };
  },
};
