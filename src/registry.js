import dns from './modules/dns.js';
import whois from './modules/whois.js';
import certs from './modules/certs.js';
import fingerprint from './modules/fingerprint.js';
import emails from './modules/emails.js';
import user from './modules/user.js';
import wayback from './modules/wayback.js';
import shodan from './modules/shodan.js';
import dorks from './modules/dorks.js';
import robots from './modules/robots.js';
import ip from './modules/ip.js';
import cve from './modules/cve.js';
import bucket from './modules/bucket.js';
import links from './modules/links.js';
import phone from './modules/phone.js';
import reverseip from './modules/reverseip.js';
import gravatar from './modules/gravatar.js';
import github from './modules/github.js';
import favicon from './modules/favicon.js';
import asn from './modules/asn.js';
import typo from './modules/typo.js';
import ai from './modules/ai.js';
import ports from './modules/ports.js';
import subs from './modules/subs.js';
import dirs from './modules/dirs.js';
import spider from './modules/spider.js';
import vhost from './modules/vhost.js';
import surface from './modules/surface.js';
import headers from './modules/headers.js';
import tls from './modules/tls.js';
import cors from './modules/cors.js';
import cookies from './modules/cookies.js';
import waf from './modules/waf.js';
import takeover from './modules/takeover.js';
import secrets from './modules/secrets.js';
import git from './modules/git.js';
import email from './modules/email.js';
import decode from './modules/decode.js';
import pwned from './modules/pwned.js';
import brute from './modules/brute.js';

export const MODULES = {
  dns, whois, certs, fingerprint, emails, user, wayback, shodan, dorks, robots, ip, cve, bucket,
  links, phone, reverseip, gravatar, github, favicon, asn, typo,
  ports, subs, dirs, spider, vhost, surface,
  headers, tls, cors, cookies, waf, takeover, secrets, git,
  email, decode, pwned, brute, ai,
};

export const GROUPS = [
  ['OSINT & intel', ['dns', 'whois', 'certs', 'fingerprint', 'emails', 'user', 'github', 'links', 'wayback', 'shodan', 'dorks', 'robots', 'ip', 'reverseip', 'asn', 'cve', 'bucket', 'gravatar', 'phone', 'favicon', 'typo']],
  ['Recon (active)', ['surface', 'ports', 'subs', 'dirs', 'spider', 'vhost']],
  ['Web security', ['headers', 'tls', 'cors', 'cookies', 'waf', 'takeover', 'secrets', 'git']],
  ['Email security', ['email']],
  ['Crypto & credentials', ['decode', 'pwned', 'brute']],
  ['AI (optional, local)', ['ai']],
];

// Meta commands: passive sweeps that aggregate many modules into one report.
export const META = {
  osint: {
    name: 'osint',
    summary: 'Passive sweep: dns + whois + certs + fingerprint + headers + email',
    usage: 'specter osint <domain>',
    intrusive: false,
    needsTarget: true,
    submodules: ['dns', 'whois', 'certs', 'fingerprint', 'headers', 'email'],
  },
  recon: {
    name: 'recon',
    summary: 'Full passive investigation: 15+ OSINT/web/intel modules, one report',
    usage: 'specter recon <domain> -o report.html',
    intrusive: false,
    needsTarget: true,
    submodules: ['dns', 'whois', 'ip', 'reverseip', 'shodan', 'certs', 'fingerprint', 'headers', 'cors', 'cookies', 'waf', 'email', 'takeover', 'robots', 'wayback', 'secrets', 'links'],
  },
  org: {
    name: 'org',
    summary: 'Organization exposure sweep: leaked secrets, paths, cloud buckets & dorks',
    usage: 'specter org <domain> -o report.html',
    intrusive: false,
    needsTarget: true,
    submodules: ['dorks', 'robots', 'secrets', 'bucket'],
  },
};
