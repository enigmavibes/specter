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
import ports from './modules/ports.js';
import subs from './modules/subs.js';
import dirs from './modules/dirs.js';
import spider from './modules/spider.js';
import vhost from './modules/vhost.js';
import headers from './modules/headers.js';
import tls from './modules/tls.js';
import cors from './modules/cors.js';
import waf from './modules/waf.js';
import takeover from './modules/takeover.js';
import secrets from './modules/secrets.js';
import git from './modules/git.js';
import brute from './modules/brute.js';

export const MODULES = {
  dns, whois, certs, fingerprint, emails, user, wayback, shodan, dorks, robots,
  ports, subs, dirs, spider, vhost,
  headers, tls, cors, waf, takeover, secrets, git,
  brute,
};

export const GROUPS = [
  ['OSINT (passive)', ['dns', 'whois', 'certs', 'fingerprint', 'emails', 'user', 'wayback', 'shodan', 'dorks', 'robots']],
  ['Recon (active)', ['ports', 'subs', 'dirs', 'spider', 'vhost']],
  ['Web security', ['headers', 'tls', 'cors', 'waf', 'takeover', 'secrets', 'git']],
  ['Credentials (active)', ['brute']],
];

// Meta command: a passive OSINT + web-security sweep.
export const META = {
  osint: {
    name: 'osint',
    summary: 'Passive sweep: dns + whois + certs + fingerprint + headers in one go',
    usage: 'specter osint <domain>',
    intrusive: false,
    needsTarget: true,
    submodules: ['dns', 'whois', 'certs', 'fingerprint', 'headers'],
  },
};
