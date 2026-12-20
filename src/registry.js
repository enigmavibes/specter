import dns from './modules/dns.js';
import whois from './modules/whois.js';
import certs from './modules/certs.js';
import fingerprint from './modules/fingerprint.js';
import emails from './modules/emails.js';
import user from './modules/user.js';
import ports from './modules/ports.js';
import subs from './modules/subs.js';
import dirs from './modules/dirs.js';
import headers from './modules/headers.js';
import tls from './modules/tls.js';
import cors from './modules/cors.js';
import brute from './modules/brute.js';

export const MODULES = { dns, whois, certs, fingerprint, emails, user, ports, subs, dirs, headers, tls, cors, brute };

export const GROUPS = [
  ['OSINT (passive)', ['dns', 'whois', 'certs', 'fingerprint', 'emails', 'user']],
  ['Recon (active)', ['ports', 'subs', 'dirs']],
  ['Defense', ['headers', 'tls', 'cors']],
  ['Credentials (active)', ['brute']],
];

// Meta command: a passive OSINT sweep combining several modules.
export const META = {
  osint: {
    name: 'osint',
    summary: 'Passive OSINT sweep: dns + whois + certs + fingerprint in one go',
    usage: 'specter osint <domain>',
    intrusive: false,
    needsTarget: true,
    submodules: ['dns', 'whois', 'certs', 'fingerprint'],
  },
};
