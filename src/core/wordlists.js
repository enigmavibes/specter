import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const builtinPath = (name) => fileURLToPath(new URL(`../data/${name}`, import.meta.url));

export function loadWordlist(fileOrName, builtin) {
  const path = fileOrName || builtinPath(builtin);
  const text = readFileSync(path, 'utf8');
  const seen = new Set();
  const out = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.trim();
    if (!line || line.startsWith('#')) continue;
    if (!seen.has(line)) { seen.add(line); out.push(line); }
  }
  return out;
}

// Top TCP ports with their common service name.
export const TOP_PORTS = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3',
  111: 'rpcbind', 135: 'msrpc', 139: 'netbios', 143: 'imap', 161: 'snmp', 389: 'ldap',
  443: 'https', 445: 'smb', 465: 'smtps', 587: 'submission', 631: 'ipp', 636: 'ldaps',
  993: 'imaps', 995: 'pop3s', 1025: 'nfs', 1433: 'mssql', 1521: 'oracle', 1723: 'pptp',
  2049: 'nfs', 2082: 'cpanel', 2083: 'cpanel-ssl', 2222: 'ssh-alt', 2375: 'docker',
  3000: 'node/dev', 3306: 'mysql', 3389: 'rdp', 4444: 'metasploit', 5000: 'upnp/flask',
  5432: 'postgres', 5601: 'kibana', 5672: 'amqp', 5900: 'vnc', 5984: 'couchdb',
  6379: 'redis', 6443: 'kubernetes', 7001: 'weblogic', 8000: 'http-alt', 8008: 'http-alt',
  8080: 'http-proxy', 8081: 'http-alt', 8443: 'https-alt', 8888: 'http-alt', 9000: 'php-fpm/sonar',
  9090: 'prometheus', 9200: 'elasticsearch', 9300: 'elasticsearch', 11211: 'memcached',
  27017: 'mongodb', 5938: 'teamviewer', 1194: 'openvpn', 3268: 'globalcat', 15672: 'rabbitmq-mgmt',
};
