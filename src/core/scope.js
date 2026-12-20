import { homedir } from 'node:os';
import { join } from 'node:path';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { c } from './colors.js';

const DIR = process.env.SPECTER_HOME || join(homedir(), '.specter');
const FILE = join(DIR, 'scope.json');

export function scopePath() { return FILE; }

export function loadScope() {
  try {
    const d = JSON.parse(readFileSync(FILE, 'utf8'));
    return { entries: Array.isArray(d.entries) ? d.entries : [], log: Array.isArray(d.log) ? d.log : [] };
  } catch {
    return { entries: [], log: [] };
  }
}

function save(data) {
  mkdirSync(DIR, { recursive: true });
  writeFileSync(FILE, JSON.stringify(data, null, 2) + '\n');
}

export function addToScope(entry) {
  const data = loadScope();
  const e = entry.trim().toLowerCase();
  if (!data.entries.includes(e)) data.entries.push(e);
  save(data);
  return data.entries;
}

export function removeFromScope(entry) {
  const data = loadScope();
  data.entries = data.entries.filter((x) => x !== entry.trim().toLowerCase());
  save(data);
  return data.entries;
}

export function recordAuthorization(target, via) {
  const data = loadScope();
  data.log.push({ target, via, at: new Date().toISOString() });
  if (data.log.length > 500) data.log = data.log.slice(-500);
  save(data);
}

/** Strip scheme/port/path, return a bare hostname or IP. */
export function hostOf(target) {
  let t = String(target).trim();
  t = t.replace(/^[a-z]+:\/\//i, '');
  t = t.split('/')[0].split('?')[0];
  // strip :port but keep IPv6 in brackets
  if (t.startsWith('[')) return t.slice(1, t.indexOf(']')).toLowerCase();
  return t.split(':')[0].toLowerCase();
}

const ipToInt = (ip) => ip.split('.').reduce((a, o) => (a << 8) + (parseInt(o, 10) & 255), 0) >>> 0;
const isIPv4 = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

function inCidr(ip, cidr) {
  if (!isIPv4(ip)) return false;
  const [range, bitsStr] = cidr.split('/');
  if (!isIPv4(range)) return false;
  const bits = parseInt(bitsStr, 10);
  if (!(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipToInt(ip) & mask) === (ipToInt(range) & mask);
}

const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16'];
const LAB_SUFFIXES = ['.local', '.localhost', '.test', '.internal', '.lan'];

/** Hosts that are safe to test without an explicit scope entry (your own machine / labs). */
export function isLabHost(host) {
  if (host === 'localhost' || host === '::1') return true;
  if (isIPv4(host)) return PRIVATE.some((c) => inCidr(host, c));
  return LAB_SUFFIXES.some((s) => host === s.slice(1) || host.endsWith(s));
}

export function matchesEntry(host, entry) {
  const e = entry.toLowerCase();
  if (e.includes('/')) return inCidr(host, e);
  if (e.startsWith('*.')) { const base = e.slice(2); return host === base || host.endsWith('.' + base); }
  if (e.startsWith('.')) { const base = e.slice(1); return host === base || host.endsWith('.' + base); }
  // bare domain also covers its subdomains, which is what people expect in a scope
  return host === e || host.endsWith('.' + e);
}

export function isInScope(host) {
  return loadScope().entries.some((e) => matchesEntry(host, e));
}

/**
 * Gate an intrusive action. Allowed when: lab/private host, host in the scope
 * file, or the user passed --i-am-authorized (recorded for the audit trail).
 * Otherwise throws with guidance. Passive OSINT does not call this.
 */
export function assertAuthorized(target, { authorized = false, sessionAuth = [] } = {}) {
  const host = hostOf(target);
  if (!host) throw new AuthError(`could not parse a host from "${target}"`);
  if (isLabHost(host)) return { host, basis: 'lab/private host' };
  if (isInScope(host)) return { host, basis: 'in scope file' };
  if (sessionAuth.some((e) => matchesEntry(host, e))) return { host, basis: 'authorized this session' };
  if (authorized) {
    recordAuthorization(host, 'flag');
    return { host, basis: '--i-am-authorized' };
  }
  throw new AuthError(
    `"${host}" is not authorized for active testing.\n` +
    `      Only test systems you own or are explicitly permitted to assess.\n` +
    `      Add it to your scope:  ${c.cyan(`specter scope add ${host}`)}\n` +
    `      Or, if you are authorized for this one run:  ${c.cyan('--i-am-authorized')}`
  );
}

export class AuthError extends Error {}
