import crypto from 'node:crypto';
import { request } from '../core/http.js';

// Gravatar exposes a public profile for an email's MD5 hash. Useful email OSINT.
export default {
  name: 'gravatar',
  summary: 'Look up the public Gravatar profile linked to an email address',
  usage: 'specter gravatar <email>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const email = String(target).trim().toLowerCase();
    if (!email.includes('@')) { log.err('provide an email address'); return { sections: [{ title: 'Gravatar', summary: 'invalid email' }] }; }
    const hash = crypto.createHash('md5').update(email).digest('hex');
    log.step(`Gravatar — ${c.bold(email)}`);

    const avatar = `https://www.gravatar.com/avatar/${hash}`;
    let res;
    try { res = await request(`https://www.gravatar.com/${hash}.json`, { timeout: opts.timeout || 10000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Gravatar — ${email}`, summary: 'request failed' }] }; }

    if (res.status === 404) {
      log.info('No public Gravatar profile for this email.');
      return { sections: [{ title: `Gravatar — ${email}`, summary: 'no profile', kv: { 'MD5': hash, Avatar: avatar + '?d=404' } }] };
    }
    let p = {};
    try { p = (JSON.parse(res.body).entry || [])[0] || {}; } catch { /* */ }
    const accounts = (p.accounts || []).map((a) => `${a.shortname || a.name}: ${a.url}`);
    const kv = {
      'MD5': hash,
      Username: p.preferredUsername || '—',
      Name: p.displayName || (p.name && p.name.formatted) || '—',
      Location: p.currentLocation || '—',
      Avatar: p.thumbnailUrl || avatar,
      Profile: p.profileUrl || '—',
    };
    for (const [k, v] of Object.entries(kv)) if (v && v !== '—') log.find(`${k.padEnd(9)} ${c.gray(v)}`);
    if (accounts.length) { log.find('Linked accounts:'); accounts.forEach((a) => log.item(c.gray(a))); }

    return { sections: [{ title: `Gravatar — ${email}`, summary: p.preferredUsername ? `profile: ${p.preferredUsername}` : 'profile found',
      kv, ...(accounts.length ? {} : {}) }, ...(accounts.length ? [{ title: 'Linked accounts', items: accounts }] : [])] };
  },
};
