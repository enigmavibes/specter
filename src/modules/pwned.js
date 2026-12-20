import crypto from 'node:crypto';
import { request } from '../core/http.js';

// Check a password against HaveIBeenPwned using k-anonymity: only the first 5
// characters of the SHA-1 hash ever leave the machine — never the password.
export default {
  name: 'pwned',
  summary: 'Check if a password appears in breaches (HIBP k-anonymity, password never sent)',
  usage: 'specter pwned <password>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const password = String(target);
    const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);
    log.step('Password breach check');
    log.info(`Only the hash prefix ${c.cyan(prefix)} is sent — your password never leaves this machine.`);

    let body;
    try { body = (await request(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'add-padding': 'true' }, timeout: opts.timeout || 10000 })).body; }
    catch (e) { log.err(`HIBP request failed: ${e.message}`); return { sections: [{ title: 'Password breach check', summary: 'lookup failed' }] }; }

    let count = 0;
    for (const line of body.split(/\r?\n/)) {
      const [suf, n] = line.split(':');
      if (suf && suf.trim().toUpperCase() === suffix) { count = parseInt(n, 10) || 0; break; }
    }

    if (count > 0) { log.warn(`This password has appeared in ${c.red(count.toLocaleString('en-US'))} known breaches. Do NOT use it.`); }
    else { log.ok('Not found in any known breach. (Not a guarantee of strength.)'); }

    return { sections: [{ title: 'Password breach check', severity: count > 0 ? 'high' : 'low',
      summary: count > 0 ? `seen ${count} times in breaches` : 'not found in breaches',
      kv: { 'breach count': count, method: 'HIBP k-anonymity (SHA-1 prefix only)' } }] };
  },
};
