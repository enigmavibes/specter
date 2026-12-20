import { request } from '../core/http.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

export default {
  name: 'cookies',
  summary: 'Audit cookie security flags (Secure, HttpOnly, SameSite)',
  usage: 'specter cookies <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    log.step(`Cookie security — ${c.bold(url)}`);

    let res;
    try { res = await request(url, { timeout: opts.timeout || 10000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Cookies — ${url}`, summary: 'request failed' }] }; }

    const raw = res.headers['set-cookie'];
    const cookies = Array.isArray(raw) ? raw : raw ? [raw] : [];
    if (!cookies.length) { log.info('No cookies set on this response.'); return { sections: [{ title: `Cookies — ${url}`, summary: 'no cookies' }] }; }

    const rows = [];
    let worst = 'low';
    for (const ck of cookies) {
      const name = ck.split('=')[0];
      const secure = /;\s*secure/i.test(ck);
      const httpOnly = /;\s*httponly/i.test(ck);
      const sameSite = (ck.match(/;\s*samesite=(\w+)/i) || [, 'none/unset'])[1];
      const flags = [];
      if (!secure) flags.push('no Secure');
      if (!httpOnly) flags.push('no HttpOnly');
      if (/^none$/i.test(sameSite) || sameSite === 'none/unset') flags.push('weak SameSite');
      if (flags.length >= 2) worst = 'high'; else if (flags.length === 1 && worst !== 'high') worst = 'medium';
      const mark = flags.length ? c.yellow(flags.join(', ')) : c.green('ok');
      log.find(`${name.padEnd(24)} Secure:${secure ? c.green('✓') : c.red('✗')} HttpOnly:${httpOnly ? c.green('✓') : c.red('✗')} SameSite:${c.gray(sameSite)}  ${mark}`);
      rows.push({ cookie: name, secure: secure ? 'yes' : 'no', httpOnly: httpOnly ? 'yes' : 'no', sameSite, issues: flags.join(', ') || '—' });
    }

    return { sections: [{ title: `Cookie security — ${url}`, severity: worst, summary: `${rows.length} cookie(s)`, rows, columns: ['cookie', 'secure', 'httpOnly', 'sameSite', 'issues'] }] };
  },
};
