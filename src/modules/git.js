import { request } from '../core/http.js';

function base(t) {
  let u = /^https?:\/\//i.test(t) ? t : 'https://' + t;
  return u.replace(/\/+$/, '');
}

export default {
  name: 'git',
  summary: 'Detect an exposed .git directory and read what it leaks',
  usage: 'specter git <url>',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const root = base(target);
    log.step(`Exposed .git check — ${c.bold(root)}`);
    const timeout = opts.timeout || 10000;

    let head;
    try { head = await request(`${root}/.git/HEAD`, { timeout, maxRedirects: 0, maxBytes: 8192 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `.git — ${root}`, summary: 'request failed' }] }; }

    const isGit = head.status === 200 && /^(ref:\s+refs\/|[0-9a-f]{40})/m.test(head.body.trim());
    if (!isGit) {
      log.ok('No exposed .git directory (/.git/HEAD not served).');
      return { sections: [{ title: `.git — ${root}`, summary: 'not exposed', severity: 'low' }] };
    }

    log.warn('Exposed .git directory found — source code may be fully recoverable.');
    log.find(`/.git/HEAD → ${c.gray(head.body.trim().slice(0, 60))}`);

    const extra = ['config', 'index', 'logs/HEAD', 'description', 'packed-refs'];
    const leaks = [{ path: '/.git/HEAD', status: 200, note: head.body.trim().slice(0, 50) }];
    for (const p of extra) {
      try {
        const r = await request(`${root}/.git/${p}`, { timeout, maxRedirects: 0, maxBytes: 4096 });
        if (r.status === 200) {
          let note = '';
          if (p === 'config') { const m = r.body.match(/url\s*=\s*(.+)/i); note = m ? 'remote: ' + m[1].trim() : 'readable'; }
          else note = 'readable';
          log.find(`/.git/${p} → ${c.gray(note)}`);
          leaks.push({ path: `/.git/${p}`, status: 200, note });
        }
      } catch { /* ignore */ }
    }
    log.plain('');
    log.warn(`Recover it with: ${c.cyan(`git-dumper ${root}/.git/ out/`)}`);

    return { sections: [{ title: `Exposed .git — ${root}`, severity: 'high', summary: 'exposed — source recoverable', rows: leaks, columns: ['path', 'status', 'note'] }] };
  },
};
