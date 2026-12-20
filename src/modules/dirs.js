import { request } from '../core/http.js';
import { pool } from '../core/pool.js';
import { loadWordlist } from '../core/wordlists.js';

function normalize(t) {
  let u = /^https?:\/\//i.test(t) ? t : 'https://' + t;
  return u.replace(/\/+$/, '');
}

const statusColor = (c, s) => (s < 300 ? c.green : s < 400 ? c.cyan : s === 403 || s === 401 ? c.yellow : c.gray);

export default {
  name: 'dirs',
  summary: 'Content discovery: brute-force paths and files on a web server',
  usage: 'specter dirs <url> [--wordlist file] [--ext php,txt] [--concurrency 30]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const base = normalize(target);
    let words = loadWordlist(opts.wordlist, 'dirs.txt');
    if (opts.ext) {
      const exts = opts.ext.split(',').map((e) => e.trim().replace(/^\./, ''));
      const extra = [];
      for (const w of words) if (!w.includes('.')) for (const e of exts) extra.push(`${w}.${e}`);
      words = [...words, ...extra];
    }
    log.step(`Content discovery on ${c.bold(base)} ${c.dim(`(${words.length} paths)`)}`);

    // Calibrate against a random path to detect servers that answer 200 for everything.
    let soft404 = null;
    try {
      const rnd = await request(`${base}/specter-${Math.random().toString(36).slice(2)}-404`, { timeout: opts.timeout || 8000, maxRedirects: 0, maxBytes: 60_000 });
      if (rnd.status === 200) { soft404 = rnd.body.length; log.warn('Server returns 200 for unknown paths; filtering by body size.'); }
    } catch { /* ignore */ }

    const hits = [];
    await pool(words, async (w) => {
      const url = `${base}/${w}`;
      try {
        const res = await request(url, { timeout: opts.timeout || 8000, maxRedirects: 0, maxBytes: 60_000 });
        const s = res.status;
        if (s === 404) return;
        if (soft404 !== null && s === 200 && Math.abs(res.body.length - soft404) < 32) return;
        const loc = res.headers.location ? c.dim(` → ${res.headers.location}`) : '';
        hits.push({ path: '/' + w, status: s, size: res.bytes, location: res.headers.location || '' });
        log.find(`${statusColor(c, s)(String(s))}  ${('/' + w).padEnd(30)} ${c.dim(res.bytes + 'b')}${loc}`);
      } catch { /* host/path error */ }
    }, { concurrency: opts.concurrency || 30, rate: opts.rate || 0, onProgress: (d, t) => log.status(`tried ${d}/${t}…`) });

    log.clearStatus();
    hits.sort((a, b) => a.status - b.status || a.path.localeCompare(b.path));
    if (!hits.length) log.warn('Nothing found with this wordlist.');
    else log.ok(`${hits.length} path${hits.length > 1 ? 's' : ''} found`);

    return { sections: [{ title: `Content — ${base}`, summary: `${hits.length} found`, rows: hits, columns: ['status', 'path', 'size', 'location'] }] };
  },
};
