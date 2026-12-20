import { readFileSync } from 'node:fs';
import { request } from '../core/http.js';
import { pool, sleep } from '../core/pool.js';
import { loadWordlist } from '../core/wordlists.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }
function listFrom(value, fallbackBuiltin) {
  if (!value) return fallbackBuiltin ? loadWordlist(null, fallbackBuiltin) : [];
  // a path if it exists, otherwise treat the value itself as a single entry
  try { return loadWordlist(value); } catch { return [value]; }
}

export default {
  name: 'brute',
  summary: 'Credential testing against an HTTP login (form or Basic auth) — authorized only',
  usage: 'specter brute <url> --users <file|name> [--passwords <file>] [--basic] [--data "u=^USER^&p=^PASS^"] [--fail "Invalid"] [--rate 4]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target);
    const users = listFrom(opts.users || opts.user, null);
    const passwords = listFrom(opts.passwords || opts.password, 'passwords.txt');
    if (!users.length) { log.err('Provide credentials to test: --users <file|name>'); return { sections: [] }; }

    const total = users.length * passwords.length;
    log.step(`Credential test — ${c.bold(url)} ${c.dim(`(${users.length}×${passwords.length} = ${total} attempts)`)}`);
    log.warn('This can lock accounts and is logged by the target. Only run it where you are authorized.');

    const mode = opts.basic ? 'basic' : 'form';
    const concurrency = Math.max(1, Math.min(opts.concurrency || 4, 16));
    const rate = opts.rate || (mode === 'basic' ? 8 : 6);

    // Learn the "failure" signature with a bogus credential.
    let fail = opts.fail ? { re: new RegExp(opts.fail, 'i') } : null;
    const success = opts.success ? new RegExp(opts.success, 'i') : null;
    let baseline = null;
    try {
      baseline = await attempt(url, mode, opts, '__specter_nobody__', '__specter_' + Math.random().toString(36).slice(2));
      log.info(`Baseline (bad creds): HTTP ${baseline.status}, ${baseline.len} bytes`);
    } catch (e) { log.warn(`Could not establish a baseline: ${e.message}`); }

    const isSuccess = (res) => {
      if (success) return success.test(res.body);
      if (fail) return !fail.re.test(res.body);
      if (!baseline) return res.status >= 200 && res.status < 400;
      // Heuristic: a different status, a redirect, or a clearly different body length.
      if (res.status !== baseline.status) return true;
      if (res.status >= 300 && res.status < 400) return true;
      return Math.abs(res.len - baseline.len) > 48;
    };

    const pairs = [];
    for (const u of users) for (const p of passwords) pairs.push([u, p]);

    const hits = [];
    let stop = false;
    await pool(pairs, async ([u, p]) => {
      if (stop && !opts.continue) return;
      let res;
      try { res = await attempt(url, mode, opts, u, p); } catch { return; }
      if (isSuccess(res)) {
        hits.push({ username: u, password: p, status: res.status });
        log.find(`${c.green('VALID')}  ${u} : ${c.bold(p)} ${c.dim(`(HTTP ${res.status})`)}`);
        if (!opts.continue) stop = true;
      }
    }, { concurrency, rate, onProgress: (d, t) => log.status(`${d}/${t} attempts…`) });

    log.clearStatus();
    if (!hits.length) log.warn('No valid credentials found.');
    else log.ok(`${hits.length} valid credential${hits.length > 1 ? 's' : ''} found`);

    return { sections: [{ title: `Credential test — ${url}`, summary: `${hits.length} valid of ${total} attempts`, severity: hits.length ? 'high' : 'low', rows: hits, columns: ['username', 'password', 'status'] }] };
  },
};

async function attempt(url, mode, opts, user, pass) {
  await sleep(opts.jitter ? Math.random() * opts.jitter : 0);
  if (mode === 'basic') {
    const auth = 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');
    const res = await request(url, { headers: { authorization: auth }, maxRedirects: 0, timeout: opts.timeout || 10000, maxBytes: 60_000 });
    return { status: res.status, len: res.body.length, body: res.body };
  }
  const tmpl = opts.data || 'username=^USER^&password=^PASS^';
  const body = tmpl.replace(/\^USER\^/g, encodeURIComponent(user)).replace(/\^PASS\^/g, encodeURIComponent(pass));
  const res = await request(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body, maxRedirects: 0, timeout: opts.timeout || 10000, maxBytes: 60_000 });
  return { status: res.status, len: res.body.length, body: res.body };
}
