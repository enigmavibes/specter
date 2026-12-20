import { request } from '../core/http.js';
import { pool } from '../core/pool.js';

const SUFFIXES = ['', '-dev', '-prod', '-staging', '-test', '-backup', '-backups', '-assets', '-static', '-media', '-data', '-files', '-uploads', '-public', '-private', '-logs', '-cdn', '-images', '-web', '-app'];

function candidates(keyword) {
  const base = keyword.toLowerCase().replace(/[^a-z0-9.-]/g, '');
  const names = new Set();
  for (const s of SUFFIXES) { names.add(base + s); names.add(s ? s.slice(1) + '-' + base : base); }
  return [...names];
}

const PROVIDERS = [
  ['S3', (n) => `https://${n}.s3.amazonaws.com/?max-keys=1`],
  ['GCS', (n) => `https://storage.googleapis.com/${n}`],
  ['Azure', (n) => `https://${n}.blob.core.windows.net/?comp=list`],
];

export default {
  name: 'bucket',
  summary: 'Enumerate cloud storage buckets (S3/GCS/Azure) for a name and flag public ones',
  usage: 'specter bucket <keyword> [--concurrency 20]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const names = candidates(String(target));
    const jobs = [];
    for (const n of names) for (const [prov, make] of PROVIDERS) jobs.push({ prov, name: n, url: make(n) });
    log.step(`Cloud bucket enumeration — ${c.bold(target)} ${c.dim(`(${jobs.length} checks)`)}`);
    log.info('Only assess storage you own or are authorized to test.');

    const hits = [];
    await pool(jobs, async (j) => {
      try {
        const res = await request(j.url, { timeout: opts.timeout || 8000, maxRedirects: 0, maxBytes: 20_000 });
        let state = null;
        if (res.status === 200) state = 'PUBLIC (listable)';
        else if (res.status === 403) state = 'exists (private)';
        else if (res.status === 401) state = 'exists (auth required)';
        if (state) {
          hits.push({ provider: j.prov, bucket: j.name, status: res.status, state });
          (state.startsWith('PUBLIC') ? log.warn : log.find).call(log, `${j.prov.padEnd(6)} ${j.name.padEnd(28)} ${state.startsWith('PUBLIC') ? c.red(state) : c.gray(state)}`);
        }
      } catch { /* not found / dns */ }
    }, { concurrency: opts.concurrency || 20, rate: opts.rate || 0, onProgress: (d, t) => log.status(`checked ${d}/${t}…`) });

    log.clearStatus();
    const pub = hits.filter((h) => h.state.startsWith('PUBLIC'));
    if (!hits.length) log.ok('No matching buckets found.');
    else log.ok(`${hits.length} bucket(s) found, ${pub.length} publicly listable`);

    return { sections: [{ title: `Cloud buckets — ${target}`, severity: pub.length ? 'high' : hits.length ? 'medium' : 'low', summary: `${hits.length} found, ${pub.length} public`, rows: hits, columns: ['provider', 'bucket', 'status', 'state'] }] };
  },
};
