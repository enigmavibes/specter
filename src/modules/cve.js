import { request } from '../core/http.js';

// Vulnerability intelligence via the NVD 2.0 API (free, no key, rate-limited).
const API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

function sev(score) { return score >= 9 ? 'high' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low'; }
function cvssOf(cve) {
  const m = cve.metrics || {};
  const arr = m.cvssMetricV31 || m.cvssMetricV30 || m.cvssMetricV2 || [];
  const d = arr[0]?.cvssData;
  return d ? { score: d.baseScore, vector: d.vectorString, sev: d.baseSeverity || sev(d.baseScore) } : null;
}

export default {
  name: 'cve',
  summary: 'Look up a CVE by ID, or search CVEs by keyword (NVD, no key)',
  usage: 'specter cve <CVE-2021-44228 | keyword> [--limit 10]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const q = String(target).trim();
    const isId = /^CVE-\d{4}-\d{4,}$/i.test(q);
    const url = isId ? `${API}?cveId=${q.toUpperCase()}` : `${API}?keywordSearch=${encodeURIComponent(q)}&resultsPerPage=${opts.limit || 10}`;
    log.step(isId ? `CVE ${c.bold(q.toUpperCase())}` : `CVE search — ${c.bold(q)}`);
    log.status('querying NVD…');

    let data;
    try { data = JSON.parse((await request(url, { timeout: opts.timeout || 20000, maxBytes: 10_000_000 })).body); }
    catch (e) { log.clearStatus(); log.err(`NVD request failed: ${e.message}`); return { sections: [{ title: `CVE — ${q}`, summary: 'lookup failed' }] }; }
    log.clearStatus();

    const items = (data.vulnerabilities || []).map((v) => v.cve);
    if (!items.length) { log.warn('No CVE found.'); return { sections: [{ title: `CVE — ${q}`, summary: 'no results' }] }; }

    if (isId) {
      const cve = items[0];
      const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || '';
      const cvss = cvssOf(cve);
      const refs = (cve.references || []).map((r) => r.url).slice(0, 6);
      if (cvss) log.find(`CVSS ${(cvss.sev || '').toUpperCase()} ${c.bold(cvss.score)}  ${c.gray(cvss.vector || '')}`);
      log.find(`Published: ${c.gray((cve.published || '').slice(0, 10))}`);
      log.plain(`\n  ${desc}\n`);
      refs.forEach((u) => log.item(c.gray(u)));
      return { sections: [{ title: cve.id, severity: cvss ? sev(cvss.score) : 'medium',
        summary: cvss ? `CVSS ${cvss.score} (${cvss.sev})` : 'no CVSS',
        kv: { ID: cve.id, CVSS: cvss ? `${cvss.score} ${cvss.sev}` : '—', Vector: cvss?.vector || '—', Published: (cve.published || '').slice(0, 10), Description: desc },
        }, ...(refs.length ? [{ title: 'References', items: refs }] : [])] };
    }

    const rows = items.map((cve) => {
      const cvss = cvssOf(cve);
      return { id: cve.id, cvss: cvss ? cvss.score : '—', published: (cve.published || '').slice(0, 10),
        summary: ((cve.descriptions || []).find((d) => d.lang === 'en')?.value || '').slice(0, 90) };
    });
    rows.forEach((r) => log.find(`${c.bold(r.id)}  ${c.yellow('CVSS ' + r.cvss)}  ${c.gray(r.summary)}`));
    log.plain(''); log.ok(`${rows.length} result(s) (newest first may vary; refine the keyword for precision)`);
    return { sections: [{ title: `CVE search — ${q}`, summary: `${rows.length} results`, rows, columns: ['id', 'cvss', 'published', 'summary'] }] };
  },
};
