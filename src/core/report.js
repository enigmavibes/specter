// Build a self-contained HTML report from a generic result object.
// The result shape is: { tool, version, command, target, startedAt, finishedAt,
//   sections: [{ title, summary?, rows?, columns?, items?, kv?, severity? }] }

const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));

function renderSection(s) {
  let inner = '';
  if (s.summary) inner += `<p class="sum">${esc(s.summary)}</p>`;
  if (s.kv) {
    inner += '<table class="kv">' + Object.entries(s.kv).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('') + '</table>';
  }
  if (s.items && s.items.length) {
    inner += '<ul>' + s.items.map((i) => `<li>${esc(i)}</li>`).join('') + '</ul>';
  }
  if (s.rows && s.rows.length) {
    const cols = s.columns || Object.keys(s.rows[0]);
    inner += '<table class="grid"><thead><tr>' + cols.map((c) => `<th>${esc(c)}</th>`).join('') + '</tr></thead><tbody>'
      + s.rows.map((r) => '<tr>' + cols.map((c) => `<td>${esc(r[c])}</td>`).join('') + '</tr>').join('') + '</tbody></table>';
  }
  if (!s.summary && !s.kv && !s.items?.length && !s.rows?.length) inner += '<p class="muted">No results.</p>';
  const sev = s.severity ? ` sev-${s.severity}` : '';
  return `<section class="card${sev}"><h2>${esc(s.title)}</h2>${inner}</section>`;
}

function summarize(sections) {
  const counts = { high: 0, medium: 0, low: 0 };
  const notable = [];
  for (const s of sections || []) {
    if (s.severity && counts[s.severity] != null) counts[s.severity]++;
    if (s.severity === 'high' || s.severity === 'medium') notable.push({ sev: s.severity, title: s.title, summary: s.summary || '' });
  }
  return { counts, notable };
}

function execSummary(r) {
  const { counts, notable } = summarize(r.sections);
  if (!counts.high && !counts.medium && !counts.low && !notable.length) return '';
  const chip = (n, label, cls) => n ? `<span class="chip ${cls}">${n} ${label}</span>` : '';
  const list = notable.length
    ? '<table class="grid"><thead><tr><th>Severity</th><th>Finding</th><th>Detail</th></tr></thead><tbody>'
      + notable.map((f) => `<tr><td><span class="chip sev-${f.sev}">${f.sev}</span></td><td>${esc(f.title)}</td><td>${esc(f.summary)}</td></tr>`).join('') + '</tbody></table>'
    : '<p class="muted">No high or medium findings.</p>';
  return `<section class="card summary"><h2>Executive summary</h2>
    <p>${chip(counts.high, 'high', 'sev-high')} ${chip(counts.medium, 'medium', 'sev-medium')} ${chip(counts.low, 'low', 'sev-low')}
       <span class="muted">· ${(r.sections || []).length} sections</span></p>${list}</section>`;
}

// Inline SVG "network map": domain (top) → unique IPs (left) → hosts (right).
function renderGraph(graph) {
  const hosts = (graph.hosts || []).filter((h) => h.ip).slice(0, 60);
  if (!hosts.length) return '';
  const ips = [...new Set(hosts.map((h) => h.ip))];
  const W = 820, padTop = 70, rowH = 26;
  const H = Math.max(ips.length, hosts.length) * rowH + padTop + 30;
  const ipX = 150, hostX = W - 230;
  const ipY = (i) => padTop + i * (H - padTop - 30) / Math.max(1, ips.length - 1 || 1) + (ips.length === 1 ? (H - padTop) / 2 - padTop / 2 : 0);
  const hostY = (i) => padTop + i * (H - padTop - 30) / Math.max(1, hosts.length - 1 || 1) + (hosts.length === 1 ? (H - padTop) / 2 - padTop / 2 : 0);
  const ipPos = Object.fromEntries(ips.map((ip, i) => [ip, ipY(i)]));
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Inter,system-ui,Arial" font-size="12">`;
  svg += `<text x="${W / 2}" y="30" text-anchor="middle" fill="#c9a6ff" font-size="16" font-weight="700">${esc(graph.domain)}</text>`;
  hosts.forEach((h, i) => { svg += `<line x1="${ipX}" y1="${ipPos[h.ip]}" x2="${hostX}" y2="${hostY(i)}" stroke="rgba(169,112,255,.3)" stroke-width="1"/>`; });
  ips.forEach((ip, i) => {
    svg += `<line x1="${W / 2}" y1="42" x2="${ipX}" y2="${ipY(i)}" stroke="rgba(255,255,255,.1)" stroke-width="1"/>`;
    svg += `<circle cx="${ipX}" cy="${ipY(i)}" r="5" fill="#ff4ea1"/><text x="${ipX - 10}" y="${ipY(i) + 4}" text-anchor="end" fill="#e8e6f0">${esc(ip)}</text>`;
  });
  hosts.forEach((h, i) => { svg += `<circle cx="${hostX}" cy="${hostY(i)}" r="4" fill="#8a4bff"/><text x="${hostX + 10}" y="${hostY(i) + 4}" fill="#b9b2cc">${esc(h.host)}</text>`; });
  svg += '</svg>';
  return `<section class="card"><h2>Network map</h2><p class="muted">${ips.length} IPs · ${hosts.length} hosts${(graph.hosts || []).length > 60 ? ' (showing 60)' : ''}</p>${svg}</section>`;
}

export function renderHtmlReport(r) {
  const graph = r.graph ? renderGraph(r.graph) : '';
  const sections = execSummary(r) + '\n' + graph + '\n' + (r.sections || []).map(renderSection).join('\n');
  const dur = r.finishedAt && r.startedAt ? ((new Date(r.finishedAt) - new Date(r.startedAt)) / 1000).toFixed(1) + 's' : '';
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Specter report — ${esc(r.target || r.command)}</title>
<style>
  :root{--bg:#0b0a12;--card:#15131f;--line:rgba(255,255,255,.08);--fg:#e8e6f0;--muted:#8b8699;--violet:#a970ff;--pink:#ff4ea1}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 "Inter",system-ui,-apple-system,Segoe UI,Arial,sans-serif}
  .wrap{max-width:940px;margin:0 auto;padding:40px 20px 80px}
  header{border-bottom:1px solid var(--line);padding-bottom:24px;margin-bottom:28px}
  .brand{font-weight:800;letter-spacing:.12em;text-transform:uppercase;color:var(--violet);font-size:13px}
  h1{font-size:30px;margin:8px 0 6px;letter-spacing:-.02em;word-break:break-all}
  .meta{color:var(--muted);font-size:13px}
  .meta code{color:var(--fg)}
  .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin:16px 0}
  .card h2{font-size:17px;margin:0 0 12px}
  .card.sev-high{border-left:3px solid var(--pink)} .card.sev-medium{border-left:3px solid var(--violet)} .card.sev-low{border-left:3px solid #4ea1ff}
  .card.summary{border-left:3px solid var(--violet)}
  .chip{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;margin-right:6px;background:rgba(255,255,255,.1)}
  .chip.sev-high{background:rgba(255,78,161,.22);color:#ff86bd} .chip.sev-medium{background:rgba(169,112,255,.22);color:#c6a6ff} .chip.sev-low{background:rgba(78,161,255,.2);color:#8cc3ff}
  table{border-collapse:collapse;width:100%;font-size:14px}
  table.kv th{text-align:left;color:var(--muted);font-weight:600;padding:3px 16px 3px 0;vertical-align:top;white-space:nowrap}
  table.kv td{padding:3px 0;word-break:break-all}
  table.grid th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:6px 10px}
  table.grid td{border-bottom:1px solid var(--line);padding:6px 10px;word-break:break-word}
  ul{margin:0;padding-left:20px}li{margin:2px 0;word-break:break-all}
  .sum{color:var(--muted);margin:0 0 10px}.muted{color:var(--muted)}
  footer{color:var(--muted);font-size:12px;margin-top:40px;text-align:center}
  a{color:var(--violet)}
</style></head><body><div class="wrap">
<header>
  <div class="brand">✦ Specter report</div>
  <h1>${esc(r.target || r.command)}</h1>
  <div class="meta"><code>${esc(r.command)}</code> · ${esc(r.startedAt)} · ${esc(dur)} · specter v${esc(r.version)}</div>
</header>
${sections}
<footer>Generated by <a href="https://github.com/enigmavibes/specter">specter</a> — for authorized testing only.</footer>
</div></body></html>`;
}

// Markdown version of a report, for -o report.md
export function renderMdReport(r) {
  const out = [];
  out.push(`# Specter report — ${r.target || r.command}`);
  out.push(`\n\`${r.command}\` · ${r.startedAt} · specter v${r.version}\n`);
  const { counts, notable } = summarize(r.sections);
  if (counts.high || counts.medium || counts.low) {
    out.push('## Executive summary\n');
    out.push(`- **High:** ${counts.high}  ·  **Medium:** ${counts.medium}  ·  **Low:** ${counts.low}  ·  Sections: ${(r.sections || []).length}\n`);
    if (notable.length) {
      out.push('| Severity | Finding | Detail |');
      out.push('|---|---|---|');
      for (const f of notable) out.push(`| ${f.sev} | ${mdEsc(f.title)} | ${mdEsc(f.summary)} |`);
      out.push('');
    }
  }
  for (const s of r.sections || []) {
    out.push(`## ${s.title}${s.severity ? ` _(${s.severity})_` : ''}`);
    if (s.summary) out.push(`\n${s.summary}\n`);
    if (s.kv) for (const [k, v] of Object.entries(s.kv)) out.push(`- **${mdEsc(k)}:** ${mdEsc(v)}`);
    if (s.items && s.items.length) for (const i of s.items) out.push(`- ${mdEsc(i)}`);
    if (s.rows && s.rows.length) {
      const cols = s.columns || Object.keys(s.rows[0]);
      out.push('\n| ' + cols.join(' | ') + ' |');
      out.push('| ' + cols.map(() => '---').join(' | ') + ' |');
      for (const row of s.rows) out.push('| ' + cols.map((c) => mdEsc(row[c])).join(' | ') + ' |');
    }
    out.push('');
  }
  out.push('\n---\n_Generated by [specter](https://github.com/enigmavibes/specter) — for authorized testing only._');
  return out.join('\n');
}
const mdEsc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');

// SARIF 2.1.0 export (for CI / code-scanning dashboards). Findings with a
// severity become results; high→error, medium→warning, low→note.
export function renderSarifReport(r) {
  const level = { high: 'error', medium: 'warning', low: 'note' };
  const results = [], rulesMap = {};
  for (const s of r.sections || []) {
    if (!s.severity) continue;
    const ruleId = 'specter/' + String(s.title).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60);
    rulesMap[ruleId] = { id: ruleId, name: s.title, shortDescription: { text: s.title } };
    results.push({
      ruleId,
      level: level[s.severity] || 'note',
      message: { text: `${s.title}${s.summary ? ' — ' + s.summary : ''}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: r.target || r.command } } }],
      properties: { severity: s.severity },
    });
  }
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'specter', version: r.version, informationUri: 'https://github.com/enigmavibes/specter', rules: Object.values(rulesMap) } },
      results,
      properties: { command: r.command, target: r.target, startedAt: r.startedAt },
    }],
  }, null, 2);
}
