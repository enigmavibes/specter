import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// isolate workspace storage
process.env.SPECTER_HOME = mkdtempSync(join(tmpdir(), 'specter-ws-'));

test('workspace append, load and clear', async () => {
  const ws = await import('../src/core/workspace.js');
  ws.appendFindings('acme.test', 'dns acme.test', [{ title: 'DNS', items: ['a', 'b'] }]);
  ws.appendFindings('acme.test', 'headers acme.test', [{ title: 'Headers', severity: 'high', summary: 'bad' }]);
  const loaded = ws.loadWorkspace('acme.test');
  assert.ok(loaded.sections.length >= 4, 'sections accumulated with command headers');
  assert.ok(ws.listWorkspaces().some((w) => w.target === 'acme.test'));
  assert.ok(ws.clearWorkspace('acme.test'));
  assert.equal(ws.loadWorkspace('acme.test').sections.length, 0);
});

test('markdown report has exec summary, severity and tables', async () => {
  const { renderMdReport } = await import('../src/core/report.js');
  const md = renderMdReport({
    tool: 'specter', version: '0.7.0', command: 'recon acme.test', target: 'acme.test',
    startedAt: 't', finishedAt: 't',
    sections: [
      { title: 'Email', severity: 'high', summary: 'spoofable', kv: { SPF: 'missing' } },
      { title: 'Ports', rows: [{ port: 22, service: 'ssh' }], columns: ['port', 'service'] },
    ],
  });
  assert.match(md, /## Executive summary/);
  assert.match(md, /\*\*High:\*\* 1/);
  assert.match(md, /\| port \| service \|/);
});

test('html report includes an executive summary when findings have severity', async () => {
  const { renderHtmlReport } = await import('../src/core/report.js');
  const html = renderHtmlReport({ tool: 'specter', version: '0.7.0', command: 'x', target: 't', startedAt: 't', finishedAt: 't', sections: [{ title: 'S', severity: 'high', summary: 'bad' }] });
  assert.match(html, /Executive summary/);
  assert.match(html, /chip sev-high/);
});

test('v0.7 modules registered', async () => {
  const { MODULES } = await import('../src/registry.js');
  for (const k of ['github', 'favicon', 'asn']) assert.ok(MODULES[k], `${k} registered`);
  assert.ok(Object.keys(MODULES).length >= 37);
});

test('SARIF export maps severity findings to results', async () => {
  const { renderSarifReport } = await import('../src/core/report.js');
  const sarif = JSON.parse(renderSarifReport({
    tool: 'specter', version: '0.8.0', command: 'headers x', target: 'x',
    sections: [{ title: 'Security headers', severity: 'high', summary: 'grade F' }, { title: 'Info', items: ['x'] }],
  }));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 1, 'only severity sections become results');
  assert.equal(sarif.runs[0].results[0].level, 'error');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
});

test('surface module registered and intrusive', async () => {
  const { MODULES } = await import('../src/registry.js');
  assert.ok(MODULES.surface);
  assert.equal(MODULES.surface.intrusive, true);
  assert.ok(Object.keys(MODULES).length >= 38);
});

test('HTML report renders a network map SVG from graph data', async () => {
  const { renderHtmlReport } = await import('../src/core/report.js');
  const html = renderHtmlReport({
    tool: 'specter', version: '0.9.0', command: 'surface x', target: 'x', startedAt: 't', finishedAt: 't',
    sections: [{ title: 'Attack surface', summary: 'ok' }],
    graph: { domain: 'acme.test', hosts: [{ host: 'www.acme.test', ip: '1.2.3.4' }, { host: 'api.acme.test', ip: '1.2.3.4' }, { host: 'mail.acme.test', ip: '5.6.7.8' }] },
  });
  assert.match(html, /Network map/);
  assert.match(html, /<svg/);
  assert.match(html, /www\.acme\.test/);
  assert.match(html, /5\.6\.7\.8/);
});

test('org meta aggregates passive exposure modules', async () => {
  const { META, MODULES } = await import('../src/registry.js');
  assert.ok(META.org && META.org.intrusive === false);
  assert.ok(META.org.submodules.every((s) => MODULES[s]));
});

test('i18n returns localized descriptions and detects language', async () => {
  const i = await import('../src/core/i18n.js');
  i.setLang('fr');
  assert.match(i.describe('surface', 'x'), /surface d'attaque/i);
  i.setLang('en');
  assert.equal(i.describe('nope-unknown', 'fallback'), 'fallback');
});

test('ai context builder compacts sections', async () => {
  const { sectionsToContext } = await import('../src/core/ai.js');
  const ctx = sectionsToContext([{ title: 'Ports', severity: 'high', summary: '2 open', rows: [{ port: 22 }, { port: 80 }] }]);
  assert.match(ctx, /## Ports \[high\]/);
  assert.match(ctx, /2 open/);
});

test('v1.0 modules registered (typo, ai) and count', async () => {
  const { MODULES } = await import('../src/registry.js');
  assert.ok(MODULES.typo && MODULES.ai);
  assert.ok(Object.keys(MODULES).length >= 40);
});
