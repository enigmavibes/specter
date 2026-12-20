import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import cors, { analyzeHttpCors, parseMethods } from '../src/modules/cors.js';
import { MODULES } from '../src/registry.js';

const quietLog = {
  plain: () => {},
  ok: () => {},
  info: () => {},
  warn: () => {},
  err: () => {},
  find: () => {},
  step: () => {},
  item: () => {},
};
const noopColor = new Proxy({}, { get: () => (s) => String(s) });

test('parseMethods normalises and deduplicates method headers', () => {
  assert.deepEqual(parseMethods('get, post, PUT, get'), ['GET', 'POST', 'PUT']);
  assert.deepEqual(parseMethods(''), []);
});

test('analyzeHttpCors flags risky HTTP methods and permissive CORS', () => {
  const res = analyzeHttpCors([
    {
      allow: 'GET, HEAD, PUT, DELETE, TRACE',
      allowOrigin: '*',
      allowCredentials: 'true',
    },
  ]);
  assert.equal(res.severity, 'high');
  assert.deepEqual(res.riskyMethods, ['PUT', 'DELETE', 'TRACE']);
  assert.ok(res.findings.some((f) => f.level === 'high' && f.msg.includes('Access-Control-Allow-Credentials: true')));
  assert.ok(res.findings.some((f) => f.msg.includes('PUT, DELETE, TRACE')));

  const safe = analyzeHttpCors([
    {
      allow: 'GET, HEAD, OPTIONS',
      allowOrigin: 'https://app.example.com',
      allowCredentials: 'true',
    },
  ]);
  assert.equal(safe.severity, 'low');
  assert.deepEqual(safe.riskyMethods, []);
  assert.deepEqual(safe.findings, []);
});

test('cors module runs passively against HTTP servers and is registered', async (t) => {
  assert.equal(MODULES.cors, cors);
  assert.equal(cors.intrusive, false);

  const server = http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        Allow: 'GET, POST, PUT, DELETE, TRACE',
        'Access-Control-Allow-Methods': 'GET, POST, PUT',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Credentials': 'true',
      });
      res.end();
      return;
    }
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true' });
    res.end('ok');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const { port } = server.address();

  const result = await cors.run({
    target: `http://127.0.0.1:${port}`,
    opts: { timeout: 2000 },
    log: quietLog,
    c: noopColor,
  });

  assert.equal(result.sections[0].severity, 'high');
  assert.ok(result.sections[1].items.some((i) => i.includes('PUT, DELETE, TRACE')));
  assert.ok(result.sections[1].items.some((i) => i.includes('Access-Control-Allow-Credentials: true')));
});
