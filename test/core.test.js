import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hostOf, isLabHost, matchesEntry } from '../src/core/scope.js';
import { pool, sleep } from '../src/core/pool.js';
import { loadWordlist, TOP_PORTS } from '../src/core/wordlists.js';
import { renderHtmlReport } from '../src/core/report.js';

test('hostOf strips scheme, port and path', () => {
  assert.equal(hostOf('https://Example.com:8443/admin?x=1'), 'example.com');
  assert.equal(hostOf('http://10.0.0.5/'), '10.0.0.5');
  assert.equal(hostOf('sub.example.com'), 'sub.example.com');
  assert.equal(hostOf('[2606:4700::1]:443'), '2606:4700::1');
});

test('lab/private hosts are recognised', () => {
  assert.ok(isLabHost('localhost'));
  assert.ok(isLabHost('127.0.0.1'));
  assert.ok(isLabHost('192.168.1.10'));
  assert.ok(isLabHost('10.1.2.3'));
  assert.ok(isLabHost('box.local'));
  assert.ok(isLabHost('app.test'));
  assert.ok(!isLabHost('example.com'));
  assert.ok(!isLabHost('8.8.8.8'));
});

test('scope entries match hosts, subdomains and CIDRs', () => {
  assert.ok(matchesEntry('example.com', 'example.com'));
  assert.ok(matchesEntry('api.example.com', 'example.com'), 'bare domain covers subdomains');
  assert.ok(matchesEntry('api.example.com', '*.example.com'));
  assert.ok(!matchesEntry('evil-example.com', 'example.com'));
  assert.ok(matchesEntry('10.0.5.9', '10.0.0.0/8'));
  assert.ok(!matchesEntry('11.0.5.9', '10.0.0.0/8'));
});

test('pool preserves order, caps concurrency and reports errors', async () => {
  let running = 0, peak = 0;
  const res = await pool([1, 2, 3, 4, 5, 6], async (n) => {
    running++; peak = Math.max(peak, running);
    await sleep(10);
    running--;
    if (n === 3) throw new Error('boom');
    return n * 2;
  }, { concurrency: 2 });
  assert.ok(peak <= 2, `peak ${peak} should be <= 2`);
  assert.deepEqual(res.map((r) => (r.ok ? r.value : 'E')), [2, 4, 'E', 8, 10, 12]);
});

test('pool rate limit throttles throughput', async () => {
  const start = Date.now();
  await pool([1, 2, 3, 4], async () => {}, { concurrency: 4, rate: 20 }); // 50ms gap
  assert.ok(Date.now() - start >= 120, 'four tasks at 20/s take >= ~150ms');
});

test('wordlists load, dedupe and skip comments', () => {
  const subs = loadWordlist(null, 'subdomains.txt');
  assert.ok(subs.includes('www') && subs.includes('api'));
  assert.ok(!subs.some((l) => l.startsWith('#')));
  assert.equal(subs.length, new Set(subs).size, 'no duplicates');
  assert.equal(TOP_PORTS[443], 'https');
});

test('HTML report escapes untrusted values', () => {
  const html = renderHtmlReport({
    tool: 'specter', version: '0.1.0', command: 'specter dns x', target: '<img src=x onerror=alert(1)>',
    startedAt: 't', finishedAt: 't', sections: [{ title: 'S', items: ['<script>bad()</script>'] }],
  });
  assert.ok(!html.includes('<img src=x'));
  assert.ok(!html.includes('<script>bad()'));
  assert.ok(html.includes('&lt;script&gt;'));
});

test('session authorization lets an active target through', async () => {
  const { assertAuthorized, AuthError } = await import('../src/core/scope.js');
  assert.throws(() => assertAuthorized('acme-target.com', {}), AuthError);
  const r = assertAuthorized('acme-target.com', { sessionAuth: ['acme-target.com'] });
  assert.equal(r.host, 'acme-target.com');
  assert.equal(r.basis, 'authorized this session');
});

test('tools registry is well-formed', async () => {
  const { TOOLS, TOOL_BY_KEY } = await import('../src/core/tools.js');
  assert.ok(TOOLS.length >= 12);
  for (const t of TOOLS) { assert.ok(t.bin && t.cat && t.desc, `${t.key} fields`); assert.ok(Object.keys(t.install).length, `${t.key} install`); }
  assert.equal(TOOL_BY_KEY.nmap.bin, 'nmap');
});

test('every module and meta has the required shape', async () => {
  const { MODULES, META } = await import('../src/registry.js');
  for (const [k, m] of Object.entries(MODULES)) {
    assert.equal(typeof m.run, 'function', `${k}.run`);
    assert.equal(typeof m.summary, 'string', `${k}.summary`);
    assert.equal(typeof m.intrusive, 'boolean', `${k}.intrusive`);
  }
  assert.ok(META.osint.submodules.every((s) => MODULES[s]), 'osint submodules exist');
});

test('git module detects an exposed .git over a local server', async () => {
  const http = await import('node:http');
  const git = (await import('../src/modules/git.js')).default;
  const server = http.createServer((req, res) => {
    if (req.url === '/.git/HEAD') { res.writeHead(200); res.end('ref: refs/heads/main\n'); }
    else if (req.url === '/.git/config') { res.writeHead(200); res.end('[core]\n[remote "origin"]\n\turl = git@github.com:acme/secret.git\n'); }
    else res.writeHead(404), res.end('x');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const quiet = new Proxy({}, { get: () => () => {} });
  const col = new Proxy({}, { get: () => (s) => String(s) });
  try {
    const { port } = server.address();
    const r = await git.run({ target: `http://127.0.0.1:${port}`, opts: { timeout: 2000 }, log: quiet, c: col });
    assert.equal(r.sections[0].severity, 'high');
    assert.ok(r.sections[0].rows.some((x) => /secret\.git/.test(x.note)));
  } finally { server.close(); }
});

test('decode module handles base64, jwt and hash-id offline', async () => {
  const decode = (await import('../src/modules/decode.js')).default;
  const quiet = new Proxy({}, { get: () => () => {} });
  const col = new Proxy({}, { get: () => (s) => String(s) });
  const run = (target, opts = {}) => decode.run({ target, opts, log: quiet, c: col });

  const b64 = await run('aGVsbG8gd29ybGQ=');
  assert.equal(b64.sections[0].kv.base64, 'hello world');

  const enc = await run('hello', { encode: 'base64' });
  assert.equal(enc.sections[0].kv.output, 'aGVsbG8=');

  const jwt = await run('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig');
  assert.ok(jwt.sections[0].kv.payload.includes('"sub"'));

  const h = await run('5f4dcc3b5aa765d61d8327deb882cf99', { hash: true });
  assert.match(h.sections[0].kv['likely type'], /MD5/);
});

test('v0.4 domains are all registered', async () => {
  const { MODULES } = await import('../src/registry.js');
  for (const k of ['email', 'ip', 'cve', 'decode', 'pwned', 'cookies', 'bucket', 'git', 'robots']) assert.ok(MODULES[k], `${k} registered`);
  assert.ok(Object.keys(MODULES).length >= 30);
});

test('phone module detects country and formats offline', async () => {
  const phone = (await import('../src/modules/phone.js')).default;
  const quiet = new Proxy({}, { get: () => () => {} });
  const col = new Proxy({}, { get: () => (s) => String(s) });
  const r = await phone.run({ target: '+33 6 12 34 56 78', opts: {}, log: quiet, c: col });
  assert.equal(r.sections[0].kv['E.164'], '+33612345678');
  assert.match(r.sections[0].kv.Country, /France/);
  assert.equal(r.sections[0].kv['Type hint'], 'mobile');
});

test('links module classifies targets and builds resource URLs', async () => {
  const links = (await import('../src/modules/links.js')).default;
  const quiet = new Proxy({}, { get: () => () => {} });
  const col = new Proxy({}, { get: () => (s) => String(s) });
  const dom = await links.run({ target: 'example.com', opts: {}, log: quiet, c: col });
  assert.match(dom.sections[0].title, /domain/);
  assert.ok(dom.sections[0].rows.some((x) => x.url.includes('crt.sh')));
  const email = await links.run({ target: 'a@b.com', opts: {}, log: quiet, c: col });
  assert.match(email.sections[0].title, /email/);
  assert.ok(email.sections[0].rows.some((x) => x.url.includes('haveibeenpwned')));
});

test('v0.5 OSINT-reach modules are registered', async () => {
  const { MODULES } = await import('../src/registry.js');
  for (const k of ['links', 'phone', 'reverseip', 'gravatar']) assert.ok(MODULES[k], `${k} registered`);
  assert.ok(Object.keys(MODULES).length >= 34);
});

test('brute handles CSRF token + session cookie and detects valid creds', async () => {
  const http = await import('node:http');
  const brute = (await import('../src/modules/brute.js')).default;
  const SID = 'sess-' + Math.random().toString(36).slice(2);
  const server = http.createServer((req, res) => {
    if (req.method === 'GET') {
      res.writeHead(200, { 'set-cookie': 'sid=' + SID + '; Path=/', 'content-type': 'text/html' });
      res.end(`<form method=post><input type=hidden name=csrf_token value="TKN-${SID}"><input name=username><input name=password></form>`);
      return;
    }
    let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => {
      const p = new URLSearchParams(b);
      if (p.get('csrf_token') !== 'TKN-' + SID || !(req.headers.cookie || '').includes('sid=' + SID)) { res.writeHead(403); res.end('bad csrf'); return; }
      if (p.get('username') === 'admin' && p.get('password') === 'letmein') { res.writeHead(302, { location: '/home' }); res.end(); }
      else { res.writeHead(200); res.end('Invalid credentials'); }
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const quiet = new Proxy({}, { get: () => () => {} });
  const col = new Proxy({}, { get: () => (s) => String(s) });
  try {
    const { port } = server.address();
    const r = await brute.run({ target: `http://127.0.0.1:${port}/login`, opts: { users: 'admin', passwords: null, fail: 'Invalid', timeout: 2000, concurrency: 4 }, log: quiet, c: col });
    const hits = r.sections[0].rows;
    assert.equal(hits.length, 1, 'exactly one valid credential');
    assert.equal(hits[0].password, 'letmein');
  } finally { server.close(); }
});

test('recon meta aggregates many passive modules', async () => {
  const { META, MODULES } = await import('../src/registry.js');
  assert.ok(META.recon, 'recon registered');
  assert.ok(META.recon.submodules.length >= 12);
  assert.ok(META.recon.submodules.every((s) => MODULES[s]), 'all recon submodules exist');
  assert.equal(META.recon.intrusive, false);
});
