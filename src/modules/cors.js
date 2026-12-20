import { request } from '../core/http.js';

const PROBE_ORIGIN = 'https://evil.example';
const RISKY_METHODS = new Set(['PUT', 'DELETE', 'TRACE']);

function normalize(t) {
  return /^https?:\/\//i.test(t) ? t : 'https://' + t;
}

export function parseMethods(value) {
  if (!value) return [];
  const seen = new Set();
  for (const part of String(value).split(/[,\s]+/)) {
    const m = part.trim().toUpperCase();
    if (m) seen.add(m);
  }
  return [...seen];
}

export function analyzeHttpCors(responses, probeOrigin = PROBE_ORIGIN) {
  const list = Array.isArray(responses) ? responses : [responses];
  const methods = new Set();
  const risky = new Set();
  const findings = [];
  const seenFindings = new Set();
  let severity = 'low';

  const bump = (level) => {
    const rank = { low: 0, medium: 1, high: 2 };
    if (rank[level] > rank[severity]) severity = level;
  };
  const addFinding = (level, msg) => {
    if (seenFindings.has(msg)) return;
    seenFindings.add(msg);
    findings.push({ level, msg });
    bump(level);
  };

  let acaoSummary = '';
  let acacSummary = '';

  for (const r of list) {
    if (!r) continue;
    for (const m of [...parseMethods(r.allow), ...parseMethods(r.allowMethods)]) {
      methods.add(m);
      if (RISKY_METHODS.has(m)) risky.add(m);
    }

    const acao = (r.allowOrigin || '').trim();
    const acac = /^true$/i.test((r.allowCredentials || '').trim());
    if (acao && !acaoSummary) acaoSummary = acao;
    if (r.allowCredentials && !acacSummary) acacSummary = String(r.allowCredentials).trim();

    if (acao === '*' && acac) {
      addFinding('high', 'Wildcard Access-Control-Allow-Origin (*) with Access-Control-Allow-Credentials: true');
    } else if (acao === probeOrigin && acac) {
      addFinding('high', `Reflected Origin (${probeOrigin}) with Access-Control-Allow-Credentials: true`);
    } else if (acao === 'null' && acac) {
      addFinding('high', 'Null origin trusted with Access-Control-Allow-Credentials: true');
    } else if (acao === probeOrigin) {
      addFinding('medium', `Arbitrary Origin (${probeOrigin}) reflected in Access-Control-Allow-Origin`);
    } else if (acao === 'null') {
      addFinding('medium', 'Null origin allowed in Access-Control-Allow-Origin');
    } else if (acao === '*') {
      addFinding('low', 'Wildcard Access-Control-Allow-Origin: * (no credentials)');
    }
  }

  const riskyMethods = [...risky];
  if (riskyMethods.length) {
    addFinding('medium', `Risky HTTP methods advertised: ${riskyMethods.join(', ')}`);
  }

  return {
    methods: [...methods],
    riskyMethods,
    allowOrigin: acaoSummary,
    allowCredentials: acacSummary,
    findings,
    severity,
  };
}

export default {
  name: 'cors',
  summary: 'Check risky HTTP methods (PUT/DELETE/TRACE) and CORS policy (defensive)',
  usage: 'specter cors <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts = {}, log, c }) {
    const url = normalize(target);
    log.step(`HTTP methods & CORS audit — ${c.bold(url)}`);

    const timeout = opts.timeout || 10000;
    const reqHeaders = {
      origin: PROBE_ORIGIN,
      'access-control-request-method': 'GET',
    };

    const [optRes, getRes] = await Promise.allSettled([
      request(url, { method: 'OPTIONS', headers: reqHeaders, timeout }),
      request(url, { method: 'GET', headers: { origin: PROBE_ORIGIN }, timeout }),
    ]);

    const raw = [optRes, getRes]
      .filter((r) => r.status === 'fulfilled')
      .map((r) => r.value.headers || {});

    if (!raw.length) {
      const err = optRes.reason || getRes.reason;
      log.err(`request failed: ${err?.message || 'unknown error'}`);
      return { sections: [{ title: `HTTP methods & CORS — ${url}`, summary: 'request failed' }] };
    }

    const analysis = analyzeHttpCors(
      raw.map((h) => ({
        allow: h.allow,
        allowMethods: h['access-control-allow-methods'],
        allowOrigin: h['access-control-allow-origin'],
        allowCredentials: h['access-control-allow-credentials'],
      })),
      PROBE_ORIGIN,
    );

    log.find(`Methods:     ${c.gray(analysis.methods.join(', ') || 'none advertised')}`);
    log.find(`Allow-Origin:${c.gray(' ' + (analysis.allowOrigin || 'not set'))}`);
    log.find(`Credentials: ${c.gray(analysis.allowCredentials || 'not set')}`);

    log.plain('');
    if (analysis.findings.length) {
      analysis.findings.forEach((f) => log.warn(f.msg));
    } else {
      log.ok('No risky HTTP methods or permissive CORS headers detected.');
    }

    const kv = {
      Methods: analysis.methods.join(', ') || 'none advertised',
      'Risky methods': analysis.riskyMethods.join(', ') || 'none',
      'Access-Control-Allow-Origin': analysis.allowOrigin || 'not set',
      'Access-Control-Allow-Credentials': analysis.allowCredentials || 'not set',
    };

    return {
      sections: [
        {
          title: `HTTP methods & CORS — ${url}`,
          summary: analysis.findings.length
            ? `${analysis.findings.length} finding(s) (${analysis.severity})`
            : 'No risky methods or permissive CORS found',
          severity: analysis.severity,
          kv,
        },
        ...(analysis.findings.length
          ? [{ title: 'Method & CORS findings', items: analysis.findings.map((f) => f.msg), severity: analysis.severity }]
          : []),
      ],
    };
  },
};
