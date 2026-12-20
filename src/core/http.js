import http from 'node:http';
import https from 'node:https';
import { URL } from 'node:url';
import zlib from 'node:zlib';

export const UA = 'specter/0.1 (+https://github.com/enigmavibes/specter)';

/**
 * Minimal HTTP(S) client built on Node core. Follows up to `maxRedirects`,
 * enforces a timeout, caps the body size, and decompresses gzip/deflate/br.
 * Never throws on HTTP status codes — only on network/timeout errors.
 */
export function request(url, { method = 'GET', headers = {}, body = null, timeout = 10000, maxRedirects = 5, maxBytes = 2_000_000, insecure = true, signal } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch { return reject(new Error(`invalid URL: ${url}`)); }
    const lib = u.protocol === 'https:' ? https : http;
    const opts = {
      method,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      headers: { 'user-agent': UA, 'accept-encoding': 'gzip, deflate, br', accept: '*/*', ...headers },
      timeout,
      rejectUnauthorized: !insecure,
      signal,
    };
    if (body != null) {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      opts.headers['content-length'] = buf.length;
    }

    const req = lib.request(opts, (res) => {
      const status = res.statusCode;
      if (status >= 300 && status < 400 && res.headers.location && maxRedirects > 0) {
        res.resume();
        const loc = new URL(res.headers.location, u).toString();
        return resolve(request(loc, { method, headers, body, timeout, maxRedirects: maxRedirects - 1, maxBytes, insecure, signal }).then((r) => ({ ...r, redirectedFrom: url })));
      }
      const chunks = [];
      let size = 0;
      let aborted = false;
      res.on('data', (d) => {
        size += d.length;
        if (size > maxBytes) { aborted = true; res.destroy(); return; }
        chunks.push(d);
      });
      res.on('end', () => finish());
      res.on('close', () => finish());
      let finished = false;
      function finish() {
        if (finished) return;
        finished = true;
        let raw = Buffer.concat(chunks);
        const enc = (res.headers['content-encoding'] || '').toLowerCase();
        try {
          if (enc === 'gzip') raw = zlib.gunzipSync(raw);
          else if (enc === 'deflate') raw = zlib.inflateSync(raw);
          else if (enc === 'br') raw = zlib.brotliDecompressSync(raw);
        } catch { /* keep raw */ }
        resolve({ status, headers: res.headers, body: raw.toString('utf8'), bodyBuffer: raw, bytes: size, truncated: aborted, url: u.toString() });
      }
    });

    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => reject(e));
    if (body != null) req.write(body);
    req.end();
  });
}

/** HEAD-like check that tolerates servers refusing HEAD by falling back to GET. */
export async function probe(url, opts = {}) {
  try {
    return await request(url, { method: 'HEAD', ...opts });
  } catch {
    return request(url, { method: 'GET', ...opts });
  }
}
