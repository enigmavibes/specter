import crypto from 'node:crypto';

const printable = (s) => s.length > 0 && !/[\x00-\x08\x0e-\x1f]/.test(s) && /[\x20-\x7e]/.test(s);

function identifyHash(s) {
  const v = s.trim();
  if (/^\$2[aby]\$/.test(v)) return 'bcrypt';
  if (/^\$1\$/.test(v)) return 'md5crypt';
  if (/^\$6\$/.test(v)) return 'sha512crypt';
  if (/^\$argon2/.test(v)) return 'argon2';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'MD5 or NTLM (32 hex)';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'SHA-1 (40 hex)';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'SHA-256 (64 hex)';
  if (/^[a-f0-9]{128}$/i.test(v)) return 'SHA-512 (128 hex)';
  if (/^[a-f0-9]{56}$/i.test(v)) return 'SHA-224 (56 hex)';
  return null;
}

export default {
  name: 'decode',
  summary: 'Offline multi-tool: base64/hex/url/rot13 decode & encode, JWT, hash-id',
  usage: 'specter decode <value> [--encode base64|hex|url|rot13] [--hash]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const v = String(target);
    log.step('Decode / encode');

    if (opts.hash) {
      const t = identifyHash(v);
      log.find(t ? `Likely hash type: ${c.cyan(t)}` : 'No known hash format matched.');
      log.item(c.dim(`md5=${crypto.createHash('md5').update(v).digest('hex')}`));
      log.item(c.dim(`sha1=${crypto.createHash('sha1').update(v).digest('hex')}`));
      log.item(c.dim(`sha256=${crypto.createHash('sha256').update(v).digest('hex')}`));
      return { sections: [{ title: 'Hash', kv: { input: v, 'likely type': t || 'unknown', md5: crypto.createHash('md5').update(v).digest('hex'), sha256: crypto.createHash('sha256').update(v).digest('hex') } }] };
    }

    if (opts.encode) {
      const e = opts.encode.toLowerCase();
      let out = '';
      if (e === 'base64') out = Buffer.from(v).toString('base64');
      else if (e === 'base64url') out = Buffer.from(v).toString('base64url');
      else if (e === 'hex') out = Buffer.from(v).toString('hex');
      else if (e === 'url') out = encodeURIComponent(v);
      else if (e === 'rot13') out = v.replace(/[a-z]/gi, (ch) => String.fromCharCode((ch.charCodeAt(0) & 96) + ((ch.toLowerCase().charCodeAt(0) - 97 + 13) % 26) + 1));
      else { log.err(`unknown --encode scheme "${e}"`); return { sections: [] }; }
      log.find(`${e}: ${c.bold(out)}`);
      return { sections: [{ title: `Encode (${e})`, kv: { input: v, output: out } }] };
    }

    // JWT
    const parts = v.split('.');
    if (parts.length === 3 && /^eyJ/.test(v)) {
      try {
        const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
        log.find('JWT detected');
        log.item(c.gray('header:  ') + JSON.stringify(header));
        log.item(c.gray('payload: ') + JSON.stringify(payload));
        if (payload.exp) log.item(c.gray('expires: ') + new Date(payload.exp * 1000).toISOString());
        return { sections: [{ title: 'JWT', kv: { header: JSON.stringify(header), payload: JSON.stringify(payload), signature: parts[2].slice(0, 24) + '…', note: 'signature NOT verified' } }] };
      } catch { /* not a jwt */ }
    }

    // Try all decodings
    const out = {};
    try { const b = Buffer.from(v, 'base64').toString('utf8'); if (printable(b) && Buffer.from(b).toString('base64').replace(/=+$/, '') === v.replace(/=+$/, '')) out['base64'] = b; } catch { /* */ }
    try { if (/^[0-9a-f\s]+$/i.test(v) && v.replace(/\s/g, '').length % 2 === 0) { const h = Buffer.from(v.replace(/\s/g, ''), 'hex').toString('utf8'); if (printable(h)) out['hex'] = h; } } catch { /* */ }
    if (/%[0-9a-f]{2}/i.test(v)) { try { out['url'] = decodeURIComponent(v); } catch { /* */ } }
    out['rot13'] = v.replace(/[a-z]/gi, (ch) => String.fromCharCode((ch.charCodeAt(0) & 96) + ((ch.toLowerCase().charCodeAt(0) - 97 + 13) % 26) + 1));
    const id = identifyHash(v); if (id) out['hash-id'] = id;

    const keys = Object.keys(out);
    if (!keys.length) { log.warn('No decoding produced readable output. Try --encode or --hash.'); }
    else keys.forEach((k) => log.find(`${k.padEnd(8)} ${c.gray(out[k])}`));
    return { sections: [{ title: 'Decode', kv: { input: v, ...out } }] };
  },
};
