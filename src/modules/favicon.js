import { request } from '../core/http.js';

function normalize(t) { return /^https?:\/\//i.test(t) ? t : 'https://' + t; }

// MurmurHash3 x86 32-bit (the variant Shodan uses for http.favicon.hash).
function mmh3_32(key, seed = 0) {
  const remainder = key.length & 3;
  const bytes = key.length - remainder;
  let h1 = seed;
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  let i = 0;
  const mul = (a, b) => (((a & 0xffff) * b) + ((((a >>> 16) * b) & 0xffff) << 16)) & 0xffffffff;
  const rotl = (x, r) => (x << r) | (x >>> (32 - r));
  while (i < bytes) {
    let k1 = (key[i] & 0xff) | ((key[i + 1] & 0xff) << 8) | ((key[i + 2] & 0xff) << 16) | ((key[i + 3] & 0xff) << 24);
    i += 4;
    k1 = mul(k1, c1); k1 = rotl(k1, 15); k1 = mul(k1, c2);
    h1 ^= k1; h1 = rotl(h1, 13); h1 = (mul(h1, 5) + 0xe6546b64) & 0xffffffff;
  }
  let k1 = 0;
  if (remainder >= 3) k1 ^= (key[i + 2] & 0xff) << 16;
  if (remainder >= 2) k1 ^= (key[i + 1] & 0xff) << 8;
  if (remainder >= 1) { k1 ^= key[i] & 0xff; k1 = mul(k1, c1); k1 = rotl(k1, 15); k1 = mul(k1, c2); h1 ^= k1; }
  h1 ^= key.length;
  h1 ^= h1 >>> 16; h1 = mul(h1, 0x85ebca6b); h1 ^= h1 >>> 13; h1 = mul(h1, 0xc2b2ae35); h1 ^= h1 >>> 16;
  return h1 | 0; // signed 32-bit, like Shodan
}

// Python base64.encodebytes: standard base64 with a newline every 76 chars + trailing newline.
function pyB64(buf) {
  const b = buf.toString('base64');
  let out = '';
  for (let i = 0; i < b.length; i += 76) out += b.slice(i, i + 76) + '\n';
  return out;
}

export default {
  name: 'favicon',
  summary: 'Compute a site\'s Shodan favicon hash to pivot to other hosts using it',
  usage: 'specter favicon <url>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const url = normalize(target).replace(/\/+$/, '');
    log.step(`Favicon hash — ${c.bold(url)}`);

    let res;
    try { res = await request(`${url}/favicon.ico`, { timeout: opts.timeout || 10000, maxBytes: 2_000_000 }); }
    catch (e) { log.err(`request failed: ${e.message}`); return { sections: [{ title: `Favicon — ${url}`, summary: 'request failed' }] }; }
    if (res.status !== 200 || !res.bytes) { log.warn(`No favicon at /favicon.ico (HTTP ${res.status}).`); return { sections: [{ title: `Favicon — ${url}`, summary: 'no favicon' }] }; }

    const buf = res.bodyBuffer || Buffer.from(res.body, 'utf8');
    const hash = mmh3_32(Buffer.from(pyB64(buf)));
    const shodan = `https://www.shodan.io/search?query=http.favicon.hash%3A${hash}`;
    log.find(`Shodan favicon hash: ${c.bold(hash)}`);
    log.find(`Pivot: ${c.gray(`http.favicon.hash:${hash}`)}`);
    log.item(c.gray(shodan));
    log.plain('');
    log.info('Note: hashes can vary if the icon is served compressed; verify on Shodan.');

    return { sections: [{ title: `Favicon hash — ${url}`, kv: { 'Shodan hash': hash, 'Shodan dork': `http.favicon.hash:${hash}`, 'Shodan search': shodan, Bytes: res.bytes } }] };
  },
};
