import tls from 'node:tls';
import { hostOf } from '../core/scope.js';

function connect(host, port, timeout) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout }, () => {
      const cert = sock.getPeerCertificate(true);
      const info = { protocol: sock.getProtocol(), cipher: sock.getCipher(), authorized: sock.authorized, authError: sock.authorizationError, cert };
      sock.end();
      resolve(info);
    });
    sock.once('timeout', () => { sock.destroy(); reject(new Error('TLS timeout')); });
    sock.once('error', reject);
  });
}

export default {
  name: 'tls',
  summary: 'Inspect a TLS certificate and protocol (expiry, issuer, SANs)',
  usage: 'specter tls <host> [--port 443]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const host = hostOf(target);
    const port = opts.port || 443;
    log.step(`TLS inspection — ${c.bold(`${host}:${port}`)}`);

    let info;
    try { info = await connect(host, port, opts.timeout || 10000); }
    catch (e) { log.err(`TLS connection failed: ${e.message}`); return { sections: [{ title: `TLS — ${host}:${port}`, summary: 'connection failed' }] }; }

    const cert = info.cert || {};
    const now = Date.now();
    const to = cert.valid_to ? new Date(cert.valid_to) : null;
    const from = cert.valid_from ? new Date(cert.valid_from) : null;
    const days = to ? Math.round((to - now) / 86400000) : null;
    const sans = (cert.subjectaltname || '').split(',').map((s) => s.trim().replace(/^DNS:/, '')).filter(Boolean);

    const issues = [];
    if (days !== null && days < 0) issues.push('certificate EXPIRED');
    else if (days !== null && days < 15) issues.push(`certificate expires in ${days} days`);
    if (/TLSv1($|\.0|\.1)/.test(info.protocol || '')) issues.push(`weak protocol ${info.protocol}`);
    if (!info.authorized && info.authError) issues.push(`chain not trusted: ${info.authError}`);

    log.find(`Protocol: ${c.gray(info.protocol || '?')}  Cipher: ${c.gray(info.cipher?.name || '?')}`);
    log.find(`Subject:  ${c.gray(cert.subject?.CN || '—')}`);
    log.find(`Issuer:   ${c.gray(cert.issuer?.O || cert.issuer?.CN || '—')}`);
    if (from) log.find(`Valid:    ${c.gray(from.toISOString().slice(0, 10))} → ${to.toISOString().slice(0, 10)}`);
    if (days !== null) log.find(`Expires:  ${(days < 15 ? c.red : c.green)(days + ' days')}`);
    if (sans.length) log.find(`SANs:     ${c.gray(sans.slice(0, 8).join(', '))}${sans.length > 8 ? c.dim(` +${sans.length - 8}`) : ''}`);

    log.plain('');
    if (issues.length) { issues.forEach((i) => log.warn(i)); } else { log.ok('No obvious TLS issues.'); }

    const kv = {
      Protocol: info.protocol, Cipher: cert && info.cipher ? `${info.cipher.name} (${info.cipher.version})` : '',
      Subject: cert.subject?.CN || '', Issuer: cert.issuer?.O || cert.issuer?.CN || '',
      'Valid from': from?.toISOString().slice(0, 10) || '', 'Valid to': to?.toISOString().slice(0, 10) || '',
      'Days left': days ?? '', SANs: sans.join(', '), 'Chain trusted': info.authorized ? 'yes' : `no (${info.authError || 'unknown'})`,
    };
    return { sections: [
      { title: `TLS — ${host}:${port}`, kv, severity: issues.length ? (days < 0 ? 'high' : 'medium') : 'low' },
      ...(issues.length ? [{ title: 'TLS issues', items: issues, severity: days < 0 ? 'high' : 'medium' }] : []),
    ] };
  },
};
