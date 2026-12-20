import { Resolver } from 'node:dns/promises';
import { hostOf } from '../core/scope.js';

const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'dkim', 'mail', 's1', 's2', 'mandrill', 'mailjet'];

export default {
  name: 'email',
  summary: 'Audit a domain\'s email anti-spoofing posture (SPF, DMARC, DKIM, MTA-STS)',
  usage: 'specter email <domain> [--selector <name>]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const domain = hostOf(target);
    log.step(`Email security posture — ${c.bold(domain)}`);
    const r = new Resolver({ timeout: opts.timeout || 5000, tries: 2 });
    const txt = async (name) => { try { return (await r.resolveTxt(name)).map((x) => x.join('')); } catch { return []; } };

    const kv = {}; const issues = [];

    // MX
    try { const mx = await r.resolveMx(domain); kv.MX = mx.map((m) => m.exchange).join(', ') || '—'; }
    catch { kv.MX = '—'; }

    // SPF
    const spf = (await txt(domain)).find((t) => /^v=spf1/i.test(t));
    if (spf) { log.find(`SPF:   ${c.gray(spf)}`); kv.SPF = spf; if (/[~?]all/.test(spf) && !/-all/.test(spf)) issues.push('SPF does not hard-fail (~all/?all) — spoofing partially possible'); }
    else { log.warn('No SPF record — domain can be spoofed'); kv.SPF = 'missing'; issues.push('No SPF record'); }

    // DMARC
    const dmarc = (await txt('_dmarc.' + domain)).find((t) => /^v=DMARC1/i.test(t));
    if (dmarc) {
      log.find(`DMARC: ${c.gray(dmarc)}`); kv.DMARC = dmarc;
      const pol = (dmarc.match(/p=(\w+)/i) || [, 'none'])[1].toLowerCase();
      if (pol === 'none') issues.push('DMARC policy is p=none (monitor only, not enforcing)');
    } else { log.warn('No DMARC record — no spoofing enforcement/reporting'); kv.DMARC = 'missing'; issues.push('No DMARC record'); }

    // DKIM (try selectors)
    const sels = opts.selector ? [opts.selector] : DKIM_SELECTORS;
    let dkimFound = null;
    for (const s of sels) {
      const d = (await txt(`${s}._domainkey.${domain}`)).join('');
      if (/v=DKIM1|p=/i.test(d)) { dkimFound = s; break; }
    }
    if (dkimFound) { log.find(`DKIM:  selector "${c.cyan(dkimFound)}" present`); kv.DKIM = `selector ${dkimFound}`; }
    else { log.info('No DKIM found on common selectors (may use a custom one).'); kv.DKIM = 'not found (common selectors)'; }

    // MTA-STS & BIMI
    const mta = (await txt('_mta-sts.' + domain)).find((t) => /v=STSv1/i.test(t));
    kv['MTA-STS'] = mta ? 'present' : 'absent';
    if (mta) log.find('MTA-STS: present');
    const bimi = (await txt('default._bimi.' + domain)).find((t) => /v=BIMI1/i.test(t));
    if (bimi) { kv.BIMI = 'present'; log.find('BIMI: present'); }

    log.plain('');
    const spoofable = !spf || !dmarc || /p=none/i.test(dmarc || '');
    if (issues.length) issues.forEach((i) => log.warn(i)); else log.ok('Solid email anti-spoofing posture.');

    return { sections: [
      { title: `Email security — ${domain}`, severity: spoofable ? 'high' : 'low', summary: spoofable ? 'Spoofing risk — SPF/DMARC not fully enforced' : 'SPF + DMARC enforced', kv },
      ...(issues.length ? [{ title: 'Email findings', items: issues, severity: spoofable ? 'high' : 'medium' }] : []),
    ] };
  },
};
