// Offline phone-number analysis: country, formats and a type hint, plus links
// to verify further. For authorized OSINT / social-engineering assessment scoping.
const CODES = {
  1: 'US/Canada (NANP)', 7: 'Russia/Kazakhstan', 20: 'Egypt', 27: 'South Africa',
  30: 'Greece', 31: 'Netherlands', 32: 'Belgium', 33: 'France', 34: 'Spain',
  36: 'Hungary', 39: 'Italy', 40: 'Romania', 41: 'Switzerland', 43: 'Austria',
  44: 'United Kingdom', 45: 'Denmark', 46: 'Sweden', 47: 'Norway', 48: 'Poland',
  49: 'Germany', 51: 'Peru', 52: 'Mexico', 53: 'Cuba', 54: 'Argentina', 55: 'Brazil',
  56: 'Chile', 57: 'Colombia', 58: 'Venezuela', 60: 'Malaysia', 61: 'Australia',
  62: 'Indonesia', 63: 'Philippines', 64: 'New Zealand', 65: 'Singapore', 66: 'Thailand',
  81: 'Japan', 82: 'South Korea', 84: 'Vietnam', 86: 'China', 90: 'Turkey', 91: 'India',
  92: 'Pakistan', 93: 'Afghanistan', 94: 'Sri Lanka', 95: 'Myanmar', 98: 'Iran',
  212: 'Morocco', 213: 'Algeria', 216: 'Tunisia', 218: 'Libya', 220: 'Gambia',
  221: 'Senegal', 225: 'Ivory Coast', 233: 'Ghana', 234: 'Nigeria', 237: 'Cameroon',
  240: 'Equatorial Guinea', 243: 'DR Congo', 250: 'Rwanda', 251: 'Ethiopia',
  254: 'Kenya', 255: 'Tanzania', 256: 'Uganda', 260: 'Zambia', 263: 'Zimbabwe',
  351: 'Portugal', 352: 'Luxembourg', 353: 'Ireland', 354: 'Iceland', 355: 'Albania',
  356: 'Malta', 358: 'Finland', 359: 'Bulgaria', 370: 'Lithuania', 371: 'Latvia',
  372: 'Estonia', 375: 'Belarus', 377: 'Monaco', 380: 'Ukraine', 385: 'Croatia',
  386: 'Slovenia', 387: 'Bosnia', 420: 'Czechia', 421: 'Slovakia', 423: 'Liechtenstein',
  852: 'Hong Kong', 853: 'Macau', 855: 'Cambodia', 856: 'Laos', 880: 'Bangladesh',
  886: 'Taiwan', 960: 'Maldives', 961: 'Lebanon', 962: 'Jordan', 963: 'Syria',
  964: 'Iraq', 965: 'Kuwait', 966: 'Saudi Arabia', 968: 'Oman', 971: 'UAE',
  972: 'Israel', 973: 'Bahrain', 974: 'Qatar', 975: 'Bhutan', 976: 'Mongolia',
  977: 'Nepal', 992: 'Tajikistan', 993: 'Turkmenistan', 994: 'Azerbaijan',
  995: 'Georgia', 996: 'Kyrgyzstan', 998: 'Uzbekistan',
};

// very light mobile hints for a few countries (national number, leading digits)
function typeHint(cc, nat) {
  if (cc === '33') return /^[67]/.test(nat) ? 'mobile' : /^8/.test(nat) ? 'special/VoIP' : 'landline';
  if (cc === '44') return /^7/.test(nat) ? 'mobile' : /^8/.test(nat) ? 'special' : 'landline';
  if (cc === '49') return /^1[5-7]/.test(nat) ? 'mobile' : 'landline';
  if (cc === '34') return /^[67]/.test(nat) ? 'mobile' : 'landline';
  if (cc === '39') return /^3/.test(nat) ? 'mobile' : 'landline';
  if (cc === '1') return /^8(00|33|44|55|66|77|88)/.test(nat) ? 'toll-free' : 'line (NANP)';
  return 'unknown';
}

export default {
  name: 'phone',
  summary: 'Analyse a phone number: country, formats and type (offline) + verify links',
  usage: 'specter phone <+number>',
  intrusive: false,
  needsTarget: true,

  async run({ target, log, c }) {
    const rawInput = String(target).trim();
    let digits = rawInput.replace(/[^\d+]/g, '');
    if (digits.startsWith('00')) digits = '+' + digits.slice(2);
    const hasPlus = digits.startsWith('+');
    digits = digits.replace(/\D/g, '');
    log.step(`Phone analysis — ${c.bold(rawInput)}`);

    if (!hasPlus) log.warn('No country code (+). Assuming international format; results are best with +<country code>.');

    let cc = null, country = null, nat = digits;
    for (let len = 4; len >= 1; len--) {
      const p = digits.slice(0, len);
      if (CODES[p]) { cc = p; country = CODES[p]; nat = digits.slice(len); break; }
    }

    const e164 = '+' + digits;
    const type = cc ? typeHint(cc, nat) : 'unknown';
    const valid = digits.length >= 8 && digits.length <= 15;

    log.find(`E.164:    ${c.bold(e164)}`);
    log.find(`Country:  ${c.gray(country || 'unknown (unrecognised calling code)')}`);
    if (cc) log.find(`Calling code: +${cc}  ·  National: ${nat}`);
    log.find(`Type hint: ${c.gray(type)}`);
    log.find(`Plausible: ${valid ? c.green('yes') : c.red('no (length ' + digits.length + ')')}`);

    log.plain('');
    log.info('Verify / investigate (open manually, authorized use only):');
    const links = [
      ['Google', 'https://www.google.com/search?q=' + encodeURIComponent('"' + e164 + '"')],
      ['Reputation', 'https://www.google.com/search?q=' + encodeURIComponent(e164 + ' who called')],
    ];
    links.forEach(([n, u]) => log.item(`${n}: ${c.gray(u)}`));

    return { sections: [{ title: `Phone — ${e164}`, summary: `${country || 'unknown'} · ${type}`,
      kv: { Input: rawInput, 'E.164': e164, Country: country || 'unknown', 'Calling code': cc ? '+' + cc : '—', National: nat, 'Type hint': type, Plausible: valid ? 'yes' : 'no' },
      }, { title: 'Verify', items: links.map(([n, u]) => `${n}: ${u}`) }] };
  },
};
