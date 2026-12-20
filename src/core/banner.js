import { c } from './colors.js';

const ART = String.raw`
   ███████ ██████  ███████  ██████ ████████ ███████ ██████
   ██      ██   ██ ██      ██         ██    ██      ██   ██
   ███████ ██████  █████   ██         ██    █████   ██████
        ██ ██      ██      ██         ██    ██      ██   ██
   ███████ ██      ███████  ██████    ██    ███████ ██   ██
`;

export function banner(version) {
  const lines = ART.replace(/\n$/, '').split('\n');
  const art = lines.map((l) => c.violet(l)).join('\n');
  return `${art}\n   ${c.dim('a toolkit for authorized security testing · OSINT · recon · defense')}  ${c.gray('v' + version)}\n`;
}

const DISCLAIMER =
  'Use only on systems you own or have written permission to test. ' +
  'Unauthorized access, scanning or credential testing is illegal in most countries.';

export function legal() {
  return `  ${c.yellow('⚠')}  ${c.dim(DISCLAIMER)}\n`;
}
