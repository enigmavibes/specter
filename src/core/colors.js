// Tiny ANSI helper, no dependency. Honours NO_COLOR and non-TTY output.
const on = process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';

const wrap = (code) => (s) => (on ? `\x1b[${code}m${s}\x1b[0m` : String(s));

export const c = {
  enabled: on,
  bold: wrap('1'),
  dim: wrap('2'),
  red: wrap('38;5;203'),
  green: wrap('38;5;120'),
  yellow: wrap('38;5;221'),
  blue: wrap('38;5;75'),
  violet: wrap('38;5;141'),
  magenta: wrap('38;5;205'),
  cyan: wrap('38;5;51'),
  gray: wrap('38;5;245'),
};

const S = {
  ok: c.green('+'),
  info: c.blue('*'),
  warn: c.yellow('!'),
  err: c.red('x'),
  find: c.magenta('»'),
};

let quiet = false;
export function setQuiet(v) { quiet = v; }
const out = (m) => { if (!quiet) console.log(m); };

export const log = {
  plain: (m = '') => out(m),
  ok: (m) => out(`  [${S.ok}] ${m}`),
  info: (m) => out(`  [${S.info}] ${m}`),
  warn: (m) => out(`  [${S.warn}] ${c.yellow(m)}`),
  err: (m) => console.error(`  [${S.err}] ${c.red(m)}`),
  find: (m) => out(`  [${S.find}] ${c.bold(m)}`),
  step: (m) => out(`\n${c.violet('▸')} ${c.bold(m)}`),
  item: (m) => out(`      ${m}`),
  // status line to stderr, overwritten in place on a TTY
  status: (m) => { if (!quiet && process.stderr.isTTY) process.stderr.write(`  ${c.dim(m)}\r`); },
  clearStatus: () => { if (!quiet && process.stderr.isTTY) process.stderr.write('\r\x1b[K'); },
};

export function table(rows, headers) {
  if (!rows.length) return;
  const cols = headers.length;
  const w = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => String(r[i] ?? '').length)));
  const line = (cells, color) => '      ' + cells.map((x, i) => (color ? color(String(x ?? '')) : String(x ?? '')).padEnd(w[i] + (color ? (color('').length) : 0) + 2)).join('');
  console.log(line(headers, c.dim));
  for (const r of rows) console.log('      ' + r.map((x, i) => String(x ?? '').padEnd(w[i] + 2)).join(''));
}
