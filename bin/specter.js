#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync } from 'node:fs';
import { c, log, setQuiet } from '../src/core/colors.js';
import { banner, legal } from '../src/core/banner.js';
import { renderHtmlReport } from '../src/core/report.js';
import { assertAuthorized, AuthError, loadScope, addToScope, removeFromScope, scopePath, hostOf } from '../src/core/scope.js';
import { MODULES, META, GROUPS } from '../src/registry.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const OPTIONS = {
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
  json: { type: 'boolean' },
  out: { type: 'string', short: 'o' },
  'no-banner': { type: 'boolean' },
  'no-color': { type: 'boolean' },
  'i-am-authorized': { type: 'boolean' },
  concurrency: { type: 'string' },
  rate: { type: 'string' },
  timeout: { type: 'string' },
  // module-specific
  resolver: { type: 'string' },
  ports: { type: 'string' },
  port: { type: 'string' },
  wordlist: { type: 'string', short: 'w' },
  ext: { type: 'string' },
  raw: { type: 'boolean' },
  users: { type: 'string' },
  user: { type: 'string' },
  passwords: { type: 'string' },
  password: { type: 'string' },
  basic: { type: 'boolean' },
  data: { type: 'string' },
  fail: { type: 'string' },
  success: { type: 'string' },
  continue: { type: 'boolean' },
  jitter: { type: 'string' },
};

function helpText() {
  const rows = GROUPS.map(([group, names]) => {
    const lines = names.map((n) => `    ${c.cyan(n.padEnd(12))} ${MODULES[n].summary}`).join('\n');
    return `  ${c.bold(group)}\n${lines}`;
  }).join('\n\n');
  return `${banner(pkg.version)}
${c.bold('USAGE')}
    specter <command> <target> [options]

  ${c.bold('Meta')}
    ${c.cyan('osint'.padEnd(12))} ${META.osint.summary}
    ${c.cyan('scope'.padEnd(12))} Manage your authorized-target list (list|add|remove|clear|path)

${rows}

${c.bold('COMMON OPTIONS')}
    -o, --out <file>      Write a JSON (.json) or HTML (.html) report
        --json            Print results as JSON to stdout
    -w, --wordlist <f>    Custom wordlist (subs, dirs, brute)
        --concurrency <n> Parallel workers
        --rate <n>        Max requests per second (be polite)
        --timeout <ms>    Per-request timeout
        --i-am-authorized Confirm you may actively test an out-of-scope target
        --no-banner       Hide the banner
    -h, --help            Show this help        -v, --version  Print version

${c.dim('Examples')}
    specter osint example.com
    specter subs example.com -w big.txt --rate 20
    specter headers https://example.com
    specter dirs https://example.com --ext php,txt -o report.html
    specter brute https://lab.local/login --users admin --fail "Invalid"

  ${c.yellow('Only test systems you own or are explicitly authorized to assess.')}
`;
}

async function runModule(mod, ctx) {
  return mod.submodules
    ? runMeta(mod, ctx)
    : mod.run(ctx);
}

async function runMeta(meta, ctx) {
  const sections = [];
  for (const name of meta.submodules) {
    try {
      const r = await MODULES[name].run(ctx);
      if (r?.sections) sections.push(...r.sections);
    } catch (e) { log.err(`${name}: ${e.message}`); }
  }
  return { sections };
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs({ options: OPTIONS, allowPositionals: true, strict: true });
  } catch (e) {
    console.error(`  ${c.red('x')} ${e.message}`);
    console.error(`  Run ${c.cyan('specter --help')}.`);
    process.exitCode = 1;
    return;
  }
  const { values: o, positionals } = parsed;

  if (o.version) return void console.log(pkg.version);
  const [command, ...rest] = positionals;
  if (!command || o.help && !command) { console.log(helpText()); return; }

  if (command === 'scope') return void handleScope(rest);

  const opts = {
    ...o,
    concurrency: o.concurrency ? +o.concurrency : undefined,
    rate: o.rate ? +o.rate : undefined,
    timeout: o.timeout ? +o.timeout : undefined,
    port: o.port ? +o.port : undefined,
    jitter: o.jitter ? +o.jitter : undefined,
  };

  const mod = META[command] || MODULES[command];
  if (!mod) {
    console.error(`  ${c.red('x')} Unknown command "${command}". Run ${c.cyan('specter --help')}.`);
    process.exitCode = 1;
    return;
  }
  if (o.help) { console.log(`\n  ${c.bold(mod.name)} — ${mod.summary}\n\n  ${mod.usage}\n`); return; }

  const target = rest[0];
  if (mod.needsTarget && !target) {
    console.error(`  ${c.red('x')} ${mod.name} needs a target.\n  ${c.dim(mod.usage)}`);
    process.exitCode = 1;
    return;
  }

  if (o.json) setQuiet(true);
  if (!o['no-banner'] && !o.json) { console.log(banner(pkg.version)); console.log(legal()); }

  // Gate active modules.
  if (mod.intrusive) {
    try {
      const { host, basis } = assertAuthorized(target, { authorized: o['i-am-authorized'] });
      if (!o.json) log.info(`Authorized: ${c.bold(host)} ${c.dim(`(${basis})`)}`);
    } catch (e) {
      if (e instanceof AuthError) { log.err(e.message); process.exitCode = 1; return; }
      throw e;
    }
  }

  const ctx = { target, opts, log, c };
  const started = new Date();
  let result;
  try {
    result = await runModule(mod, ctx);
  } catch (e) {
    log.err(`${mod.name} failed: ${e.message}`);
    process.exitCode = 1;
    return;
  }
  const finished = new Date();

  const report = {
    tool: 'specter', version: pkg.version, command: `specter ${command} ${target || ''}`.trim(),
    target: target || null, startedAt: started.toISOString(), finishedAt: finished.toISOString(),
    sections: result?.sections || [],
  };

  if (o.json) { console.log(JSON.stringify(report, null, 2)); return; }
  if (o.out) writeReport(o.out, report);
  else log.plain('');
}

function writeReport(file, report) {
  try {
    if (/\.html?$/i.test(file)) writeFileSync(file, renderHtmlReport(report));
    else writeFileSync(file, JSON.stringify(report, null, 2) + '\n');
    log.plain('');
    log.ok(`Report written to ${c.bold(file)}`);
  } catch (e) { log.err(`could not write report: ${e.message}`); }
}

function handleScope(args) {
  const [action, value] = args;
  const data = loadScope();
  if (!action || action === 'list') {
    console.log(`\n  ${c.bold('Authorized scope')} ${c.dim(`(${scopePath()})`)}`);
    if (!data.entries.length) console.log(`  ${c.dim('empty — add a target with:')} ${c.cyan('specter scope add example.com')}`);
    else data.entries.forEach((e) => console.log(`    ${c.green('•')} ${e}`));
    console.log('');
    return;
  }
  if (action === 'add' && value) { addToScope(value); console.log(`  ${c.green('+')} added ${c.bold(hostOf(value))} to scope`); return; }
  if (action === 'remove' && value) { removeFromScope(value); console.log(`  ${c.yellow('-')} removed ${value} from scope`); return; }
  if (action === 'clear') { data.entries.forEach((e) => removeFromScope(e)); console.log(`  ${c.yellow('!')} scope cleared`); return; }
  if (action === 'path') { console.log(scopePath()); return; }
  console.error(`  ${c.red('x')} usage: specter scope <list|add|remove|clear|path> [target]`);
  process.exitCode = 1;
}

main().catch((e) => { console.error(`\n  ${c.red('specter:')} ${e.stack || e.message}`); process.exitCode = 1; });
