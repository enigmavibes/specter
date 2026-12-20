import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync } from 'node:fs';
import { c, log, setQuiet } from './core/colors.js';
import { banner, legal } from './core/banner.js';
import { renderHtmlReport, renderMdReport, renderSarifReport } from './core/report.js';
import { assertAuthorized, AuthError, loadScope, addToScope, removeFromScope, scopePath, hostOf, isLabHost } from './core/scope.js';
import { loadWorkspace, appendFindings, listWorkspaces, clearWorkspace, workspacePath } from './core/workspace.js';
import { MODULES, META, GROUPS } from './registry.js';
import { TOOLS, TOOL_BY_KEY } from './core/tools.js';
import { which, runTool } from './core/exec.js';
import { runDoctor, runInstall } from './core/doctor.js';

export const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const OPTIONS = {
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
  json: { type: 'boolean' },
  out: { type: 'string', short: 'o' },
  'no-banner': { type: 'boolean' },
  'no-color': { type: 'boolean' },
  'i-am-authorized': { type: 'boolean' },
  'dry-run': { type: 'boolean' },
  yes: { type: 'boolean' },
  save: { type: 'boolean' },
  model: { type: 'string' },
  'fail-on': { type: 'string' },
  concurrency: { type: 'string' },
  rate: { type: 'string' },
  timeout: { type: 'string' },
  depth: { type: 'string' },
  limit: { type: 'string' },
  domain: { type: 'string' },
  selector: { type: 'string' },
  encode: { type: 'string' },
  hash: { type: 'boolean' },
  type: { type: 'string' },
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
  'json-body': { type: 'boolean' },
  csrf: { type: 'string' },
  data: { type: 'string' },
  fail: { type: 'string' },
  success: { type: 'string' },
  continue: { type: 'boolean' },
  jitter: { type: 'string' },
};

export function helpText() {
  const rows = GROUPS.map(([group, names]) => {
    const lines = names.map((n) => `    ${c.cyan(n.padEnd(12))} ${MODULES[n].summary}`).join('\n');
    return `  ${c.bold(group)}\n${lines}`;
  }).join('\n\n');
  return `${banner(pkg.version)}
${c.bold('USAGE')}  specter <command> <target> [options]   ${c.dim('· run `specter` with no command for the interactive shell')}

  ${c.bold('Meta')}
    ${c.cyan('recon'.padEnd(12))} ${META.recon.summary}
    ${c.cyan('org'.padEnd(12))} ${META.org.summary}
    ${c.cyan('osint'.padEnd(12))} ${META.osint.summary}
    ${c.cyan('scope'.padEnd(12))} Manage authorized targets (list|add|remove|clear|path)
    ${c.cyan('doctor'.padEnd(12))} Check which external tools (nmap, nuclei…) are installed
    ${c.cyan('install'.padEnd(12))} Install an external tool via your package manager
    ${c.cyan('workspace'.padEnd(12))} Persistent per-target findings (list|show|report|clear) · --save

${rows}

  ${c.bold('External tools')} ${c.dim('(passthrough to installed binaries — run `specter doctor`)')}
    ${c.cyan(TOOLS.map((t) => t.key).join(', '))}

${c.bold('COMMON OPTIONS')}
    -o, --out <file>      Write a JSON/HTML report        --json  JSON to stdout
    -w, --wordlist <f>    Custom wordlist                 --concurrency <n>
        --rate <n>        Max requests/second             --timeout <ms>
        --i-am-authorized Authorize an out-of-scope target for one run
    -h, --help   -v, --version

${c.dim('Examples')}
    specter                         ${c.dim('# interactive shell')}
    specter osint example.com -o report.html
    specter shodan 1.1.1.1
    specter takeover sub.example.com
    specter nmap -sV example.com    ${c.dim('# passthrough to nmap (scope-gated)')}

  ${c.yellow('Only test systems you own or are explicitly authorized to assess.')}
`;
}

const looksLikeHost = (a) => /^(https?:\/\/)?(([a-z0-9-]+\.)+[a-z]{2,}|(\d{1,3}\.){3}\d{1,3})(:\d+)?(\/|$)/i.test(a);

async function runPassthrough(key, args, session) {
  const tool = TOOL_BY_KEY[key];
  const path = await which(tool.bin);
  if (!path) { log.err(`${c.bold(tool.bin)} is not installed. Try ${c.cyan('specter install ' + key)} or ${c.cyan('specter doctor')}.`); return; }

  // Strip our own auth flag so it isn't passed to the tool.
  const authorized = args.includes('--i-am-authorized') || session.authorized;
  const toolArgs = args.filter((a) => a !== '--i-am-authorized');

  if (tool.intrusive) {
    const targets = toolArgs.filter((a) => !a.startsWith('-') && looksLikeHost(a));
    for (const t of targets) {
      try { assertAuthorized(t, { authorized, sessionAuth: session.auth }); }
      catch (e) { if (e instanceof AuthError) { log.err(e.message); return; } throw e; }
    }
  }
  log.step(`${c.bold(tool.key)} ${c.dim(toolArgs.join(' '))}`);
  try { await runTool(tool.bin, toolArgs); }
  catch (e) { log.err(e.message); }
}

async function runModule(mod, ctx) {
  if (!mod.submodules) return mod.run(ctx);
  const sections = [];
  for (const name of mod.submodules) {
    try { const r = await MODULES[name].run(ctx); if (r?.sections) sections.push(...r.sections); }
    catch (e) { log.err(`${name}: ${e.message}`); }
  }
  return { sections };
}

/**
 * Run one command. `session` carries interactive state: { interactive, authorized, auth:[] }.
 * In interactive mode we don't reprint the banner or set process.exitCode.
 */
export async function dispatch(argv, session = {}) {
  const first = argv[0];

  if (!first) { console.log(helpText()); return; }
  if (first === '-v' || first === '--version') { console.log(pkg.version); return; }
  if (first === 'help' || ((first === '-h' || first === '--help') && argv.length === 1)) { console.log(helpText()); return; }
  if (first === 'scope') return void handleScope(argv.slice(1), session);
  if (first === 'workspace' || first === 'ws') return void handleWorkspace(argv.slice(1));
  if (first === 'doctor') return void runDoctor();
  if (first === 'install') {
    const dry = argv.includes('--dry-run');
    return void runInstall(argv.slice(1).filter((a) => !a.startsWith('-')), { 'dry-run': dry });
  }
  if (TOOL_BY_KEY[first]) return void runPassthrough(first, argv.slice(1), session);

  let parsed;
  try { parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true }); }
  catch (e) { log.err(e.message); if (!session.interactive) process.exitCode = 1; return; }
  const { values: o, positionals } = parsed;
  const [command, ...rest] = positionals;

  const mod = META[command] || MODULES[command];
  if (!mod) { log.err(`Unknown command "${command}". Run ${c.cyan('specter --help')}.`); if (!session.interactive) process.exitCode = 1; return; }
  if (o.help) { console.log(`\n  ${c.bold(mod.name)} — ${mod.summary}\n\n  ${mod.usage}\n`); return; }

  const target = rest[0] || session.target;
  if (mod.needsTarget && !target) { log.err(`${mod.name} needs a target.\n  ${c.dim(mod.usage)}`); if (!session.interactive) process.exitCode = 1; return; }

  const opts = {
    ...session.flags, ...o,
    concurrency: num(o.concurrency ?? session.flags?.concurrency),
    rate: num(o.rate ?? session.flags?.rate),
    timeout: num(o.timeout ?? session.flags?.timeout),
    port: num(o.port), depth: num(o.depth), jitter: num(o.jitter),
    question: rest.slice(1).join(' ') || undefined,
  };

  if (o.json) setQuiet(true);

  if (mod.intrusive) {
    try {
      const { host, basis } = assertAuthorized(target, { authorized: o['i-am-authorized'] || session.authorized, sessionAuth: session.auth });
      if (!o.json) log.info(`Authorized: ${c.bold(host)} ${c.dim(`(${basis})`)}`);
    } catch (e) {
      if (e instanceof AuthError) { log.err(e.message); if (!session.interactive) process.exitCode = 1; return; }
      throw e;
    }
  }

  const ctx = { target, opts, log, c };
  const started = new Date();
  let result;
  try { result = await runModule(mod, ctx); }
  catch (e) { log.err(`${mod.name} failed: ${e.message}`); if (!session.interactive) process.exitCode = 1; return; }
  const finished = new Date();

  const report = {
    tool: 'specter', version: pkg.version, command: `specter ${command} ${target || ''}`.trim(),
    target: target || null, startedAt: started.toISOString(), finishedAt: finished.toISOString(),
    sections: result?.sections || [],
    ...(result?.graph ? { graph: result.graph } : {}),
  };
  if ((o.save || session.persist) && target && report.sections.length) {
    try { appendFindings(target, report.command, report.sections); if (!o.json) log.info(`Saved to workspace ${c.cyan(hostOf(target) || target)}`); } catch { /* ignore */ }
  }

  // CI gate: exit non-zero if a finding meets/exceeds the given severity.
  if (o['fail-on']) {
    const order = { low: 1, medium: 2, high: 3 };
    const threshold = order[String(o['fail-on']).toLowerCase()] || 3;
    const worst = Math.max(0, ...report.sections.map((s) => order[s.severity] || 0));
    if (worst >= threshold) { if (!o.json) log.err(`fail-on ${o['fail-on']}: a ${Object.keys(order).find((k) => order[k] === worst)} finding was reported.`); if (!session.interactive) process.exitCode = 2; }
  }

  if (o.json) { setQuiet(false); console.log(JSON.stringify(report, null, 2)); return report; }
  if (o.out) writeReport(o.out, report);
  return report;
}

function handleWorkspace(args) {
  const [action, value] = args;
  if (!action || action === 'list') {
    const ws = listWorkspaces();
    console.log(`\n  ${c.bold('Workspaces')} ${c.dim(`(${workspacePath('…').replace(/[^/\\]+$/, '')})`)}`);
    if (!ws.length) console.log(`  ${c.dim('none yet — run with')} ${c.cyan('--save')} ${c.dim('or set a target in the shell')}`);
    else ws.forEach((w) => console.log(`    ${c.green('•')} ${String(w.target).padEnd(28)} ${c.dim(`${w.findings} findings · ${(w.updated || '').slice(0, 10)}`)}`));
    console.log(''); return;
  }
  if (action === 'show' && value) {
    const w = loadWorkspace(value);
    console.log(`\n  ${c.bold(value)} — ${w.sections.length} findings (updated ${(w.updated || '—').slice(0, 19)})`);
    w.sections.filter((s) => s.title?.startsWith('▸')).forEach((s) => console.log(`    ${c.dim(s.title)}`));
    console.log(`\n  ${c.dim('export with')} ${c.cyan(`specter workspace report ${value} out.html`)}\n`); return;
  }
  if (action === 'report' && value) {
    const w = loadWorkspace(value);
    if (!w.sections.length) { log.warn('empty workspace'); return; }
    const file = args[2] || `specter-${String(value).replace(/[^a-z0-9.-]/gi, '_')}.html`;
    writeReport(file, { tool: 'specter', version: pkg.version, command: `workspace ${value}`, target: value, startedAt: w.created, finishedAt: w.updated || new Date().toISOString(), sections: w.sections });
    return;
  }
  if (action === 'clear' && value) { clearWorkspace(value); console.log(`  ${c.yellow('!')} cleared workspace ${value}`); return; }
  if (action === 'path' && value) { console.log(workspacePath(value)); return; }
  log.err('usage: specter workspace <list|show|report|clear|path> [target] [file]');
}

export { writeReport };

const num = (v) => (v == null ? undefined : +v);

function writeReport(file, report) {
  try {
    if (/\.html?$/i.test(file)) writeFileSync(file, renderHtmlReport(report));
    else if (/\.md$/i.test(file)) writeFileSync(file, renderMdReport(report));
    else if (/\.sarif$/i.test(file)) writeFileSync(file, renderSarifReport(report));
    else writeFileSync(file, JSON.stringify(report, null, 2) + '\n');
    log.plain(''); log.ok(`Report written to ${c.bold(file)}`);
  } catch (e) { log.err(`could not write report: ${e.message}`); }
}

function handleScope(args) {
  const [action, value] = args;
  const data = loadScope();
  if (!action || action === 'list') {
    console.log(`\n  ${c.bold('Authorized scope')} ${c.dim(`(${scopePath()})`)}`);
    if (!data.entries.length) console.log(`  ${c.dim('empty — add one with')} ${c.cyan('specter scope add example.com')}`);
    else data.entries.forEach((e) => console.log(`    ${c.green('•')} ${e}`));
    console.log(''); return;
  }
  if (action === 'add' && value) { addToScope(value); console.log(`  ${c.green('+')} added ${c.bold(hostOf(value))}`); return; }
  if (action === 'remove' && value) { removeFromScope(value); console.log(`  ${c.yellow('-')} removed ${value}`); return; }
  if (action === 'clear') { data.entries.forEach((e) => removeFromScope(e)); console.log(`  ${c.yellow('!')} scope cleared`); return; }
  if (action === 'path') { console.log(scopePath()); return; }
  log.err('usage: specter scope <list|add|remove|clear|path> [target]');
}

export { banner, legal };
