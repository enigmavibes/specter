import readline from 'node:readline';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { c, log } from './core/colors.js';
import { banner, legal } from './core/banner.js';
import { renderHtmlReport } from './core/report.js';
import { dispatch, pkg, writeReport } from './cli.js';
import { MODULES, META } from './registry.js';
import { TOOLS } from './core/tools.js';
import { hostOf, loadScope } from './core/scope.js';
import { describe, getLang, setLang } from './core/i18n.js';
import { callAI, sectionsToContext, AI_URL } from './core/ai.js';

// English fallback descriptions for commands that aren't plain modules.
const EXTRA_EN = {
  scope: 'Manage authorized targets', doctor: 'Check installed external tools', install: 'Install an external tool',
  workspace: 'Persistent per-target findings', ai: 'Summarize findings with a local AI (Ollama)',
  use: 'Set a default target', unuse: 'Clear the default target', set: 'Set a default flag', unset: 'Remove a default flag',
  authorize: 'Authorize a target for this session', report: 'Save session findings to a report', status: 'Show session state',
  commands: 'List all commands', help: 'Show help', clear: 'Clear the screen', exit: 'Quit', quit: 'Quit', banner: 'Show the banner', lang: 'Switch language (fr/en)',
};
function descOf(cmd) {
  const k = cmd.replace(/^\//, '');
  const en = MODULES[k]?.summary || META[k]?.summary || EXTRA_EN[k] || '';
  return describe(k, en);
}

const HISTFILE = join(process.env.SPECTER_HOME || join(homedir(), '.specter'), 'history');
const BUILTINS = ['help', 'exit', 'quit', 'clear', 'use', 'unuse', 'set', 'unset', 'authorize', 'status', 'banner', 'report', 'commands', 'lang'];
const BASE = [...Object.keys(MODULES), ...Object.keys(META), 'scope', 'doctor', 'install', 'workspace', ...TOOLS.map((t) => t.key), ...BUILTINS];
// Claude-Code-style: commands work bare or with a leading slash.
const COMMANDS = [...BASE, ...BASE.map((c) => '/' + c)];

// Minimal shell-style tokenizer (handles "quotes" and 'quotes').
function tokenize(line) {
  const out = []; let cur = ''; let q = null;
  for (const ch of line.trim()) {
    if (q) { if (ch === q) q = null; else cur += ch; }
    else if (ch === '"' || ch === "'") q = ch;
    else if (/\s/.test(ch)) { if (cur) { out.push(cur); cur = ''; } }
    else cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

function prompt(session) {
  const bits = [];
  if (session.target) bits.push(c.cyan(session.target));
  if (session.auth.length) bits.push(c.yellow('auth:' + session.auth.length));
  const ctx = bits.length ? c.dim(' (') + bits.join(c.dim(',')) + c.dim(')') : '';
  return `${c.violet('specter')}${ctx} ${c.violet('▸')} `;
}

function status(session) {
  log.step('session');
  log.info(`target     ${session.target ? c.cyan(session.target) : c.dim('none — use <target>')}`);
  log.info(`flags      ${Object.keys(session.flags).length ? JSON.stringify(session.flags) : c.dim('defaults')}`);
  log.info(`authorized ${session.auth.length ? c.yellow(session.auth.join(', ')) : c.dim('lab/scope only')}`);
  const scope = loadScope().entries;
  log.info(`scope file ${scope.length ? c.green(scope.join(', ')) : c.dim('empty')}`);
}

function replHelp() {
  log.step('interactive shell');
  log.plain(`  Run any command as on the CLI, e.g. ${c.cyan('osint example.com')} or ${c.cyan('nmap -sV host')}.`);
  log.plain('');
  log.plain(`  ${c.bold('Shell built-ins')}`);
  const rows = [
    ['use <target>', 'set a default target for following commands'],
    ['unuse', 'clear the default target'],
    ['set <key> <val>', 'set a default flag (rate, concurrency, timeout)'],
    ['unset <key>', 'remove a default flag'],
    ['authorize <host>', 'authorize an out-of-scope target for this session'],
    ['report [file]', 'save the last command\'s results (.html or .json)'],
    ['scope ...', 'manage the persistent scope file'],
    ['doctor', 'check installed external tools'],
    ['status', 'show session state'],
    ['clear', 'clear the screen'],
    ['help', 'this help  ·  commands: list all commands'],
    ['exit / quit', 'leave the shell  (Ctrl-D)'],
  ];
  for (const [k, v] of rows) log.plain(`    ${c.cyan(k.padEnd(18))} ${c.dim(v)}`);
  log.plain('');
  log.plain(`  ${c.dim('Commands also work with a leading slash, e.g.')} ${c.cyan('/osint example.com')}`);
}

function box(lines) {
  const strip = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');
  const w = Math.max(...lines.map((l) => strip(l).length));
  const top = c.violet('╭' + '─'.repeat(w + 2) + '╮');
  const bot = c.violet('╰' + '─'.repeat(w + 2) + '╯');
  const body = lines.map((l) => c.violet('│ ') + l + ' '.repeat(w - strip(l).length) + c.violet(' │'));
  return '  ' + [top, ...body, bot].join('\n  ');
}

export function startRepl() {
  const session = { interactive: true, target: null, flags: {}, auth: [], authorized: false, investigation: [], started: new Date().toISOString() };
  console.log(banner(pkg.version));
  console.log(box([
    `${c.bold('Interactive shell')} ${c.dim('— OSINT · recon · web · defense · credentials')}`,
    `${c.dim('Type a command or')} ${c.cyan('/command')}${c.dim('.  ')}${c.cyan('recon <domain>')} ${c.dim('runs everything.')}`,
    `${c.cyan('help')} ${c.dim('built-ins · ')}${c.cyan('commands')} ${c.dim('list · ')}${c.cyan('report')} ${c.dim('save findings · ')}${c.cyan('exit')} ${c.dim('quit')}`,
    `${c.yellow('⚠')} ${c.dim('Authorized targets only. Findings are saved to a report on exit.')}`,
  ]));
  console.log('');

  let history = [];
  try { history = readFileSync(HISTFILE, 'utf8').split('\n').filter(Boolean).reverse().slice(0, 500); } catch { /* none */ }

  let rl;
  const completer = (line) => {
      const parts = line.split(/\s+/);
      if (parts.length > 1) return [[], line];
      const hits = COMMANDS.filter((x) => x.startsWith(line));
      if (hits.length > 1 && line.length) {
        // Claude-Code-style palette: command + localized description
        process.stdout.write('\n');
        for (const h of hits.filter((x) => !x.startsWith('/')).slice(0, 30)) {
          process.stdout.write(`  ${c.cyan(h.padEnd(14))} ${c.dim(descOf(h))}\n`);
        }
        if (rl) rl.prompt(true);
        return [[], line];
      }
      if (hits.length === 1) return [hits, line];
      return [COMMANDS, line];
  };
  rl = readline.createInterface({ input: process.stdin, output: process.stdout, history, historySize: 500, completer });
  rl.setPrompt(prompt(session));
  rl.prompt();

  rl.on('line', async (line) => {
    const argv = tokenize(line);
    if (!argv.length) { rl.prompt(); return; }
    appendHistory(line);
    const [rawCmd, ...args] = argv;
    const cmd = rawCmd.replace(/^\//, ''); // slash commands, Claude-Code style
    try {
      if (cmd === 'exit' || cmd === 'quit') { rl.close(); return; }
      else if (cmd === 'clear') { console.clear(); }
      else if (cmd === 'help') replHelp();
      else if (cmd === 'commands') log.plain('  ' + BASE.join('  '));
      else if (cmd === 'status') status(session);
      else if (cmd === 'banner') console.log(banner(pkg.version));
      else if (cmd === 'use') { session.target = args[0] || null; session.persist = !!session.target; session.target ? log.ok(`target set to ${c.cyan(session.target)} ${c.dim('(findings auto-saved to its workspace)')}`) : log.warn('usage: use <target>'); }
      else if (cmd === 'unuse') { session.target = null; log.ok('target cleared'); }
      else if (cmd === 'authorize') {
        const h = hostOf(args[0] || '');
        if (!h) log.warn('usage: authorize <host>');
        else { if (!session.auth.includes(h)) session.auth.push(h); log.ok(`authorized ${c.yellow(h)} for this session`); }
      }
      else if (cmd === 'set') { if (args[0] && args[1] != null) { session.flags[args[0]] = args[1]; log.ok(`${args[0]} = ${args[1]}`); } else log.warn('usage: set <key> <value>'); }
      else if (cmd === 'unset') { delete session.flags[args[0]]; log.ok(`unset ${args[0]}`); }
      else if (cmd === 'lang') { if (args[0] === 'fr' || args[0] === 'en') { setLang(args[0]); log.ok(`language: ${args[0]}`); } else log.warn(`usage: lang <fr|en> (current: ${getLang()})`); }
      else if (cmd === 'ai' || cmd === 'ask') {
        if (!session.investigation.length) { log.warn('no findings yet — run some commands first'); }
        else {
          log.step(`AI analysis ${c.dim('(' + AI_URL + ')')}`); log.status('thinking with local model…');
          try { const a = await callAI(sectionsToContext(session.investigation), args.join(' '), { model: session.flags.model }); log.clearStatus(); log.plain('\n' + a + '\n'); }
          catch (e) { log.clearStatus(); log.err(e.message); }
        }
      }
      else if (cmd === 'report' || cmd === 'export') {
        if (!session.investigation.length) log.warn('no results yet — run a command first');
        else writeReport(args[0] || defaultReportName(session), buildInvestigation(session));
      }
      else {
        const rep = await dispatch([cmd, ...args], session);
        if (rep && rep.sections && rep.sections.length) {
          session.lastReport = rep;
          // accumulate into the running investigation, tagged by the command
          session.investigation.push({ title: `▸ ${rep.command}`, summary: new Date().toLocaleTimeString(), kv: {} });
          session.investigation.push(...rep.sections);
        }
      }
    } catch (e) { log.err(e.message); }
    rl.setPrompt(prompt(session));
    rl.prompt();
  });

  let warnedCtrlC = false;
  rl.on('SIGINT', () => {
    if (rl.line) { rl.write(null, { ctrl: true, name: 'u' }); warnedCtrlC = false; }
    else if (!warnedCtrlC) { process.stdout.write(`\n  ${c.dim('type')} ${c.cyan('exit')} ${c.dim('or press Ctrl-D to quit')}\n`); warnedCtrlC = true; rl.prompt(); }
    else rl.close();
  });

  rl.on('close', () => {
    if (session.investigation.length) {
      const file = defaultReportName(session);
      try { writeFileSync(file, renderHtmlReport(buildInvestigation(session))); console.log(`\n  ${c.green('✦')} Investigation report saved: ${c.bold(file)}`); }
      catch { /* ignore */ }
    }
    console.log(`\n  ${c.dim('stay ethical ✦')}`);
    process.exit(0);
  });
}

function buildInvestigation(session) {
  return {
    tool: 'specter', version: pkg.version,
    command: `investigation${session.target ? ' · ' + session.target : ''}`,
    target: session.target || 'session', startedAt: session.started, finishedAt: new Date().toISOString(),
    sections: session.investigation,
  };
}
function defaultReportName(session) {
  const t = (session.target || 'session').replace(/[^a-z0-9.-]/gi, '_');
  return `specter-${t}-${new Date().toISOString().slice(0, 10)}.html`;
}

function appendHistory(line) {
  try { mkdirSync(join(process.env.SPECTER_HOME || join(homedir(), '.specter'), '.'), { recursive: true }); writeFileSync(HISTFILE, line + '\n', { flag: 'a' }); } catch { /* ignore */ }
}
