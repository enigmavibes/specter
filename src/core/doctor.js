import { c, log } from './colors.js';
import { which, runTool } from './exec.js';
import { TOOLS, TOOL_BY_KEY, MANAGERS } from './tools.js';

async function detectManagers() {
  const found = [];
  for (const m of MANAGERS) if (await which(m.bin)) found.push(m);
  return found;
}

export async function runDoctor() {
  log.step('specter doctor — external tool integrations');
  const managers = await detectManagers();
  log.info(`Package managers detected: ${managers.length ? c.cyan(managers.map((m) => m.key).join(', ')) : c.dim('none')}`);

  const cats = [...new Set(TOOLS.map((t) => t.cat))];
  let installed = 0;
  for (const cat of cats) {
    log.plain(`\n  ${c.bold(cat)}`);
    for (const t of TOOLS.filter((x) => x.cat === cat)) {
      const path = await which(t.bin);
      if (path) {
        installed++;
        log.plain(`    ${c.green('✓')} ${t.key.padEnd(12)} ${c.dim(t.desc)}`);
      } else {
        const hint = installHint(t, managers);
        log.plain(`    ${c.red('✗')} ${t.key.padEnd(12)} ${c.dim(t.desc)}  ${c.gray('→ ' + hint)}`);
      }
    }
  }
  log.plain('');
  log.ok(`${installed}/${TOOLS.length} tools available. Install one with ${c.cyan('specter install <tool>')}.`);
}

function installHint(tool, managers) {
  for (const m of managers) if (tool.install[m.key]) return `specter install ${tool.key}`;
  const any = Object.keys(tool.install)[0];
  return any ? `needs ${any}` : tool.home;
}

export async function runInstall(args, opts = {}) {
  const key = args[0];
  if (!key) { log.err('usage: specter install <tool>   (see: specter doctor)'); return; }
  const tool = TOOL_BY_KEY[key];
  if (!tool) { log.err(`unknown tool "${key}". Run ${c.cyan('specter doctor')} for the list.`); return; }
  if (await which(tool.bin)) { log.ok(`${tool.key} is already installed.`); return; }

  const managers = await detectManagers();
  const m = managers.find((mm) => tool.install[mm.key]);
  if (!m) {
    log.err(`No supported package manager found for ${tool.key}.`);
    log.info(`Install options: ${Object.entries(tool.install).map(([k, v]) => `${k}:${v}`).join('  ')}`);
    log.info(`Homepage: ${tool.home}`);
    return;
  }
  const cmd = m.cmd(tool.install[m.key]);
  log.step(`Installing ${c.bold(tool.key)} via ${c.cyan(m.key)}`);
  log.plain(`  ${c.dim('$ ' + cmd.join(' '))}`);
  if (opts['dry-run']) { log.info('dry run — not executed.'); return; }
  log.warn('This runs a package manager on your machine (may need sudo). Ctrl-C to abort.');
  try {
    const { code } = await runTool(cmd[0], cmd.slice(1));
    if (code === 0) log.ok(`${tool.key} installed.`);
    else log.err(`install exited with code ${code}.`);
  } catch (e) { log.err(e.message); }
}
