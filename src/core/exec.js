import { spawn } from 'node:child_process';

/**
 * Run an external program with an argv array (no shell → no injection) and
 * stream its output to the console. Returns { code, stdout } when captured.
 * Used by the external-tool integrations; the caller does scope-gating.
 */
export function runTool(bin, args = [], { capture = false, onLine } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(bin, args, { stdio: capture ? ['ignore', 'pipe', 'pipe'] : 'inherit', shell: false });
    } catch (e) { return reject(e); }

    let out = '';
    if (capture) {
      child.stdout.on('data', (d) => { out += d; if (onLine) d.toString().split('\n').forEach((l) => l && onLine(l)); });
      child.stderr.on('data', (d) => { out += d; });
    }
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`"${bin}" is not installed or not on PATH`) : e));
    child.on('close', (code) => resolve({ code, stdout: out }));
  });
}

/** True if a binary is resolvable on PATH. */
export function which(bin) {
  return new Promise((resolve) => {
    const finder = process.platform === 'win32' ? 'where' : 'which';
    const child = spawn(finder, [bin], { stdio: ['ignore', 'pipe', 'ignore'], shell: false });
    let out = '';
    child.on('error', () => resolve(null));
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', (code) => resolve(code === 0 ? out.split(/\r?\n/)[0].trim() || true : null));
  });
}
