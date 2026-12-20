import { homedir } from 'node:os';
import { join } from 'node:path';
import { readFileSync, writeFileSync, mkdirSync, readdirSync, rmSync, existsSync } from 'node:fs';

const DIR = join(process.env.SPECTER_HOME || join(homedir(), '.specter'), 'workspaces');
const safe = (t) => String(t).toLowerCase().replace(/[^a-z0-9._-]/g, '_').slice(0, 120) || 'default';
const file = (t) => join(DIR, safe(t) + '.json');

export function workspacePath(target) { return file(target); }

export function loadWorkspace(target) {
  try { return JSON.parse(readFileSync(file(target), 'utf8')); }
  catch { return { target, created: new Date().toISOString(), updated: null, sections: [] }; }
}

/** Append a command's sections to a target's persistent workspace. */
export function appendFindings(target, command, sections) {
  if (!sections || !sections.length) return;
  mkdirSync(DIR, { recursive: true });
  const ws = loadWorkspace(target);
  ws.target = target;
  ws.updated = new Date().toISOString();
  ws.sections.push({ title: `▸ ${command}`, summary: ws.updated, kv: {} }, ...sections);
  // keep workspaces from growing without bound
  if (ws.sections.length > 2000) ws.sections = ws.sections.slice(-2000);
  writeFileSync(file(target), JSON.stringify(ws, null, 2));
}

export function listWorkspaces() {
  try {
    return readdirSync(DIR).filter((f) => f.endsWith('.json')).map((f) => {
      try { const d = JSON.parse(readFileSync(join(DIR, f), 'utf8')); return { target: d.target, updated: d.updated, findings: d.sections.length }; }
      catch { return { target: f.replace(/\.json$/, ''), updated: null, findings: 0 }; }
    });
  } catch { return []; }
}

export function clearWorkspace(target) {
  try { if (existsSync(file(target))) rmSync(file(target)); return true; } catch { return false; }
}
