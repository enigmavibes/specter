import { request } from './http.js';

export const AI_URL = process.env.SPECTER_AI_URL || 'http://localhost:11434';
export const AI_MODEL_DEFAULT = process.env.SPECTER_AI_MODEL || 'llama3.1';

const SYSTEM =
  'You are a security assistant for a penetration tester / bug-bounty hunter working on an AUTHORIZED engagement. ' +
  'Summarize the reconnaissance findings below, highlight the most important exposures and risks, and suggest legitimate next recon or remediation steps. ' +
  'Be concise and technical. Refuse anything that targets a private individual or seeks to obtain someone\'s credentials — stay on infrastructure and authorized scope.';

/** Turn report sections into a compact text context for the model. */
export function sectionsToContext(sections, limit = 12000) {
  const lines = [];
  for (const s of sections || []) {
    if (!s.title) continue;
    lines.push(`## ${s.title}${s.severity ? ` [${s.severity}]` : ''}`);
    if (s.summary) lines.push(s.summary);
    if (s.kv) for (const [k, v] of Object.entries(s.kv)) lines.push(`- ${k}: ${v}`);
    if (s.items) lines.push(...s.items.slice(0, 30).map((i) => `- ${i}`));
    if (s.rows) for (const r of s.rows.slice(0, 30)) lines.push('- ' + Object.values(r).join(' | '));
  }
  let text = lines.join('\n');
  if (text.length > limit) text = text.slice(0, limit) + '\n…(truncated)';
  return text;
}

/** Call a local Ollama server. Throws a friendly error if none is reachable. */
export async function callAI(context, question, { model = AI_MODEL_DEFAULT, timeout = 120000 } = {}) {
  const prompt = `${SYSTEM}\n\n=== FINDINGS ===\n${context || '(no findings collected yet)'}\n\n=== REQUEST ===\n${question || 'Summarize the findings and the top risks, then suggest next steps.'}`;
  let res;
  try {
    res = await request(`${AI_URL}/api/generate`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model, prompt, stream: false }), timeout, maxBytes: 5_000_000,
    });
  } catch (e) {
    if (/ECONNREFUSED|ENOTFOUND|timeout/i.test(e.message)) {
      throw new Error(`No local AI reachable at ${AI_URL}. Install Ollama (https://ollama.com), run "ollama serve" and "ollama pull ${model}". Override with SPECTER_AI_URL / SPECTER_AI_MODEL.`);
    }
    throw e;
  }
  if (res.status === 404) throw new Error(`Model "${model}" not found on the AI server. Run "ollama pull ${model}" or pass --model.`);
  try { return JSON.parse(res.body).response || '(empty response)'; }
  catch { throw new Error('unexpected AI server response'); }
}
