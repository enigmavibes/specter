import { loadWorkspace } from '../core/workspace.js';
import { callAI, sectionsToContext, AI_URL } from '../core/ai.js';

// Summarize/explain a target's saved workspace findings with a local AI (Ollama).
export default {
  name: 'ai',
  summary: 'Summarize/explain a target\'s saved findings with a local AI (Ollama)',
  usage: 'specter ai <target> ["question"] [--model llama3.1]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const ws = loadWorkspace(target);
    if (!ws.sections.length) {
      log.warn(`No saved findings for "${target}". Run e.g. ${c.cyan(`specter recon ${target} --save`)} first.`);
      return { sections: [{ title: `AI — ${target}`, summary: 'no workspace findings' }] };
    }
    log.step(`AI analysis — ${c.bold(target)} ${c.dim(`(${AI_URL})`)}`);
    log.status('thinking with local model…');
    let answer;
    try { answer = await callAI(sectionsToContext(ws.sections), opts.question, { model: opts.model }); }
    catch (e) { log.clearStatus(); log.err(e.message); return { sections: [{ title: `AI — ${target}`, summary: 'AI unavailable' }] }; }
    log.clearStatus();
    log.plain('\n' + answer + '\n');
    return { sections: [{ title: `AI analysis — ${target}`, summary: 'local model summary', kv: { Summary: answer } }] };
  },
};
