#!/usr/bin/env node
import { dispatch, banner, legal, pkg } from '../src/cli.js';
import { startRepl } from '../src/repl.js';

const argv = process.argv.slice(2);
if (argv.includes('--no-color')) process.env.NO_COLOR = '1';

// `specter` with no command on a terminal → interactive shell.
if (argv.length === 0 && process.stdin.isTTY && process.stdout.isTTY) {
  startRepl();
} else {
  const first = argv[0];
  const quiet = argv.includes('--json') || argv.includes('--no-banner');
  const metaish = !first || ['-v', '--version', 'help', '-h', '--help'].includes(first);
  if (!quiet && !metaish) { console.log(banner(pkg.version)); console.log(legal()); }
  dispatch(argv, { interactive: false }).catch((e) => {
    console.error(`\n  specter: ${e.stack || e.message}`);
    process.exitCode = 1;
  });
}
