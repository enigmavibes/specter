# Contributing

Thanks for helping improve specter! It has **zero runtime dependencies** — please keep it that way.

```bash
git clone https://github.com/enigmavibes/specter
cd specter
npm test
node bin/specter.js --help
```

## Adding a module

Each module lives in `src/modules/<name>.js` and default-exports:

```js
export default {
  name: 'thing',
  summary: 'One-line description shown in --help',
  usage: 'specter thing <target> [--flag]',
  intrusive: false,   // true = active (port scans, brute, discovery) → scope-gated
  needsTarget: true,
  async run({ target, opts, log, c }) {
    // ... do the work, print with log.*, and return structured sections
    return { sections: [{ title: 'Thing', kv: { ... } }] };
  },
};
```

Then register it in `src/registry.js`. A module returns `sections` so the same result can be
rendered live in the terminal, as JSON (`--json`), and as an HTML report (`-o report.html`).

## Rules

- **No new dependencies.** Use Node core (`dns`, `net`, `tls`, `http`, `https`, `zlib`).
- **Mark active modules `intrusive: true`** so they are scope-gated. Never bypass the gate.
- **No exploits, payloads, evasion or mass-targeting.** See SECURITY.md. PRs that add those
  will be declined.
- Add a test in `test/` and make `npm test` pass. Never commit real logs, hosts or credentials —
  use small fixtures and lab/example targets.

## Good first contributions

New OSINT sources, extra `user` platforms, better wordlists, new fingerprints, more security-header
checks, and translations. See the issues labelled `good first issue`.
